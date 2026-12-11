"""Загрузка и нормализация двух журналов из одной выгрузки Splunk."""

import json
from pathlib import Path

import pandas as pd


def load_logs(source: Path):
    records = json.loads(source.read_text(encoding="utf-8-sig"))
    df = pd.json_normalize([row["result"] for row in records])
    print("Всего записей до очистки:", len(df))

    # Собираем местное время из общих полей обоих журналов.
    months = "january february march april may june july august september october november december"
    month_num = {name: i for i, name in enumerate(months.split(), start=1)}
    df["TimeLocal"] = pd.to_datetime({
        "year": df["date_year"],
        "month": df["date_month"].str.lower().map(month_num),
        "day": df["date_mday"],
        "hour": df["date_hour"],
        "minute": df["date_minute"],
        "second": df["date_second"],
    }, errors="coerce")
    if df["TimeLocal"].isna().any():
        raise ValueError("Не удалось распознать дату. Проверьте поля date_* в JSON.")

    key = ["ComputerName", "LogName", "RecordNumber", "TimeLocal"]
    print("Повторов:", df.duplicated(key).sum())
    df = df.drop_duplicates(key).sort_values("TimeLocal")

    # Поля журналов различаются. Удаляем пропуски только в ключевых столбцах.
    common = ["TimeLocal", "ComputerName", "RecordNumber"]
    win_cols = ["EventCode", "user", "Process_Name", "New_Process_Name", "Logon_Type",
                "Impersonation_Level", "Source_Network_Address", "Message"]
    dns_cols = ["QueryName", "ClientIP", "QueryType", "ResponseCode"]

    win = df.loc[df["LogName"].eq("Security"), common + win_cols].copy()
    # В этой выгрузке event_id хранит номер записи, а EventCode хранит тип события.
    win["EventID"] = pd.to_numeric(win.pop("EventCode"), errors="coerce").astype("Int64")
    win = win.dropna(subset=["EventID"]).copy()
    process_path = win["New_Process_Name"].fillna(win["Process_Name"])
    win["Process"] = process_path.str.split("\\").str[-1].replace("-", pd.NA)

    dns = df.loc[df["LogName"].eq("DNS"), common + dns_cols].copy()
    dns["QueryName"] = dns["QueryName"].str.strip().str.lower().str.rstrip(".")
    dns = dns.dropna(subset=["QueryName"])
    dns = dns[dns["QueryName"].ne("")].copy()

    print(f"Windows: {len(win)}, DNS: {len(dns)}, вне анализа: {len(df) - len(win) - len(dns)}")
    return win, dns
