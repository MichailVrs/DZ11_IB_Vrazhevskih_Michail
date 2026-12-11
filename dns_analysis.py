"""Поиск необычных DNS-имён по простым учебным правилам."""

import pandas as pd


def analyze_dns(dns: pd.DataFrame):
    dns = dns.copy()
    dns["Frequency"] = dns.groupby("QueryName")["QueryName"].transform("size")
    dns["Length"] = dns["QueryName"].str.len()
    first = dns["QueryName"].str.split(".").str[0]

    # Частота нужна для рейтинга. Одиночный запрос сам по себе не подозрителен.
    dns["Long"] = dns["Length"].gt(50)
    dns["Mixed"] = (
        first.str.len().ge(8)
        & first.str.count(r"\d").ge(3)
        & first.str.contains("[a-z]")
    )
    dns["C2"] = dns["QueryName"].str.contains(r"(?:^|\.)c2\.[^.]+\.")

    # Если совпали несколько правил, сохраняем все причины в одной записи.
    rules = {
        "Long": "Имя длиннее 50 символов",
        "Mixed": "Сочетание букв и цифр",
        "C2": "Метка c2 в поддомене",
    }
    dns["Reason"] = dns.apply(
        lambda row: ", ".join(text for flag, text in rules.items() if row[flag]), axis=1
    )
    hits = dns[dns["Reason"].ne("")].copy()
    print("\nЧастота запросов и причины отбора")
    print(dns[["QueryName", "Frequency", "Reason"]].to_string(index=False))
    return dns, hits
