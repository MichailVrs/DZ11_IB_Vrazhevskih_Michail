"""Отбор событий Windows Security по коду и контексту входа."""

import pandas as pd


def analyze_windows(win: pd.DataFrame):
    win = win.copy()
    print("\nЧастота кодов Windows")
    print(win["EventID"].value_counts().to_string())

    # Четыре кода из вебинара и изменение привилегий токена.
    reasons = {
        4625: "Неудачный вход",
        4672: "Особые привилегии при входе",
        4720: "Создание учётной записи",
        4728: "Добавление в глобальную группу безопасности",
        4703: "Изменение привилегий токена",
    }
    win["Reason"] = win["EventID"].map(reasons)

    # Успешный вход отмечаем только при сетевом входе с делегированием.
    delegation = (
        win["EventID"].eq(4624)
        & win["Logon_Type"].isin(["3", 3])
        & win["Impersonation_Level"].eq("Delegation")
    )
    win.loc[delegation, "Reason"] = "Сетевой вход с делегированием"
    hits = win.dropna(subset=["Reason"]).copy()

    # Отделяем список включённых привилегий от отключённых.
    rights = hits[hits["EventID"].eq(4703)].copy()
    if not rights.empty:
        enabled = rights["Message"].str.extract(
            r"(?s)Enabled Privileges:\s*(.*?)\s*Disabled Privileges:", expand=False
        )
        rights["NumEnabled"] = enabled.str.count(r"Se\w+Privilege")
        print("\nИзменения привилегий по процессам")
        print(rights.groupby("Process").agg(
            Записей=("RecordNumber", "size"),
            Компьютеров=("ComputerName", "nunique"),
            Мин_прав=("NumEnabled", "min"),
            Макс_прав=("NumEnabled", "max"),
        ).to_string())
    return win, hits
