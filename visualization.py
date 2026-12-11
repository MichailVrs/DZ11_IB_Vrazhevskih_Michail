"""Общий рейтинг событий Windows и запросов DNS."""

import matplotlib

matplotlib.use("Agg")
import matplotlib.pyplot as plt
import pandas as pd
import seaborn as sns


def frequencies(table, column, source_name):
    result = table.groupby(column).size().rename("Count").reset_index()
    result.columns = ["Category", "Count"]
    result["Category"] = result["Category"].astype(str)
    result["Source"] = source_name
    return result[["Source", "Category", "Count"]]


def build_top10(win_hits, dns_hits):
    """Каждая строка участвует в подсчёте только один раз."""
    ranking = pd.concat([
        frequencies(win_hits, "EventID", "WinEventLog"),
        frequencies(dns_hits, "QueryName", "DNS"),
    ], ignore_index=True)
    if ranking["Count"].sum() != len(win_hits) + len(dns_hits):
        raise ValueError("Сумма частот не совпала с числом отобранных записей.")
    ranking = ranking.sort_values(["Count", "Category"], ascending=[False, True])
    return ranking.head(10).reset_index(drop=True)


def save_chart(top10, destination):
    sns.set_theme(style="white", font="DejaVu Sans")
    if top10.empty:
        fig, ax = plt.subplots(figsize=(11, 4.8))
        ax.axis("off")
        ax.text(0.5, 0.5, "Совпадений с правилами нет", ha="center")
        fig.savefig(destination, dpi=180)
        plt.close(fig)
        return
    labels = {"4703": "4703  ·  Изменение привилегий",
              "4624": "4624  ·  Вход с делегированием"}
    palette = {"WinEventLog": "#225499", "DNS": "#087969"}
    fig, ax = plt.subplots(figsize=(11, max(4.8, 1.8 + 0.75 * len(top10))))
    fig.subplots_adjust(left=0.36, right=0.94, top=0.71, bottom=0.20)
    bars = ax.barh(range(len(top10)), top10["Count"], height=0.56,
                   color=top10["Source"].map(palette))
    ax.set_yticks(range(len(top10)), [labels.get(x, x) for x in top10["Category"]])
    ax.invert_yaxis()
    ax.set_xlim(0, top10["Count"].max() * 1.12)
    ax.xaxis.set_major_locator(plt.MaxNLocator(integer=True, nbins=7))
    ax.set_axisbelow(True)
    ax.grid(axis="x", color="#E3E9F0")
    ax.bar_label(bars, padding=7, weight="bold", color="#182E44")
    ax.tick_params(length=0, pad=9, colors="#243B53")
    sns.despine(left=True, bottom=True)
    fig.text(.04, .89, "Топ-10 событий для проверки", fontsize=20, weight="bold", color="#162D45")
    fig.text(.04, .80, f"В выборке {len(top10)} категории  •  {top10['Count'].sum()} записей",
             fontsize=12, color="#496075")
    for x, (name, color) in zip([.67, .86], palette.items()):
        fig.text(x, .81, "■ " + name, color=color, fontsize=11, weight="bold")
    fig.text(.36, .055, "Число записей в выгрузке", fontsize=11, color="#496075")
    fig.savefig(destination, dpi=180, facecolor="white")
    plt.close(fig)
