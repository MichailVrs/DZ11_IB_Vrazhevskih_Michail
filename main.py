"""Запуск всех этапов анализа BOTS v1."""

from pathlib import Path

from load_data import load_logs
from windows_analysis import analyze_windows
from dns_analysis import analyze_dns
from visualization import build_top10, save_chart


def main():
    # Пути считаются от папки скрипта, поэтому запускать его можно и из IDE.
    folder = Path(__file__).resolve().parent
    paths = [folder / "data" / "botsv1.json", folder / "botsv1 (2).json", folder / "botsv1.json"]
    source = next((p for p in paths if p.is_file()), None)
    if source is None:
        raise FileNotFoundError("Положите botsv1.json или botsv1 (2).json рядом с main.py.")

    win, dns = load_logs(source)
    win, win_hits = analyze_windows(win)
    dns, dns_hits = analyze_dns(dns)
    top10 = build_top10(win_hits, dns_hits)

    print(f"\nОтобрано для проверки • Windows — {len(win_hits)}, DNS — {len(dns_hits)}")
    print(top10.to_string(index=False))

    out = folder / "results"
    out.mkdir(exist_ok=True)
    # Полные сообщения Windows остаются в JSON. В таблицах достаточно номера записи.
    tables = {
        "windows": win.drop(columns="Message"),
        "dns": dns,
        "windows_flagged": win_hits.drop(columns="Message"),
        "dns_flagged": dns_hits,
        "top10": top10,
    }
    for name, table in tables.items():
        table.to_csv(out / f"{name}.csv", index=False, encoding="utf-8-sig")
    save_chart(top10, out / "top10.png")
    print(f"\nТаблицы и график сохранены в папке {out}")


if __name__ == "__main__":
    main()
