"""Before/after chart of pass rate per CIS section, and a trend chart from history.csv."""

from __future__ import annotations

import csv
from pathlib import Path

import matplotlib

matplotlib.use("Agg")
import matplotlib.pyplot as plt  # noqa: E402

BEFORE, AFTER, INK, GRID = "#9AA5B1", "#1F6F5C", "#1B1F23", "#E3E7EB"


def pooled_sections(scan: dict) -> dict[str, float | None]:
    """Pass rate per section, pooled across accounts (passed / automated)."""
    totals: dict[str, list[int]] = {}
    for summary in scan["accounts"].values():
        for name, s in summary["sections"].items():
            t = totals.setdefault(name, [0, 0])
            t[0] += s["pass"]
            t[1] += s["pass"] + s["fail"]
    return {n: (round(100 * p / a, 1) if a else None) for n, (p, a) in totals.items()}


def before_after(before: dict, after: dict, out: Path) -> Path:
    b, a = pooled_sections(before), pooled_sections(after)
    names = [n for n in a if a[n] is not None or b.get(n) is not None]
    labels = [n if len(n) <= 34 else n[:32] + "..." for n in names] + ["All sections"]
    bv = [b.get(n) or 0 for n in names] + [before["organisation"]["pass_rate"] or 0]
    av = [a.get(n) or 0 for n in names] + [after["organisation"]["pass_rate"] or 0]

    fig, ax = plt.subplots(figsize=(9, 0.6 * len(labels) + 1.6), dpi=150)
    y = range(len(labels))
    h = 0.38
    ax.barh([i - h / 2 for i in y], bv, height=h, color=BEFORE, label=f"Before ({before['date']})")
    ax.barh([i + h / 2 for i in y], av, height=h, color=AFTER, label=f"After ({after['date']})")
    for i, (x0, x1) in enumerate(zip(bv, av)):
        ax.text(x0 + 1, i - h / 2, f"{x0:.0f}%", va="center", fontsize=8, color=INK)
        ax.text(x1 + 1, i + h / 2, f"{x1:.0f}%", va="center", fontsize=8, color=INK, weight="bold")
    ax.set_yticks(list(y), labels)
    ax.invert_yaxis()
    ax.set_xlim(0, 110)
    ax.set_xlabel("Automated CIS requirements passing (%)")
    ax.set_title(f"CIS AWS Foundations Benchmark: pass rate per section, {len(after['accounts'])} accounts", loc="left")
    ax.grid(axis="x", color=GRID)
    ax.set_axisbelow(True)
    for side in ("top", "right"):
        ax.spines[side].set_visible(False)
    ax.legend(loc="lower right", frameon=False)
    fig.tight_layout()
    out.parent.mkdir(parents=True, exist_ok=True)
    fig.savefig(out)
    plt.close(fig)
    return out


def trend(history_csv: Path, out: Path) -> Path:
    series: dict[str, list[tuple[str, float]]] = {}
    with history_csv.open(encoding="utf-8") as fh:
        for row in csv.DictReader(fh):
            if row["pass_rate"]:
                # Weekly points are labelled by date; one-off scans (before/after) by label too,
                # so two scans on the same day stay two points.
                x = row["date"] if row["label"].startswith("weekly") else f"{row['date']} {row['label']}"
                series.setdefault(row["account"], []).append((x, float(row["pass_rate"])))
    fig, ax = plt.subplots(figsize=(9, 3.6), dpi=150)
    for account, points in sorted(series.items()):
        points.sort()
        ax.plot([p[0] for p in points], [p[1] for p in points], marker="o", label=account)
    ax.set_ylim(0, 100)
    ax.set_ylabel("Pass rate (%)")
    ax.set_title("Weekly CIS scan: pass rate per account", loc="left")
    ax.grid(color=GRID)
    for side in ("top", "right"):
        ax.spines[side].set_visible(False)
    ax.legend(frameon=False)
    fig.autofmt_xdate()
    fig.tight_layout()
    out.parent.mkdir(parents=True, exist_ok=True)
    fig.savefig(out)
    plt.close(fig)
    return out
