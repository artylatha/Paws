"""Dissertation figures from scored results."""
from __future__ import annotations

from pathlib import Path

import matplotlib

matplotlib.use("Agg")
import matplotlib.pyplot as plt  # noqa: E402

from passkeybank.flags import ALL_FLAGS  # noqa: E402

CATS = ["PK", "CL", "AZ", "SE", "RC"]
PALETTE = ["#2E5EAA", "#E07B39", "#3A9E6F", "#9B59B6", "#C0392B", "#7F8C8D"]


def make_figures(out: Path, res: dict, systems: list[str], det: dict) -> None:
    plt.rcParams.update({"font.size": 10, "axes.spines.top": False, "axes.spines.right": False})

    # 1. Recall per category, grouped by system
    fig, ax = plt.subplots(figsize=(8.2, 3.6))
    w = 0.8 / max(len(systems), 1)
    for i, s in enumerate(systems):
        pc = res["systems"][s]["per_category"]
        vals = [pc[c]["recall"] if pc[c]["tp"] + pc[c]["fn"] else 0 for c in CATS]
        xs = [j + i * w - 0.4 + w / 2 for j in range(len(CATS))]
        ax.bar(xs, vals, w * 0.92, label=s, color=PALETTE[i % len(PALETTE)])
    ax.set_xticks(range(len(CATS)), CATS)
    ax.set_ylim(0, 1.05)
    ax.set_ylabel("Recall")
    ax.set_title("Recall per check category")
    ax.legend(frameon=False, fontsize=8.5, ncol=min(len(systems), 5), loc="lower center",
              bbox_to_anchor=(0.5, -0.32))
    fig.tight_layout()
    fig.savefig(out / "fig_recall_by_category.png", dpi=180)
    plt.close(fig)

    # 2. Detection matrix
    fig, ax = plt.subplots(figsize=(1.3 + 1.1 * len(systems), 7.4))
    data = [[1 if f in det[s].get(f"S-{f}", set()) else 0 for s in systems] for f in ALL_FLAGS]
    ax.imshow(data, cmap="Greens", vmin=-0.3, vmax=1.2, aspect="auto")
    ax.set_xticks(range(len(systems)), systems, rotation=30, ha="right")
    ax.set_yticks(range(len(ALL_FLAGS)), ALL_FLAGS, fontsize=8.5)
    for y, row in enumerate(data):
        for x, v in enumerate(row):
            ax.text(x, y, "✔" if v else "·", ha="center", va="center", fontsize=9,
                    color="white" if v else "#666")
    ax.set_title("Seeded weakness detected?")
    fig.tight_layout()
    fig.savefig(out / "fig_detection_matrix.png", dpi=180)
    plt.close(fig)

    # 3. Runtime
    fig, ax = plt.subplots(figsize=(6.4, 3.2))
    meds = [res["systems"][s]["runtime_s"]["median"] for s in systems]
    errs = [[m - res["systems"][s]["runtime_s"]["q1"] for s, m in zip(systems, meds)],
            [res["systems"][s]["runtime_s"]["q3"] - m for s, m in zip(systems, meds)]]
    ax.barh(systems, meds, xerr=errs, color=[PALETTE[i % len(PALETTE)] for i in range(len(systems))])
    ax.set_xlabel("Seconds per full scan (median, IQR)")
    ax.set_xscale("log")
    ax.axvline(600, ls="--", c="#C0392B", lw=1)
    ax.text(600, len(systems) - 0.5, " CI budget 10 min", color="#C0392B", fontsize=8.5, va="top")
    ax.set_title("Runtime per scan")
    fig.tight_layout()
    fig.savefig(out / "fig_runtime.png", dpi=180)
    plt.close(fig)
