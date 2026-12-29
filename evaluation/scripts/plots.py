"""Publication-friendly charts, generated ONLY from real results.

Creates (when data supports it):
  evaluation/reports/figures/f1_comparison.png
  evaluation/reports/figures/precision_recall.png
  evaluation/reports/figures/latency_comparison.png

Requires matplotlib (`pip install matplotlib`). If a metric is undefined for a
configuration, that bar is skipped rather than shown as zero.
"""

from __future__ import annotations

import argparse
import json
from pathlib import Path

from .common import (
    CONFIG_LLM,
    CONFIG_PROPOSED,
    CONFIG_PROPOSED_NORAG,
    CONFIG_STATIC,
    FIGURES_DIR,
    RESULTS_DIR,
)
from .metrics import aggregate

DISPLAY = {
    CONFIG_STATIC: "Static",
    CONFIG_LLM: "LLM",
    CONFIG_PROPOSED_NORAG: "Proposed\n(no RAG)",
    CONFIG_PROPOSED: "Proposed\n(RAG)",
}
ORDER = [CONFIG_STATIC, CONFIG_LLM, CONFIG_PROPOSED_NORAG, CONFIG_PROPOSED]


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--input", default=str(RESULTS_DIR / "raw_results.json"))
    args = ap.parse_args()

    try:
        import matplotlib

        matplotlib.use("Agg")
        import matplotlib.pyplot as plt
    except ImportError:
        raise SystemExit("matplotlib is required for plots. Install with: pip install matplotlib")

    data = json.loads(Path(args.input).read_text(encoding="utf-8"))
    agg = aggregate(data["records"])
    pc = agg["per_configuration"]
    present = [c for c in ORDER if c in pc]
    if not present:
        raise SystemExit("No configurations with results found; nothing to plot.")

    FIGURES_DIR.mkdir(parents=True, exist_ok=True)
    labels = [DISPLAY.get(c, c) for c in present]

    # 1) F1 comparison
    f1s = [pc[c]["metrics"]["f1"] for c in present]
    xs = [i for i, v in enumerate(f1s) if isinstance(v, (int, float))]
    if xs:
        fig, ax = plt.subplots(figsize=(6, 4))
        ax.bar([labels[i] for i in xs], [f1s[i] for i in xs], color="#4c72b0")
        ax.set_ylabel("F1 score")
        ax.set_ylim(0, 1)
        ax.set_title("F1 by configuration")
        fig.tight_layout()
        fig.savefig(FIGURES_DIR / "f1_comparison.png", dpi=150)
        plt.close(fig)

    # 2) Precision / Recall grouped
    prec = [pc[c]["metrics"]["precision"] for c in present]
    rec = [pc[c]["metrics"]["recall"] for c in present]
    idx = [i for i in range(len(present))
           if isinstance(prec[i], (int, float)) or isinstance(rec[i], (int, float))]
    if idx:
        import numpy as np

        x = np.arange(len(idx))
        w = 0.38
        fig, ax = plt.subplots(figsize=(6.5, 4))
        ax.bar(x - w / 2, [prec[i] or 0 for i in idx], w, label="Precision", color="#55a868")
        ax.bar(x + w / 2, [rec[i] or 0 for i in idx], w, label="Recall", color="#c44e52")
        ax.set_xticks(x)
        ax.set_xticklabels([labels[i] for i in idx])
        ax.set_ylim(0, 1)
        ax.set_ylabel("Score")
        ax.set_title("Precision & Recall by configuration")
        ax.legend()
        fig.tight_layout()
        fig.savefig(FIGURES_DIR / "precision_recall.png", dpi=150)
        plt.close(fig)

    # 3) Latency (avg)
    lat = [pc[c]["latency_ms"]["mean"] for c in present]
    xs = [i for i, v in enumerate(lat) if isinstance(v, (int, float))]
    if xs:
        fig, ax = plt.subplots(figsize=(6, 4))
        ax.bar([labels[i] for i in xs], [lat[i] for i in xs], color="#8172b3")
        ax.set_ylabel("Avg latency (ms)")
        ax.set_title("Average latency by configuration")
        fig.tight_layout()
        fig.savefig(FIGURES_DIR / "latency_comparison.png", dpi=150)
        plt.close(fig)

    print(f"Figures written to {FIGURES_DIR}")


if __name__ == "__main__":
    main()
