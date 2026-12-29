"""Generate paper-ready outputs from raw_results.json:

  evaluation/reports/summary.csv
  evaluation/reports/results_table.md
  evaluation/reports/results_summary.txt

Only measured values are written. Missing metrics render as 'n/a', never invented.
"""

from __future__ import annotations

import argparse
import csv
import json
from pathlib import Path

from .common import (
    CONFIG_LLM,
    CONFIG_PROPOSED,
    CONFIG_PROPOSED_NORAG,
    CONFIG_STATIC,
    REPORTS_DIR,
    RESULTS_DIR,
)
from .metrics import aggregate, fix_generation_summary

DISPLAY = {
    CONFIG_STATIC: "Static Analysis Only",
    CONFIG_LLM: "LLM Only",
    CONFIG_PROPOSED: "Proposed System (Static+RAG+LLM)",
    CONFIG_PROPOSED_NORAG: "Proposed (no RAG)",
}
ORDER = [CONFIG_STATIC, CONFIG_LLM, CONFIG_PROPOSED_NORAG, CONFIG_PROPOSED]


def fnum(x, nd=3):
    return f"{x:.{nd}f}" if isinstance(x, (int, float)) else "n/a"


def fms(x):
    return f"{x:.0f}" if isinstance(x, (int, float)) else "n/a"


def load(input_path: Path) -> dict:
    return json.loads(input_path.read_text(encoding="utf-8"))


def build_main_table(agg: dict, present: list[str]) -> str:
    lines = [
        "| Configuration | Precision | Recall | F1 | Avg Latency (ms) | Median Latency (ms) | TP | FP | FN |",
        "|---|---:|---:|---:|---:|---:|---:|---:|---:|",
    ]
    for cfg in present:
        c = agg["per_configuration"][cfg]
        m, lat = c["metrics"], c["latency_ms"]
        lines.append(
            f"| {DISPLAY.get(cfg, cfg)} | {fnum(m['precision'])} | {fnum(m['recall'])} | "
            f"{fnum(m['f1'])} | {fms(lat['mean'])} | {fms(lat['median'])} | "
            f"{m['tp']} | {m['fp']} | {m['fn']} |"
        )
    return "\n".join(lines)


def build_component_table(agg: dict, present: list[str]) -> str:
    lines = [
        "### Component-level latency (avg ms)",
        "",
        "| Configuration | Static | RAG | LLM | Parse | Aggregation | Total |",
        "|---|---:|---:|---:|---:|---:|---:|",
    ]
    for cfg in present:
        t = agg["per_configuration"][cfg]["component_timings_ms_avg"]
        lines.append(
            f"| {DISPLAY.get(cfg, cfg)} | {fms(t.get('static_ms'))} | {fms(t.get('rag_ms'))} | "
            f"{fms(t.get('llm_ms'))} | {fms(t.get('parse_ms'))} | {fms(t.get('aggregation_ms'))} | "
            f"{fms(t.get('total_ms'))} |"
        )
    return "\n".join(lines)


def build_rag_ablation(agg: dict) -> str | None:
    pc = agg["per_configuration"]
    if CONFIG_PROPOSED not in pc or CONFIG_PROPOSED_NORAG not in pc:
        return None
    lines = [
        "### RAG ablation",
        "",
        "| Variant | Precision | Recall | F1 | Avg Latency (ms) |",
        "|---|---:|---:|---:|---:|",
    ]
    for cfg in (CONFIG_PROPOSED_NORAG, CONFIG_PROPOSED):
        c = pc[cfg]
        m = c["metrics"]
        lines.append(
            f"| {DISPLAY[cfg]} | {fnum(m['precision'])} | {fnum(m['recall'])} | "
            f"{fnum(m['f1'])} | {fms(c['latency_ms']['mean'])} |"
        )
    return "\n".join(lines)


def build_fix_table(fix: dict) -> str:
    lines = ["### Fix generation", ""]
    if fix["total_generated"] == 0:
        lines.append("No suggested fixes were generated, so no fix-accuracy table is produced.")
        return "\n".join(lines)
    lines += [
        "| Metric | Value |",
        "|---|---:|",
        f"| Fixes generated | {fix['total_generated']} |",
        f"| Manually evaluated | {fix['manually_evaluated']} |",
        f"| Correct | {fix['correct']} |",
        f"| Needs review (unverified) | {fix['needs_review']} |",
        f"| Fix accuracy | {fnum(fix['fix_accuracy'])} |",
    ]
    if fix["manually_evaluated"] == 0:
        lines.append("")
        lines.append("> Fix accuracy is unavailable until fixes are manually labelled "
                     "(`fix_correct: true/false`). See README.")
    return "\n".join(lines)


def write_summary_csv(agg: dict, present: list[str], path: Path) -> None:
    cols = ["configuration", "precision", "recall", "f1", "tp", "fp", "fn",
            "avg_latency_ms", "median_latency_ms", "min_latency_ms", "max_latency_ms",
            "p95_latency_ms", "n_cases", "n_failed"]
    with path.open("w", newline="", encoding="utf-8") as fh:
        w = csv.DictWriter(fh, fieldnames=cols)
        w.writeheader()
        for cfg in present:
            c = agg["per_configuration"][cfg]
            m, lat = c["metrics"], c["latency_ms"]
            w.writerow({
                "configuration": DISPLAY.get(cfg, cfg),
                "precision": m["precision"], "recall": m["recall"], "f1": m["f1"],
                "tp": m["tp"], "fp": m["fp"], "fn": m["fn"],
                "avg_latency_ms": lat["mean"], "median_latency_ms": lat["median"],
                "min_latency_ms": lat["min"], "max_latency_ms": lat["max"],
                "p95_latency_ms": lat["p95"],
                "n_cases": c["n_cases"], "n_failed": c["n_failed"],
            })


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--input", default=str(RESULTS_DIR / "raw_results.json"))
    args = ap.parse_args()

    REPORTS_DIR.mkdir(parents=True, exist_ok=True)
    data = load(Path(args.input))
    records = data["records"]
    meta = data.get("meta", {})
    agg = aggregate(records)
    fix = fix_generation_summary(records)

    present = [c for c in ORDER if c in agg["per_configuration"]]

    # summary.csv
    write_summary_csv(agg, present, REPORTS_DIR / "summary.csv")

    # results_table.md
    md = [
        "# Evaluation results",
        "",
        f"- Model label: **{meta.get('model_label', 'n/a')}**",
        f"- Environment: `{json.dumps(meta.get('environment', {}))}`",
        f"- Matching config: `{json.dumps(meta.get('match_config', {}))}`",
        f"- Test cases evaluated: {len(meta.get('test_ids', []))}"
        f"{' (train/test split active)' if meta.get('rag_split') else ''}",
        f"- Ground truth unverified override: {meta.get('allow_unverified')}",
        "",
        "## Detection metrics",
        "",
        build_main_table(agg, present),
        "",
        build_component_table(agg, present),
        "",
    ]
    ablation = build_rag_ablation(agg)
    if ablation:
        md += [ablation, ""]
    md += [build_fix_table(fix), ""]
    all_warnings = list(meta.get("warnings", [])) + agg.get("warnings", [])
    if all_warnings:
        md += ["## Warnings", ""]
        md += [f"- {w}" for w in all_warnings]
        md.append("")
    (REPORTS_DIR / "results_table.md").write_text("\n".join(md), encoding="utf-8")

    # results_summary.txt
    txt = [
        "CODE REVIEW EVALUATION — SUMMARY",
        "=" * 40,
        f"Model label      : {meta.get('model_label', 'n/a')}",
        f"Configs          : {', '.join(present)}",
        f"Test cases       : {len(meta.get('test_ids', []))}",
        f"RAG split        : {meta.get('rag_split')}",
        f"Unverified GT    : {meta.get('allow_unverified')}",
        "",
        "Detection metrics (micro over cases):",
    ]
    for cfg in present:
        c = agg["per_configuration"][cfg]
        m, lat = c["metrics"], c["latency_ms"]
        txt.append(
            f"  {DISPLAY.get(cfg, cfg):34} P={fnum(m['precision'])} R={fnum(m['recall'])} "
            f"F1={fnum(m['f1'])}  avg_latency={fms(lat['mean'])}ms  (tp={m['tp']} fp={m['fp']} fn={m['fn']}, failed={c['n_failed']})"
        )
    txt += ["", "Fix generation:",
            f"  generated={fix['total_generated']} evaluated={fix['manually_evaluated']} "
            f"correct={fix['correct']} accuracy={fnum(fix['fix_accuracy'])}"]
    if all_warnings:
        txt += ["", "WARNINGS:"]
        txt += [f"  - {w}" for w in all_warnings]
    txt += ["", "NOTE: Automated metrics only. Fix correctness and any qualitative claims",
            "require manual verification. Do not claim a configuration is superior unless",
            "the measured metrics above support it."]
    (REPORTS_DIR / "results_summary.txt").write_text("\n".join(txt), encoding="utf-8")

    print("Wrote:")
    print(f"  {REPORTS_DIR / 'summary.csv'}")
    print(f"  {REPORTS_DIR / 'results_table.md'}")
    print(f"  {REPORTS_DIR / 'results_summary.txt'}")
    if all_warnings:
        print(f"\n{len(all_warnings)} warning(s) — see results_table.md / results_summary.txt")


if __name__ == "__main__":
    main()
