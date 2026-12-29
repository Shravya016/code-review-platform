"""Metric calculation: precision / recall / F1 (zero-safe), latency statistics, and
experimental-integrity warnings. No value is ever invented; missing data stays missing.
"""

from __future__ import annotations

import statistics
from collections import defaultdict

MIN_CASES_FOR_STABLE_METRICS = 20
MIN_SAMPLES_FOR_P95 = 20


def safe_div(num: float, den: float) -> float | None:
    return (num / den) if den else None


def prf(tp: int, fp: int, fn: int) -> dict:
    precision = safe_div(tp, tp + fp)
    recall = safe_div(tp, tp + fn)
    if precision is None or recall is None or (precision + recall) == 0:
        f1 = None
    else:
        f1 = 2 * precision * recall / (precision + recall)
    return {"tp": tp, "fp": fp, "fn": fn, "precision": precision, "recall": recall, "f1": f1}


def latency_stats(values_ms: list[float]) -> dict:
    clean = [v for v in values_ms if isinstance(v, (int, float))]
    if not clean:
        return {"n": 0, "mean": None, "median": None, "min": None, "max": None, "p95": None}
    ordered = sorted(clean)
    p95 = None
    if len(ordered) >= MIN_SAMPLES_FOR_P95:
        idx = max(0, int(round(0.95 * len(ordered))) - 1)
        p95 = ordered[idx]
    return {
        "n": len(ordered),
        "mean": round(statistics.mean(ordered), 2),
        "median": round(statistics.median(ordered), 2),
        "min": round(min(ordered), 2),
        "max": round(max(ordered), 2),
        "p95": round(p95, 2) if p95 is not None else None,
    }


def _avg_component_timings(records: list[dict]) -> dict:
    keys = ["static_ms", "rag_ms", "llm_ms", "parse_ms", "aggregation_ms", "total_ms"]
    acc: dict[str, list[float]] = {k: [] for k in keys}
    for r in records:
        t = r.get("timings_ms") or {}
        for k in keys:
            if isinstance(t.get(k), (int, float)):
                acc[k].append(float(t[k]))
    return {k: (round(statistics.mean(v), 2) if v else None) for k, v in acc.items()}


def aggregate(records: list[dict]) -> dict:
    """Aggregate per-configuration and overall metrics from per-case records.

    Each record must carry integer tp/fp/fn (added by the runner after matching) and,
    on success, a numeric latency_ms. Failed cases (record['error']) are counted but
    excluded from latency stats.
    """
    by_cfg: dict[str, list[dict]] = defaultdict(list)
    for r in records:
        by_cfg[r["configuration"]].append(r)

    per_configuration: dict[str, dict] = {}
    warnings: list[str] = []

    for cfg, recs in by_cfg.items():
        ok = [r for r in recs if not r.get("error")]
        failed = [r for r in recs if r.get("error")]
        tp = sum(int(r.get("tp", 0)) for r in ok)
        fp = sum(int(r.get("fp", 0)) for r in ok)
        fn = sum(int(r.get("fn", 0)) for r in ok)
        pos_examples = tp + fn

        metrics = prf(tp, fp, fn)
        lat = latency_stats([r["latency_ms"] for r in ok if r.get("latency_ms") is not None])
        comp = _avg_component_timings(ok)

        per_configuration[cfg] = {
            "n_cases": len(recs),
            "n_success": len(ok),
            "n_failed": len(failed),
            "failed_test_ids": [r["test_id"] for r in failed],
            "metrics": metrics,
            "positive_examples": pos_examples,
            "latency_ms": lat,
            "component_timings_ms_avg": comp,
            "total_predicted_findings": sum(len(r.get("predicted_findings", [])) for r in ok),
        }

        # Per-configuration warnings
        if len(recs) < MIN_CASES_FOR_STABLE_METRICS:
            warnings.append(
                f"SMALL_DATASET[{cfg}]: only {len(recs)} cases (<{MIN_CASES_FOR_STABLE_METRICS}); "
                "metrics are indicative, not statistically robust."
            )
        if len(ok) == 0:
            warnings.append(f"NO_VALID_RESULTS[{cfg}]: every case failed; metrics undefined.")
        if pos_examples == 0:
            warnings.append(
                f"NO_POSITIVE_EXAMPLES[{cfg}]: no expected issues matched or present; "
                "recall is undefined."
            )
        if metrics["precision"] is None:
            warnings.append(f"PRECISION_UNDEFINED[{cfg}]: TP+FP = 0.")
        if metrics["recall"] is None:
            warnings.append(f"RECALL_UNDEFINED[{cfg}]: TP+FN = 0.")
        if failed:
            warnings.append(
                f"FAILURES[{cfg}]: {len(failed)} case(s) errored (network/provider). "
                f"See failed_test_ids and raw records."
            )
        if lat["p95"] is None and lat["n"] > 0:
            warnings.append(
                f"P95_UNAVAILABLE[{cfg}]: only {lat['n']} latency samples "
                f"(<{MIN_SAMPLES_FOR_P95}); p95 not reported."
            )

    # Overall (micro-averaged)
    all_ok = [r for r in records if not r.get("error")]
    tp = sum(int(r.get("tp", 0)) for r in all_ok)
    fp = sum(int(r.get("fp", 0)) for r in all_ok)
    fn = sum(int(r.get("fn", 0)) for r in all_ok)
    overall = {
        "metrics": prf(tp, fp, fn),
        "latency_ms": latency_stats([r["latency_ms"] for r in all_ok if r.get("latency_ms") is not None]),
        "n_records": len(records),
        "n_failed": sum(1 for r in records if r.get("error")),
    }

    return {"per_configuration": per_configuration, "overall": overall, "warnings": warnings}


def fix_generation_summary(records: list[dict]) -> dict:
    """Summarise fix generation. A fix is only 'evaluated' once a human sets fix_correct
    to true/false; otherwise it stays 'needs_review' and is NOT counted as correct.
    """
    fixes = []
    for r in records:
        for f in r.get("predicted_findings", []):
            sf = f.get("suggested_fix")
            if sf:
                fixes.append(
                    {
                        "test_id": r["test_id"],
                        "configuration": r["configuration"],
                        "title": f.get("title"),
                        "fix_correct": f.get("fix_correct", "needs_review"),
                    }
                )
    verified = [x for x in fixes if x["fix_correct"] in (True, False)]
    correct = [x for x in verified if x["fix_correct"] is True]
    return {
        "total_generated": len(fixes),
        "manually_evaluated": len(verified),
        "correct": len(correct),
        "needs_review": len(fixes) - len(verified),
        "fix_accuracy": safe_div(len(correct), len(verified)),
    }
