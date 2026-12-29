"""Evaluation runner.

Executes test cases through one or more configurations using the REAL pipeline, matches
predictions against verified ground truth, and writes raw results (JSON + CSV).

Examples (run from repo root with the project venv):

  # Full dataset, all non-RAG configs, local llama3
  .venv\\Scripts\\python -m evaluation.scripts.run_eval --config static_only,llm_only,proposed_no_rag

  # RAG ablation with a clean train/test split (seeds Pinecone memory from train)
  .venv\\Scripts\\python -m evaluation.scripts.run_eval --config proposed,proposed_no_rag --rag-split

  # Comparison model
  set GEMINI_API_KEY=... && .venv\\Scripts\\python -m evaluation.scripts.run_eval \
      --provider gemini --model gemini-2.0-flash --model-label gemini --config llm_only,proposed_no_rag

Nothing here fabricates results. Failed cases are recorded, never hidden.
"""

from __future__ import annotations

import argparse
import asyncio
import csv
import json
import random
from datetime import datetime, timezone
from pathlib import Path

import httpx

from .common import (
    CONFIG_LLM,
    CONFIG_PROPOSED,
    CONFIG_PROPOSED_NORAG,
    CONFIG_STATIC,
    GROUND_TRUTH_DIR,
    RESULTS_DIR,
    build_memory,
    build_pipeline,
    ensure_dirs,
    load_env,
    load_ground_truth,
)
from .config_runners import run_case, seed_memory_from_cases
from .matching import MatchConfig, match_case

ALL_CONFIGS = [CONFIG_STATIC, CONFIG_LLM, CONFIG_PROPOSED, CONFIG_PROPOSED_NORAG]


def split_train_test(cases: list[dict], train_frac: float, seed: int) -> tuple[list[dict], list[dict]]:
    ordered = sorted(cases, key=lambda c: c["test_id"])
    rng = random.Random(seed)
    shuffled = ordered[:]
    rng.shuffle(shuffled)
    n_train = int(round(train_frac * len(shuffled)))
    train = sorted(shuffled[:n_train], key=lambda c: c["test_id"])
    test = sorted(shuffled[n_train:], key=lambda c: c["test_id"])
    return train, test


def write_csv(records: list[dict], path: Path) -> None:
    cols = [
        "test_id", "configuration", "model_used", "latency_ms",
        "static_ms", "rag_ms", "llm_ms", "parse_ms", "aggregation_ms",
        "tp", "fp", "fn", "n_predicted", "rag_enabled", "rag_hits", "error",
    ]
    with path.open("w", newline="", encoding="utf-8") as fh:
        w = csv.DictWriter(fh, fieldnames=cols)
        w.writeheader()
        for r in records:
            t = r.get("timings_ms") or {}
            w.writerow({
                "test_id": r.get("test_id"),
                "configuration": r.get("configuration"),
                "model_used": r.get("model_used"),
                "latency_ms": r.get("latency_ms"),
                "static_ms": t.get("static_ms"),
                "rag_ms": t.get("rag_ms"),
                "llm_ms": t.get("llm_ms"),
                "parse_ms": t.get("parse_ms"),
                "aggregation_ms": t.get("aggregation_ms"),
                "tp": r.get("tp"),
                "fp": r.get("fp"),
                "fn": r.get("fn"),
                "n_predicted": len(r.get("predicted_findings", [])),
                "rag_enabled": r.get("rag_enabled"),
                "rag_hits": r.get("rag_hits"),
                "error": r.get("error"),
            })


async def main_async(args) -> None:
    ensure_dirs()
    env = load_env(provider=args.provider, model=args.model)
    match_cfg = MatchConfig(
        severity_required=args.severity_required,
        line_required=args.line_required,
        line_tolerance=args.line_tolerance,
        fp_min_severity=args.fp_min_severity,
    )

    gt_path = Path(args.ground_truth) if args.ground_truth else GROUND_TRUTH_DIR / "ground_truth.json"
    cases, warnings = load_ground_truth(gt_path, allow_unverified=args.allow_unverified)

    configs = [c.strip() for c in args.config.split(",") if c.strip()]
    for c in configs:
        if c not in ALL_CONFIGS:
            raise SystemExit(f"Unknown config '{c}'. Choose from {ALL_CONFIGS}.")

    memory = build_memory(env)
    pipeline = build_pipeline(env, memory=memory)

    seed_status = None
    if args.rag_split:
        train, test = split_train_test(cases, args.train_frac, args.split_seed)
        eval_cases = test
    else:
        train, test, eval_cases = [], cases, cases
        if CONFIG_PROPOSED in configs:
            warnings.append(
                "RAG_NOT_SEEDED: 'proposed' requested without --rag-split, so Pinecone memory "
                "is not seeded from a train split. RAG may retrieve nothing (effectively a no-op). "
                "Use --rag-split for a valid RAG experiment."
            )

    async with httpx.AsyncClient(trust_env=False) as client:
        if args.rag_split and CONFIG_PROPOSED in configs:
            seed_status = await seed_memory_from_cases(
                pipeline, memory, client, train, env.provider, env.model
            )

        records: list[dict] = []
        for cfg in configs:
            for case in eval_cases:
                rec = await run_case(pipeline, client, case, cfg, env.provider, env.model)
                expected = case.get("expected_issues", [])
                m = match_case(expected, rec["predicted_findings"], match_cfg)
                rec.update({"tp": m["tp"], "fp": m["fp"], "fn": m["fn"], "match_detail": m})
                records.append(rec)
                tag = "ERROR" if rec["error"] else f"tp={m['tp']} fp={m['fp']} fn={m['fn']}"
                lat = rec.get("latency_ms")
                print(f"  [{cfg:16}] {case['test_id']:10} {str(lat)+'ms':>9}  {tag}")

    payload = {
        "meta": {
            "generated_at": datetime.now(timezone.utc).isoformat(),
            "model_label": args.model_label or env.provider,
            "environment": env.safe_dict(),
            "match_config": match_cfg.as_dict(),
            "configs_run": configs,
            "rag_split": args.rag_split,
            "train_ids": [c["test_id"] for c in train],
            "test_ids": [c["test_id"] for c in eval_cases],
            "allow_unverified": args.allow_unverified,
            "ground_truth_file": str(gt_path),
            "seed_status": seed_status,
            "warnings": warnings,
        },
        "records": records,
    }

    out_json = Path(args.out) if args.out else RESULTS_DIR / "raw_results.json"
    out_csv = out_json.with_suffix(".csv")
    out_json.write_text(json.dumps(payload, indent=2), encoding="utf-8")
    write_csv(records, out_csv)

    print(f"\nWrote {len(records)} records to:\n  {out_json}\n  {out_csv}")
    if warnings:
        print("\nWARNINGS:")
        for w in warnings:
            print(f"  - {w}")
    print("\nNext: generate paper-ready tables with:\n  python -m evaluation.scripts.report")


def build_argparser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(description="Run the code-review evaluation.")
    p.add_argument("--config", default=",".join([CONFIG_STATIC, CONFIG_LLM, CONFIG_PROPOSED_NORAG]),
                   help="Comma-separated configs: static_only,llm_only,proposed,proposed_no_rag")
    p.add_argument("--provider", default=None, help="LLM provider (ollama|openai|gemini|mistral)")
    p.add_argument("--model", default=None, help="Model name override")
    p.add_argument("--model-label", default=None, help="Label recorded in results (e.g. llama3, gemini)")
    p.add_argument("--ground-truth", default=None, help="Path to verified ground_truth.json")
    p.add_argument("--allow-unverified", action="store_true",
                   help="Run on unverified labels (stamped into results; NOT for final paper numbers)")
    p.add_argument("--rag-split", action="store_true",
                   help="Split train/test and seed Pinecone memory from train (valid RAG experiment)")
    p.add_argument("--train-frac", type=float, default=0.4, help="Train fraction for --rag-split")
    p.add_argument("--split-seed", type=int, default=12345, help="Deterministic split seed")
    # Matching knobs (documented in evaluation/README.md)
    p.add_argument("--severity-required", action="store_true")
    p.add_argument("--line-required", action="store_true")
    p.add_argument("--line-tolerance", type=int, default=2)
    p.add_argument("--fp-min-severity", default="low", choices=["info", "low", "medium", "high", "critical"])
    p.add_argument("--out", default=None, help="Output JSON path (CSV written alongside)")
    return p


def main() -> None:
    asyncio.run(main_async(build_argparser().parse_args()))


if __name__ == "__main__":
    main()
