"""The three experimental configurations, expressed purely as flags on the REAL
production pipeline (no re-implementation of the review logic):

  A. static_only        -> pipeline.run(run_static=True,  run_llm=False)
  B. llm_only           -> pipeline.run(run_static=False, run_llm=True,  memory off)
  C. proposed           -> pipeline.run(run_static=True,  run_llm=True,  memory ON)  [RAG]
     proposed_no_rag    -> pipeline.run(run_static=True,  run_llm=True,  memory off) [ablation]

Component timings come from meta['timings_ms'] recorded inside pipeline.run.
"""

from __future__ import annotations

import time
import traceback
from datetime import datetime, timezone

import httpx

from .common import (
    CONFIG_LLM,
    CONFIG_PROPOSED,
    CONFIG_PROPOSED_NORAG,
    CONFIG_STATIC,
    EVAL_ORG_ID,
    EVAL_REPO_ID,
    finding_to_dict,
    read_source,
)

# configuration -> (run_static, run_llm, enable_memory)
CONFIG_FLAGS = {
    CONFIG_STATIC: (True, False, False),
    CONFIG_LLM: (False, True, False),
    CONFIG_PROPOSED: (True, True, True),
    CONFIG_PROPOSED_NORAG: (True, True, False),
}


def _make_request(case: dict, provider: str, model: str | None, enable_memory: bool):
    from codereview_common.schemas import RealtimeReviewRequest

    return RealtimeReviewRequest(
        org_id=EVAL_ORG_ID,
        repo_id=EVAL_REPO_ID,
        language=case.get("language", "python"),
        path=case["source_file"],
        content=read_source(case),
        provider=provider,
        model=model,
        enable_memory=enable_memory,
    )


async def run_case(
    pipeline,
    client: httpx.AsyncClient,
    case: dict,
    configuration: str,
    provider: str,
    model: str | None,
) -> dict:
    """Run one test case through one configuration. Failures are recorded, not hidden."""
    run_static, run_llm, enable_memory = CONFIG_FLAGS[configuration]
    req = _make_request(case, provider, model, enable_memory)

    record: dict = {
        "test_id": case["test_id"],
        "configuration": configuration,
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "provider": provider,
        "model_requested": model,
        "language": case.get("language"),
        "source_file": case["source_file"],
        "predicted_findings": [],
        "timings_ms": {},
        "latency_ms": None,
        "rag_enabled": False,
        "rag_hits": 0,
        "llm_warning": None,
        "error": None,
    }

    t0 = time.perf_counter()
    try:
        findings, meta = await pipeline.run(
            client, req, run_static=run_static, run_llm=run_llm
        )
        record["predicted_findings"] = [finding_to_dict(f) for f in findings]
        record["timings_ms"] = meta.get("timings_ms", {})
        record["latency_ms"] = meta.get("latency_ms")
        record["model_used"] = meta.get("model")
        record["rag_enabled"] = meta.get("rag_enabled", False)
        record["rag_hits"] = meta.get("rag_hits", 0)
        record["llm_warning"] = meta.get("llm_warning")
    except Exception as exc:  # noqa: BLE001 - we want to record any failure
        record["error"] = f"{type(exc).__name__}: {exc}"
        record["traceback"] = traceback.format_exc()
        record["latency_ms"] = int((time.perf_counter() - t0) * 1000)
    return record


async def seed_memory_from_cases(pipeline, memory, client, train_cases, provider, model) -> dict:
    """Populate Pinecone memory from the TRAIN split so the RAG (proposed) config on the
    TEST split has historical findings to retrieve. Returns a status dict.

    This mirrors real usage (memory accumulates from past reviews) and avoids leakage
    because train and test splits are disjoint.
    """
    status = {"attempted": len(train_cases), "reviews": 0, "vectors_upserted": 0, "errors": []}
    if memory is None or not getattr(memory, "enabled", False):
        status["errors"].append("MEMORY_DISABLED: Pinecone/embeddings not configured; RAG cannot be seeded.")
        return status

    for case in train_cases:
        try:
            req = _make_request(case, provider, model, enable_memory=False)
            findings, _meta = await pipeline.run(client, req, run_static=True, run_llm=True)
            status["reviews"] += 1
            n = await memory.upsert_findings(
                EVAL_ORG_ID,
                EVAL_REPO_ID,
                review_id=f"seed-{case['test_id']}",
                language=case.get("language", "python"),
                path=case["source_file"],
                findings=findings,
                httpx_client=client,
            )
            status["vectors_upserted"] += int(n or 0)
        except Exception as exc:  # noqa: BLE001
            status["errors"].append(f"{case.get('test_id')}: {type(exc).__name__}: {exc}")
    return status
