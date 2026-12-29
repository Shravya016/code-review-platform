"""Shared helpers for the evaluation harness: paths, env, pipeline construction,
ground-truth loading, and finding serialization.

No secrets are ever written to result files. Only provider/model NAMES are recorded.
"""

from __future__ import annotations

import json
import os
import uuid
from dataclasses import dataclass
from pathlib import Path

# Never route localhost Ollama through a system/corporate HTTP proxy.
for _proxy_var in ("HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY", "http_proxy", "https_proxy", "all_proxy"):
    os.environ.pop(_proxy_var, None)
os.environ.setdefault("NO_PROXY", "127.0.0.1,localhost")

EVAL_DIR = Path(__file__).resolve().parent.parent
DATASET_DIR = EVAL_DIR / "dataset"
GROUND_TRUTH_DIR = EVAL_DIR / "ground_truth"
RESULTS_DIR = EVAL_DIR / "results"
REPORTS_DIR = EVAL_DIR / "reports"
FIGURES_DIR = REPORTS_DIR / "figures"

# Stable, fixed identifiers so RAG seeding and querying share one Pinecone namespace.
EVAL_ORG_ID = uuid.UUID("00000000-0000-0000-0000-0000000000e1")
EVAL_REPO_ID = uuid.UUID("00000000-0000-0000-0000-0000000000e2")

CONFIG_STATIC = "static_only"
CONFIG_LLM = "llm_only"
CONFIG_PROPOSED = "proposed"           # static + RAG + LLM + aggregation
CONFIG_PROPOSED_NORAG = "proposed_no_rag"  # static + LLM + aggregation (RAG ablation)


def ensure_dirs() -> None:
    for d in (RESULTS_DIR, REPORTS_DIR, FIGURES_DIR):
        d.mkdir(parents=True, exist_ok=True)


@dataclass
class EnvConfig:
    provider: str
    model: str | None
    openai_key: str | None
    mistral_key: str | None
    gemini_key: str | None
    ollama_base: str | None
    # embeddings / pinecone (for RAG)
    embedding_provider: str | None
    embedding_model: str | None
    embedding_dimension: int | None
    pinecone_api_key: str | None
    pinecone_index: str | None

    def safe_dict(self) -> dict:
        """Only non-secret fields, for recording into results."""
        return {
            "provider": self.provider,
            "model": self.model,
            "embedding_provider": self.embedding_provider,
            "embedding_model": self.embedding_model,
            "embedding_dimension": self.embedding_dimension,
            "pinecone_index": self.pinecone_index,
            "pinecone_configured": bool(self.pinecone_api_key and self.pinecone_index),
        }


def load_env(provider: str | None = None, model: str | None = None) -> EnvConfig:
    prov = (provider or os.getenv("DEFAULT_LLM_PROVIDER") or "ollama").strip().lower()
    dim = os.getenv("EMBEDDING_DIMENSION")
    return EnvConfig(
        provider=prov,
        model=model or os.getenv("DEFAULT_LLM_MODEL"),
        openai_key=os.getenv("OPENAI_API_KEY"),
        mistral_key=os.getenv("MISTRAL_API_KEY"),
        gemini_key=os.getenv("GEMINI_API_KEY"),
        ollama_base=os.getenv("OLLAMA_BASE_URL", "http://127.0.0.1:11434/v1"),
        embedding_provider=os.getenv("EMBEDDING_PROVIDER"),
        embedding_model=os.getenv("EMBEDDING_MODEL"),
        embedding_dimension=int(dim) if dim and dim.isdigit() else None,
        pinecone_api_key=os.getenv("PINECONE_API_KEY"),
        pinecone_index=os.getenv("PINECONE_INDEX"),
    )


def build_memory(env: EnvConfig):
    """Construct the real PineconeMemoryService from env (may be disabled)."""
    from codereview_common.rag.pinecone_service import PineconeMemoryService

    return PineconeMemoryService(
        env.pinecone_api_key,
        env.pinecone_index,
        embedding_provider=env.embedding_provider,
        openai_api_key=env.openai_key,
        ollama_base_url=env.ollama_base,
        embedding_model=env.embedding_model,
        embedding_dimension=env.embedding_dimension,
    )


def build_pipeline(env: EnvConfig, memory=None):
    """Construct the real RealtimeReviewPipeline used in production."""
    from codereview_common.review.pipeline import RealtimeReviewPipeline

    return RealtimeReviewPipeline(
        default_provider=env.provider,
        default_model=env.model,
        openai_key=env.openai_key,
        mistral_key=env.mistral_key,
        ollama_base=env.ollama_base,
        gemini_key=env.gemini_key,
        memory=memory,
    )


def finding_to_dict(f) -> dict:
    """Serialize a codereview_common Finding into the plain dict the matcher expects."""
    return {
        "id": getattr(f, "id", None),
        "category": getattr(getattr(f, "category", None), "value", None),
        "severity": getattr(getattr(f, "severity", None), "value", None),
        "confidence": getattr(f, "confidence", None),
        "title": getattr(f, "title", ""),
        "detail": getattr(f, "detail", ""),
        "cwe_id": getattr(f, "cwe_id", None),
        "owasp": getattr(f, "owasp", None),
        "path": getattr(f, "path", None),
        "start_line": getattr(f, "start_line", None),
        "end_line": getattr(f, "end_line", None),
        "suggested_fix": getattr(f, "suggested_fix", None),
    }


def load_ground_truth(path: Path, allow_unverified: bool) -> tuple[list[dict], list[str]]:
    """Load and validate ground truth. Returns (cases, warnings).

    Refuses unverified labels unless allow_unverified=True (which is recorded so the
    result set is never mistaken for verified data).
    """
    warnings: list[str] = []
    if not path.exists():
        raise FileNotFoundError(
            f"Ground truth not found: {path}. Verify candidates.unverified.json and save "
            f"it as ground_truth.json (see ground_truth/GROUND_TRUTH_FORMAT.md)."
        )
    cases = json.loads(path.read_text(encoding="utf-8"))
    if not isinstance(cases, list):
        raise ValueError("Ground truth must be a JSON array of test cases.")

    unverified = [c.get("test_id") for c in cases if not c.get("verified")]
    if unverified:
        msg = f"{len(unverified)} test case(s) are NOT verified: {unverified}"
        if not allow_unverified:
            raise ValueError(
                msg + ". Refusing to run on unverified ground truth. Set verified:true after "
                "manual review, or pass --allow-unverified to run anyway (stamped into results)."
            )
        warnings.append("UNVERIFIED_GROUND_TRUTH: " + msg)

    for c in cases:
        src = DATASET_DIR / c["source_file"]
        if not src.exists():
            warnings.append(f"MISSING_SOURCE_FILE: {c.get('test_id')} -> {c['source_file']}")
    return cases, warnings


def read_source(case: dict) -> str:
    return (DATASET_DIR / case["source_file"]).read_text(encoding="utf-8")
