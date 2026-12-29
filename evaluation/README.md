# Evaluation harness

Reproducible, honest measurement of the LLM-powered code-review system for the research
paper. It reuses the **real** production pipeline (`RealtimeReviewPipeline`) — the same
static analysis, RAG/Pinecone memory, LLM call, aggregation, and fix fields used at
runtime — and only adds measurement around it.

> Research-integrity contract
> - No result is fabricated. Missing metrics render as `n/a`.
> - Ground-truth labels are **manually verified by you**; the runner refuses unverified
>   labels unless you explicitly pass `--allow-unverified` (which is stamped into results).
> - Fixes are never auto-assumed correct; they stay `needs_review` until you label them.
> - No claim of superiority (LLM, RAG, or Proposed) is asserted unless the measured
>   numbers show it.

## Directory layout

```
evaluation/
  dataset/            # source files under review (candidate corpus provided; add your own)
  ground_truth/       # label format, JSON schema, candidate labels (UNVERIFIED) -> your ground_truth.json
  results/            # raw_results.json + raw_results.csv (generated)
  reports/            # summary.csv, results_table.md, results_summary.txt, figures/ (generated)
  scripts/            # runner, matching, metrics, report, plots
```

## Configurations

| Key | Pipeline | Implemented as |
|---|---|---|
| `static_only` | source → static analysis → findings | `pipeline.run(run_static=True, run_llm=False)` |
| `llm_only` | source → LLM → findings | `pipeline.run(run_static=False, run_llm=True)` (memory off) |
| `proposed` | source → static → RAG → LLM → aggregation | `pipeline.run(run_static=True, run_llm=True)` + `enable_memory` |
| `proposed_no_rag` | source → static → LLM → aggregation | same as proposed with memory off (RAG ablation baseline) |

The `run_static` / `run_llm` flags were added to `RealtimeReviewPipeline.run` specifically
so these configurations reuse the exact production code path (defaults preserve original
behavior). Component timings are recorded in `meta['timings_ms']`.

## Required environment variables

| Variable | Purpose | Needed for |
|---|---|---|
| `DEFAULT_LLM_PROVIDER` | `ollama` (primary) or `gemini` (comparison) | LLM / Proposed |
| `DEFAULT_LLM_MODEL` | e.g. `llama3:latest` | LLM / Proposed |
| `OLLAMA_BASE_URL` | e.g. `http://127.0.0.1:11434/v1` | Ollama |
| `GEMINI_API_KEY` | Google Gemini key | comparison model runs |
| `PINECONE_API_KEY`, `PINECONE_INDEX` | vector memory | RAG (`proposed`) |
| `EMBEDDING_PROVIDER`, `EMBEDDING_MODEL`, `EMBEDDING_DIMENSION` | embeddings for RAG | RAG (`proposed`) |

Secrets are **never** written to result files — only provider/model *names* are recorded.
For local Ollama the harness also strips `HTTP(S)_PROXY` so `127.0.0.1` is not proxied.

## 1. How to add test cases
1. Put a source file in `evaluation/dataset/`, e.g. `test_020_xss.py`.
2. Add a ground-truth entry pointing at it (next section).

## 2. How to create ground truth
1. Open `ground_truth/candidates.unverified.json` (auto-scaffolded; **labels unverified**).
2. For each case, open the source file, confirm the real issues, fix the `type`,
   `severity`, and `line`, and set `"verified": true`. Clean files use `"expected_issues": []`.
3. Save the corrected file as `ground_truth/ground_truth.json`.
4. Format and canonical issue types: see `ground_truth/GROUND_TRUTH_FORMAT.md`; schema in
   `ground_truth/schema.json`.

## 3–6. Running the experiments (from repo root, using the project venv)

Static only:
```
.venv\Scripts\python -m evaluation.scripts.run_eval --config static_only
```
LLM only (local llama3):
```
.venv\Scripts\python -m evaluation.scripts.run_eval --config llm_only
```
Proposed system (RAG) — with a clean train/test split that seeds memory from train:
```
.venv\Scripts\python -m evaluation.scripts.run_eval --config proposed,proposed_no_rag --rag-split
```
All main configs at once (full dataset, no split):
```
.venv\Scripts\python -m evaluation.scripts.run_eval --config static_only,llm_only,proposed_no_rag
```
Comparison model (Gemini):
```
set GEMINI_API_KEY=your_key
.venv\Scripts\python -m evaluation.scripts.run_eval --provider gemini --model gemini-2.0-flash --model-label gemini --config llm_only,proposed_no_rag --out evaluation/results/raw_results_gemini.json
```

Then build tables and figures:
```
.venv\Scripts\python -m evaluation.scripts.report
.venv\Scripts\python -m evaluation.scripts.plots        # optional; needs matplotlib
```

## 7–8. Where results are stored
- Raw (per test case, all fields, failures included): `evaluation/results/raw_results.json` and `.csv`.
- Summaries/tables: `evaluation/reports/summary.csv`, `results_table.md`, `results_summary.txt`.
- Figures: `evaluation/reports/figures/`.

## 9. How metrics are calculated

**Matching (see `scripts/matching.py`).** A predicted finding matches an expected issue when:
- its `cwe_id` is in the expected `type`'s CWE set, **or**
- a documented keyword for that `type` appears in the finding title/detail.

Severity and line are **secondary**: by default they are recorded but do **not** loosen or
tighten a match. You can make them strict with `--severity-required` / `--line-required`
(`--line-tolerance N`, default 2). Matching is greedy one-to-one (each expected issue and
each predicted finding is used at most once). On clean files any predicted finding at or
above `--fp-min-severity` (default `low`) is a false positive; `info`-level items are ignored.

**Counts & scores (`scripts/metrics.py`), zero-safe:**
```
Precision = TP / (TP + FP)      (None if TP+FP = 0)
Recall    = TP / (TP + FN)      (None if TP+FN = 0)
F1        = 2PR / (P + R)       (None if P or R undefined or P+R = 0)
```
Reported per configuration (micro-averaged over cases) and overall.

**Latency.** Total = wall-clock from the start to the end of `pipeline.run` (`time.perf_counter`).
Component timings (static / rag / llm / parse / aggregation) come from `meta['timings_ms']`.
`p95` is only reported with ≥ 20 samples. "Real-time" is **not** claimed unless measured.

## 10. Which model/configuration was used
Recorded in `raw_results.json → meta` (`model_label`, `environment`, `match_config`,
`train_ids`, `test_ids`, `rag_split`). Primary model: local Ollama `llama3:latest`.
Comparison model: Google `gemini-2.0-flash` (via `GEMINI_API_KEY`).

## 11. Matching limitations (be explicit in the paper)
- **Line numbers are not reliable** for LLM findings (the pipeline infers lines
  heuristically), so line is not required for a true positive by default. Static findings
  have reliable lines. This is why issue-type matching is primary.
- **Severity scales differ** between static rules and the LLM; severity is compared only
  when present and not required by default.
- **RAG memory stores past *findings* (title+detail), not the code corpus**, and the
  retrieved context passed to the LLM is metadata + score, not the original finding text.
  On an empty/small memory, RAG may have little or no effect. Use `--rag-split` for a
  valid experiment and report the measured effect honestly.
- **Small dataset**: the provided candidate corpus (12 cases) is a starting point; add
  more cases for statistically meaningful numbers. The harness warns when the dataset is small.
- **Single primary model** unless you also run Gemini; results carry a warning otherwise.

## Fix-generation evaluation
The backend emits a `suggested_fix` string per finding. After a run, open
`results/raw_results.json`, and for findings you want to assess, add `"fix_correct": true`
or `false` (default treated as `needs_review`). `report.py` then reports
`Fix Accuracy = correct / manually_evaluated`. The rich fix *templates* and diff-apply live
in the VS Code extension, so full apply-and-recheck is a manual/extension step — do not
mark a fix correct automatically.
