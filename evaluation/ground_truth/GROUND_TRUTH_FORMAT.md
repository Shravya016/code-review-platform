# Ground-truth format

Ground truth is a single JSON file: an array of **test case** objects. Each test case
points at one source file under `evaluation/dataset/` and lists the issues that a human
reviewer has confirmed are actually present in that file.

> IMPORTANT (research integrity)
> The file `candidates.unverified.json` was scaffolded automatically and its labels are
> **NOT verified**. You must review every entry, correct it, set `"verified": true`, and
> save it as `ground_truth.json`. The evaluation runner refuses to treat unverified
> labels as ground truth unless you pass `--allow-unverified` (which is stamped into the
> results so it is never mistaken for verified data).

## Test case object

| Field | Required | Description |
|---|---|---|
| `test_id` | yes | Unique id, e.g. `test_001`. |
| `language` | yes | `python`, `javascript`, `typescript`, ... (passed to the pipeline). |
| `source_file` | yes | Path relative to `evaluation/dataset/`. |
| `description` | recommended | Human note on what the case exercises. |
| `verified` | yes | `true` only after a human has confirmed the labels. |
| `expected_issues` | yes | Array of expected issue objects (empty `[]` for clean code). |

## Expected issue object

| Field | Required | Description |
|---|---|---|
| `type` | yes | Canonical issue type (see list below). Drives issue-type matching. |
| `severity` | optional | `info`/`low`/`medium`/`high`/`critical`. Compared only when present. |
| `line` | optional | 1-based line in the source file. Compared with tolerance, never required for a TP. |

## Canonical issue types

These map to CWE ids and/or keywords in `evaluation/scripts/matching.py`. If you add a new
type, add its mapping there too (the matcher will otherwise never match it).

| `type` | Mapped CWE | Notes |
|---|---|---|
| `sql_injection` | CWE-89 | detected by static + LLM |
| `code_injection` | CWE-94 | `eval`/`exec`; static + LLM |
| `hardcoded_secret` | CWE-798 | static + LLM |
| `division_by_zero` | CWE-369 | Python `% 0` / `/ 0`; static + LLM |
| `bare_except` | (none) | keyword-only; static (quality) + LLM |
| `command_injection` | CWE-78 | typically LLM-only (not a static rule) |
| `weak_hash` | CWE-327 / CWE-328 | typically LLM-only |
| `missing_input_validation` | (none) | keyword-only; typically LLM-only |
| `improper_var_usage` | (none) | JS `var`; static (maintainability) + LLM |

## Clean-code cases

A clean case has `"expected_issues": []`. Any actionable finding (severity >= the
configured floor) predicted on a clean file counts as a false positive.

## Example

```json
[
  {
    "test_id": "test_001",
    "language": "python",
    "source_file": "test_001_sql_injection.py",
    "description": "String-concatenated SQL query built from user input.",
    "verified": true,
    "expected_issues": [
      { "type": "sql_injection", "severity": "high", "line": 5 }
    ]
  },
  {
    "test_id": "test_010",
    "language": "python",
    "source_file": "test_010_clean_parameterized_sql.py",
    "description": "Parameterised query; no issue expected.",
    "verified": true,
    "expected_issues": []
  }
]
```
