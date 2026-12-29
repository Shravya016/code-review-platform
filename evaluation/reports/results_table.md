# Evaluation results

- Model label: **ollama**
- Environment: `{"provider": "ollama", "model": null, "embedding_provider": null, "embedding_model": null, "embedding_dimension": null, "pinecone_index": null, "pinecone_configured": false}`
- Matching config: `{"severity_required": false, "line_required": false, "line_tolerance": 2, "fp_min_severity": "low", "unknown_type_matches_any_cwe": false}`
- Test cases evaluated: 12
- Ground truth unverified override: True

## Detection metrics

| Configuration | Precision | Recall | F1 | Avg Latency (ms) | Median Latency (ms) | TP | FP | FN |
|---|---:|---:|---:|---:|---:|---:|---:|---:|
| Static Analysis Only | 1.000 | 0.667 | 0.800 | 0 | 0 | 6 | 0 | 3 |

### Component-level latency (avg ms)

| Configuration | Static | RAG | LLM | Parse | Aggregation | Total |
|---|---:|---:|---:|---:|---:|---:|
| Static Analysis Only | 0 | 0 | 0 | 0 | 0 | 0 |

### Fix generation

| Metric | Value |
|---|---:|
| Fixes generated | 2 |
| Manually evaluated | 0 |
| Correct | 0 |
| Needs review (unverified) | 2 |
| Fix accuracy | n/a |

> Fix accuracy is unavailable until fixes are manually labelled (`fix_correct: true/false`). See README.

## Warnings

- UNVERIFIED_GROUND_TRUTH: 12 test case(s) are NOT verified: ['test_001', 'test_002', 'test_003', 'test_004', 'test_005', 'test_006', 'test_007', 'test_008', 'test_009', 'test_010', 'test_011', 'test_012']
- SMALL_DATASET[static_only]: only 12 cases (<20); metrics are indicative, not statistically robust.
- P95_UNAVAILABLE[static_only]: only 12 latency samples (<20); p95 not reported.
