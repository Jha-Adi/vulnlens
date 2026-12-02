# VulnLens evaluation

Generated 2026-11-20 18:14 | provider `mock` | model `mock-noisy` | k = 3 | tau = 0.6 | samples: 12 files

| Configuration | Precision | Recall | F1 | CWE accuracy | Evidence-valid rate | Fix-verified rate | Avg time/file (s) | TP | FP | FN |
|---|---|---|---|---|---|---|---|---|---|---|
| Static-only | 0.48 | 0.92 | 0.63 | 1.00 | n/a | n/a | 0.39 | 12 | 13 | 1 |
| LLM-only verdict | 0.75 | 0.46 | 0.57 | 1.00 | 0.75 | n/a | 0.40 | 6 | 2 | 7 |
| Full VulnLens | 1.00 | 0.46 | 0.63 | 1.00 | 1.00 | 1.00 (6/6) | 0.59 | 6 | 0 | 7 |

## Per file

| File | Static alerts | LLM says vulnerable | VulnLens confirmed | Truly vulnerable (labels) | Fixes verified | Time (s) |
|---|---|---|---|---|---|---|
| fp_constant_shell.py | 3 | 1 | 0 | 0 | 0/0 | 0.39 |
| fp_signed_pickle.py | 2 | 0 | 0 | 0 | 0/0 | 0.39 |
| fp_whitelist_sql.py | 1 | 0 | 0 | 0 | 0/0 | 0.41 |
| mixed_app.py | 7 | 3 | 3 | 5 | 3/3 | 1.6 |
| safe_cmd.py | 2 | 0 | 0 | 0 | 0/0 | 0.42 |
| safe_deser.py | 0 | 0 | 0 | 0 | 0/0 | 0.39 |
| safe_path.py | 0 | 0 | 0 | 0 | 0/0 | 0.38 |
| safe_sql.py | 0 | 0 | 0 | 0 | 0/0 | 0.37 |
| vuln_cmd.py | 3 | 0 | 0 | 2 | 0/0 | 0.38 |
| vuln_deser.py | 3 | 1 | 0 | 2 | 0/0 | 0.38 |
| vuln_path.py | 2 | 1 | 1 | 2 | 1/1 | 0.81 |
| vuln_sql.py | 2 | 2 | 2 | 2 | 2/2 | 1.15 |

Notes:
- All three configurations score the same single run; they differ only in the decision rule.
- A prediction is a true positive if it lands within 1 line of a label marked vulnerable.
- Evidence-valid rate = share of reported positives whose cited evidence passes every check (E = 1).
- Results from the `mock` provider only show that the pipeline works; they are not LLM results.
