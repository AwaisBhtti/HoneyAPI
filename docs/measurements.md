# HoneyAPI Measurements

**Measured on `main` at `e895609`. To be re-measured after the G-23 and G-24 fixes merge.**

Environment: Windows 11 (10.0.26300), Python 3.12.7, Intel Core i5-1135G7, 16 GB RAM, local disk.

Reproduce with:

```sh
python tools/evaluate.py          # detection figures and engine latency; writes docs/eval_results.json
python tools/measure_latency.py   # end-to-end latency, prints JSON
```

`docs/eval_results.json` is not committed (G-13); the figures below are copied from it.

## 1. Detection accuracy

Offline evaluation of the labelled fixtures, honouring their time offsets. 8 of 8 cases pass.

| Level | Labelled units | TP | FP | FN | TN | Precision | Recall | False positive rate | False negative rate |
|---|---|---|---|---|---|---|---|---|---|
| Request | 89 | 44 | 0 | 24 | 21 | 1.0 | 0.6471 | 0.0 | 0.3529 |
| Session (source IP) | 12 | 6 | 0 | 0 | 6 | 1.0 | 1.0 | 0.0 | 0.0 |

The 89 labelled requests come from the seven traffic fixtures. `malformed.jsonl` is checked separately: lines 2 to 6 are rejected as expected.

### False negatives

All 24 are the first requests of an attack, sent before the rule's threshold is reached. No attacking source goes undetected (session-level FN = 0).

| Fixture | Rule (threshold) | Unflagged malicious lines | Count |
|---|---|---|---|
| `t1_scanner.jsonl` | scanner (4 distinct sensitive paths in 60 s) | 1 to 4 (line 1 is `GET /`) | 4 |
| `t2_credstuff.jsonl` | cred_stuffing (8 login POSTs in 30 s) | 1 to 7 | 7 |
| `t3_enum.jsonl` | enumeration (5 distinct ids in 60 s) | 1 to 4 | 4 |
| `t5_ratespike.jsonl` | rate_spike (10 requests in 10 s) | 1 to 9 | 9 |
| `t4_injection.jsonl` | injection (1 match) | none | 0 |

### False positives

None among the 21 benign requests. This says little about real traffic: the benign sample is small, synthetic and written by the same team as the rules.

## 2. Coverage

| Rule | Fixtures expecting it | Fixtures detecting it | Requests flagged |
|---|---|---|---|
| scanner | 1 | 1 | 6 |
| cred_stuffing | 1 | 1 | 5 |
| enumeration | 1 | 1 | 6 |
| injection | 1 | 1 | 6 |
| rate_spike | 1 | 1 | 21 |

Requirement coverage is traced in [test_plan.md](test_plan.md). Line coverage of the code was not measured: no coverage tool is among the project's dependencies.

## 3. Decision latency

| Measurement | What is timed | Samples | Mean | p95 | Max |
|---|---|---|---|---|---|
| Engine only | normalize to alert, in memory | 89 | 0.107 ms | 0.147 ms | 0.309 ms |
| Pipeline end to end | `process_request` with SQLite reads, writes and commit; fixtures, 10 rounds | 890 | 11.4 ms | 13.9 ms | 322 ms |
| Busy source | same, last 100 of 600 requests from one IP (history limit 500) | 100 | 23.0 ms | 29.0 ms | 32.8 ms |
| Decoy request in process | `GET /admin` through the web stack, no network | 200 | 20.6 ms | 28.5 ms | 248 ms |

A second run gave pipeline mean 11.4 ms and p95 14.0 ms, busy-source mean 21.2 ms, decoy mean 21.4 ms.

Reading the figures:

- **The engine figure is not the system's latency.** Storage dominates: the end-to-end mean is about 100 times larger.
- Cost grows with the history of one source, because up to 500 of its recent requests are loaded and re-evaluated.
- Maximum values are single outliers (210 to 330 ms in both runs). Their cause was not investigated.
- No concurrent load was measured, and no network is included.

## 4. Test results

Counts come from the final run and are recorded in [final_report.md](final_report.md). Results for the mandatory cases are in `docs/test_results.md`.
