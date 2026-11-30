# HoneyAPI Measurements

Measured on `main` at `da5364e`.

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
| Engine only | normalize to alert, in memory | 89 | 0.132 ms | 0.218 ms | 0.301 ms |
| Pipeline end to end | `process_request` with SQLite reads, writes and commit; fixtures, 10 rounds | 890 | 11.4 ms | 13.9 ms | 262 ms |
| Busy source | same, last 100 of 600 requests from one IP (history limit 500) | 100 | 21.7 ms | 26.7 ms | 40.7 ms |
| Decoy request over HTTP, in process | `GET /admin` through the web stack including the synthetic record, no network | 200 | 23.1 ms | 28.5 ms | 157 ms |

Two further runs of `tools/measure_latency.py`:

| Run | Pipeline mean / p95 | Busy source mean / p95 | Decoy mean / p95 |
|---|---|---|---|
| 2 | 12.1 / 14.1 ms | 23.9 / 28.1 ms | 23.3 / 34.2 ms |
| 3 | 11.6 / 13.6 ms | 24.1 / 30.2 ms | 23.1 / 27.6 ms |

Reading the figures:

- **The engine figure is not the system's latency.** Storage dominates: the end-to-end mean is about 86 times the engine mean in the first run.
- Cost grows with the history of one source, because up to 500 of its recent requests are loaded and re-evaluated.
- Maximum values are single outliers that differ widely between runs (33 to 327 ms across the three). Their cause was not investigated.
- Since FR-2 a decoy request uses a second database transaction. The decoy means (23.1 to 23.3 ms) are within the 23.1 to 24.2 ms measured before it, at `f6741d6`. Repeated hits on one decoy mostly read an existing record; the first-time write was not timed separately.
- No concurrent load was measured, and no network is included.

## 4. Test results

Counts come from the final run and are recorded in [final_report.md](final_report.md). Results for the mandatory cases are in `docs/test_results.md`.
