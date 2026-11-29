# Sample data

All data here is synthetic. Source addresses are private test values and every "secret" is a fake string.

| Files | Content |
|---|---|
| `normal.jsonl` | benign traffic |
| `t1_scanner.jsonl` to `t5_ratespike.jsonl` | one attack behaviour each |
| `t6_privacy.jsonl` | requests carrying fake secrets, to show redaction |
| `malformed.jsonl` | invalid input, expected to be rejected |
| `expected.json` | expected rules, alerts, forbidden strings and rejected lines |
| `*_run2.jsonl` | the same attacks from different source addresses, for a second replay in a demo |
| `export_sample.json`, `export_sample.csv` | export produced after replaying `t1_scanner`, `t4_injection` and `t6_privacy` |

The first group are copies of `fixtures/`. The export has no source-address column, but rule `reason` text still names the source address (defect G-25).
