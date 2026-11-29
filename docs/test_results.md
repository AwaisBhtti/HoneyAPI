# HoneyAPI Test Results: mandatory evaluation cases

Generated 2026-11-29 22:35 UTC from commit `149bfd7` by `python tools/record_results.py`. Do not edit by hand.

Request ids are random per run, so evidence cites test ids, fixture line numbers and fingerprint ids, which are stable.

## Summary

| Case | Passing rows | Unexpected failures | Known-defect rows |
|---|---|---|---|
| Baseline | 1 | 0 | 0 |
| T1 | 1 | 0 | 0 |
| T2 | 1 | 0 | 0 |
| T3 | 1 | 0 | 0 |
| T4 | 1 | 0 | 0 |
| T5 | 1 | 0 | 0 |
| T6 | 18 | 0 | 0 |
| T-final | not run | | |

## Baseline

| Case | Input | Expected | Actual | Evidence | Pass/Fail |
|---|---|---|---|---|---|
| Baseline | normal.jsonl, 15 benign lines | replay completes; no alert of severity high or critical | replayed 15; rules triggered none; max severity info; alerts 0 | `test_d_cases_t1_t6.py::test_baseline_normal_traffic`; high or critical alerts: 0 | PASS |

## T1

| Case | Input | Expected | Actual | Evidence | Pass/Fail |
|---|---|---|---|---|---|
| T1 | t1_scanner.jsonl, 10 lines | scanner on lines [5, 6, 7, 8, 9, 10]; severity at least critical; alert: True | scanner on lines [5, 6, 7, 8, 9, 10]; all rules ['scanner']; max severity critical; alerts 3 | `test_d_cases_t1_t6.py::test_detection_case[T1]`; line [5] fingerprint fp-72d702619f7f; rule_results: scanner v1.0 threshold 4.0: scanner: 4 distinct sensitive path(s) from 10.2.0.5 in 60s (/.env, /admin, /backup.zip, /wp-login.php), threshold=4 | PASS |

## T2

| Case | Input | Expected | Actual | Evidence | Pass/Fail |
|---|---|---|---|---|---|
| T2 | t2_credstuff.jsonl, 12 lines | cred_stuffing on lines [8, 9, 10, 11, 12]; severity at least high; alert: True | cred_stuffing on lines [8, 9, 10, 11, 12]; all rules ['cred_stuffing', 'rate_spike']; max severity critical; alerts 3 | `test_d_cases_t1_t6.py::test_detection_case[T2]`; line [8] fingerprint fp-0f056bf69295; rule_results: cred_stuffing v1.0 threshold 8.0: cred_stuffing: 8 login POST(s) with 8 distinct username(s) from 10.3.0.7 in 30s, threshold=8 -> credential stuffing (many usernames) | PASS |

## T3

| Case | Input | Expected | Actual | Evidence | Pass/Fail |
|---|---|---|---|---|---|
| T3 | t3_enum.jsonl, 10 lines | enumeration on lines [5, 6, 7, 8, 9, 10]; severity at least critical; alert: True | enumeration on lines [5, 6, 7, 8, 9, 10]; all rules ['enumeration', 'rate_spike']; max severity critical; alerts 2 | `test_d_cases_t1_t6.py::test_detection_case[T3]`; line [5] fingerprint fp-b001e6f24450; rule_results: enumeration v1.0 threshold 5.0: enumeration: 5 distinct ID(s) under /api/v1/users from 10.4.0.3 in 60s (longest sequential run 5), threshold=5 | PASS |

## T4

| Case | Input | Expected | Actual | Evidence | Pass/Fail |
|---|---|---|---|---|---|
| T4 | t4_injection.jsonl, 8 lines | injection on lines [1, 3, 4, 6, 7, 8]; severity at least critical; alert: True | injection on lines [1, 3, 4, 6, 7, 8]; all rules ['injection']; max severity critical; alerts 2 | `test_d_cases_t1_t6.py::test_detection_case[T4]`; line [1] fingerprint fp-f073808a9dab; rule_results: injection v1.0 threshold 1.0: injection: 1 suspicious pattern(s) matched (sqli_tautology in query:id), threshold=1 | PASS |

## T5

| Case | Input | Expected | Actual | Evidence | Pass/Fail |
|---|---|---|---|---|---|
| T5 | t5_ratespike.jsonl, 30 lines | rate_spike on lines [10, 11, 12, 13, 14, 15, 16, 17, 18, 19, 20, 21, 22, 23, 24, 25, 26, 27, 28, 29, 30]; severity at least critical; alert: True | rate_spike on lines [10, 11, 12, 13, 14, 15, 16, 17, 18, 19, 20, 21, 22, 23, 24, 25, 26, 27, 28, 29, 30]; all rules ['rate_spike']; max severity critical; alerts 3 | `test_d_cases_t1_t6.py::test_detection_case[T5]`; line [10] fingerprint fp-34c1e3b8ab78; rule_results: rate_spike v1.0 threshold 10.0: rate_spike: 10 request(s) from 10.6.0.2 in 10s (1 req/s), threshold=10 | PASS |

## T6

| Case | Input | Expected | Actual | Evidence | Pass/Fail |
|---|---|---|---|---|---|
| T6 | 3 test(s) | t6 extra secret variants are redacted | as expected | `test_d_cases_t1_t6.py::test_t6_extra_secret_variants_are_redacted` | PASS |
| T6 | t6_privacy.jsonl, 4 lines carrying 6 fake secrets | no forbidden string in any table, API response or export | 0 leaks; 6 [REDACTED] markers stored | `test_d_cases_t1_t6.py::test_t6_no_forbidden_string_anywhere`; searched 11 tables, API responses for 3 roles, JSON and CSV export | PASS |
| T6 | 1 test(s) | t6 secret in path is redacted | as expected | `test_d_cases_t1_t6.py::test_t6_secret_in_path_is_redacted` | PASS |
| T6 | 1 test(s) | every variant was stored twice | as expected | `test_d_t6_redaction_keys.py::test_every_variant_was_stored_twice` | PASS |
| T6 | 5 test(s) | non secret fields survive | as expected | `test_d_t6_redaction_keys.py::test_non_secret_fields_survive` | PASS |
| T6 | 1 test(s) | non secret headers and query survive | as expected | `test_d_t6_redaction_keys.py::test_non_secret_headers_and_query_survive` | PASS |
| T6 | 26 test(s) | secret not served or exported | as expected | `test_d_t6_redaction_keys.py::test_secret_not_served_or_exported` | PASS |
| T6 | 26 test(s) | secret not stored in any table | as expected | `test_d_t6_redaction_keys.py::test_secret_not_stored_in_any_table` | PASS |
| T6 | 3 test(s) | username still extractable | as expected | `test_d_t6_redaction_keys.py::test_username_still_extractable` | PASS |
| T6 | 1 test(s) | enumeration still detected under a secret segment | as expected | `test_d_t6_redaction_path.py::test_enumeration_still_detected_under_a_secret_segment` | PASS |
| T6 | 3 test(s) | injection still detected through raw path | as expected | `test_d_t6_redaction_path.py::test_injection_still_detected_through_raw_path` | PASS |
| T6 | 7 test(s) | path secret not served or exported | as expected | `test_d_t6_redaction_path.py::test_path_secret_not_served_or_exported` | PASS |
| T6 | 7 test(s) | path secret not stored in any table | as expected | `test_d_t6_redaction_path.py::test_path_secret_not_stored_in_any_table` | PASS |
| T6 | 7 test(s) | paths without secrets are untouched | as expected | `test_d_t6_redaction_path.py::test_paths_without_secrets_are_untouched` | PASS |
| T6 | 1 test(s) | requests were accepted | as expected | `test_d_t6_redaction_path.py::test_requests_were_accepted` | PASS |
| T6 | 1 test(s) | scanner on plain sensitive paths unchanged | as expected | `test_d_t6_redaction_path.py::test_scanner_on_plain_sensitive_paths_unchanged` | PASS |
| T6 | 1 test(s) | scanner still counts paths that differ only in the secret | as expected | `test_d_t6_redaction_path.py::test_scanner_still_counts_paths_that_differ_only_in_the_secret` | PASS |
| T6 | 1 test(s) | viewer request list hides live path secret | as expected | `test_d_t6_redaction_path.py::test_viewer_request_list_hides_live_path_secret` | PASS |
