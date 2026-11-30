# HoneyAPI: Final Report

Deception and Intrusion Telemetry Service. Class 2, Group 15, Proposal 30 (Intrusion Detection and Prevention).

Describes `main` at `da5364e` (pull requests #9 to #18 merged). Evidence is a test (`tests/...`), a measurement ([measurements.md](measurements.md)), a recorded run ([test_results.md](test_results.md), [clean_checkout.md](clean_checkout.md)) or a commit. Screenshots of part of the console are in [screens/](screens/); the set is incomplete (defect G-11).

## 1. Summary

| Item | Result | Evidence |
|---|---|---|
| Automated tests | 842 collected: 810 pass, 32 expected failures that record known defects, 0 unexpected failures (96.2% pass) | `sh scripts/check.sh` |
| Mandatory cases | Baseline and T1 to T6 pass; T-final: 28 rows pass, 3 fail as known defects (G-02, G-16) | [test_results.md](test_results.md) |
| Offline evaluation | 8 of 8 cases pass | `python tools/evaluate.py` |
| Detection, per request | precision 1.00, recall 0.65, false-positive rate 0.00 | [measurements.md](measurements.md) |
| Detection, per source | 6 of 6 attacking sources detected, 0 of 6 benign flagged | same |
| Latency (mean / p95) | engine 0.13 / 0.22 ms; end to end 11.4 / 13.9 ms; decoy request over HTTP in process 23.1 / 28.5 ms | same |
| Critical defects | G-17, G-21 and G-24 fixed for their listed cases. Secret redaction remains **partial** by design limits | [defects.md](defects.md), [limitations_ethics.md](limitations_ethics.md) |
| Requirements | FR-1 to FR-7 demonstrated. For FR-2, reuse of served tripwire tags is not detected | section 4 |

## 2. Problem

Probing and automated attacks against web APIs are often visible only as noise in ordinary logs. HoneyAPI offers decoy endpoints that no legitimate client needs, so every request to them is telemetry: it is normalized, redacted, attributed to a source, scored by explainable rules, and shown to an operator. It runs on localhost with synthetic data and takes no blocking action; it only recommends one.

## 3. Architecture

Layers: console and API, pipeline, pure security engine, SQLite repository with an append-only audit table, and fixtures. The data flow diagram and its five trust boundaries are in [dfd.md](dfd.md).

```
decoy hit -> pipeline (below) -> response: template plus tagged synthetic record, stored once
decoy hit or replay line -> normalize and redact -> fingerprint -> 5 rules -> decide -> alert
                         -> requests_log, fingerprints, rule_results, decisions, alerts, audit_events
```

| Decision | Reason | Evidence |
|---|---|---|
| Engine is pure code with no web or database access | security logic is testable alone and not in the UI | `tests/test_b_*.py` (140 tests) |
| SQLite with parameterized queries | local, disposable, no server | `test_d_security.py::test_formatted_sql_only_interpolates_constant_fragments` |
| Actor is the source IP; fingerprint adds header order and user-agent family | stable grouping without TLS data | `test_d_fr3_fr6.py::test_header_order_changes_the_fingerprint` |
| Every rule result stores version, threshold and reason | decisions can be explained and reproduced | `test_d_fr3_fr6.py::test_every_rule_result_is_explainable` |
| Audit rows protected by database triggers | tamper resistance below the application | `test_d_audit.py::test_audit_is_append_only` |
| Server-side sessions, CSRF header, three roles | access control independent of the UI | `test_d_csrf.py`, `test_d_rbac.py` |
| Decoy records are generated from the decoy and id, tagged and stored once | repeatable answers that survive restarts; tags are forgeable as a result | `test_d_decoys.py::test_fr2_records_survive_a_restart_without_duplicates` |
| Redact before storage, keep the decoded path only in memory for detection | secrets stay out of the database without losing path detection | `test_d_t6_redaction_path.py::test_injection_still_detected_through_raw_path` |

The last decision has a cost: payloads in secret fields are not scanned (G-22).

## 4. Requirement traceability

| Requirement | Code | Tests | Status |
|---|---|---|---|
| FR-1 fake endpoints | `app/api/decoy.py`, `app/db/seed.py` | `test_d_decoys.py::test_decoy_returns_configured_response_and_logs_hit` | Met: 8 method and path decoys |
| FR-2 synthetic records | `app/api/decoy.py`, `app/engine/synthetic.py` | `test_b_synthetic.py`; `test_d_decoys.py::test_fr2_each_decoy_keeps_status_and_shape_and_serves_stored_records`, `::test_fr2_output_does_not_depend_on_time_or_stored_state` | Met: served, tagged, stored. Reuse detection not built |
| FR-3 fingerprinting | `app/engine/fingerprint.py` | `test_d_fr3_fr6.py::test_fingerprint_is_stored_with_components` | Met |
| FR-4 behaviour scoring | `app/engine/rules.py`, `scoring.py` | `test_d_cases_t1_t6.py::test_detection_case`, `test_d_admin.py::test_new_threshold_applies_to_the_next_replay` | Met, with G-22 |
| FR-5 alerts | `app/engine/alerts.py`, `app/api/data.py` | `test_d_fr3_fr6.py::test_alert_created_with_evidence_and_open`, `::test_acknowledge_alert` | Met |
| FR-6 session timeline | `app/api/data.py`, `app/templates/timeline.html` | `test_d_fr3_fr6.py::test_timeline_is_ordered_and_limited_to_the_actor` | Met |
| FR-7 export | `app/api/export.py` | `test_d_export.py` | Met, with limits G-15 and G-25 |

## 5. Threat model summary

Fifteen threats are mapped to mitigations, code and tests in [threat_model.md](threat_model.md).

| Status | Threats |
|---|---|
| Implemented | SQL injection, CSRF, stored XSS, direct object reference |
| Partial | password guessing, session theft, access control, **secret leakage**, audit integrity, denial of service, fixture upload, honeypot abuse, information disclosure |
| Gap | source address spoofing, detection evasion through secret fields |

No injected script ran when stored attack strings were displayed in headless Edge (`test_d_browser_xss.py`, which also proves the check can detect execution).

## 6. Testing and results

Method and traceability: [test_plan.md](test_plan.md). Tests are hermetic: a temporary database per session, and subprocess servers for restart and browser checks. Before this work only the engine and pipeline had automated tests (140, Role B).

| Case | What was shown | Result |
|---|---|---|
| Baseline | 15 benign requests, nothing triggered | pass |
| T1 scanner | rule fires on lines 5 to 10, critical | pass |
| T2 credential stuffing | fires on lines 8 to 12 | pass |
| T3 enumeration | fires on lines 5 to 10 | pass |
| T4 injection | fires on lines 1, 3, 4, 6, 7, 8 | pass |
| T5 rate spike | fires on lines 10 to 30 | pass |
| T6 privacy | no fixture secret in any table, response or export; listed redaction variants also pass | pass, **for the tested cases** |
| T-final | malformed, oversized, unauthorized, repeated, safe failure, restart | pass except: rejected replay keeps earlier lines and is not audited (G-02); chunked login body not capped (G-16) |

A passing T6 does not mean no secret can be stored: see section 8.

## 7. Defects and resolutions

Testing found problems beyond the earlier review (G-20 to G-25). Full ledger: [defects.md](defects.md).

| Defect | Severity | Resolution | Evidence |
|---|---|---|---|
| G-01 FR-2 not wired | High (functional) | fixed | `7e18217` tests fail, `365f879` fix, PR #18 |
| G-17 path secrets stored, readable by viewer | Critical | fixed | `9efb092` tests fail, `242f182` fix, PR #9 |
| G-21 13 secret formats stored raw | Critical | fixed | `d100d6c`, `bc8e43e`, PR #10 |
| G-20 failed logins not audited | Medium | fixed | `26b5498`, `c3f53dd`, PR #11 |
| G-23 API schema public | Low-Medium | fixed | `a7349b2`, `80d0f6a`, PR #12 |
| G-24 further secret formats stored raw | Critical | listed formats fixed; remaining classes accepted as limitations | `16ef4b1`, `3bcb98f`, PR #13 |

Each fix was committed after its failing tests. The evaluation stayed 8/8 with identical counts after every merge. Role D made these fixes in files owned by Roles A and B, with approval, through separate pull requests. Role D testing and these fixes were prepared with the Claude Code assistant, as the commit trailers record.

Open items, by severity:

- **Critical or High:** none open.
- **Medium:** G-02, G-03, G-04, G-11, G-22.
- **Low or informational:** G-05 to G-10, G-14, G-16, G-18, G-19, G-25.

## 8. Limitations and ethics

Full text: [limitations_ethics.md](limitations_ethics.md). Most important:

1. **Redaction is partial.** XML-RPC parameters, URL-encoded JSON in a form field and values with no marker are stored as sent; unmarked path values are visible to the viewer role. Other unlisted formats should be assumed unredacted.
2. **Redaction hides payloads from detection** in secret fields (G-22).
3. **Reused tripwire tags are not detected**, the tags are forgeable, and `"synthetic": true` reveals the decoy.
4. Source addresses can be spoofed on decoys (G-06), and most routes have no rate limit (G-04).
5. Detection figures come from small synthetic fixtures written by the same team.

HoneyAPI is for localhost use with synthetic data. Test attack strings are inert, no external system was targeted, and deployment against real traffic is out of scope.

## 9. Deliverables

| Deliverable | Where |
|---|---|
| Source and setup guide | repository, [README](../README.md) |
| Sanitized sample data | [sample_data/](sample_data/) |
| Architecture and DFD | [dfd.md](dfd.md) |
| Threat model | [threat_model.md](threat_model.md) |
| Test plan and results | [test_plan.md](test_plan.md), [test_results.md](test_results.md) |
| Measurements | [measurements.md](measurements.md) |
| User and admin guides | [user_guide.md](user_guide.md), [admin_guide.md](admin_guide.md) (known inaccuracies listed in [defects.md](defects.md)) |
| Limitations and ethics | [limitations_ethics.md](limitations_ethics.md) |
| Demo | [demo_script.md](demo_script.md) |
| Screenshots | **partial** (G-11): [screens/](screens/) covers login, served record, alerts, dashboard, a request's evidence and timeline, the viewer's dashboard and refusal, and the audit log; not a rule change, redaction, export or test run |
