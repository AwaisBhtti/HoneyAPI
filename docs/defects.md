# HoneyAPI Defects Log

Maintained by Role D. First baseline: `main` at `981bf60`. State described here: `main` at `da5364e` (pull requests #9 to #18 merged). Tag `v0.9-freeze` marks `f6741d6`.

Severity is classified against the acceptance rule: **Critical** = authorization, injection, secret exposure, or unsafe file handling. Status values: `confirmed`, `refuted`, `fixed`, `accepted-limitation`.

## Open critical items

None open. G-17, G-21 and G-24 are fixed for their listed cases. Secret redaction remains partial: the classes under G-24 below are an **accepted limitation** (decision of the project user), recorded in `limitations_ethics.md` and as TM-06 in the threat model.

## Ledger

Tests marked `xfail(strict=True)` assert the desired behaviour and are expected to fail until the defect is fixed.

| ID | Finding | Severity | Owner | Status | Evidence (test) |
|---|---|---|---|---|---|
| G-01 | FR-2 was not wired: decoys served static templates and `synthetic_records` was never written | High (functional) | A+B | **fixed** (#18). Detection of reused tripwire tags is not built: accepted-limitation | `test_d_decoys.py::test_fr2_each_decoy_keeps_status_and_shape_and_serves_stored_records` |
| G-02 | Replay not atomic: lines before the first invalid line persist, no `FIXTURE_REPLAY` audit | Medium | A | confirmed | `test_d_tfinal.py::test_rejected_replay_stores_nothing`, `::test_partly_processed_replay_is_audited` (xfail) |
| G-03 | Unauthenticated access to protected endpoints is not audited | Medium | A | confirmed | `test_d_rbac.py::test_unauthenticated_denial_is_audited` (xfail) |
| G-04 | No rate limit on login (beyond lockout), admin writes, ack or decoys; limiter is in memory | Medium | A | confirmed | `test_d_security.py::test_login_is_rate_limited` and three siblings (xfail), `::test_rate_limits_that_exist` |
| G-05 | Locked account answers 429, unknown user 401; one wrong attempt after expiry re-locks | Low | A | confirmed | `test_d_auth.py`, two xfail tests |
| G-06 | Public decoys trust `X-Sim-IP`; rotating it evades per-source rules | Low-Medium | A | confirmed | `test_d_security.py::test_sim_ip_header_changes_attribution`, `::test_rotating_sim_ip_does_not_evade_the_scanner_rule` (xfail) |
| G-07 | HTML pages require a session but no role | Low | C/A | confirmed | `test_d_ui.py::test_viewer_cannot_open_privileged_pages` (xfail) |
| G-08 | Chart.js loaded from a CDN without integrity, not vendored | Low (demo risk) | C | confirmed; document in README | `test_d_ui.py::test_scripts_are_local_or_integrity_checked` (xfail) |
| G-09 | Framework 404 and 405 return `{"detail": ...}` instead of the stable error shape | Low | A | confirmed | `test_d_security.py::test_framework_errors_use_the_stable_shape` (xfail) |
| G-10 | UI gaps: no time chart, no date filter, no user delete, audit page 1 only | Low-Medium | C | confirmed | `test_d_ui.py`, four xfail tests. "No old-to-new display" is by code read only |
| G-11 | No screenshots or wireframes; guides are short | Medium (report) | C+D | partly fixed: 12 screenshots in `docs/screens/`; none of a rule change, redaction, export or test run; no wireframes; guides still short | `test_d_ui.py::test_screenshots_exist` (passes) |
| G-12 | No automated tests for A or C code on the baseline | High (process) | D | **fixed** (#14 to #17) | baseline `tests/` held only `test_b_*`; now `tests/test_d_*.py` |
| G-13 | `docs/eval_results.json` gitignored, absent from a fresh clone | Low | D | accepted-limitation; figures recorded in `measurements.md` | `.gitignore` |
| G-14 | Unpinned requirements, stub README, unused `HONEYAPI_SECRET_KEY` | Low | D / A | requirements and README **fixed** (#17); unused key confirmed | `test_d_security.py::test_configured_secret_key_is_used` (xfail) |
| G-15 | Export caps at 500 rows, one row per triggered rule, omits source IP and body | Info | C | accepted-limitation | `test_d_export.py::test_export_caps_rows_and_repeats_per_triggered_rule` |
| G-16 | Chunked bodies to JSON endpoints are not capped (decoys do reject them after reading) | Low | A | confirmed | `test_d_tfinal.py::test_oversized_chunked_login_body_is_413` (xfail) |
| G-17 | Secret in the request path stored raw and readable by viewer | **Critical** (was Low) | B | **fixed** (#9) | `test_d_t6_redaction_path.py` |
| G-18 | `esc()` does not escape quotes yet is used in an inline `onclick` | Info | C | confirmed; ids are server UUIDs, no exploit found | `test_d_ui.py::test_no_escaped_values_inside_inline_handlers` (xfail) |
| G-19 | Session cookie has no `Secure` flag, no TLS | Info | A | accepted-limitation (localhost) | `test_d_auth.py::test_session_cookie_is_secure` (xfail) |
| G-20 | Unknown-user and locked-account logins left no audit event | Medium | A | **fixed** (#11) | `test_d_audit_failed_login.py`, `test_d_audit.py` |
| G-21 | Redaction missed common secret fields, formats and headers | **Critical** | A+B | **fixed** (#10) for the listed variants; see G-24 | `test_d_t6_redaction_keys.py` |
| G-22 | Payloads in secret fields are not scanned: redaction runs before detection. Widened to form fields by #10 and to more names by #13 | Medium (detection) | B | accepted-limitation (no fix) | `test_d_security.py::test_injection_in_a_password_field_is_detected` (xfail) |
| G-23 | `/openapi.json` was public: every route including admin routes, and the product name | Low-Medium (information disclosure) | A | **fixed** (#12) | `test_d_openapi_off.py`, `test_d_security.py::test_api_schema_is_not_public` |
| G-24 | Further secret formats stored raw | **Critical** | A+B | **fixed** (#13) for the listed formats; remaining classes accepted-limitation | `test_d_t6_redaction_formats.py` |
| G-25 | Export has no source-address column, but rule `reason` text inside it names the source address | Low (only admin and analyst can export, and both see addresses) | B/C | confirmed | `test_d_export.py::test_export_reasons_do_not_name_the_source_address` (xfail) |

## G-24: further secret formats (fixed for the listed cases)

Found on `e895609` by probing beyond the G-21 variants. Failing tests `16ef4b1` (43 failing), fix `3bcb98f`, merged as `f6741d6` (#13); full suite on the branch 304 passed, on `main` 312 passed, evaluation 8/8.

| Fixed | Not fixed: accepted limitation |
|---|---|
| names `authorization`, `auth`, `jwt`, `session_id`, `passcode`, `psw`; headers `x-auth`, `x-session-id` | XML-RPC parameters |
| `user:password@host` in paths and header values | URL-encoded JSON inside a form field |
| XML secret elements; single-quoted JSON | values with no marker: `/reset/token/<value>` (viewer can read it), free text, a bare token as the body |
| double-encoded `password%253D...` in a path | |

No further variants were searched for after this fix, by decision. Redaction is a deny list over attacker-chosen input and cannot be complete.

## G-01 follow-up: tripwire detection (not built, accepted limitation)

Since #18 the decoys serve tagged synthetic records and store each once in `synthetic_records`. Nothing notices a later request that reuses a served tag. **Decision: do not build detection.** Tags are predictable and therefore forgeable (first two risks below). Responses also show `"synthetic": true` and the tag, so a visitor can recognise a decoy; this is accepted. The design note is kept for reference.

**Hook.** In `app/pipeline.py::process_request`, on the raw input **before** `normalize_request`. It has to run first because redaction masks exactly the places where a stolen value would be reused (`password=`, `Authorization`, `token=`).

1. Search path, query keys and values, header values and body for `HNY-[0-9a-f]{8}`; decode `Basic` credentials first, or a tag sent that way is missed.
2. For candidates only, look them up in `synthetic_records.tripwire_tag` (indexed by its `UNIQUE` constraint).
3. For each match, in the same transaction as the request: write an audit event (`TRIPWIRE_HIT`, target the tag, with the request id) and optionally an alert row with `rule_id = 'tripwire'`, severity critical. Store the tag and record id only, never the surrounding text. No schema, rule or scoring change.

**Cost.** One regular expression per request (the body is capped at 1 MiB) and one query only when a candidate is found. About half a day including tests and a console check that the new rule id displays.

**Risks and limits.**

- Records are deterministic, so a tag identifies the **decoy and id**, not the visitor who received it, and is the same in every installation.
- The generator and seed rule are in a public repository: tags can be computed without visiting, so a hit can be forged.
- Alerts and audit rows can be flooded by repeating a tag (login and decoys have no rate limit, G-04); it needs its own deduplication.
- A transformed value (encoded, truncated, tag removed) is not detected.
- Replayed fixtures containing a tag would raise hits.

## History: G-17 and G-21

On `981bf60`, `GET /api/v1/users/password=<value>` showed the value to every role (G-17), and 13 of 14 probed inputs to `POST /api/v1/login` were stored raw (G-21): form `access_token`, `client_secret`, `refresh_token`, `private_key`, `user_password`, `pass`, `pwd` with text after `;`; JSON `client_secret` and a `password` array; multipart `password`; headers `x-access-token` and `api-key`; query `client_secret`.

| Defect | Failing tests committed | Fix | Merge | Failing before | Full suite after |
|---|---|---|---|---|---|
| G-17 | `9efb092` | `242f182` | `b15a673` (#9) | 17 | 169 passed |
| G-21 | `d100d6c` | `bc8e43e` | `c067fd3` (#10) | 48 | 202 passed on the branch, 231 on `main` |
| G-20 | `26b5498` | `c3f53dd` | `e895609` (#11) | 3 | 145 passed on the branch, 236 on `main` |
| G-23 | `a7349b2` | `80d0f6a` | `876b384` (#12) | 4 | 244 passed on the branch and on `main` |
| G-24 | `16ef4b1` | `3bcb98f` | `f6741d6` (#13) | 43 | 304 passed on the branch, 312 on `main` |
| G-01 | `7e18217` | `365f879` | `da5364e` (#18) | 17 | 809 passed, 33 xfailed on the branch and on `main` |

`tools/evaluate.py` stayed 8/8 after each merge, with unchanged counts (request level TP 44, FP 0, FN 24, TN 21).

## T6 evidence

On `f6741d6` with the Role D tests: the six `t6_privacy.jsonl` strings appear in no table, API response or export, and the G-17, G-21 and G-24 variants pass. Generated rows are in `docs/test_results.md` (T6: 28 passing rows). T6 passing covers the tested variants only; the unredacted classes are listed above.

## G-20: login attempts missing from the audit log (fixed)

On `981bf60`, one unknown-user login and seven wrong passwords for `viewer` left 5 audit rows: the unknown-user and locked rows were rolled back by the exception raised inside `db_session()`.

Follow-on: unauthenticated attempts now add append-only audit rows, and login has no request rate limit (G-04), so the audit table can be grown by anyone who reaches the port.

## Differences between the plan or context documents and the code

| Document claim | Code behaviour | Verification |
|---|---|---|
| Context 4.6: `LOGIN` audited for success, failure and locked | Locked and unknown-user attempts were rolled back (G-20, now fixed) | `test_d_audit_failed_login.py` |
| Context 4.5: interactive docs disabled | `/openapi.json` was still served (G-23, now fixed) | `test_d_openapi_off.py` |
| Plan D6: oversized `.txt` replay upload answers 400 | 413: the global `Content-Length` cap runs before the extension check | `test_d_tfinal.py::test_oversized_replay_upload_is_413` |
| Context 5.2: JSON secret masking is in `normalize.py` | Since #10, `redaction.py` also masks JSON and multipart | code read |
| Context G-15: export omits source address | No column, but reason text names it (G-25) | `test_d_export.py` |

## Decisions recorded (plan section 5 and later)

| Topic | Decision |
|---|---|
| FR-2 (G-01) | first to be documented as a limitation; later fix approved and merged (#18) |
| Tripwire detection | not built; stated limitation |
| `"synthetic": true` in decoy responses | accepted; stated limitation |
| G-02, G-03, G-04, G-06 | log and keep expected-failure tests; no fix |
| Chart.js (G-08) | document in README; not vendored |
| Screenshots (G-11) | report as missing; a partial set was added later in `docs/screens/` |
| Line endings | unchanged |
| G-17, G-20, G-21, G-23, G-24 | fix approved |
| G-22 | document; no fix |

## Guide inaccuracies for Role C

Found by comparing the guides with the code and UI. The guides were not edited.

| Guide | Statement | Actual |
|---|---|---|
| Admin guide, section 1 | passwords can be set in `.env` | the application does not load `.env` |
| Admin guide, section 3 | user creation and deletion are logged | both are logged through the API, but the console offers no deletion or user list (G-10) |
| Admin guide, section 2 | set threshold, window and enabled | the form does not show current values |
| Admin guide, section 4 | records authorization denials | only for signed-in users with the wrong role (G-03); the page shows the newest 50 rows only |
| User guide, section 2 | viewers have read-only access to redacted alerts | alerts have nothing redacted for any role; the source address is redacted in the request API |
| User guide, section 7 | all exports are sanitized | redaction is partial (see G-24); reasons name source addresses (G-25) |
| `docs/scoring.md`, section 2 (Role B) | lists the redacted fields | the list is now longer; see `limitations_ethics.md` |
