# HoneyAPI Defects Log

Maintained by Role D. First baseline: `main` at `981bf60`. Current `main`: `e895609` (pull requests #9, #10 and #11 merged), tagged `v0.9-freeze` locally.

Severity is classified against the acceptance rule: **Critical** = authorization, injection, secret exposure, or unsafe file handling. Status values: `confirmed`, `refuted`, `fixed`, `accepted-limitation`.

## Open critical items (block release)

| ID | Title | Owner | Status |
|---|---|---|---|
| G-24 | Secrets in further formats are still stored raw after the G-21 and G-17 fixes | A (`security/redaction.py`) + B (`engine/normalize.py`) | confirmed; awaiting decision |

## Ledger

Tests marked `xfail(strict=True)` assert the desired behaviour and are expected to fail until the defect is fixed.

| ID | Finding | Severity | Owner | Status | Evidence (test) |
|---|---|---|---|---|---|
| G-01 | FR-2 not wired: decoys serve static templates, `synthetic_records` never written | High (functional) | A+B | confirmed; document as limitation, team to decide | `test_d_decoys.py::test_fr2_decoy_response_carries_a_tripwire_record` (xfail) |
| G-02 | Replay not atomic: lines before the first invalid line persist, no `FIXTURE_REPLAY` audit | Medium | A | confirmed | `test_d_tfinal.py::test_rejected_replay_stores_nothing`, `::test_partly_processed_replay_is_audited` (xfail) |
| G-03 | Unauthenticated access to protected endpoints is not audited | Medium | A | confirmed | `test_d_rbac.py::test_unauthenticated_denial_is_audited` (xfail) |
| G-04 | No rate limit on login (beyond lockout), admin writes, ack or decoys; limiter is in memory | Medium | A | confirmed | `test_d_security.py::test_login_is_rate_limited` and three siblings (xfail), `::test_rate_limits_that_exist` |
| G-05 | Locked account answers 429, unknown user 401; one wrong attempt after expiry re-locks | Low | A | confirmed | `test_d_auth.py`, two xfail tests |
| G-06 | Public decoys trust `X-Sim-IP`; rotating it evades per-source rules | Low-Medium | A | confirmed | `test_d_security.py::test_sim_ip_header_changes_attribution`, `::test_rotating_sim_ip_does_not_evade_the_scanner_rule` (xfail) |
| G-07 | HTML pages require a session but no role | Low | C/A | confirmed | `test_d_ui.py::test_viewer_cannot_open_privileged_pages` (xfail) |
| G-08 | Chart.js loaded from a CDN without integrity, not vendored | Low (demo risk) | C | confirmed; document in README | `test_d_ui.py::test_scripts_are_local_or_integrity_checked` (xfail) |
| G-09 | Framework 404 and 405 return `{"detail": ...}` instead of the stable error shape | Low | A | confirmed | `test_d_security.py::test_framework_errors_use_the_stable_shape` (xfail) |
| G-10 | UI gaps: no time chart, no date filter, no user delete, audit page 1 only | Low-Medium | C | confirmed | `test_d_ui.py`, four xfail tests. "No old-to-new display" is by code read only |
| G-11 | No screenshots or wireframes; guides are short | Medium (report) | C+D | confirmed; reported as missing | `test_d_ui.py::test_screenshots_exist` (xfail) |
| G-12 | No automated tests for A or C code on the baseline | High (process) | D | fixed by `tests/test_d_*.py` (pending merge) | baseline `tests/` held only `test_b_*` |
| G-13 | `docs/eval_results.json` gitignored, absent from a fresh clone | Low | D | confirmed; figures to be recorded in `docs/measurements.md` | `.gitignore` |
| G-14 | Unpinned requirements, unused `HONEYAPI_SECRET_KEY`, stub README | Low | D / A | confirmed | `test_d_security.py::test_configured_secret_key_is_used` (xfail); requirements and README are Role D packaging work |
| G-15 | Export caps at 500 rows, one row per triggered rule, omits source IP and body | Info | C | accepted-limitation | `test_d_export.py::test_export_caps_rows_and_repeats_per_triggered_rule` |
| G-16 | Chunked bodies to JSON endpoints are not capped (decoys do reject them after reading) | Low | A | confirmed | `test_d_tfinal.py::test_oversized_chunked_login_body_is_413` (xfail) |
| G-17 | Secret in the request path stored raw and readable by viewer | **Critical** (was Low) | B | **fixed** (#9) | `test_d_t6_redaction_path.py` |
| G-18 | `esc()` does not escape quotes yet is used in an inline `onclick` | Info | C | confirmed; ids are server UUIDs, no exploit found | `test_d_ui.py::test_no_escaped_values_inside_inline_handlers` (xfail) |
| G-19 | Session cookie has no `Secure` flag, no TLS | Info | A | accepted-limitation (localhost) | `test_d_auth.py::test_session_cookie_is_secure` (xfail) |
| G-20 | Unknown-user and locked-account logins left no audit event | Medium | A | **fixed** (#11) | `test_d_audit_failed_login.py`, `test_d_audit.py` |
| G-21 | Redaction missed common secret fields, formats and headers | **Critical** | A+B | **fixed** (#10) for the listed variants; see G-24 | `test_d_t6_redaction_keys.py` |
| G-22 | Payloads in secret fields are not scanned: redaction runs before detection | Medium (detection) | B | confirmed; fix not approved | `test_d_security.py::test_injection_in_a_password_field_is_detected` (xfail) |
| G-23 | `/openapi.json` is public: lists every route, including admin routes, and names the product | Low-Medium (information disclosure) | A | confirmed | `test_d_security.py::test_api_schema_is_not_public` (xfail) |
| G-24 | Further secret formats stored raw | **Critical** (proposed) | A+B | confirmed | manual probe, see below |

## G-24: secret formats still stored raw

Found on `main` at `e895609` by calling `normalize_request`, with three cases repeated through the live decoy route. Not yet covered by a test.

| Group | Stored raw | Detectable |
|---|---|---|
| Other secret names | form or query `authorization`, `auth`, `jwt`, `session_id`, `passcode`, `passw`, `psw`; headers `x-auth`, `x-session-id` | yes, by name |
| Other body formats | XML `<password>`, XML-RPC `<string>` parameters, single-quoted JSON, URL-encoded JSON inside a form field | mostly; XML-RPC positional values only by redacting all strings |
| Credentials in URLs | `user:password@host` in a path or `Referer` header | yes |
| Encoded | double percent-encoded `password%253D...` in a path | yes, with a second decode |
| No marker | `/reset/token/<value>`, free text, a bare token as the whole body | not reliably |

**Exposure.** Body, query and header values: admin and analyst through request detail. Path values: the **viewer** too, through `GET /api/requests`, and they appear in exports.

**Nature of the problem.** Redaction is a deny list applied to attacker-chosen input, so it cannot be complete.

## History: G-17 and G-21

On `981bf60`, `GET /api/v1/users/password=<value>` showed the value to every role (G-17), and 13 of 14 probed inputs to `POST /api/v1/login` were stored raw (G-21): form `access_token`, `client_secret`, `refresh_token`, `private_key`, `user_password`, `pass`, `pwd` with text after `;`; JSON `client_secret` and a `password` array; multipart `password`; headers `x-access-token` and `api-key`; query `client_secret`.

| Defect | Failing tests committed | Fix | Merge | Failing before | Full suite after |
|---|---|---|---|---|---|
| G-17 | `9efb092` | `242f182` | `b15a673` (#9) | 17 | 169 passed |
| G-21 | `d100d6c` | `bc8e43e` | `c067fd3` (#10) | 48 | 202 passed on the branch, 231 on `main` |
| G-20 | `26b5498` | `c3f53dd` | `e895609` (#11) | 3 | 145 passed on the branch, 236 on `main` |

`tools/evaluate.py` stayed 8/8 after each merge, with unchanged counts (request level TP 44, FP 0, FN 24, TN 21).

## T6 evidence

On `main` with the Role D tests: the six `t6_privacy.jsonl` strings appear in no table, API response or export, and every probed G-17 and G-21 variant passes. Generated rows are in `docs/test_results.md`. T6 passing covers the tested variants only; G-24 lists known gaps.

## G-20: login attempts missing from the audit log (fixed)

On `981bf60`, one unknown-user login and seven wrong passwords for `viewer` left 5 audit rows: the unknown-user and locked rows were rolled back by the exception raised inside `db_session()`.

Follow-on: unauthenticated attempts now add append-only audit rows, and login has no request rate limit (G-04), so the audit table can be grown by anyone who reaches the port.

## Differences between the plan or context documents and the code

| Document claim | Code behaviour | Verification |
|---|---|---|
| Context 4.6: `LOGIN` audited for success, failure and locked | Locked and unknown-user attempts were rolled back (G-20, now fixed) | `test_d_audit_failed_login.py` |
| Context 4.5: interactive docs disabled | `/docs` and `/redoc` are disabled; `/openapi.json` is served (G-23) | `test_d_security.py` |
| Plan D6: oversized `.txt` replay upload answers 400 | 413: the global `Content-Length` cap runs before the extension check | `test_d_tfinal.py::test_oversized_replay_upload_is_413` |
| Context 5.2: JSON secret masking is in `normalize.py` | Since #10, `redaction.py` also masks JSON and multipart | code read |
