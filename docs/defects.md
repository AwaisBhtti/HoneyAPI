# HoneyAPI Defects Log

Maintained by Role D. Baseline: `main` at `981bf60`.

Severity is classified against the acceptance rule: **Critical** = authorization, injection, secret exposure, or unsafe file handling. Status values: `unconfirmed`, `confirmed`, `refuted`, `fixed`, `accepted-limitation`.

"Test" names the test that will confirm or refute the item. Those tests are not written yet.

## Open critical items (block release)

| ID | Title | Owner | Status |
|---|---|---|---|
| G-21 | Redaction misses common secret fields, formats and headers | A (`security/redaction.py`) + B (`engine/normalize.py`) | confirmed by manual probe; awaiting decision |
| G-17 | A secret in the request path is stored raw and shown to every role, including viewer | B (`engine/normalize.py`) | confirmed by manual probe; severity raised from Low, awaiting decision |

## Ledger

| ID | Finding | Severity | Owner | Status | Test | Evidence |
|---|---|---|---|---|---|---|
| G-01 | FR-2 not wired: decoys serve static templates, `synthetic_records` never written | High (functional) | A+B | unconfirmed | `tests/test_d_decoys.py` | code read: `synthetic.py` has no caller in `app/` |
| G-02 | Replay not atomic: lines before the first invalid line persist, no `FIXTURE_REPLAY` audit | Medium | A | unconfirmed | `tests/test_d_tfinal.py` | code read: `app/api/replay.py` |
| G-03 | Unauthenticated access to `/api/*` is not audited | Medium | A | unconfirmed | `tests/test_d_rbac.py` | code read: `app/api/auth.py`, `app/security/rbac.py` |
| G-04 | Rate limits only on replay and export; limiter in memory | Medium | A | unconfirmed | `tests/test_d_security.py` | code read |
| G-05 | Locked account answers 429, unknown user 401; counter not reset when lock expires | Low | A | unconfirmed | `tests/test_d_auth.py` | code read: `app/api/auth.py` |
| G-06 | Decoys trust `X-Sim-IP` as the source IP | Low-Medium | A | unconfirmed | `tests/test_d_security.py` | code read: `app/api/decoy.py` |
| G-07 | HTML pages require a session but no role | Low | C/A | unconfirmed | `tests/test_d_ui.py` | code read: `app/api/console.py` |
| G-08 | Chart.js loaded from CDN without SRI, not vendored | Low (demo risk) | C | unconfirmed | `tests/test_d_ui.py` | code read: `app/templates/base.html` |
| G-09 | Framework 404/405 may not use the stable error shape | Low | A | unconfirmed | `tests/test_d_security.py` | code read: `app/security/errors.py` |
| G-10 | UI gaps: no time chart, no date filter, no user list/delete, audit page 1 only, no old-to-new view | Low-Medium | C | unconfirmed | `tests/test_d_ui.py` | code read: `app/templates/` |
| G-11 | No screenshots or wireframes; guides are short | Medium (report) | C+D | unconfirmed | file check | `docs/` has no `screens/` |
| G-12 | No automated tests for A or C code | High (process) | D | unconfirmed | `tests/test_d_*.py` | `tests/` holds only `test_b_*` |
| G-13 | `docs/eval_results.json` gitignored and absent from a fresh clone | Low | D | unconfirmed | file check | `.gitignore` |
| G-14 | Unpinned requirements, unused `SECRET_KEY`, stub README | Low | D | unconfirmed | `tests/test_d_security.py` | files |
| G-15 | Export caps at 500 rows, one row per triggered rule, omits `src_ip` and body | Info | C | unconfirmed | `tests/test_d_export.py` | code read: `app/api/export.py` |
| G-16 | Global body cap checks only `Content-Length`; admin JSON bodies uncapped for chunked requests | Low | A | unconfirmed | `tests/test_d_tfinal.py` | code read: `app/main.py` |
| G-17 | Request path is not redacted | **Critical (secret exposure)**, was Low | B | **confirmed** | `tests/test_d_security.py` | see G-17 below |
| G-18 | `esc()` does not escape quotes yet is used in an inline `onclick` | Info | C | unconfirmed | `tests/test_d_ui.py` | code read: `app/templates/alerts.html` |
| G-19 | Session cookie has no `Secure` flag, no TLS | Info | A | unconfirmed | `tests/test_d_auth.py` | code read: `app/api/auth.py` |
| G-20 | Failed logins for unknown users, and attempts on a locked account, leave no audit event (new) | Medium | A | **confirmed** | `tests/test_d_audit.py` | see G-20 below |
| G-21 | Redaction misses common secret fields, formats and headers (new) | **Critical (secret exposure)** | A+B | **confirmed** | `tests/test_d_security.py` | see G-21 below |

## G-21: redaction misses common secret fields, formats and headers

**Steps.** On an empty temporary database, send `POST /api/v1/login` through the live decoy route with each input below, then read the newest `requests_log` row (`path`, `query_json`, `headers_json`, `body_excerpt`).

| Input | Secret stored raw |
|---|---|
| form `password=` (control) | no |
| form `access_token=` | yes |
| form `client_secret=` | yes |
| form `refresh_token=` | yes |
| form `private_key=` | yes |
| form `user_password=` | yes |
| form `pass=` | yes |
| form `pwd=ab;<rest>` (text after `;`) | yes |
| JSON `{"client_secret": ...}` | yes |
| JSON `{"password": ["x", ...]}` | yes |
| multipart field `password` | yes |
| header `x-access-token` | yes |
| header `api-key` | yes |
| query `client_secret` | yes |

**Exposure.** The raw values sit in SQLite and `GET /api/requests/{id}` returns them to admin and analyst. Viewers cannot reach that endpoint. JSON and CSV exports omit body, headers and query, so the probed body and header values did not appear there.

**Cause (code read).** `_KV_SECRET_RE` requires a word boundary before a short keyword list, so `access_token` and `user_password` do not match. `SENSITIVE_FIELD_KEYS` covers query keys but not form bodies. `_JSON_SECRET_RE` handles only a fixed key list with scalar values. Multipart bodies have no handling. The sensitive header list lacks `x-access-token` and `api-key`.

**What still passes.** The six `t6_privacy.jsonl` strings are the cases the existing T6 fixture covers; `tests/test_b_pipeline.py` and `tools/evaluate.py` pass. These variants are outside that coverage.

## G-17: secret in the request path

**Steps.** `GET /api/v1/users/password=<value>` through the live decoy route, then read the API as each role.

**Result.** `GET /api/requests` returns the value to admin, analyst **and viewer**. Request detail returns it to admin and analyst. JSON and CSV export redact it.

**Cause (code read).** `normalize_request` redacts query, headers and body but not `path` / `raw_path`.

## G-20: login attempts missing from the audit log

**Steps.** One login as a non-existent user, then seven wrong passwords for `viewer`, then count `LOGIN` rows in `audit_events`.

**Result.** Only 5 rows, all `viewer` / `failure`. No row for the unknown user and none for the two attempts made while locked.

**Cause (code read).** `app/api/auth.py` writes both audit rows and then raises inside `db_session()`, which rolls back on any exception. The wrong-password branch calls `conn.commit()` first, so it persists. This contradicts Context section 4.6.

## Differences between the plan or context documents and the code

| Document claim | Code behaviour | Verification |
|---|---|---|
| Context 4.6: `LOGIN` is audited for success, failure and locked | Locked and unknown-user attempts are rolled back (G-20) | manual probe |
