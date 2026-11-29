# HoneyAPI Threat Model

**Draft.** Status values reflect a code reading of `main` at `981bf60`; they are finalized after the tests run. Boundaries are defined in [dfd.md](dfd.md).

Scope: a non-production decoy service on localhost with synthetic data. An attacker with access to the host's files or process is out of scope.

| ID | Threat | Asset | Boundary | Mitigation as implemented | Code location | Status | Verifying test |
|---|---|---|---|---|---|---|---|
| TM-01 | SQL injection through filters, path ids, login or replay fields | database | TB4 | parameterized queries; dynamic `WHERE` built from constant fragments only | `app/api/data.py`, `app/api/export.py`, `app/db/repo.py` | Implemented | `tests/test_d_security.py` |
| TM-02 | Password guessing on login | accounts | TB2 | lockout after 5 failures for 60 s, generic message, argon2 | `app/api/auth.py` | Partial (G-04, G-05) | `tests/test_d_auth.py` |
| TM-03 | Session theft or fixation | session | TB2 | 256-bit server-generated id, `HttpOnly`, `SameSite=Lax`, idle expiry, revoke on logout | `app/api/auth.py` | Partial: no `Secure` flag, no TLS (G-19) | `tests/test_d_auth.py` |
| TM-04 | Cross-site request forgery | admin and analyst actions | TB2 | `X-CSRF-Token` on the six mutating routes | `app/security/csrf.py` | Implemented | `tests/test_d_csrf.py` |
| TM-05 | Privilege escalation or broken access control | console data and configuration | TB2 | server-side `require_role`, `AUTHZ_DENIED` audit | `app/security/rbac.py` | Partial (G-03, G-07) | `tests/test_d_rbac.py` |
| TM-06 | Secrets leaking into logs, responses or exports | captured credentials | TB3, TB4 | redaction during normalization and export | `app/engine/normalize.py`, `app/security/redaction.py` | Gap until the fixes merge (G-17, G-21) | `tests/test_d_cases_t1_t6.py`, `tests/test_d_security.py` |
| TM-07 | Audit tampering or missing events | audit trail | TB4 | triggers reject update and delete | `app/db/schema.sql` | Partial (G-03, G-20) | `tests/test_d_audit.py` |
| TM-08 | Stored XSS from attacker-controlled path, user agent or body | operator browser | TB1 to TB2 | Jinja2 autoescape, `esc()` in client rendering | `app/templates/` | Implemented, pending test (G-18) | `tests/test_d_ui.py`, `tests/test_d_security.py` |
| TM-09 | Denial of service, log flooding, oversized input | availability, storage | TB1, TB5 | 1 MiB caps, replay and export rate limits, alert dedupe and cap | `app/main.py`, `app/security/ratelimit.py`, `app/engine/alerts.py` | Partial (G-04, G-16) | `tests/test_d_tfinal.py`, `tests/test_d_security.py` |
| TM-10 | Malicious fixture upload | application and data integrity | TB5 | extension, size, UTF-8 and per-line checks; content never executed | `app/api/replay.py` | Partial: not atomic (G-02) | `tests/test_d_tfinal.py` |
| TM-11 | Honeypot abuse or real data exposure | real systems and data | TB1 | static fake responses only | `app/db/seed.py`, `app/api/decoy.py` | Gap: no tripwire records (G-01) | `tests/test_d_decoys.py` |
| TM-12 | Information disclosure through errors | internals | TB1, TB2 | stable error codes, no stack traces | `app/security/errors.py` | Implemented; framework 404 and 405 shape pending (G-09) | `tests/test_d_tfinal.py`, `tests/test_d_security.py` |
| TM-13 | Spoofed source address through `X-Sim-IP` | attribution, rule accuracy | TB1 | none | `app/api/decoy.py` | Gap (G-06) | `tests/test_d_security.py` |
| TM-14 | Direct object reference | requests, alerts, users | TB2 | server-generated ids; viewer has no detail access | `app/api/data.py`, `app/api/admin.py` | Implemented | `tests/test_d_rbac.py` |
