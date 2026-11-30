# HoneyAPI Threat Model

Final for `main` at `da5364e`. Trust boundaries TB1 to TB5 are defined in [dfd.md](dfd.md). Defect ids refer to [defects.md](defects.md).

**Scope.** A non-production decoy service on localhost with synthetic data. An attacker with access to the host's files or processes is out of scope.

**Status.** *Implemented*: the mitigation works as described and a test passes. *Partial*: it works with listed gaps, each held by an expected-failure test or documented limitation. *Gap*: no effective mitigation.

| ID | Threat | Asset | Boundary | Mitigation as implemented | Code location | Status | Verifying tests (`tests/`) |
|---|---|---|---|---|---|---|---|
| TM-01 | SQL injection through filters, path ids, login or replay fields | database | TB4 | parameterized queries; dynamic `WHERE` built from constant fragments only | `app/api/data.py`, `app/api/export.py`, `app/db/repo.py` | Implemented | `test_d_security.py::test_text_filters_are_not_injectable`, `::test_path_identifiers_are_not_injectable`, `::test_login_is_not_injectable`, `::test_formatted_sql_only_interpolates_constant_fragments` |
| TM-02 | Password guessing and credential stuffing on the console login | accounts | TB2 | lockout after 5 failures for 60 s, generic message, argon2, all attempts audited | `app/api/auth.py` | Partial: no request rate limit (G-04), lock reveals account existence (G-05) | `test_d_auth.py::test_lockout_on_fifth_wrong_attempt`, `test_d_security.py::test_login_is_rate_limited` (expected fail) |
| TM-03 | Session theft or fixation | session | TB2 | 256-bit server-generated id, `HttpOnly`, `SameSite=Lax`, sliding idle expiry, revoke on logout | `app/api/auth.py` | Partial: no `Secure` flag, no TLS (G-19) | `test_d_auth.py::test_session_id_is_random_and_server_generated`, `::test_expired_session_is_rejected`, `::test_logout_revokes_the_session` |
| TM-04 | Cross-site request forgery | admin and analyst actions | TB2 | `X-CSRF-Token` compared in constant time on all six state-changing routes | `app/security/csrf.py` | Implemented. The check relies on each route also requiring a session | `test_d_csrf.py` |
| TM-05 | Privilege escalation or broken access control | console data and configuration | TB2 | server-side role checks, `AUTHZ_DENIED` audit, viewer source-address redaction | `app/security/rbac.py`, `app/api/data.py` | Partial: unauthenticated denials not audited (G-03), pages not role-gated (G-07) | `test_d_rbac.py::test_role_matrix`, `::test_wrong_role_is_audited`, `::test_viewer_sees_redacted_source_ip` |
| TM-06 | **Secrets leaking into storage, responses or exports** | captured credentials | TB3, TB4 | redaction by name and format during normalization, again on export | `app/engine/normalize.py`, `app/security/redaction.py` | **Partial**: classes listed below are stored unredacted | `test_d_t6_redaction_keys.py`, `test_d_t6_redaction_path.py`, `test_d_t6_redaction_formats.py`, `test_d_cases_t1_t6.py::test_t6_no_forbidden_string_anywhere` |
| TM-07 | Audit tampering or missing events | audit trail | TB4 | triggers reject update and delete; no API changes audit rows | `app/db/schema.sql` | Partial: some events not recorded (G-02, G-03); file access can bypass triggers | `test_d_audit.py::test_audit_is_append_only`, `::test_action_is_audited` |
| TM-08 | Stored XSS from attacker-controlled path, user agent, body or username | operator browser | TB1 to TB2 | Jinja2 autoescaping; `esc()` or `textContent` in client rendering | `app/templates/` | Implemented. `esc()` does not escape quotes (G-18); no exploit found | `test_d_browser_xss.py`, `test_d_security.py::test_client_rendering_escapes_dynamic_values`, `test_d_ui.py::test_ids_in_page_urls_are_escaped` |
| TM-09 | Denial of service, log flooding, oversized input | availability, storage | TB1, TB5 | 1 MiB caps, replay and export rate limits, alert deduplication and cap | `app/main.py`, `app/security/ratelimit.py`, `app/engine/alerts.py` | Partial: most routes unlimited (G-04), chunked bodies (G-16) | `test_d_tfinal.py::test_oversized_decoy_body_is_413`, `::test_replay_rate_limit`, `test_d_security.py::test_decoys_are_rate_limited` (expected fail) |
| TM-10 | Malicious fixture upload | application, data integrity | TB5 | role and CSRF, extension, size, UTF-8 and per-line checks; content is never executed | `app/api/replay.py` | Partial: not atomic (G-02) | `test_d_tfinal.py::test_invalid_replay_content_is_400`, `::test_rejected_replay_stores_nothing` (expected fail) |
| TM-11 | Honeypot abuse, real data exposure, untraceable reuse of decoy data | real systems and data | TB1 | decoys serve only generated records (`example.test` addresses, `FAKE-` secrets), each tagged `HNY-xxxxxxxx` and stored once; nothing real behind a decoy | `app/api/decoy.py`, `app/engine/synthetic.py`, `app/db/seed.py` | **Partial**: reused tags are not detected, tags are forgeable, decoys are recognisable | `test_d_decoys.py::test_fr2_records_are_clearly_synthetic`, `::test_fr2_same_record_is_stored_once`, `::test_fr2_records_hold_nothing_the_client_sent` |
| TM-12 | Information disclosure through errors or schema | internals | TB1, TB2 | stable error codes, no stack traces, API docs and schema disabled | `app/security/errors.py`, `app/main.py` | Partial: framework 404 and 405 use another shape, without internals (G-09) | `test_d_tfinal.py::test_internal_failure_is_safe_and_atomic`, `test_d_openapi_off.py` |
| TM-13 | Spoofed source address through `X-Sim-IP` | attribution, rule accuracy | TB1 | none | `app/api/decoy.py` | **Gap** (G-06) | `test_d_security.py::test_sim_ip_header_changes_attribution`, `::test_rotating_sim_ip_does_not_evade_the_scanner_rule` (expected fail) |
| TM-14 | Direct object reference | requests, alerts, users | TB2 | server-generated ids and role checks on every object route | `app/api/data.py`, `app/api/admin.py` | Implemented | `test_d_rbac.py::test_role_matrix` |
| TM-15 | Detection evasion by placing a payload in a redacted field | detection | TB3 | injection rule reads the unredacted path only | `app/engine/rules.py` | **Gap** for query, body and header fields treated as secret (G-22) | `test_d_security.py::test_injection_in_a_password_field_is_detected` (expected fail) |

## TM-06: classes stored unredacted

1. XML-RPC parameters (positional values with no secret name).
2. URL-encoded JSON inside a form field.
3. Values with no marker:
   - in a path, for example `/reset/token/<value>` (**readable by viewer**, and included in exports);
   - in free text;
   - a bare token as the whole body.

Names or formats outside the covered list in [limitations_ethics.md](limitations_ethics.md) should be assumed unredacted too. No further variants were searched for after the G-24 fix.

## TM-11: limits of the tripwire tags

- **No detection.** A later request carrying a served tag raises nothing. This was designed but not built ([defects.md](defects.md), G-01 follow-up): a search of the raw request in `process_request` before redaction, a lookup in `synthetic_records`, then an audit event and optional alert.
- **Forgeable.** The generator and seed rule are public, and records depend only on the decoy and id. Anyone can compute a tag without visiting, so a hit would not prove that data was taken.
- **No visitor attribution.** Every visitor and every installation receives the same record, so a tag identifies the decoy and id only.
- **Recognisable.** Responses contain `"synthetic": true` and the tag.
- Redaction masks a reused value in a secret field, so it cannot be found in stored requests afterwards.

## Residual risk

For the stated scope (localhost, synthetic data) no open item exposes real data. Before any wider use, TM-06, TM-13, TM-15 and the missing rate limits (TM-02, TM-09) would need to be closed.
