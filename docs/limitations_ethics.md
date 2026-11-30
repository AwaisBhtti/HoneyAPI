# HoneyAPI: Limitations and Ethics

Applies to `main` at `da5364e`. Defect ids refer to [defects.md](defects.md).

## 1. Secret redaction is partial

Redaction is a list of known names and formats applied to text the attacker chooses. It cannot be complete. Testing stopped at the list fixed for G-24; further variants were deliberately not searched for.

### Classes known to be stored unredacted

| Class | Example | Who can read it |
|---|---|---|
| XML-RPC parameters | `<param><value><string>secret</string></value></param>`, as sent to `xmlrpc.php` | admin, analyst (request detail) |
| URL-encoded JSON inside a form field | `data=%7B%22password%22%3A%22secret%22%7D` | admin, analyst |
| Values with no marker, in a path | `/reset/token/<value>` | **every role including viewer**; also in exports |
| Values with no marker, free text | `my password is secret` | admin, analyst |
| Values with no marker, bare body | a token as the whole request body | admin, analyst |

Any secret under a name or format outside the covered list should also be assumed to be stored as sent.

### Covered

Sensitive header names; names containing `password`, `passwd`, `passphrase`, `secret`, `token`, `api_key`, `apikey` or `private_key`; the words `pwd` and `pass` as a whole part of a name; `authorization`, `auth`, `jwt`, `session_id`, `passcode`, `psw`; query, urlencoded form, multipart, JSON (double and single quoted) and XML elements; `Bearer` and `Basic` values; `user:password@host` in paths and header values; `key=value`, `key:value` and double-encoded `key%3Dvalue` in paths. Evidence: `tests/test_d_t6_redaction_keys.py`, `test_d_t6_redaction_path.py`, `test_d_t6_redaction_formats.py`.

Redaction also over-matches in places (for example `mailto:name@host` in a header is masked), which loses some evidence.

**Consequence for operators:** treat the database, request detail and exports as potentially sensitive.

## 2. Detection

- **Payloads in secret fields are not scanned (G-22).** Redaction runs before the rules, so SQL injection typed into a password, token, `auth` or similar field is not flagged. The redaction fixes widened this to form fields and the newly covered names. Path payloads are still scanned, because the injection rule reads the unredacted in-memory path.
- Rules are heuristics with fixed thresholds, tuned on synthetic fixtures. The first requests of an attack are not flagged (request-level false-negative rate 0.35; [measurements.md](measurements.md)). No false positive occurred on 21 benign requests, which is too small a sample to predict real traffic.
- Signature-based injection detection can be evaded by encodings it does not decode.
- An actor is a source IP address. NAT merges users; an attacker who changes address splits into several. There is no TLS fingerprint.
- Public decoys trust the `X-Sim-IP` header, so any client can choose its recorded address and evade or pollute per-source rules (G-06).

## 3. Deception

- **Reuse of decoy data is not detected.** Decoys serve tagged synthetic records (FR-2), but no later request is checked for a served tag. Detection was designed and deliberately not built ([defects.md](defects.md), G-01 follow-up).
- **Tripwire tags are forgeable.** The generator and seed rule are in a public repository and records depend only on the decoy and id: a tag can be computed without ever visiting. It is also the same for every visitor and installation, so it cannot show who took the data.
- **Decoys are recognisable.** Responses contain `"synthetic": true` and the tag. `/health` and the console login are also public. The API schema is no longer published (G-23).
- User records exist for ids 1 to 999999; other ids get the empty template. With no rate limit (G-04), a client can make the service store up to that many records.
- Only live decoy requests are served records; replay creates none.
- The set of decoy routes is fixed in code.

## 4. Security

- No request rate limit on login (only per-account lockout), admin writes, acknowledgement or decoys; limits on replay and export reset on restart (G-04). Anyone who reaches the port can grow the database, including the append-only audit table, through failed logins.
- Unauthenticated access attempts to protected endpoints are not audited (G-03).
- A locked account is distinguishable from an unknown one, and can be re-locked by one wrong attempt after the lock expires (G-05).
- Any signed-in user can open the admin and replay pages; their data calls are still refused (G-07).
- Plain HTTP; the session cookie has no `Secure` flag (G-19).
- Chunked bodies to JSON endpoints are not size capped (G-16).
- Unknown routes and wrong methods answer with the framework's error shape (G-09).
- Audit rows are protected by database triggers. Someone with access to the database file can drop them or delete the file.

## 5. Operation

- Live replay ignores the fixtures' time offsets, so lines arrive as a burst and can also trigger `rate_spike`.
- A rejected replay keeps the lines processed before the error and records no replay audit event (G-02).
- Exports are capped at 500 rows, repeat a request once per triggered rule, and omit source address and body (G-15). Rule reason text in exports still names the source address (G-25).
- The console needs internet access for its charts (G-08) and lacks a time chart, date filter, user list and delete, and audit paging (G-10). The screenshot set is incomplete and there are no wireframes (G-11).
- One process with one SQLite file. Concurrency and load were not tested.

## 6. Ethics statement

- HoneyAPI is a teaching artefact for **localhost only**.
- All data is **synthetic**. Fixture "secrets" are fake strings; no real credentials or personal data may be entered.
- Attack strings in fixtures and tests are **inert test data**. They are matched as text and never executed against any system.
- No testing was performed against external hosts or third-party systems.
- It must not be deployed on a network, used to attract or collect traffic from real people, or used against anyone without written authorization. A real deployment would need legal review (capture of credentials and addresses), data retention rules, and the gaps above closed.
