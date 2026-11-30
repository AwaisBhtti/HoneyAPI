# HoneyAPI Demo Script (10 to 15 minutes)

Expected outputs were observed on a fresh clone by driving the same steps through the API (see [clean_checkout.md](clean_checkout.md)). The clicks themselves have not been rehearsed by a person.

## Before the demo

1. Stop any running server and delete `honeyapi.db`, so counts and timing are predictable.
2. In the server terminal, set the three password variables (README section 3), activate the environment and run:

   ```sh
   uvicorn app.main:app --host 127.0.0.1 --port 8000
   ```

3. Open three separate browser profiles or private windows at <http://127.0.0.1:8000>: **admin**, **analyst**, **viewer**. Cookies are shared between tabs of one window.
4. Internet access is needed only for the two charts.
5. Replay files are in `docs/sample_data/`.

## Steps

| # | Time | Do | Expect |
|---|---|---|---|
| 1 | 1 min | **Admin** window: sign in as `admin`. | Dashboard with 0 requests; navigation shows Replay and Admin. |
| 2 | 1.5 min | **Analyst**: sign in, open **Replay**, upload `normal.jsonl`. Then open **Alerts**. | `"replayed": 15`, every severity `info`; no alerts. |
| 2b | 1 min | **Terminal** in the project folder, environment active (PowerShell: type `curl.exe`). Run `curl -s http://127.0.0.1:8000/api/v1/users/5` twice, then `python -c "import sqlite3; [print(r) for r in sqlite3.connect('honeyapi.db').execute('SELECT id, kind, tripwire_tag, payload_json FROM synthetic_records')]"` | Both calls return the same fake user `taylor.silva@example.test` with `"tripwire_tag": "HNY-94274852"`. One stored row, `decoy-users-id:5:user`, with that tag. Say: reuse of a tag is not detected, and tags can be forged. |
| 3 | 1.5 min | **Analyst**: replay `t4_injection.jsonl`. Open **Dashboard**, filter Rule = `injection`, press **Filter**, open **View** on the `/api/v1/users` row. | Lines 1, 3, 4, 6, 7, 8 trigger `injection`; 2 alerts. Evidence shows `injection`, version `1.0`, threshold `1.0`, reason `sqli_tautology in query:id`, severity `high`, action `investigate`. |
| 4 | 1.5 min | **Viewer**: sign in; note the summary-only dashboard. Visit <http://127.0.0.1:8000/api/admin/audit>. Then **Admin**: open **Admin** and find the newest audit rows. | Viewer gets `{"error":{"code":"FORBIDDEN","message":"Insufficient permissions"}}`. Audit shows `viewer`, `AUTHZ_DENIED`, `forbidden`. |
| 5 | 1.5 min | **Analyst**: on the Dashboard compare the benign and injection rows. Click the fingerprint link of an injection row. | Six injection requests. Timeline `fp-f073808a9dab`, oldest first, five `high` and the `/ping` request `critical`. |
| 6 | 2 min | **Analyst**: replay `t6_privacy.jsonl`, open the evidence of its first request through **View**, then on the Dashboard press **Export JSON** and **Export CSV** and open the files. | The page does not show stored headers or query. Open `/api/requests/<request_id>` for the first line: `token` and `authorization` are `[REDACTED]`. The exports contain no `FAKE-` secret and no source-address column. |
| 7a | 1 min | **Analyst**: replay `t3_enum.jsonl`. | `enumeration` on lines 5 to 10 (`rate_spike` on line 10); 2 alerts. |
| 7b | 1 min | **Admin**: **Admin** page, rule `enumeration`, **Threshold 12**, **Window 60**, Enabled True, press **Update Rule**, accept the dialog. | `Updated enumeration to version 1.1`. Audit shows `RULE_UPDATE` with `old` threshold 5 and `new` threshold 12. |
| 7c | 1 min | **Analyst**: replay `t3_enum_run2.jsonl` (new source address). | No `enumeration`; only `rate_spike` on line 10, 1 alert. Same traffic, different result. |
| 7d | 0.5 min | **Admin**: set `enumeration` back to threshold **5**, window **60**. | Version `1.2`. |
| 8 | 1.5 min | Show [test_results.md](test_results.md), [measurements.md](measurements.md), [threat_model.md](threat_model.md) and the open items in [defects.md](defects.md). | State plainly: redaction is partial, reused tripwire tags are not detected, end-to-end latency is about 11 ms against 0.1 ms for the engine alone. |

Optional: restart the server (Ctrl+C, same command) and refresh. Data, rule settings and sessions remain.

## Fallbacks

| Problem | What to do |
|---|---|
| A repeated replay shows rules firing earlier, or no new alerts | Source history lasts about 2 minutes and alerts deduplicate for 60 s. Use the `*_run2.jsonl` file |
| Extra `rate_spike` results | Expected: live replay is a burst |
| No charts | No internet. Cards and tables still work |
| A recording tool or automation stalls on update or acknowledge | The confirm dialog is native; click it by hand |
| Rule form shows unexpected values | It does not load current settings; type both fields |
| Viewer can open the Admin page by URL | Known (G-07): the page loads but shows `Failed to load audit log.`; the data request is refused |
| `429` | Login lockout or replay limit; wait 60 s |
| The evidence page lacks headers and body | By design of the page; use `/api/requests/<request_id>` as analyst or admin |
