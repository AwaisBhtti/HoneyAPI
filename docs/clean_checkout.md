# Clean-checkout Verification

## Run 1: pre-merge candidate

**Status: passed.** Superseded by run 2.

Environment: Windows 11, Python 3.12.7, Git Bash and Windows PowerShell, Microsoft Edge (headless).

Source: fresh clone of the GitHub repository at `f6741d6`, with the then-local Role D branches merged into it (test branches at `9c4bd21`, documentation branch at `94f3f70`). The documentation written after `94f3f70` was not part of this run; it contains no code.

| Step | Command or action | Result |
|---|---|---|
| Clone | `git clone https://github.com/AwaisBhtti/HoneyAPI.git` | `f6741d6`; no `venv`, no database |
| Environment | `python -m venv venv` | created |
| Install | `venv/Scripts/python -m pip install -r requirements.txt` | succeeded in about 32 s; `pip check`: no broken requirements |
| Tests, Git Bash | `sh scripts/check.sh` | 777 passed, 34 xfailed; evaluation 8/8 |
| Tests, PowerShell | `powershell -ExecutionPolicy Bypass -File scripts/check.ps1` | 777 passed, 34 xfailed; evaluation 8/8; exit 0 |
| Working tree | `git status --short` | clean after tests and after the server run (`honeyapi.db` is ignored) |
| First run without password variables | start server on an empty database | three passwords printed; none on the second start |
| Run | `uvicorn app.main:app --host 127.0.0.1 --port 8000` with password variables | `/health` returns `{"status":"ok"}` |
| Sign in | admin, analyst, viewer | 200 each, correct role |
| Replay `normal.jsonl` | analyst | 15 replayed, all `info`, no alerts |
| Replay `t4_injection.jsonl` | analyst | injection on lines 1, 3, 4, 6, 7, 8; 2 alerts |
| Viewer on admin API | `GET /api/admin/audit` | 403; `AUTHZ_DENIED` audited |
| Replay `t6_privacy.jsonl` and export | JSON and CSV | no fixture secret in either; no `src_ip` column |
| Rule change | enumeration 5 to 12, replay `t3_enum_run2.jsonl`, restore | enumeration fired before, not after; two `RULE_UPDATE` rows |
| API schema | `GET /openapi.json` | stable 404 |
| README `curl` commands | login, replay, export | worked as written |
| Restart | stop and start on the same database | 47 requests before and after; session still valid |

### Without internet in the browser

Headless Edge was started with name resolution blocked for every host except `127.0.0.1`.

| Check | Result |
|---|---|
| Chart.js | not loaded (`window.Chart` undefined), as expected (G-08) |
| Analyst dashboard | total requests card and request table rendered; charts empty |
| Viewer dashboard | cards and viewer summary rendered |
| Viewer opening `/console/admin` | page loads, audit table shows `Failed to load audit log.` (G-07) |

**Not verified:** package installation without internet (it needs the package index or a local cache), Linux and macOS, Python versions other than 3.12.7, and the console with charts loaded (no external host was contacted from the browser).

## Run 2: merged `main`

**Status: passed.**

Source: fresh clone of the GitHub repository at `da5364e` (pull requests #9 to #18 merged), nothing added. Same environment as run 1. The counts below describe that commit; adding screenshots later turned one expected failure into a pass (810 passed, 32 xfailed).

| Step | Result |
|---|---|
| Install: new `venv`, `pip install -r requirements.txt`, `pip check` | no broken requirements |
| `sh scripts/check.sh` | 809 passed, 33 xfailed; evaluation 8/8 |
| `scripts/check.ps1` | 809 passed, 33 xfailed; evaluation 8/8; exit 0 |
| Working tree afterwards | clean |
| First start without password variables | three passwords printed; none on the second start |
| `/health`; sign in as admin, analyst, viewer | ok; 200 each with the correct role |
| Replay `normal.jsonl` | 15 replayed, all `info`, no alerts |
| `curl` on `/api/v1/users/5`, twice | same record, tag `HNY-94274852`; the stored row matches; `/.env` carries `FAKE-HNY-` values; no alert raised |
| Replay `t4_injection.jsonl` | injection on lines 1, 3, 4, 6, 7, 8; 2 alerts |
| Viewer on `/api/admin/audit` | 403; `AUTHZ_DENIED` audited |
| Replay `t6_privacy.jsonl`, export JSON and CSV | no fixture secret in either; no `src_ip` column |
| Enumeration threshold 5 to 12, replay `t3_enum_run2.jsonl`, restore | fired before, not after; two `RULE_UPDATE` rows |
| `/openapi.json` | stable 404 |
| README `curl` commands | worked as written |
| Restart on the same database | 50 requests before and after; session still valid; 3 synthetic records unchanged and not duplicated; same decoy response |
| Browser with all hosts but `127.0.0.1` blocked | Chart.js not loaded; analyst dashboard shows total and 50 table rows; viewer summary shown; viewer on `/console/admin` sees `Failed to load audit log.` |

**Not verified:** package installation without internet, Linux and macOS, Python versions other than 3.12.7, and the console with charts loaded.
