# HoneyAPI: Deception and Intrusion Telemetry Service

A non-production decoy API that runs on `localhost`. It serves fake endpoints, records and fingerprints the requests they receive, scores behaviour with five explainable rules, raises alerts, shows per-source timelines in a web console and exports sanitized telemetry.

> **Use on localhost with synthetic data only.** Do not expose it to a network, point it at real systems or send it real credentials. See [limitations and ethics](docs/limitations_ethics.md).

## 1. Prerequisites

- Python 3.11 or newer (verified with 3.12.7)
- Git
- Internet access to install packages, and in the browser for the two dashboard charts (see Troubleshooting)

## 2. Install

```sh
git clone https://github.com/AwaisBhtti/HoneyAPI.git
cd HoneyAPI
python -m venv venv
```

Activate the environment, then install:

```sh
source venv/bin/activate        # Linux, macOS
source venv/Scripts/activate    # Windows, Git Bash
venv\Scripts\Activate.ps1       # Windows, PowerShell

pip install -r requirements.txt
```

## 3. Configure

Settings are environment variables, read once when the application starts.

| Variable | Default | Meaning |
|---|---|---|
| `HONEYAPI_ADMIN_PASSWORD` | random | password of the `admin` account, used only when it is first created |
| `HONEYAPI_ANALYST_PASSWORD` | random | same for `analyst` |
| `HONEYAPI_VIEWER_PASSWORD` | random | same for `viewer` |
| `HONEYAPI_DB_PATH` | `honeyapi.db` in the project folder | SQLite database file |
| `HONEYAPI_SESSION_IDLE_S` | `1800` | idle session timeout in seconds |
| `HONEYAPI_MAX_BODY_BYTES` | `1048576` | largest request body |
| `HONEYAPI_MAX_REPLAY_BYTES` | `1048576` | largest replay file |

`HONEYAPI_SECRET_KEY` exists in the code but nothing uses it. The application does **not** read a `.env` file by itself; set variables in the shell, or pass `--env-file` to uvicorn.

Linux, macOS and Git Bash:

```sh
export HONEYAPI_ADMIN_PASSWORD='choose-your-own'
export HONEYAPI_ANALYST_PASSWORD='choose-your-own'
export HONEYAPI_VIEWER_PASSWORD='choose-your-own'
```

PowerShell:

```powershell
$env:HONEYAPI_ADMIN_PASSWORD = 'choose-your-own'
$env:HONEYAPI_ANALYST_PASSWORD = 'choose-your-own'
$env:HONEYAPI_VIEWER_PASSWORD = 'choose-your-own'
```

Using a `.env` file instead (any shell). Create `.env` in the project folder; it is ignored by Git:

```ini
HONEYAPI_ADMIN_PASSWORD="choose-your-own"
HONEYAPI_ANALYST_PASSWORD="choose-your-own"
HONEYAPI_VIEWER_PASSWORD="choose-your-own"
```

Then add `--env-file .env` to the run command below. Variables already set in the shell override the file.

## 4. Run

```sh
uvicorn app.main:app --host 127.0.0.1 --port 8000
```

Open <http://127.0.0.1:8000>. Check the service with <http://127.0.0.1:8000/health>. Sign in as `admin`, `analyst` or `viewer` with the matching password.

**First run.** The database and the three accounts are created at startup. For any password variable that is not set, a random password is printed **once** in the terminal.

**Restart.** Stop with Ctrl+C and start again on the same database. Telemetry, alerts, users, rule settings, sessions and the audit log are kept; rate-limit counters reset. Changing a password variable later does not change an existing account.

**Reset.** Stop the server and delete `honeyapi.db`. This erases all data, including the audit log.

## 5. Roles

| Role | Can do |
|---|---|
| `admin` | everything, plus rule settings, user accounts and the audit log |
| `analyst` | requests and evidence, timelines, alerts and acknowledgement, replay, export |
| `viewer` | request list without source addresses, alerts, statistics |

Five wrong passwords lock an account for 60 seconds.

## 6. Replay sample traffic

In the console, sign in as `analyst` or `admin`, open **Replay**, choose a file from [`docs/sample_data/`](docs/sample_data/) and press **Run Replay**. The response lists the rules each line triggered.

Through the API:

```sh
curl -s -c cookies.txt -H "Content-Type: application/json" \
  -d "{\"username\":\"analyst\",\"password\":\"$HONEYAPI_ANALYST_PASSWORD\"}" \
  http://127.0.0.1:8000/console/login
# copy csrf_token from the output
curl -s -b cookies.txt -H "X-CSRF-Token: <csrf_token>" \
  -F "file=@docs/sample_data/t4_injection.jsonl" http://127.0.0.1:8000/api/replay
curl -s -b cookies.txt "http://127.0.0.1:8000/api/export?format=csv"
```

Delete `cookies.txt` afterwards: it holds a live session.

Live replay sends the lines as a burst (the files' `t` offsets are ignored), so some files also trigger `rate_spike`. Replaying a file again within two minutes reuses the same source history, and repeat alerts are suppressed for 60 seconds. Use the `*_run2.jsonl` copies for a fresh source.

Limits: 10 replays and 20 exports per 60 seconds; an export holds at most 500 rows.

## 7. Test and measure

```sh
sh scripts/check.sh                                              # Linux, macOS, Git Bash
powershell -ExecutionPolicy Bypass -File scripts/check.ps1       # PowerShell

python tools/evaluate.py          # labelled fixtures: detection figures, engine latency
python tools/record_results.py    # regenerates docs/test_results.md
python tools/measure_latency.py   # end-to-end latency
```

Tests use their own temporary database and never touch `honeyapi.db`. The browser test needs Edge, Chrome or Chromium and is skipped without one. `run_tests.py` is an older script that needs a running server and changes its data; it is not part of the test suite.

Tests marked *xfail* record known defects, listed in [docs/defects.md](docs/defects.md).

## 8. Troubleshooting

| Symptom | Cause and fix |
|---|---|
| Dashboard has no charts | Chart.js is loaded from `cdn.jsdelivr.net`. Without internet the rest of the console works; only the two charts are missing |
| A dialog waits for a click | Acknowledging an alert and updating a rule use the browser's native confirm dialog |
| Cannot sign in | Check the password variables were set **before the first run**; otherwise use the printed password or reset the database |
| `429` on login | Account locked; wait 60 seconds |
| `429` on replay or export | Rate limit; wait 60 seconds |
| Port already in use | Choose another with `--port` |
| Admin rule form shows unexpected numbers | The form does not load current values; type both threshold and window |

## 9. Project layout

- `app/` application: `api/` routes, `security/`, `engine/` (pure detection logic), `db/`, `templates/`, `static/`
- `fixtures/` labelled sample traffic; `tools/` evaluation and measurement; `tests/` pytest suite; `scripts/` check scripts

## 10. Documentation

| Document | Content |
|---|---|
| [User guide](docs/user_guide.md), [admin guide](docs/admin_guide.md) | using the console |
| [API reference](docs/api.md), [scoring](docs/scoring.md) | endpoints and detection rules |
| [Data flow diagram](docs/dfd.md), [threat model](docs/threat_model.md) | architecture and threats |
| [Test plan](docs/test_plan.md), [test results](docs/test_results.md), [measurements](docs/measurements.md) | verification |
| [Defects](docs/defects.md), [limitations and ethics](docs/limitations_ethics.md) | known issues and scope |
| [Final report](docs/final_report.md), [demo script](docs/demo_script.md) | submission |
| [Screenshots](docs/screens/) | part of the console (incomplete set) |
