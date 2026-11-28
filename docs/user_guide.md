# HoneyAPI User Guide (Analyst & Viewer)

## 1. Signing In
1. Open `http://127.0.0.1:8000` in your browser (redirects to `/console/login`).
2. Enter your `username` and `password`.
3. Note: 5 consecutive failed logins lock the account for 60 seconds.

## 2. Dashboard (`/console/dashboard`)
- **Summary Cards:** Displays **Total Requests** and **Open Alerts**.
- **Charts:** Doughnut chart of decisions by severity and bar chart of triggered rules.
- **Filters:** Filter recent requests by `Severity`, `Rule`, or `Fingerprint` (`fp-...`).
- **Viewers:** Have read-only access to redacted alerts and summary metrics.

## 3. Request Evidence (`/console/requests/{id}`)
Click **View** on any request row to inspect:
- Normalized metadata (timestamp, source IP, method, path, User-Agent, fingerprint)
- Aggregated decision (`severity`, `total_score`, `confidence`, `recommended_action`)
- Per-rule results (`rule_id`, `rule_version`, `triggered`, `score / threshold`, `reason`, `evidence`)

## 4. Session Timeline (`/console/fingerprints/{id}/timeline`)
Click any `fp-...` link to view all requests from that actor in chronological order.

## 5. Alerts (`/console/alerts`)
- Lists triggered alerts with severity, recommended action, and status (`open` / `ack`).
- Analysts and Admins can click **Acknowledge** (requires confirmation).

## 6. Fixture Replay (`/console/replay`)
- Analysts and Admins can upload a `.jsonl` fixture file (max 1 MB) to replay safe test traffic through the detection pipeline.

## 7. Exporting Telemetry
- Click **Export JSON** or **Export CSV** on the Dashboard (applies active fingerprint filter).
- All exports are sanitized (secrets redacted) and recorded in the audit log.
