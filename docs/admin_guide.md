# HoneyAPI Administrator Guide

## 1. Initial Setup & Seeding
```bash
python3 -m venv venv
source venv/bin/activate
pip install -r requirements.txt
uvicorn app.main:app --reload
```
On first startup, `honeyapi.db` is created and seeded with `admin`, `analyst`, and `viewer` accounts. Generated passwords are printed once in the terminal (or set `HONEYAPI_ADMIN_PASSWORD`, `HONEYAPI_ANALYST_PASSWORD`, `HONEYAPI_VIEWER_PASSWORD` in `.env`).

## 2. Managing Detection Rules (`/console/admin`)
1. Select a rule (`scanner`, `cred_stuffing`, `enumeration`, `injection`, `rate_spike`).
2. Set `Threshold`, `Window (s)`, and `Enabled`.
3. Click **Update Rule** and confirm the dialog.
4. The rule version automatically bumps (e.g., `1.0` → `1.1`) and a `RULE_UPDATE` entry with `old` and `new` values is written to `audit_events`.

## 3. Managing Users (`/console/admin`)
- Use the **Create User** form to add new `admin`, `analyst`, or `viewer` accounts (minimum 8-character password).
- User creation and deletion are logged to `audit_events`.

## 4. Append-Only Audit Log (`/console/admin`)
- Records all logins, logouts, authorization denials (`AUTHZ_DENIED`), rule updates, alert acknowledgements, fixture replays, exports, and user changes.
- Protected at the SQLite level by `BEFORE UPDATE` and `BEFORE DELETE` triggers (`audit is append-only`).
