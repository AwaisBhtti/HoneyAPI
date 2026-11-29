"""Run a script against a fresh app instance in a subprocess (Role D test helper).

The app binds its database path and seeds users at import time, so HTTP tests get
their own interpreter and temporary database. This works with or without a
tests/conftest.py and never touches a developer's honeyapi.db.
"""
from __future__ import annotations

import json
import os
import secrets
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent

_PRELUDE = """
import json, os, sys
from fastapi.testclient import TestClient
from app.main import app
from app.db.repo import db_session, fetch_all

PASSWORD = os.environ["HONEYAPI_ADMIN_PASSWORD"]
PAYLOAD = json.loads(sys.stdin.read())

def login(role):
    client = TestClient(app)
    r = client.post("/console/login", json={"username": role, "password": PASSWORD})
    assert r.status_code == 200, r.text
    client.headers["X-CSRF-Token"] = r.json()["csrf_token"]
    return client

def table(name):
    with db_session() as conn:
        return fetch_all(conn, "SELECT * FROM " + name)
"""


def run_app_probe(script: str, payload: object = None) -> object:
    """Execute `script` after the prelude; the script must print one JSON document last."""
    with tempfile.TemporaryDirectory() as tmp:
        password = secrets.token_urlsafe(16)
        env = dict(os.environ, HONEYAPI_DB_PATH=str(Path(tmp) / "probe.db"), PYTHONPATH=str(ROOT))
        for role in ("ADMIN", "ANALYST", "VIEWER"):
            env[f"HONEYAPI_{role}_PASSWORD"] = password
        proc = subprocess.run(
            [sys.executable, "-c", _PRELUDE + script],
            input=json.dumps(payload), capture_output=True, text=True,
            encoding="utf-8", cwd=ROOT, env=env, timeout=120,
        )
    assert proc.returncode == 0, proc.stderr
    return json.loads(proc.stdout.strip().splitlines()[-1])
