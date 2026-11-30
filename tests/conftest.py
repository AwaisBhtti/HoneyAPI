"""Shared test harness (Role D).

The app reads its settings once, at import time. The environment is therefore set
here, at the very top, before anything imports `app`. The whole pytest session
uses one temporary database; a developer's honeyapi.db is never touched.
"""
from __future__ import annotations

import os
import secrets
import shutil
import tempfile

_TMP_DIR = tempfile.mkdtemp(prefix="honeyapi-tests-")
os.environ["HONEYAPI_DB_PATH"] = os.path.join(_TMP_DIR, "session.db")
os.environ["HONEYAPI_SESSION_IDLE_S"] = "1800"
for _name in ("HONEYAPI_MAX_BODY_BYTES", "HONEYAPI_MAX_REPLAY_BYTES", "HONEYAPI_SECRET_KEY"):
    os.environ.pop(_name, None)
_PASSWORDS = {role: secrets.token_urlsafe(16) for role in ("admin", "analyst", "viewer")}
for _role, _password in _PASSWORDS.items():
    os.environ[f"HONEYAPI_{_role.upper()}_PASSWORD"] = _password

import itertools  # noqa: E402
import json  # noqa: E402
import time  # noqa: E402
from pathlib import Path  # noqa: E402

import pytest  # noqa: E402

ROOT = Path(__file__).resolve().parent.parent
FIXTURES = ROOT / "fixtures"
ROLES = ("admin", "analyst", "viewer")
DEFAULT_RULES = {  # (threshold, window_s), as seeded by app/db/seed.py
    "scanner": (4.0, 60),
    "cred_stuffing": (8.0, 30),
    "enumeration": (5.0, 60),
    "injection": (1.0, 60),
    "rate_spike": (10.0, 10),
}
_ip_counter = itertools.count(1)


def pytest_sessionfinish(session, exitstatus):
    shutil.rmtree(_TMP_DIR, ignore_errors=True)


# ---------- app and database ----------

@pytest.fixture(scope="session")
def app():
    from app.main import app as application  # imported late, after the env is set
    from app.config import DB_PATH

    assert str(DB_PATH).startswith(_TMP_DIR), "app was imported before the test environment"
    return application


@pytest.fixture(scope="session")
def passwords():
    return dict(_PASSWORDS)


class Database:
    """Small SQL helper bound to the session database."""

    def __init__(self):
        from app.db.repo import db_session, fetch_all

        self._session, self._fetch_all = db_session, fetch_all

    def rows(self, sql, params=()):
        with self._session() as conn:
            return self._fetch_all(conn, sql, tuple(params))

    def one(self, sql, params=()):
        found = self.rows(sql, params)
        return found[0] if found else None

    def count(self, table):
        return self.one(f"SELECT COUNT(*) AS n FROM {table}")["n"]  # table names come from tests

    def run(self, sql, params=()):
        with self._session() as conn:
            conn.execute(sql, tuple(params))


@pytest.fixture()
def db(app):
    return Database()


@pytest.fixture()
def clean(db):
    """Reset everything except the append-only audit log."""
    from app.security.ratelimit import _BUCKETS

    for table in ("alerts", "requests_log", "fingerprints", "sessions", "synthetic_records"):
        db.run(f"DELETE FROM {table}")  # requests_log cascades to rule_results and decisions
    db.run("DELETE FROM users WHERE username NOT IN ('admin', 'analyst', 'viewer')")
    db.run("UPDATE users SET failed_logins = 0, locked_until = NULL")
    for rule_id, (threshold, window_s) in DEFAULT_RULES.items():
        db.run(
            "UPDATE rule_config SET enabled = 1, threshold = ?, window_s = ?, version = '1.0', "
            "updated_by = 'seed' WHERE rule_id = ?",
            (threshold, window_s, rule_id),
        )
    _BUCKETS.clear()
    yield
    _BUCKETS.clear()


@pytest.fixture()
def audit_since(db, clean):
    """Audit rows written after this fixture was set up (never assert absolute counts)."""
    start = time.time()

    def _query(action=None, target=None):
        found = db.rows("SELECT * FROM audit_events WHERE ts >= ? ORDER BY ts, rowid", (start,))
        return [r for r in found
                if (action is None or r["action"] == action)
                and (target is None or r["target"] == target)]

    return _query


@pytest.fixture()
def pipeline_db(tmp_path):
    """A fresh database for tests that call app.pipeline.process_request(db_path=...)."""
    from app.db.seed import seed_db

    path = tmp_path / "pipeline.db"
    seed_db(path)
    return path


# ---------- HTTP clients ----------

@pytest.fixture()
def anon(app, clean):
    from fastapi.testclient import TestClient

    return TestClient(app, follow_redirects=False)


@pytest.fixture()
def raw_client(app, clean):
    """Returns the 500 response instead of re-raising the server exception."""
    from fastapi.testclient import TestClient

    return TestClient(app, raise_server_exceptions=False, follow_redirects=False)


@pytest.fixture()
def login(app, clean, passwords):
    """login(role) -> (client, csrf_token). The client does not send CSRF by itself."""
    from fastapi.testclient import TestClient

    def _login(role, password=None):
        client = TestClient(app, follow_redirects=False)
        response = client.post(
            "/console/login",
            json={"username": role, "password": password or passwords[role]},
        )
        assert response.status_code == 200, response.text
        return client, response.json()["csrf_token"]

    return _login


@pytest.fixture()
def post_csrf():
    """post_csrf(client, csrf, url, method="POST", **kwargs) with the X-CSRF-Token header."""

    def _send(client, csrf, url, method="POST", **kwargs):
        headers = {"X-CSRF-Token": csrf, **kwargs.pop("headers", {})}
        return client.request(method, url, headers=headers, **kwargs)

    return _send


@pytest.fixture()
def replay(post_csrf):
    """replay(client, csrf, content, filename="t.jsonl") -> response of POST /api/replay."""

    def _replay(client, csrf, content, filename="t.jsonl"):
        if isinstance(content, list):
            content = "\n".join(json.dumps(item) for item in content)
        if isinstance(content, str):
            content = content.encode("utf-8")
        return post_csrf(client, csrf, "/api/replay",
                         files={"file": (filename, content, "text/plain")})

    return _replay


# ---------- fixtures on disk ----------

@pytest.fixture(scope="session")
def load_fixture():
    def _load(name):
        return (FIXTURES / name).read_bytes()

    return _load


@pytest.fixture(scope="session")
def expected():
    return json.loads((FIXTURES / "expected.json").read_text(encoding="utf-8"))


@pytest.fixture()
def sim_ip():
    """A source IP no other test uses (rules look at same-IP history)."""
    n = next(_ip_counter)
    return f"10.200.{n // 250}.{n % 250 + 1}"


# ---------- evidence records for tools/record_results.py ----------

@pytest.fixture()
def record(request):
    """record(case, input=..., expected=..., actual=..., evidence=...).

    Values must be deterministic across runs (no random ids, times or ports).
    Written only when tools/record_results.py sets HONEYAPI_RESULTS_DIR.
    """
    def _record(case, **fields):
        target = os.environ.get("HONEYAPI_RESULTS_DIR")
        if not target:
            return
        name = request.node.name
        entry = {"case": case, "test": f"{request.node.path.name}::{name}", **fields}
        slug = "".join(c if c.isalnum() or c in "-_" else "_" for c in f"{case}-{name}")
        Path(target, slug + ".json").write_text(json.dumps(entry, indent=2), encoding="utf-8")

    return _record
