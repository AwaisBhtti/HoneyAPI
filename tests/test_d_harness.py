"""The harness itself: hermetic database, isolation, login helper (Role D)."""
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent


def test_app_uses_a_temporary_database(app):
    from app.config import DB_PATH

    assert ROOT not in Path(DB_PATH).resolve().parents


@pytest.mark.parametrize("role", ["admin", "analyst", "viewer"])
def test_login_helper(login, role):
    client, csrf = login(role)
    me = client.get("/console/me").json()
    assert me["role"] == role and me["csrf_token"] == csrf


def test_clean_resets_telemetry_but_keeps_audit(anon, db, audit_since, login):
    anon.get("/admin")
    assert db.count("requests_log") == 1
    login("admin")
    assert audit_since(action="LOGIN")


def test_next_test_starts_empty(clean, db):
    for table in ("requests_log", "rule_results", "decisions", "alerts", "fingerprints"):
        assert db.count(table) == 0
    assert db.count("users") == 3
