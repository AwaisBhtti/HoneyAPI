"""Every failed login leaves an audit row (G-20)."""
from __future__ import annotations

import json

import pytest

from tests.d_http_probe import run_app_probe

_SCRIPT = """
client = TestClient(app)
def attempt(user, pw):
    r = client.post("/console/login", json={"username": user, "password": pw})
    return [r.status_code, r.json()]
unknown = attempt("ghost-user", "x")
typed_secret = attempt("password=LEAK-in-username", "x")
wrong = [attempt("viewer", "wrong") for _ in range(5)]
locked_wrong = attempt("viewer", "wrong")
locked_right = attempt("viewer", PASSWORD)
rows = [r for r in table("audit_events") if r["action"] == "LOGIN"]
user = [u for u in table("users") if u["username"] == "viewer"][0]
print(json.dumps({"unknown": unknown, "typed_secret": typed_secret, "wrong": wrong,
                  "locked_wrong": locked_wrong, "locked_right": locked_right,
                  "rows": rows, "failed_logins": user["failed_logins"],
                  "sessions": len(table("sessions"))}))
"""


@pytest.fixture(scope="module")
def probe():
    return run_app_probe(_SCRIPT)


def _rows(probe, actor, result):
    return [r for r in probe["rows"] if r["actor"] == actor and r["result"] == result]


def test_status_codes_and_messages_unchanged(probe):
    assert probe["unknown"][0] == 401
    assert probe["unknown"][1]["error"] == {"code": "AUTH_REQUIRED", "message": "Invalid credentials"}
    assert [status for status, _ in probe["wrong"]] == [401, 401, 401, 401, 429]
    assert probe["locked_wrong"][0] == 429 and probe["locked_right"][0] == 429
    assert probe["failed_logins"] == 5 and probe["sessions"] == 0


def test_unknown_user_attempt_is_audited(probe):
    rows = _rows(probe, "ghost-user", "failure")
    assert len(rows) == 1
    assert rows[0]["role"] == "unauthenticated"
    assert json.loads(rows[0]["detail_json"]) == {"reason": "invalid_credentials"}


def test_attempts_on_a_locked_account_are_audited(probe):
    assert len(_rows(probe, "viewer", "locked")) == 2


def test_wrong_password_attempts_still_audited(probe):
    assert len(_rows(probe, "viewer", "failure")) == 5


def test_secret_typed_as_username_is_redacted_in_audit(probe):
    assert probe["typed_secret"][0] == 401
    assert "LEAK-in-username" not in json.dumps(probe["rows"])
    assert any(r["actor"].startswith("password=[REDACTED]") for r in probe["rows"])
