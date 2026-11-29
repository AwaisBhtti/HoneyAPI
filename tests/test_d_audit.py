"""Append-only audit trail (D4)."""
import json
import sqlite3

import pytest

RULE = {"enabled": True, "threshold": 7.0, "window_s": 10, "confirm": True}
G20 = "G-20 audit row is rolled back (fixed on fix/a-audit-failed-login)"


@pytest.fixture()
def activity(audit_since, login, post_csrf, replay, anon, passwords):
    """Drive one of every audited action and return the new audit rows."""
    anon.post("/console/login", json={"username": "viewer", "password": "wrong-password"})
    admin, csrf = login("admin")
    out = replay(admin, csrf, [{"path": "/x", "query": {"id": "' OR '1'='1"}, "sim_ip": "10.211.0.1"}])
    alert_id = out.json()["results"][0]["alert_id"]
    post_csrf(admin, csrf, f"/api/alerts/{alert_id}/ack", json={"confirm": True})
    post_csrf(admin, csrf, "/api/admin/rules/rate_spike", method="PUT", json=RULE)
    user = post_csrf(admin, csrf, "/api/admin/users",
                     json={"username": "audit-user", "password": "Audit-Pass-123", "role": "viewer"}).json()
    post_csrf(admin, csrf, f"/api/admin/users/{user['id']}", method="DELETE")
    admin.get("/api/export?format=csv")
    viewer, _ = login("viewer")
    viewer.get("/api/admin/audit")
    post_csrf(admin, csrf, "/console/logout")
    return {"rows": audit_since(), "alert_id": alert_id, "csrf": csrf}


@pytest.mark.parametrize("action,actor,result", [
    ("LOGIN", "viewer", "failure"),
    ("LOGIN", "admin", "success"),
    ("LOGOUT", "admin", "success"),
    ("FIXTURE_REPLAY", "admin", "success"),
    ("ALERT_RAISED", "system", "success"),
    ("ALERT_ACK", "admin", "success"),
    ("RULE_UPDATE", "admin", "success"),
    ("USER_CREATE", "admin", "success"),
    ("USER_DELETE", "admin", "success"),
    ("EXPORT", "admin", "success"),
    ("AUTHZ_DENIED", "viewer", "forbidden"),
])
def test_action_is_audited(activity, action, actor, result):
    matches = [r for r in activity["rows"]
               if (r["action"], r["actor"], r["result"]) == (action, actor, result)]
    assert matches, [(r["action"], r["actor"], r["result"]) for r in activity["rows"]]


def test_audit_targets_identify_the_object(activity):
    targets = {r["action"]: r["target"] for r in activity["rows"]}
    assert targets["ALERT_ACK"] == activity["alert_id"]
    assert targets["RULE_UPDATE"] == "rate_spike"
    assert targets["USER_CREATE"] == "audit-user" and targets["USER_DELETE"] == "audit-user"
    assert targets["FIXTURE_REPLAY"] == "t.jsonl" and targets["EXPORT"] == "csv"


def test_audit_contains_no_secrets(activity, passwords, db):
    blob = json.dumps(activity["rows"])
    forbidden = list(passwords.values()) + ["Audit-Pass-123", "wrong-password", activity["csrf"]]
    forbidden += [r["pw_hash"] for r in db.rows("SELECT pw_hash FROM users")]
    forbidden += [r["id"] for r in db.rows("SELECT id FROM sessions")]
    assert [s for s in forbidden if s in blob] == []


def test_admin_can_read_audit_newest_first(activity, login):
    admin, _ = login("admin")
    body = admin.get("/api/admin/audit").json()
    stamps = [r["ts"] for r in body["items"]]
    assert body["page"] == 1 and stamps == sorted(stamps, reverse=True) and len(stamps) <= 50


@pytest.mark.parametrize("sql", ["UPDATE audit_events SET actor = 'x'", "DELETE FROM audit_events"])
def test_audit_is_append_only(activity, db, sql):
    before = db.count("audit_events")
    with pytest.raises(sqlite3.DatabaseError, match="audit is append-only"):
        db.run(sql)
    assert db.count("audit_events") == before


@pytest.mark.parametrize("url", ["/api/admin/audit", "/api/admin/audit/1"])
@pytest.mark.parametrize("method", ["PUT", "DELETE", "PATCH", "POST"])
def test_no_api_changes_audit_rows(login, activity, db, method, url):
    admin, csrf = login("admin")
    before = db.count("audit_events")
    response = admin.request(method, url, headers={"X-CSRF-Token": csrf})
    assert response.status_code in (404, 405)
    assert db.count("audit_events") == before


@pytest.mark.xfail(strict=True, reason=G20)
def test_unknown_user_login_is_audited(anon, audit_since):
    anon.post("/console/login", json={"username": "ghost-user", "password": "x"})
    assert audit_since(action="LOGIN")


@pytest.mark.xfail(strict=True, reason=G20)
def test_locked_account_attempt_is_audited(anon, audit_since):
    for _ in range(6):
        anon.post("/console/login", json={"username": "analyst", "password": "wrong-password"})
    assert [r for r in audit_since(action="LOGIN") if r["result"] == "locked"]
