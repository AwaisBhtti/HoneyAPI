"""Administrator rule changes and user management (D4)."""
import json

import pytest

URL = "/api/admin/rules/rate_spike"
RULE = {"enabled": True, "threshold": 3.0, "window_s": 10, "confirm": True}
NEW_USER = {"username": "new-analyst", "password": "New-Analyst-123", "role": "analyst"}


@pytest.fixture()
def admin(login, post_csrf):
    client, csrf = login("admin")

    def send(method, url, **kwargs):
        return post_csrf(client, csrf, url, method=method, **kwargs)

    return client, csrf, send


def _rule(db):
    return db.one("SELECT * FROM rule_config WHERE rule_id = 'rate_spike'")


@pytest.mark.parametrize("confirm", [False, None])
def test_rule_update_requires_confirmation(admin, db, confirm):
    body = {k: v for k, v in RULE.items() if k != "confirm"}
    if confirm is not None:
        body["confirm"] = confirm
    response = admin[2]("PUT", URL, json=body)
    assert response.status_code == 400
    assert response.json()["error"]["code"] == "VALIDATION_FAILED"
    assert _rule(db)["version"] == "1.0"


@pytest.mark.parametrize("change", [
    {"threshold": 0}, {"threshold": -1}, {"threshold": 10001}, {"threshold": "high"},
    {"window_s": 0}, {"window_s": 86401}, {"window_s": 1.5}, {"enabled": "maybe"},
])
def test_rule_update_rejects_out_of_range_values(admin, db, change):
    response = admin[2]("PUT", URL, json={**RULE, **change})
    assert response.status_code == 422
    assert response.json()["error"]["code"] == "VALIDATION_FAILED"
    assert _rule(db)["version"] == "1.0"


def test_rule_update_bumps_version_and_audits_old_and_new(admin, db, audit_since):
    response = admin[2]("PUT", URL, json=RULE)
    assert response.status_code == 200
    assert response.json()["version"] == "1.1" and response.json()["updated_by"] == "admin"
    assert admin[2]("PUT", URL, json={**RULE, "threshold": 4.0}).json()["version"] == "1.2"
    first = json.loads(audit_since(action="RULE_UPDATE")[0]["detail_json"])
    assert first["old"] == {"enabled": True, "threshold": 10.0, "window_s": 10, "version": "1.0"}
    assert first["new"] == {"enabled": True, "threshold": 3.0, "window_s": 10, "version": "1.1"}
    assert admin[0].get(URL).json()["threshold"] == 4.0


def test_unknown_rule_is_404(admin):
    assert admin[0].get("/api/admin/rules/nope").status_code == 404
    response = admin[2]("PUT", "/api/admin/rules/nope", json=RULE)
    assert response.status_code == 404 and response.json()["error"]["code"] == "NOT_FOUND"


def test_new_threshold_applies_to_the_next_replay(admin, replay, sim_ip, db):
    client, csrf, send = admin
    lines = [{"path": f"/p{i}", "sim_ip": sim_ip} for i in range(3)]
    before = replay(client, csrf, lines).json()["results"]
    assert not any("rate_spike" in r["triggered_rules"] for r in before)
    assert send("PUT", URL, json=RULE).status_code == 200
    other = [{**line, "sim_ip": "10.212.0.9"} for line in lines]
    after = replay(client, csrf, other).json()["results"]
    assert ["rate_spike" in r["triggered_rules"] for r in after] == [False, False, True]
    stored = db.one("SELECT rule_version, threshold FROM rule_results WHERE request_id = ? AND rule_id = 'rate_spike'",
                    (after[-1]["request_id"],))
    assert (stored["rule_version"], stored["threshold"]) == ("1.1", 3.0)


def test_disabled_rule_is_not_evaluated(admin, replay, sim_ip):
    client, csrf, send = admin
    send("PUT", "/api/admin/rules/injection",
         json={"enabled": False, "threshold": 1.0, "window_s": 60, "confirm": True})
    out = replay(client, csrf, [{"path": "/x", "query": {"id": "' OR '1'='1"}, "sim_ip": sim_ip}])
    assert "injection" not in out.json()["results"][0]["triggered_rules"]


def test_create_user_who_can_log_in(admin, login):
    response = admin[2]("POST", "/api/admin/users", json=NEW_USER)
    assert response.status_code == 201
    assert response.json()["role"] == "analyst" and "password" not in response.text.lower()
    client, _ = login(NEW_USER["username"], NEW_USER["password"])
    assert client.get("/api/fingerprints").status_code == 200
    assert client.get("/api/admin/audit").status_code == 403


def test_duplicate_username_is_400(admin, db):
    response = admin[2]("POST", "/api/admin/users", json={**NEW_USER, "username": "viewer"})
    assert response.status_code == 400
    assert response.json()["error"]["code"] == "VALIDATION_FAILED"
    assert db.one("SELECT role FROM users WHERE username = 'viewer'")["role"] == "viewer"


@pytest.mark.parametrize("change", [{"password": "short"}, {"role": "root"}, {"role": "ADMIN"},
                                    {"username": "ab"}, {"username": "a" * 65}])
def test_invalid_user_is_422(admin, db, change):
    response = admin[2]("POST", "/api/admin/users", json={**NEW_USER, **change})
    assert response.status_code == 422
    assert db.count("users") == 3


def test_admin_cannot_delete_self(admin, db):
    own = db.one("SELECT id FROM users WHERE username = 'admin'")["id"]
    response = admin[2]("DELETE", f"/api/admin/users/{own}")
    assert response.status_code == 400 and db.count("users") == 3


def test_delete_unknown_user_is_404(admin):
    assert admin[2]("DELETE", "/api/admin/users/no-such-id").status_code == 404


def test_deleting_a_user_ends_their_sessions(admin, login, db):
    user_id = admin[2]("POST", "/api/admin/users", json=NEW_USER).json()["id"]
    client, _ = login(NEW_USER["username"], NEW_USER["password"])
    assert admin[2]("DELETE", f"/api/admin/users/{user_id}").status_code == 200
    assert client.get("/console/me").status_code == 401
    assert db.rows("SELECT * FROM sessions WHERE user_id = ?", (user_id,)) == []
