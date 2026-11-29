"""CSRF protection on every state-changing console route (D4)."""
import pytest

RULE_BODY = {"enabled": True, "threshold": 7.0, "window_s": 10, "confirm": True}
ROUTES = ["logout", "ack", "replay", "rule_update", "user_create", "user_delete"]


@pytest.fixture()
def setup(login, replay, db):
    """An admin client, one open alert and one disposable user."""
    client, csrf = login("admin")
    out = replay(client, csrf, [{"path": "/x", "query": {"id": "' OR '1'='1"}, "sim_ip": "10.210.0.1"}])
    alert_id = out.json()["results"][0]["alert_id"]
    created = client.post("/api/admin/users", headers={"X-CSRF-Token": csrf},
                          json={"username": "victim", "password": "Victim-Pass-123", "role": "viewer"})
    return client, csrf, alert_id, created.json()["id"]


def _call(route, client, alert_id, user_id, headers):
    if route == "logout":
        return client.post("/console/logout", headers=headers)
    if route == "ack":
        return client.post(f"/api/alerts/{alert_id}/ack", json={"confirm": True}, headers=headers)
    if route == "replay":
        files = {"file": ("c.jsonl", b'{"path": "/csrf"}', "text/plain")}
        return client.post("/api/replay", files=files, headers=headers)
    if route == "rule_update":
        return client.put("/api/admin/rules/rate_spike", json=RULE_BODY, headers=headers)
    if route == "user_create":
        body = {"username": "csrf-made", "password": "Csrf-Pass-1234", "role": "admin"}
        return client.post("/api/admin/users", json=body, headers=headers)
    return client.delete(f"/api/admin/users/{user_id}", headers=headers)


def _state(db):
    return (
        db.count("requests_log"),
        db.rows("SELECT id, status FROM alerts ORDER BY id"),
        db.rows("SELECT threshold, version FROM rule_config ORDER BY rule_id"),
        db.rows("SELECT username FROM users ORDER BY username"),
        db.count("sessions"),
        db.rows("SELECT revoked FROM sessions"),
    )


@pytest.mark.parametrize("route", ROUTES)
@pytest.mark.parametrize("token", [None, "wrong-token", "other-session"])
def test_missing_or_wrong_token_is_rejected_without_side_effects(setup, login, db, route, token):
    client, _, alert_id, user_id = setup
    if token == "other-session":
        _, token = login("admin")
    headers = {} if token is None else {"X-CSRF-Token": token}
    before = _state(db)
    response = _call(route, client, alert_id, user_id, headers)
    assert response.status_code == 403
    assert response.json()["error"]["code"] == "FORBIDDEN"
    assert _state(db) == before


@pytest.mark.parametrize("route", ROUTES)
def test_correct_token_is_accepted(setup, route):
    client, csrf, alert_id, user_id = setup
    response = _call(route, client, alert_id, user_id, {"X-CSRF-Token": csrf})
    assert response.status_code in (200, 201), response.text


def test_every_mutating_console_route_is_covered(app):
    """Fails when a new state-changing route appears that this module does not test."""
    from app.api import admin, auth, data, replay

    found = {(method, route.path)
             for module in (auth, data, admin, replay) for route in module.router.routes
             for method in route.methods if method in {"POST", "PUT", "PATCH", "DELETE"}}
    assert found == {
        ("POST", "/console/login"),  # public: no session exists yet
        ("POST", "/console/logout"),
        ("POST", "/api/alerts/{alert_id}/ack"),
        ("POST", "/api/replay"),
        ("PUT", "/api/admin/rules/{rule_id}"),
        ("POST", "/api/admin/users"),
        ("DELETE", "/api/admin/users/{user_id}"),
    }
