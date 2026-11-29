"""Role-based access matrix and viewer redaction (D4). Matrix from Context section 4.5."""
import json

import pytest

A, N, V = "admin", "analyst", "viewer"
RULE = {"enabled": True, "threshold": 7.0, "window_s": 10, "confirm": True}
USER = {"username": "matrix-user", "password": "Matrix-Pass-123", "role": "viewer"}

# id -> (method, url, request kwargs, allowed roles)
ENDPOINTS = {
    "me": ("GET", "/console/me", {}, {A, N, V}),
    "logout": ("POST", "/console/logout", {}, {A, N, V}),
    "requests": ("GET", "/api/requests", {}, {A, N, V}),
    "request_detail": ("GET", "/api/requests/{rid}", {}, {A, N}),
    "fingerprints": ("GET", "/api/fingerprints", {}, {A, N}),
    "timeline": ("GET", "/api/fingerprints/{fp}/timeline", {}, {A, N}),
    "alerts": ("GET", "/api/alerts", {}, {A, N, V}),
    "alert_ack": ("POST", "/api/alerts/{aid}/ack", {"json": {"confirm": True}}, {A, N}),
    "stats": ("GET", "/api/stats", {}, {A, N, V}),
    "replay": ("POST", "/api/replay", {"files": {"file": ("m.jsonl", b'{"path": "/m"}', "text/plain")}}, {A, N}),
    "export": ("GET", "/api/export?format=json", {}, {A, N}),
    "rule_get": ("GET", "/api/admin/rules/injection", {}, {A}),
    "rule_put": ("PUT", "/api/admin/rules/injection", {"json": RULE}, {A}),
    "audit": ("GET", "/api/admin/audit", {}, {A}),
    "user_create": ("POST", "/api/admin/users", {"json": USER}, {A}),
    "user_delete": ("DELETE", "/api/admin/users/no-such-id", {}, {A}),
}
SUCCESS = {"user_create": 201, "user_delete": 404}  # everything else answers 200
ROLE_PROTECTED = [k for k, v in ENDPOINTS.items() if v[3] != {A, N, V}]


@pytest.fixture()
def ids(anon, db):
    anon.get("/api/v1/users", params={"id": "' OR '1'='1"})
    row = db.one("SELECT request_id, fingerprint_id FROM requests_log")
    return {"rid": row["request_id"], "fp": row["fingerprint_id"], "aid": db.one("SELECT id FROM alerts")["id"]}


@pytest.mark.parametrize("name", ENDPOINTS)
@pytest.mark.parametrize("role", [A, N, V])
def test_role_matrix(login, ids, db, name, role):
    method, url, kwargs, allowed = ENDPOINTS[name]
    client, csrf = login(role)
    before = (db.count("requests_log"), db.count("users"))
    response = client.request(method, url.format(**ids), headers={"X-CSRF-Token": csrf}, **kwargs)
    if role in allowed:
        assert response.status_code == SUCCESS.get(name, 200), response.text
    else:
        assert response.status_code == 403
        assert response.json() == {"error": {"code": "FORBIDDEN", "message": "Insufficient permissions"}}
        assert (db.count("requests_log"), db.count("users")) == before


@pytest.mark.parametrize("name", ENDPOINTS)
def test_unauthenticated_is_rejected(anon, ids, db, name):
    method, url, kwargs, _ = ENDPOINTS[name]
    before = (db.count("requests_log"), db.count("users"))
    response = anon.request(method, url.format(**ids), **kwargs)
    assert response.status_code == 401
    assert response.json() == {"error": {"code": "AUTH_REQUIRED", "message": "Authentication required"}}
    assert (db.count("requests_log"), db.count("users")) == before


@pytest.mark.parametrize("name", ROLE_PROTECTED)
def test_wrong_role_is_audited(login, ids, audit_since, name):
    method, url, kwargs, _ = ENDPOINTS[name]
    client, csrf = login(V)
    client.request(method, url.format(**ids), headers={"X-CSRF-Token": csrf}, **kwargs)
    events = audit_since(action="AUTHZ_DENIED")
    assert len(events) == 1
    assert (events[0]["actor"], events[0]["role"], events[0]["result"]) == (V, V, "forbidden")
    assert "required_roles" in json.loads(events[0]["detail_json"])


@pytest.mark.xfail(strict=True, reason="G-03 unauthenticated access to protected endpoints is not audited")
@pytest.mark.parametrize("url", ["/api/requests", "/api/admin/audit", "/api/export"])
def test_unauthenticated_denial_is_audited(anon, audit_since, url):
    assert anon.get(url).status_code == 401
    assert audit_since(action="AUTHZ_DENIED")


def test_viewer_sees_redacted_source_ip(anon, login, ids):
    viewer, _ = login(V)
    analyst, _ = login(N)
    viewer_items = viewer.get("/api/requests").json()["items"]
    analyst_items = analyst.get("/api/requests").json()["items"]
    assert viewer_items and all(i["src_ip"] == "[REDACTED]" for i in viewer_items)
    assert analyst_items[0]["src_ip"] == "testclient"
    assert "testclient" not in viewer.get("/api/requests").text


@pytest.mark.parametrize("url", ["/api/requests", "/api/alerts", "/api/stats"])
def test_viewer_responses_expose_no_headers_body_or_source(login, anon, url):
    anon.post("/api/v1/login", content="note=BODY-MARKER", headers={"x-marker": "HEADER-MARKER", "x-sim-ip": "10.9.8.7"})
    viewer, _ = login(V)
    text = viewer.get(url).text
    for hidden in ("BODY-MARKER", "HEADER-MARKER", "10.9.8.7"):
        assert hidden not in text


def test_viewer_filters_do_not_reveal_source_ip(login, ids):
    viewer, _ = login(V)
    items = viewer.get("/api/requests", params={"rule": "injection", "severity": "critical"}).json()["items"]
    assert all(i["src_ip"] == "[REDACTED]" for i in items)
