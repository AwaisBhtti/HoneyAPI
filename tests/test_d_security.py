"""Security tests: injection, XSS, escalation, traversal, redaction, spoofing,
rate limits, error shape and static checks (D6). Localhost only; payloads are inert."""
import ast
import json
import re
import subprocess
from pathlib import Path
from urllib.parse import quote

import pytest

from tests.conftest import ROOT

SQLI = [
    "' OR '1'='1",
    "'; DROP TABLE users; --",
    "1 UNION SELECT pw_hash, username FROM users --",
    "\" OR \"\"=\"",
    "%' AND 1=1 --",
]
TABLES = ("users", "sessions", "decoy_endpoints", "synthetic_records", "fingerprints", "requests_log",
          "rule_results", "decisions", "rule_config", "alerts", "audit_events")


def _tables(db):
    return sorted(r["name"] for r in db.rows("SELECT name FROM sqlite_master WHERE type = 'table'"))


def _counts(db):
    return {t: db.count(t) for t in TABLES if t != "audit_events"}


@pytest.fixture()
def seeded(login, replay, db):
    """An admin client with a little data to attack."""
    client, csrf = login("admin")
    replay(client, csrf, [{"path": "/x", "query": {"id": "' OR '1'='1"}, "sim_ip": "10.220.0.1"},
                          {"path": "/ok", "sim_ip": "10.220.0.2"}])
    return client, csrf


# ---------- SQL injection ----------

@pytest.mark.parametrize("payload", SQLI)
@pytest.mark.parametrize("url,param", [
    ("/api/requests", "fp"), ("/api/requests", "rule"), ("/api/requests", "severity"),
    ("/api/alerts", "status"), ("/api/export", "fp"),
])
def test_text_filters_are_not_injectable(seeded, db, url, param, payload):
    before = _counts(db)
    response = seeded[0].get(url, params={param: payload})
    assert response.status_code == 200
    assert response.json()["items"] == []  # matched literally, so nothing matches
    assert _counts(db) == before and set(TABLES) <= set(_tables(db))


@pytest.mark.parametrize("payload", SQLI)
@pytest.mark.parametrize("url,param", [
    ("/api/requests", "from"), ("/api/requests", "to"), ("/api/requests", "page"),
    ("/api/export", "from"), ("/api/export", "to"), ("/api/export", "format"),
    ("/api/admin/audit", "page"),
])
def test_typed_parameters_reject_injection(seeded, db, url, param, payload):
    before = _counts(db)
    response = seeded[0].get(url, params={param: payload})
    assert response.status_code == 422 and response.json()["error"]["code"] == "VALIDATION_FAILED"
    assert _counts(db) == before


@pytest.mark.parametrize("payload", SQLI)
@pytest.mark.parametrize("method,url", [
    ("GET", "/api/requests/{}"), ("GET", "/api/fingerprints/{}/timeline"), ("POST", "/api/alerts/{}/ack"),
    ("GET", "/api/admin/rules/{}"), ("PUT", "/api/admin/rules/{}"), ("DELETE", "/api/admin/users/{}"),
])
def test_path_identifiers_are_not_injectable(seeded, db, method, url, payload):
    client, csrf = seeded
    before = (_counts(db), db.rows("SELECT * FROM rule_config"))
    body = {"enabled": False, "threshold": 1.0, "window_s": 1, "confirm": True}
    response = client.request(method, url.format(quote(payload, safe="")), headers={"X-CSRF-Token": csrf},
                              **({"json": body} if method in ("POST", "PUT") else {}))
    assert response.status_code == 404
    assert (_counts(db), db.rows("SELECT * FROM rule_config")) == before


@pytest.mark.parametrize("payload", SQLI + ["admin' --"])
@pytest.mark.parametrize("field", ["username", "password"])
def test_login_is_not_injectable(anon, db, passwords, field, payload):
    body = {"username": "admin", "password": "wrong", field: payload}
    response = anon.post("/console/login", json=body)
    assert response.status_code == 401 and "honeyapi_session" not in response.cookies
    assert db.count("users") == 3 and db.count("sessions") == 0


def test_replay_values_are_stored_literally(seeded, replay, db):
    client, csrf = seeded
    payload = "'; DROP TABLE requests_log; --"
    out = replay(client, csrf, [{"path": "/" + payload, "sim_ip": payload, "sim_ua": payload,
                                 "query": {payload: payload}, "body": payload}])
    assert out.status_code == 200
    row = db.one("SELECT * FROM requests_log WHERE ua = ?", (payload,))
    assert row["src_ip"] == payload[:64] and row["body_excerpt"] == payload
    assert db.count("requests_log") == 3 and set(TABLES) <= set(_tables(db))


# ---------- stored XSS ----------

XSS = ['<script>alert(1)</script>', '" onerror=x', "<img src=x onerror=alert(1)>"]


@pytest.mark.parametrize("payload", XSS)
def test_stored_markup_is_returned_as_json_data(seeded, replay, payload):
    client, csrf = seeded
    out = replay(client, csrf, [{"path": "/" + payload, "sim_ua": payload, "sim_ip": "10.220.0.9",
                                 "query": {"q": payload}, "body": payload}]).json()["results"][0]
    response = client.get(f"/api/requests/{out['request_id']}")
    assert response.headers["content-type"].startswith("application/json")
    stored = response.json()["request"]
    assert stored["ua"] == payload and stored["body_excerpt"] == payload


@pytest.mark.parametrize("page", ["/console/dashboard", "/console/alerts", "/console/admin",
                                  "/console/replay"])
def test_stored_markup_is_never_rendered_server_side(seeded, replay, page):
    client, csrf = seeded
    replay(client, csrf, [{"path": "/" + XSS[0], "sim_ua": XSS[2], "sim_ip": "10.220.0.10"}])
    text = client.get(page).text
    assert XSS[0] not in text and XSS[2] not in text


# Interpolations that are safe without esc(): encoded, numeric, or built from escaped parts.
_SAFE_PREFIXES = ("esc(", "encodeURIComponent(", "Number(")
_REVIEWED = {
    "alerts.html": {
        'canAck ? `<td>${a.status === "open" ? `<button type="button" onclick="ackAlert(\'${esc(a.id)}\')">'
        'Acknowledge</button>` : esc(a.ack_by || "—")}</td>` : ""',
        'a.status === "open" ? `<button type="button" onclick="ackAlert(\'${esc(a.id)}\')">'
        'Acknowledge</button>` : esc(a.ack_by || "—")',
    },
    # x.* and data.page go to textContent; params and exportQ are URLSearchParams.
    "dashboard.html": {"fpLink", "x.severity", "x.count", "x.rule_id", "data.page", "params", "exportQ"},
    # confirm() text and textContent only.
    "admin.html": {"ruleId", "threshold", "window_s", "data.version", "data.username", "data.role"},
    "request_detail.html": {'rr.triggered ? "Yes" : "No"'},
    "timeline.html": {"fingerprint.request_count"},  # integer column
}


def _interpolations(source):
    """Top-level ${...} expressions of a script, balancing nested braces."""
    i = 0
    while (start := source.find("${", i)) >= 0:
        depth, j = 1, start + 2
        while depth:
            depth += {"{": 1, "}": -1}.get(source[j], 0)
            j += 1
        yield source[start + 2:j - 1].strip()
        i = start + 2


@pytest.mark.parametrize("name", ["dashboard.html", "request_detail.html", "timeline.html", "alerts.html",
                                  "admin.html"])
def test_client_rendering_escapes_dynamic_values(name):
    source = (ROOT / "app" / "templates" / name).read_text(encoding="utf-8")
    unsafe = []
    for expression in _interpolations(source):
        if expression.startswith(_SAFE_PREFIXES) or expression in _REVIEWED.get(name, set()):
            continue
        if ".map(" in expression:  # a list builder; its own ${...} are checked separately
            continue
        unsafe.append(expression)
    assert unsafe == []


def test_dashboard_summaries_use_text_content():
    source = (ROOT / "app" / "templates" / "dashboard.html").read_text(encoding="utf-8")
    for line in source.splitlines():
        if re.search(r"\$\{x\.", line):
            assert "innerHTML" not in line
    assert source.count('Summary").textContent') == 2


# ---------- privilege escalation ----------

@pytest.mark.parametrize("role", ["viewer", "analyst"])
def test_role_in_request_body_is_ignored(anon, passwords, role):
    response = anon.post("/console/login",
                         json={"username": role, "password": passwords[role], "role": "admin"})
    assert response.json()["role"] == role
    assert anon.get("/api/admin/audit").status_code == 403


@pytest.mark.parametrize("role", ["viewer", "analyst"])
def test_non_admin_cannot_create_an_admin(login, post_csrf, db, role):
    client, csrf = login(role)
    response = post_csrf(client, csrf, "/api/admin/users",
                         json={"username": "intruder", "password": "Intruder-Pass-1", "role": "admin"})
    assert response.status_code == 403 and db.count("users") == 3


def test_role_cookie_or_header_does_not_elevate(login):
    client, _ = login("viewer")
    client.cookies.set("role", "admin")
    assert client.get("/api/admin/audit", headers={"X-Role": "admin"}).status_code == 403


def test_interactive_api_docs_are_disabled(anon):
    for url in ("/docs", "/redoc"):
        assert anon.get(url).status_code == 404


@pytest.mark.xfail(strict=True, reason="G-23 /openapi.json is served without authentication")
def test_api_schema_is_not_public(anon):
    assert anon.get("/openapi.json").status_code in (401, 403, 404)


# ---------- traversal and odd identifiers ----------

@pytest.mark.parametrize("url", [
    "/static/../config.py", "/static/%2e%2e/config.py", "/static/..%2fconfig.py",
    "/static/..%5cconfig.py", "/static/css/..%2f..%2fconfig.py", "/static/%2e%2e%2f%2e%2e%2frequirements.txt",
    "/api/v1/users/..%2f..%2f..%2fetc%2fpasswd", "/api/v1/users/%2e%2e", "/..%2f..%2fapp%2fconfig.py",
])
def test_traversal_serves_nothing_from_disk(anon, url):
    response = anon.get(url)
    assert response.status_code in (200, 404)
    for marker in ("HONEYAPI_DB_PATH", "root:x:", "uvicorn"):
        assert marker not in response.text


@pytest.mark.parametrize("path", ["/../../etc/passwd", "/files/%2e%2e/%2e%2e/etc/passwd",
                                  "/api/v1/users/..%2f..%2fetc%2fpasswd"])
def test_traversal_in_replay_is_detected_not_executed(seeded, replay, path, sim_ip):
    response = replay(seeded[0], seeded[1], [{"path": path, "sim_ip": sim_ip}])
    assert response.status_code == 200
    assert "injection" in response.json()["results"][0]["triggered_rules"]
    assert "root:x:" not in response.text


@pytest.mark.parametrize("item", ["0", "-1", "99999999999999999999", "abc", "%00", "'%20OR%201=1"])
def test_odd_user_ids_get_the_static_decoy(anon, item):
    response = anon.get(f"/api/v1/users/{item}")
    assert response.status_code == 200 and response.json() == {"user": {}}


# ---------- redaction through the live decoy path ----------

def test_live_decoy_redacts_headers_form_json_and_query(anon, db):
    anon.get("/admin", headers={"Authorization": "Bearer LIVE-auth", "Cookie": "s=LIVE-cookie",
                                "X-API-Key": "LIVE-apikey", "Proxy-Authorization": "Basic LIVE-proxy",
                                "X-Auth-Token": "LIVE-xauth"})
    anon.post("/wp-login.php", data={"log": "bob", "pwd": "LIVE-pwd"})
    anon.post("/api/v1/login", json={"username": "bob", "password": "LIVE-json"},
              params={"token": "LIVE-query", "api_key": "LIVE-qkey"})
    rows = db.rows("SELECT * FROM requests_log")
    assert len(rows) == 3
    blob = json.dumps(rows + db.rows("SELECT * FROM rule_results") + db.rows("SELECT * FROM audit_events"))
    assert "LIVE-" not in blob
    stored = {r["path"]: r for r in rows}
    headers = dict(json.loads(stored["/admin"]["headers_json"]))
    for name in ("authorization", "cookie", "x-api-key", "proxy-authorization", "x-auth-token"):
        assert headers[name] == "[REDACTED]"
    assert "pwd=[REDACTED]" in stored["/wp-login.php"]["body_excerpt"]
    assert json.loads(stored["/api/v1/login"]["query_json"]) == {
        "token": "[REDACTED]", "api_key": "[REDACTED]"}
    assert "[REDACTED]" in stored["/api/v1/login"]["body_excerpt"]


@pytest.mark.xfail(strict=True, reason="G-17 viewer can read a secret placed in a path (fix/b-redaction-path)")
def test_viewer_cannot_read_a_path_secret(anon, login):
    anon.get("/api/v1/users/password=LIVE-path-secret")
    assert "LIVE-path-secret" not in login("viewer")[0].get("/api/requests").text


@pytest.mark.xfail(strict=True, reason="G-21 form keys and headers are stored raw (fix/a-redaction-keys)")
@pytest.mark.parametrize("kwargs", [
    {"data": {"access_token": "LIVE-variant"}},
    {"headers": {"x-access-token": "LIVE-variant"}},
    {"files": {"f": ("a.txt", b"x")}, "data": {"password": "LIVE-variant"}},
], ids=["form", "header", "multipart"])
def test_live_decoy_redacts_variants(anon, db, kwargs):
    anon.post("/api/v1/login", **kwargs)
    assert "LIVE-variant" not in json.dumps(db.rows("SELECT * FROM requests_log"))


@pytest.mark.xfail(strict=True, reason="G-22 secret fields are redacted before detection, so payloads in them are not scanned")
def test_injection_in_a_json_password_field_is_detected(anon, db):
    anon.post("/api/v1/login", json={"username": "u", "password": "' OR '1'='1"})
    assert db.rows("SELECT * FROM rule_results WHERE rule_id = 'injection' AND triggered = 1")


# ---------- source spoofing ----------

def test_sim_ip_header_changes_attribution(anon, db):
    """Observation for G-06: any client can choose the actor a hit is filed under."""
    anon.get("/admin", headers={"X-Sim-IP": "10.1.0.1"})
    assert db.one("SELECT src_ip FROM requests_log")["src_ip"] == "10.1.0.1"


@pytest.mark.xfail(strict=True, reason="G-06 public decoys trust X-Sim-IP as the source address")
def test_sim_ip_header_is_ignored_on_public_decoys(anon, db):
    anon.get("/admin", headers={"X-Sim-IP": "10.1.0.1"})
    assert db.one("SELECT src_ip FROM requests_log")["src_ip"] == "testclient"


@pytest.mark.xfail(strict=True, reason="G-06 rotating X-Sim-IP evades per-source rules")
def test_rotating_sim_ip_does_not_evade_the_scanner_rule(anon, db):
    for i, path in enumerate(["/.env", "/admin", "/wp-login.php", "/backup.zip"]):
        anon.get(path, headers={"X-Sim-IP": f"10.221.0.{i}"})
    assert db.rows("SELECT * FROM rule_results WHERE rule_id = 'scanner' AND triggered = 1")


# ---------- rate limits ----------

@pytest.mark.xfail(strict=True, reason="G-04 login has account lockout but no request rate limit")
def test_login_is_rate_limited(anon):
    codes = {anon.post("/console/login", json={"username": f"spray-{i}", "password": "x"}).status_code
             for i in range(40)}
    assert 429 in codes


@pytest.mark.xfail(strict=True, reason="G-04 admin rule updates are not rate limited")
def test_rule_updates_are_rate_limited(login, post_csrf):
    client, csrf = login("admin")
    body = {"enabled": True, "threshold": 10.0, "window_s": 10, "confirm": True}
    codes = {post_csrf(client, csrf, "/api/admin/rules/rate_spike", method="PUT", json=body).status_code
             for _ in range(40)}
    assert 429 in codes


@pytest.mark.xfail(strict=True, reason="G-04 alert acknowledgement is not rate limited")
def test_alert_ack_is_rate_limited(seeded, post_csrf, db):
    alert_id = db.one("SELECT id FROM alerts")["id"]
    codes = {post_csrf(seeded[0], seeded[1], f"/api/alerts/{alert_id}/ack", json={"confirm": True}).status_code
             for _ in range(40)}
    assert 429 in codes


@pytest.mark.xfail(strict=True, reason="G-04 decoy routes are not rate limited")
def test_decoys_are_rate_limited(anon):
    assert 429 in {anon.get("/admin").status_code for _ in range(60)}


def test_rate_limits_that_exist(app):
    """Evidence for G-04: the limiter is attached to replay and export only."""
    users = [p.relative_to(ROOT).as_posix() for p in (ROOT / "app" / "api").glob("*.py")
             if "Depends(rate_limit(" in p.read_text(encoding="utf-8")]
    assert sorted(users) == ["app/api/export.py", "app/api/replay.py"]


# ---------- error shape ----------

@pytest.mark.parametrize("method,url", [("GET", "/admin/extra"), ("GET", "/api/requests/a/b")])
def test_unknown_route_discloses_nothing(anon, method, url):
    response = anon.request(method, url)
    assert response.status_code == 404
    assert "Traceback" not in response.text and "app/" not in response.text


@pytest.mark.xfail(strict=True, reason="G-09 framework 404 and 405 responses do not use the stable error shape")
@pytest.mark.parametrize("method,url,status", [
    ("GET", "/no-such-route", 404), ("POST", "/admin", 405), ("GET", "/api/replay", 405),
])
def test_framework_errors_use_the_stable_shape(anon, method, url, status):
    response = anon.request(method, url)
    assert response.status_code == status
    assert set(response.json().get("error", {})) == {"code", "message"}


def test_malformed_json_body_is_a_stable_422(anon):
    response = anon.post("/console/login", content=b"{", headers={"content-type": "application/json"})
    assert response.status_code == 422
    assert response.json() == {"error": {"code": "VALIDATION_FAILED", "message": "Invalid request input"}}


# ---------- static checks ----------

def _app_sources():
    return sorted((ROOT / "app").rglob("*.py"))


def test_formatted_sql_only_interpolates_constant_fragments():
    keywords = re.compile(r"\b(SELECT|INSERT|UPDATE|DELETE)\b[\s\S]*\b(FROM|INTO|SET)\b")
    for path in _app_sources():
        tree = ast.parse(path.read_text(encoding="utf-8"))
        for node in ast.walk(tree):
            if isinstance(node, ast.JoinedStr):
                text = "".join(v.value for v in node.values if isinstance(v, ast.Constant))
                if keywords.search(text):
                    names = {ast.unparse(v.value) for v in node.values if isinstance(v, ast.FormattedValue)}
                    assert names <= {"where_sql"}, (path.name, names)
            # every clause that can reach where_sql is a string literal
            if (isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute)
                    and node.func.attr == "append" and ast.unparse(node.func.value) == "clauses"):
                assert isinstance(node.args[0], ast.Constant), (path.name, ast.unparse(node))


def test_sql_is_not_built_with_percent_or_format():
    for path in _app_sources():
        source = path.read_text(encoding="utf-8")
        assert not re.search(r"(SELECT|INSERT|UPDATE|DELETE)[^\n]*(\"\s*%\s|\.format\()", source), path.name


@pytest.mark.xfail(strict=True, reason="G-14 HONEYAPI_SECRET_KEY is defined but never used")
def test_configured_secret_key_is_used():
    assert any("SECRET_KEY" in p.read_text(encoding="utf-8") for p in _app_sources() if p.name != "config.py")


def test_repository_tracks_no_secret_or_database_files():
    listing = subprocess.run(["git", "ls-files"], cwd=ROOT, capture_output=True, text=True, check=True).stdout
    bad = [f for f in listing.splitlines()
           if re.search(r"\.(db|sqlite3?|pem|key)$|(^|/)\.env(\.|$)|(^|/)venv/", f)
           and not f.endswith(".env.example")]
    assert bad == []


def test_repository_holds_no_hardcoded_account_passwords():
    pattern = re.compile(r"HONEYAPI_(ADMIN|ANALYST|VIEWER)_PASSWORD\s*=\s*[\"']?[A-Za-z0-9_\-]{8,}")
    for path in list(_app_sources()) + sorted((ROOT / "tools").glob("*.py")):
        assert not pattern.search(path.read_text(encoding="utf-8")), path.name
