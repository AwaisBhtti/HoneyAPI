"""T6 privacy redaction, further names and formats (G-24).

Covered: more secret key names and headers, user:password@host in paths and
header values, XML secret tags, single-quoted JSON, double-encoded key=value in
paths. Not covered (documented limitations): XML-RPC parameters, URL-encoded JSON
inside a form field, and values with no marker.
"""
from __future__ import annotations

import json

import pytest

from app.db.repo import db_session, fetch_all
from app.db.seed import seed_db
from app.engine.models import RawRequest
from app.engine.normalize import normalize_request
from app.engine.rules import extract_username
from app.pipeline import process_request
from tests.d_http_probe import run_app_probe

NAMES = ["authorization", "auth", "jwt", "session_id", "passcode", "psw"]
FORM = {"content-type": "application/x-www-form-urlencoded"}


def _body(content, content_type="text/plain"):
    return {"headers": {"content-type": content_type}, "content": content}


def _header(name, value):
    return {"headers": {name: value}}


# name -> (request kwargs for POST /api/v1/login, strings that must disappear)
VARIANTS = {}
for _i, _key in enumerate(NAMES):
    VARIANTS[f"form_{_key}"] = ({"headers": FORM, "content": f"u=a&{_key}=LEAK-F{_i}"}, [f"LEAK-F{_i}"])
    VARIANTS[f"json_{_key}"] = (_body(json.dumps({_key: f"LEAK-J{_i}"}), "application/json"), [f"LEAK-J{_i}"])
    VARIANTS[f"query_{_key}"] = ({"params": {_key: f"LEAK-Q{_i}"}}, [f"LEAK-Q{_i}"])
VARIANTS.update({
    "header_x_auth": (_header("x-auth", "LEAK-H1"), ["LEAK-H1"]),
    "header_x_session_id": (_header("x-session-id", "LEAK-H2"), ["LEAK-H2"]),
    "referer_userinfo": (_header("referer", "http://bob:LEAK-U1@x.test/page"), ["LEAK-U1"]),
    "referer_userinfo_at_in_password": (_header("referer", "https://bob:LEAK-U2@LEAK-U3@x.test/"),
                                        ["LEAK-U2", "LEAK-U3"]),
    "header_bare_userinfo": (_header("x-forwarded-to", "bob:LEAK-U4@db.example.test"), ["LEAK-U4"]),
    "xml_password": (_body("<login><user>a</user><password>LEAK-X1</password></login>", "text/xml"), ["LEAK-X1"]),
    "xml_namespaced_attrs": (_body('<w:Password Type="t">LEAK-X2</w:Password>', "text/xml"), ["LEAK-X2"]),
    "xml_cdata": (_body("<passwd><![CDATA[a<b LEAK-X3]]></passwd>", "text/xml"), ["LEAK-X3"]),
    "xml_other_names": (_body("<jwt>LEAK-X4</jwt>\n<session_id>\n LEAK-X5\n</session_id>", "text/xml"),
                        ["LEAK-X4", "LEAK-X5"]),
    "xml_unterminated": (_body("<password>LEAK-X6", "text/xml"), ["LEAK-X6"]),
    "single_quoted_json": (_body("{'user': 'a', 'password': 'LEAK-S1'}"), ["LEAK-S1"]),
    "single_quoted_escape": (_body("{'password': 'ab\\'LEAK-S2 LEAK-S3'}"), ["LEAK-S2", "LEAK-S3"]),
    "single_quoted_array": (_body("{'token': ['x', 'LEAK-S4']}"), ["LEAK-S4"]),
    "single_quoted_nested": (_body("{'secret': {'a': 'LEAK-S5'}}"), ["LEAK-S5"]),
    "mixed_quotes": (_body("""{"password": 'LEAK-S6 LEAK-S7'}"""), ["LEAK-S6", "LEAK-S7"]),
    "single_quote_before_double_key": (_body("""{"name": "O'Brien", "password": "LEAK-S8", "x": "y': "}"""),
                                       ["LEAK-S8"]),
})

# name -> (path, secret)
PATHS = {
    "userinfo_segment": ("/api/v1/users/bob:LEAK-P1@x.test", "LEAK-P1"),
    "userinfo_url": ("/proxy/http://bob:LEAK-P2@x.test/", "LEAK-P2"),
    "double_encoded_password": ("/api/v1/users/password%253DLEAK-P3", "LEAK-P3"),
    "double_encoded_new_name": ("/x/jwt%253dLEAK-P4/5", "LEAK-P4"),
    "double_encoded_chain": ("/x/a%253Dpassword%253DLEAK-P5", "LEAK-P5"),
    "new_name_in_path": ("/x/session_id=LEAK-P6", "LEAK-P6"),
}

_SCRIPT = """
anon = TestClient(app)
statuses = [anon.post("/api/v1/login", **kw).status_code for kw in PAYLOAD["variants"].values()]
live = [anon.get(path).status_code for path, _ in PAYLOAD["paths"].values() if path.startswith("/api/v1/users/")]
lines = []
for i, kw in enumerate(PAYLOAD["variants"].values(), 1):
    lines.append({"method": "POST", "path": "/api/v1/login", "sim_ip": "10.7.%d.1" % i,
        "headers": kw.get("headers", {}), "query": kw.get("params", {}), "body": kw.get("content", "")})
for i, (path, _) in enumerate(PAYLOAD["paths"].values(), 1):
    lines.append({"path": path, "sim_ip": "10.6.%d.1" % i})
replay = login("analyst").post("/api/replay", files={"file": ("f.jsonl",
    "\\n".join(json.dumps(x) for x in lines).encode(), "text/plain")})
served = {"replay_response": replay.text}
for role in ("admin", "analyst", "viewer"):
    client = login(role)
    served[role + ".list"] = "".join(client.get("/api/requests?page=%d" % p).text for p in (1, 2, 3))
    served[role + ".alerts"] = client.get("/api/alerts").text
    if role == "viewer":
        continue
    rows = table("requests_log")
    served[role + ".detail"] = "".join(client.get("/api/requests/" + r["request_id"]).text for r in rows)
    served[role + ".timeline"] = "".join(client.get("/api/fingerprints/%s/timeline" % f).text
                                         for f in {r["fingerprint_id"] for r in rows})
    served[role + ".export_json"] = client.get("/api/export?format=json").text
    served[role + ".export_csv"] = client.get("/api/export?format=csv").text
served["admin.audit"] = login("admin").get("/api/admin/audit").text
db = {n: json.dumps(table(n)) for n in
      ("requests_log", "rule_results", "alerts", "audit_events", "fingerprints", "decisions")}
print(json.dumps({"statuses": statuses, "live": live, "replay_status": replay.status_code,
                  "rows": len(table("requests_log")), "served": served, "db": db}))
"""


@pytest.fixture(scope="module")
def probe():
    return run_app_probe(_SCRIPT, {"variants": {n: kw for n, (kw, _) in VARIANTS.items()}, "paths": PATHS})


def _where(probe, secrets):
    places = {**{f"table {k}": v for k, v in probe["db"].items()}, **probe["served"]}
    return [(s, where) for s in secrets for where, text in places.items() if s in text]


def test_every_variant_was_stored(probe):
    assert set(probe["statuses"]) == {401} and set(probe["live"]) == {200}
    assert probe["replay_status"] == 200
    assert probe["rows"] == 2 * len(VARIANTS) + len(PATHS) + len(probe["live"])


@pytest.mark.parametrize("name", list(VARIANTS))
def test_secret_not_stored_served_or_exported(probe, name):
    assert _where(probe, VARIANTS[name][1]) == []


@pytest.mark.parametrize("name", list(PATHS))
def test_path_secret_not_stored_served_or_exported(probe, name):
    assert _where(probe, [PATHS[name][1]]) == []


# ---------- detection and evidence must be unchanged ----------

def _norm(body="", path="/api/v1/login", query=None, headers=None):
    return normalize_request(RawRequest(
        src_ip="10.7.0.9", method="POST", path=path, query=query or {},
        headers=[("user-agent", "curl/8.0")] + (headers or []), body_text=body))


def _run(tmp_path, paths):
    db = tmp_path / "detect.db"
    seed_db(db)
    for path in paths:
        out = process_request(src_ip="10.7.1.1", method="GET", path=path, query={},
                              headers=[("user-agent", "curl/8.0")], body_text="", db_path=db)
    with db_session(db) as conn:
        stored = json.dumps(fetch_all(conn, "SELECT * FROM requests_log")
                            + fetch_all(conn, "SELECT * FROM rule_results"))
    return out, stored


@pytest.mark.parametrize("path", [
    "/x/bob:' OR '1'='1@x.test",
    "/x/password%253D<script>alert(1)</script>",
    "/proxy/http://bob:pw@x.test/../../etc/passwd",
])
def test_injection_still_detected_through_raw_path(tmp_path, path):
    out, _ = _run(tmp_path, [path])
    assert "injection" in out["triggered_rules"]


@pytest.mark.parametrize("template", ["/wp-admin/bob:LEAK-D{}@x.test", "/wp-admin/password%253DLEAK-D{}"])
def test_scanner_still_counts_distinct_paths(tmp_path, template):
    out, stored = _run(tmp_path, [template.format(i) for i in range(4)])
    assert "scanner" in out["triggered_rules"] and "LEAK-D" not in stored


@pytest.mark.parametrize("template", ["/api/bob:LEAK-E@x.test/{}", "/api/jwt%253DLEAK-E/{}"])
def test_enumeration_still_detected(tmp_path, template):
    out, stored = _run(tmp_path, [template.format(i) for i in range(1, 6)])
    assert "enumeration" in out["triggered_rules"] and "LEAK-E" not in stored


@pytest.mark.parametrize("body", [
    "<q>' OR '1'='1</q><password>x</password>",
    "{'q': '<script>alert(1)</script>', 'password': 'x'}",
    "<script>alert(1)</script>",
    "author=bob&oauth_flow=1&q=' OR '1'='1",
])
def test_payloads_outside_secret_fields_survive(body):
    excerpt = _norm(body).body_excerpt
    kept = [p for p in ("' OR '1'='1", "<script>alert(1)</script>", "author=bob&oauth_flow=1") if p in body]
    assert kept and all(p in excerpt for p in kept)


@pytest.mark.parametrize("body", [
    "<username>alice</username><password>x</password>&username=alice",
    "{'username': 'alice', 'password': 'x'}",
    "username=alice&psw=x",
])
def test_username_still_extractable(body):
    assert extract_username(_norm(body).body_excerpt) == "alice"


@pytest.mark.parametrize("path", [
    "/files/a@b", "/users/bob@x.test", "/time/12:30", "/api/v1/users/42", "/docs/q%253Fx",
    "/x/color%253Dblue", "/oauth/authorize",
])
def test_paths_without_secrets_are_untouched(path):
    from urllib.parse import unquote

    assert _norm(path=path).path == unquote(path)


@pytest.mark.parametrize("name,value", [
    ("referer", "http://x.test:8080/a@b"), ("referer", "http://x.test/?to=bob@x.test"),
    ("from", "bob@x.test"), ("host", "x.test:8000"), ("x-author", "bob"), ("accept", "text/html;q=0.9"),
])
def test_headers_without_secrets_are_untouched(name, value):
    assert (name, value) in _norm(headers=[(name, value)]).headers
