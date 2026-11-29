"""T6 privacy redaction, secret field names, body formats and headers (G-21).

Each variant is sent through the live decoy route; the secret must not appear in
any table, API response or export.
"""
from __future__ import annotations

import json

import pytest

from app.engine.models import RawRequest
from app.engine.normalize import normalize_request
from app.engine.rules import extract_username
from tests.d_http_probe import run_app_probe

FORM = {"content-type": "application/x-www-form-urlencoded"}
JSON_CT = {"content-type": "application/json"}
BOUNDARY = "d-boundary-123"


def _multipart(fields):
    parts = [f'--{BOUNDARY}\r\nContent-Disposition: form-data; name="{n}"\r\n\r\n{v}\r\n' for n, v in fields]
    return {"headers": {"content-type": f"multipart/form-data; boundary={BOUNDARY}"},
            "content": "".join(parts) + f"--{BOUNDARY}--\r\n"}


def _form(body):
    return {"headers": FORM, "content": body}


def _json(body):
    return {"headers": JSON_CT, "content": body}


def _header(name, value):
    return {"headers": {name: value}}


# name -> (request kwargs, strings that must not be stored or served)
VARIANTS = {
    # the 13 leaking variants found on baseline 981bf60
    "form_access_token": (_form("access_token=LEAK-01"), ["LEAK-01"]),
    "form_client_secret": (_form("client_secret=LEAK-02"), ["LEAK-02"]),
    "form_refresh_token": (_form("refresh_token=LEAK-03"), ["LEAK-03"]),
    "form_private_key": (_form("private_key=LEAK-04"), ["LEAK-04"]),
    "form_user_password": (_form("user_password=LEAK-05"), ["LEAK-05"]),
    "form_pass": (_form("user=a&pass=LEAK-06"), ["LEAK-06"]),
    "form_pwd_semicolon": (_form("pwd=ab;LEAK-07"), ["LEAK-07"]),
    "json_client_secret": (_json('{"client_secret":"LEAK-08"}'), ["LEAK-08"]),
    "json_password_array": (_json('{"password":["x","LEAK-09"]}'), ["LEAK-09"]),
    "multipart_password": (_multipart([("username", "a"), ("password", "LEAK-10")]), ["LEAK-10"]),
    "header_x_access_token": (_header("x-access-token", "LEAK-11"), ["LEAK-11"]),
    "header_api_key": (_header("api-key", "LEAK-12"), ["LEAK-12"]),
    "query_client_secret": ({"params": {"client_secret": "LEAK-13"}}, ["LEAK-13"]),
    # control: already redacted on the baseline
    "form_password_control": (_form("log=a&password=LEAK-14"), ["LEAK-14"]),
    # neighbouring variants of the same causes
    "form_comma_quote_space": (_form("password=ab,LEAK-15\"LEAK-16 LEAK-17&x=1"), ["LEAK-15", "LEAK-16", "LEAK-17"]),
    "form_percent_encoded_key": (_form("pass%77ord=LEAK-18"), ["LEAK-18"]),
    "form_bracket_key": (_form("user%5Bpassword%5D=LEAK-19&user[pwd]=LEAK-20"), ["LEAK-19", "LEAK-20"]),
    "json_nested_object": (_json('{"secret":{"a":{"b":"LEAK-21"}}}'), ["LEAK-21"]),
    "json_user_password": (_json('{"user_password":"LEAK-22","x":1}'), ["LEAK-22"]),
    "json_unterminated": (_json('{"password":["LEAK-23","LEAK-24"'), ["LEAK-23", "LEAK-24"]),
    "multipart_client_secret": (_multipart([("client_secret", "line1\r\nLEAK-25")]), ["LEAK-25"]),
    "query_user_password": ({"params": {"user_password": "LEAK-26", "pass": "LEAK-27"}}, ["LEAK-26", "LEAK-27"]),
    "query_value_embeds_pair": ({"params": {"q": "access_token=LEAK-28"}}, ["LEAK-28"]),
    "header_x_secret_key": (_header("x-secret-key", "LEAK-29"), ["LEAK-29"]),
    "header_referer_token": (_header("referer", "http://x.test/?access_token=LEAK-30"), ["LEAK-30"]),
    "header_user_agent_pair": (_header("user-agent", "agent client_secret=LEAK-31"), ["LEAK-31"]),
}

_SCRIPT = """
anon = TestClient(app)
statuses = {name: anon.post("/api/v1/login", **kw).status_code for name, kw in PAYLOAD.items()}
lines = []
for i, (name, kw) in enumerate(PAYLOAD.items(), 1):
    lines.append(json.dumps({"method": "POST", "path": "/api/v1/login", "sim_ip": "10.8.%d.1" % i,
        "headers": kw.get("headers", {}), "query": kw.get("params", {}), "body": kw.get("content", "")}))
replay = login("analyst").post("/api/replay", files={"file": ("k.jsonl", "\\n".join(lines).encode(), "text/plain")})
served = {"replay_response": replay.text}
for role in ("admin", "analyst", "viewer"):
    client = login(role)
    listing = client.get("/api/requests")
    served[role + ".list"] = listing.text
    served[role + ".alerts"] = client.get("/api/alerts").text
    if role == "viewer":
        continue
    ids, page = [], 1
    while True:
        items = client.get("/api/requests?page=%d" % page).json()["items"]
        if not items:
            break
        ids += [i["request_id"] for i in items]
        page += 1
    served[role + ".detail"] = "".join(client.get("/api/requests/" + i).text for i in ids)
    served[role + ".export_json"] = client.get("/api/export?format=json").text
    served[role + ".export_csv"] = client.get("/api/export?format=csv").text
served["admin.audit"] = login("admin").get("/api/admin/audit").text
db = {name: json.dumps(table(name)) for name in
      ("requests_log", "rule_results", "alerts", "audit_events", "fingerprints", "decisions")}
print(json.dumps({"statuses": statuses, "replay_status": replay.status_code,
                  "rows": len(table("requests_log")), "served": served, "db": db}))
"""


@pytest.fixture(scope="module")
def probe():
    return run_app_probe(_SCRIPT, {name: kw for name, (kw, _) in VARIANTS.items()})


def test_every_variant_was_stored_twice(probe):
    assert set(probe["statuses"].values()) == {401}
    assert probe["replay_status"] == 200
    assert probe["rows"] == 2 * len(VARIANTS)


@pytest.mark.parametrize("name", list(VARIANTS))
def test_secret_not_stored_in_any_table(probe, name):
    found = [(s, t) for s in VARIANTS[name][1] for t, blob in probe["db"].items() if s in blob]
    assert found == []


@pytest.mark.parametrize("name", list(VARIANTS))
def test_secret_not_served_or_exported(probe, name):
    found = [(s, where) for s in VARIANTS[name][1] for where, text in probe["served"].items() if s in text]
    assert found == []


# ---------- redaction must not remove what detection and evidence need ----------

def _norm(body="", query=None, headers=None):
    return normalize_request(RawRequest(
        src_ip="10.8.0.9", method="POST", path="/api/v1/login", query=query or {},
        headers=[("user-agent", "curl/8.0")] + (headers or []), body_text=body))


@pytest.mark.parametrize("body", [
    "username=alice&password=x",
    '{"username": "alice", "password": "x"}',
    "log=alice&pwd=x",
])
def test_username_still_extractable(body):
    assert extract_username(_norm(body).body_excerpt) == "alice"


@pytest.mark.parametrize("body", [
    "q=' OR '1'='1&password=x",
    "password=x&q=' OR '1'='1",
    '{"password": "x", "q": "\' OR \'1\'=\'1"}',
    "compass=north&passenger=2&author=bob&tokyo=1",
    '{"page": 2, "items": ["a", "b"]}',
])
def test_non_secret_fields_survive(body):
    excerpt = _norm(body).body_excerpt
    for kept in ("' OR '1'='1", "compass=north&passenger=2&author=bob&tokyo=1", '"items": ["a", "b"]'):
        if kept in body.replace("\\'", "'"):
            assert kept in excerpt


def test_non_secret_headers_and_query_survive():
    req = _norm(query={"id": "' OR '1'='1", "author": "bob"},
                headers=[("accept", "text/html"), ("sec-websocket-key", "abc")])
    assert req.query == {"id": "' OR '1'='1", "author": "bob"}
    assert ("accept", "text/html") in req.headers and ("sec-websocket-key", "abc") in req.headers
