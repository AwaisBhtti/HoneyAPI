"""T6 privacy redaction, path secrets (G-17).

A secret placed in the request path must not be stored or served anywhere, and
redacting it must not change what the injection, scanner and enumeration rules
detect.
"""
from __future__ import annotations

import json

import pytest

from app.db.repo import db_session, fetch_all
from app.db.seed import seed_db
from app.engine.models import RawRequest
from app.engine.normalize import normalize_request
from app.pipeline import process_request
from tests.d_http_probe import run_app_probe

# name -> (path, secret that must disappear)
PATH_VARIANTS = {
    "users_id_segment": ("/api/v1/users/password=LEAK-path-1", "LEAK-path-1"),
    "query_string_in_path": ("/login?user=a&password=LEAK-path-2", "LEAK-path-2"),
    "token_colon": ("/api/token:LEAK-path-3", "LEAK-path-3"),
    "semicolon_in_value": ("/api/pwd=ab;LEAK-path-4", "LEAK-path-4"),
    "percent_encoded_equals": ("/api/secret%3DLEAK-path-5", "LEAK-path-5"),
    "bearer_in_path": ("/api/Bearer%20LEAK-path-6", "LEAK-path-6"),
}

_HTTP_SCRIPT = """
anon = TestClient(app)
decoy_status = anon.get("/api/v1/users/password=LEAK-live-viewer").status_code
analyst = login("analyst")
lines = [json.dumps({"method": "GET", "path": p, "sim_ip": "10.9.0.%d" % i})
         for i, p in enumerate(PAYLOAD, 1)]
replay = analyst.post("/api/replay", files={"file": ("p.jsonl", "\\n".join(lines).encode(), "text/plain")})
views = {}
for role in ("admin", "analyst", "viewer"):
    client = login(role)
    listing = client.get("/api/requests")
    texts = {"list": listing.text, "alerts": client.get("/api/alerts").text}
    if role != "viewer":
        ids = [i["request_id"] for i in listing.json()["items"]]
        fps = [i["fingerprint_id"] for i in listing.json()["items"]]
        texts["detail"] = "".join(client.get("/api/requests/" + i).text for i in ids)
        texts["timeline"] = "".join(client.get("/api/fingerprints/%s/timeline" % f).text for f in set(fps))
        texts["fingerprints"] = client.get("/api/fingerprints").text
        texts["export_json"] = client.get("/api/export?format=json").text
        texts["export_csv"] = client.get("/api/export?format=csv").text
    views[role] = texts
db = {name: json.dumps(table(name)) for name in
      ("requests_log", "rule_results", "alerts", "audit_events", "fingerprints", "decisions")}
print(json.dumps({"decoy_status": decoy_status, "replay_status": replay.status_code,
                  "replay_body": replay.text, "views": views, "db": db}))
"""


@pytest.fixture(scope="module")
def probe():
    return run_app_probe(_HTTP_SCRIPT, [path for path, _ in PATH_VARIANTS.values()])


SECRETS = ["LEAK-live-viewer"] + [secret for _, secret in PATH_VARIANTS.values()]


def test_requests_were_accepted(probe):
    assert probe["decoy_status"] == 200
    assert probe["replay_status"] == 200


@pytest.mark.parametrize("secret", SECRETS)
def test_path_secret_not_stored_in_any_table(probe, secret):
    found = [name for name, blob in probe["db"].items() if secret in blob]
    assert found == []


@pytest.mark.parametrize("secret", SECRETS)
def test_path_secret_not_served_or_exported(probe, secret):
    found = [f"{role}.{name}" for role, texts in probe["views"].items()
             for name, text in texts.items() if secret in text]
    if secret in probe["replay_body"]:
        found.append("replay_response")
    assert found == []


def test_viewer_request_list_hides_live_path_secret(probe):
    listing = probe["views"]["viewer"]["list"]
    assert "/api/v1/users/password=" in listing
    assert "LEAK-live-viewer" not in listing


# ---------- detection must be unchanged ----------

def _norm(path):
    return normalize_request(RawRequest(
        src_ip="10.9.1.1", method="GET", path=path, query={},
        headers=[("user-agent", "curl/8.0")], body_text=""))


def _run(tmp_path, paths):
    db = tmp_path / "detect.db"
    seed_db(db)
    out = None
    for path in paths:
        out = process_request(src_ip="10.9.1.2", method="GET", path=path, query={},
                              headers=[("user-agent", "curl/8.0")], body_text="", db_path=db)
    with db_session(db) as conn:
        rows = fetch_all(conn, "SELECT * FROM requests_log") + fetch_all(conn, "SELECT * FROM rule_results")
    return out, json.dumps(rows)


@pytest.mark.parametrize("path", [
    "/search/password=' OR '1'='1",
    "/x/token=<script>alert(1)</script>",
    "/files/secret=a/../../etc/passwd",
])
def test_injection_still_detected_through_raw_path(tmp_path, path):
    assert path.split("=", 1)[1] in _norm(path).raw_path  # raw_path keeps the input
    out, _ = _run(tmp_path, [path])
    assert "injection" in out["triggered_rules"]


def test_scanner_still_counts_paths_that_differ_only_in_the_secret(tmp_path):
    out, stored = _run(tmp_path, [f"/wp-admin/token=LEAK-scan-{i}" for i in range(4)])
    assert "scanner" in out["triggered_rules"]
    assert "LEAK-scan-" not in stored


def test_scanner_on_plain_sensitive_paths_unchanged(tmp_path):
    out, _ = _run(tmp_path, ["/.env", "/admin", "/wp-login.php", "/backup.zip"])
    assert "scanner" in out["triggered_rules"]


def test_enumeration_still_detected_under_a_secret_segment(tmp_path):
    out, stored = _run(tmp_path, [f"/api/token=LEAK-enum/{i}" for i in range(1, 6)])
    assert "enumeration" in out["triggered_rules"]
    assert "LEAK-enum" not in stored


@pytest.mark.parametrize("path", [
    "/.env", "/wp-login.php", "/api/v1/users/42", "/files/report.pdf",
    "/products/color=blue", "/docs/section:2", "/reset-password",
])
def test_paths_without_secrets_are_untouched(path):
    assert _norm(path).path == path
