import json

import pytest
from fastapi import HTTPException

from app.db.repo import db_session, fetch_all, fetch_one
from app.db.seed import seed_db
from app.pipeline import process_request


@pytest.fixture()
def db(tmp_path):
    path = tmp_path / "pipeline_test.db"
    seed_db(path)
    return path


def hit(db, path="/", method="GET", ip="10.0.0.1", ua="curl/8.0", query=None, body="", headers=None):
    hdrs = [("user-agent", ua)] + (headers or [])
    return process_request(src_ip=ip, method=method, path=path, query=query or {},
                           headers=hdrs, body_text=body, db_path=db)


def rows(db, sql, params=()):
    with db_session(db) as conn:
        return fetch_all(conn, sql, params)


def test_clean_request_is_logged_with_info_decision(db):
    out = hit(db, "/about")
    assert out["severity"] == "info" and out["alert_id"] is None
    assert rows(db, "SELECT * FROM requests_log WHERE request_id = ?", (out["request_id"],))
    assert rows(db, "SELECT severity FROM decisions WHERE request_id = ?", (out["request_id"],))[0]["severity"] == "info"
    assert len(rows(db, "SELECT * FROM rule_results WHERE request_id = ?", (out["request_id"],))) == 5


def test_fingerprint_stored_with_components(db):
    out = hit(db, "/a")
    hit(db, "/b")
    fp = rows(db, "SELECT * FROM fingerprints WHERE fingerprint_id = ?", (out["fingerprint_id"],))[0]
    assert fp["request_count"] == 2
    assert json.loads(fp["components_json"])["ua_family"] == "curl"


def test_injection_request_creates_alert_and_audit(db):
    out = hit(db, "/api/v1/users", query={"id": "' OR '1'='1"})
    assert "injection" in out["triggered_rules"] and out["alert_id"]
    alert = rows(db, "SELECT * FROM alerts WHERE id = ?", (out["alert_id"],))[0]
    assert alert["rule_id"] == "injection" and alert["status"] == "open"
    res = rows(db, "SELECT reason FROM rule_results WHERE request_id = ? AND rule_id = 'injection'", (out["request_id"],))[0]
    assert "sqli_tautology" in res["reason"]
    audit = rows(db, "SELECT action, target FROM audit_events WHERE action = 'ALERT_RAISED'")
    assert audit and audit[0]["target"] == out["fingerprint_id"]


def test_scanner_sequence_triggers_across_requests(db):
    last = None
    for p in ["/.env", "/admin", "/wp-login.php", "/backup.zip"]:
        last = hit(db, p)
    assert "scanner" in last["triggered_rules"]
    assert rows(db, "SELECT COUNT(*) AS n FROM alerts WHERE rule_id = 'scanner'")[0]["n"] >= 1


def test_other_actors_do_not_mix(db):
    for i, p in enumerate(["/.env", "/admin", "/wp-login.php", "/backup.zip"]):
        last = hit(db, p, ip=f"10.0.1.{i}")
    assert "scanner" not in last["triggered_rules"]


def test_duplicate_alert_is_suppressed(db):
    first = hit(db, "/x", query={"id": "' OR '1'='1"})
    second = hit(db, "/x", query={"id": "' OR '1'='1"})
    assert first["alert_id"] and second["alert_id"] is None


def test_secrets_never_reach_the_database(db):
    hit(db, "/wp-login.php", method="POST", body="log=a&pwd=SECRET-FORM-1",
        headers=[("authorization", "Bearer SECRET-BEARER-2")])
    hit(db, "/api/v1/login", method="POST", body='{"username": "u", "password": "SECRET-JSON-3"}',
        query={"token": "SECRET-QUERY-4"})
    dump = json.dumps(rows(db, "SELECT * FROM requests_log"))
    for secret in ("SECRET-FORM-1", "SECRET-BEARER-2", "SECRET-JSON-3", "SECRET-QUERY-4"):
        assert secret not in dump


def test_rule_config_from_database_is_used(db):
    with db_session(db) as conn:
        conn.execute("UPDATE rule_config SET enabled = 0 WHERE rule_id = 'injection'")
    out = hit(db, "/x", query={"id": "' OR '1'='1"})
    assert "injection" not in out["triggered_rules"]
    ids = {r["rule_id"] for r in rows(db, "SELECT rule_id FROM rule_results WHERE request_id = ?", (out["request_id"],))}
    assert "injection" not in ids


def test_invalid_input_becomes_clean_400(db):
    with pytest.raises(HTTPException) as exc:
        hit(db, "/" + "a" * 3000)
    assert exc.value.status_code == 400
    assert exc.value.detail["error"]["code"] == "VALIDATION_FAILED"
    assert rows(db, "SELECT COUNT(*) AS n FROM requests_log")[0]["n"] == 0