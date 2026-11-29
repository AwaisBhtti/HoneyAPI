"""T-final: malformed and oversized input, unauthorized and repeated requests,
safe failure, recovery after restart (D6)."""
import json
import os
import socket
import sqlite3
import subprocess
import sys
import time

import httpx
import pytest

from tests.conftest import FIXTURES, ROOT

MIB = 1024 * 1024


def _code(response):
    return response.json()["error"]["code"]


@pytest.fixture()
def analyst(login, replay):
    client, csrf = login("analyst")
    return client, csrf, lambda content, name="t.jsonl": replay(client, csrf, content, name)


# ---------- malformed input ----------

def test_malformed_fixture_offline_rejects_expected_lines(expected, record):
    from tools.evaluate import run_malformed

    out = run_malformed(expected["malformed.jsonl"])
    record("T-final", input="malformed.jsonl, offline engine",
           expected=f"lines {out['expected_rejected_lines']} rejected",
           actual=f"lines {out['rejected_lines']} rejected", evidence=["tools.evaluate.run_malformed"])
    assert out["result"] == "PASS"


def test_malformed_fixture_live_is_rejected_at_line_2(analyst, load_fixture, db, record):
    response = analyst[2](load_fixture("malformed.jsonl"), "malformed.jsonl")
    record("T-final", input="malformed.jsonl, live replay", expected="400 VALIDATION_FAILED at line 2",
           actual=f"{response.status_code} {response.json()['error']['message']}; "
                  f"{db.count('requests_log')} earlier line(s) stored",
           evidence=["POST /api/replay"])
    assert response.status_code == 400 and _code(response) == "VALIDATION_FAILED"
    assert "line 2" in response.json()["error"]["message"]


@pytest.mark.xfail(strict=True, reason="G-02 replay is not atomic: lines before the invalid one are stored")
def test_rejected_replay_stores_nothing(analyst, load_fixture, db):
    assert analyst[2](load_fixture("malformed.jsonl")).status_code == 400
    assert db.count("requests_log") == 0


@pytest.mark.xfail(strict=True, reason="G-02 a partly processed replay writes no FIXTURE_REPLAY audit event")
def test_partly_processed_replay_is_audited(analyst, load_fixture, audit_since):
    analyst[2](load_fixture("malformed.jsonl"))
    assert audit_since(action="FIXTURE_REPLAY")


BAD_CONTENT = {
    "invalid_json": b"{not json}",
    "array_line": b"[1, 2]",
    "string_line": b'"text"',
    "bad_method": b'{"method": "HACK", "path": "/x"}',
    "relative_path": b'{"path": "x"}',
    "missing_path": b'{"method": "GET"}',
    "long_path": json.dumps({"path": "/" + "a" * 2048}).encode(),
    "empty": b"",
    "blank_lines": b"\n  \n",
    "not_utf8": b'{"path": "/\xff\xfe"}',
}


@pytest.mark.parametrize("name", BAD_CONTENT)
def test_invalid_replay_content_is_400(analyst, db, name, record):
    response = analyst[2](BAD_CONTENT[name])
    record("T-final", input=f"replay content: {name}", expected="400 VALIDATION_FAILED, nothing stored",
           actual=f"{response.status_code} {_code(response)}, {db.count('requests_log')} stored",
           evidence=["POST /api/replay"])
    assert response.status_code == 400 and _code(response) == "VALIDATION_FAILED"
    assert db.count("requests_log") == 0


@pytest.mark.parametrize("filename", ["t.txt", "t.json", "t.jsonl.exe", "jsonl"])
def test_unsupported_extension_is_400(analyst, db, filename):
    response = analyst[2](b'{"path": "/x"}', filename)
    assert response.status_code == 400 and _code(response) == "VALIDATION_FAILED"
    assert db.count("requests_log") == 0


def test_replay_without_file_is_422(analyst, post_csrf):
    response = post_csrf(analyst[0], analyst[1], "/api/replay")
    assert response.status_code == 422 and _code(response) == "VALIDATION_FAILED"


def test_deeply_nested_json_line_fails_safely(raw_client, passwords, db):
    login = raw_client.post("/console/login", json={"username": "analyst", "password": passwords["analyst"]})
    line = b'{"path": "/x", "body": ' + b"[" * 100000 + b"]" * 100000 + b"}"
    response = raw_client.post("/api/replay", headers={"X-CSRF-Token": login.json()["csrf_token"]},
                               files={"file": ("d.jsonl", line, "text/plain")})
    assert response.status_code in (400, 500)
    assert "Traceback" not in response.text and raw_client.get("/health").status_code == 200


# ---------- oversized input ----------

@pytest.mark.parametrize("path", ["/wp-login.php", "/api/v1/login"])
def test_oversized_decoy_body_is_413(anon, db, path, record):
    response = anon.post(path, content=b"x" * (MIB + 1))
    record("T-final", input=f"POST {path} with 1 MiB + 1 byte body", expected="413 PAYLOAD_TOO_LARGE, not stored",
           actual=f"{response.status_code} {_code(response)}, {db.count('requests_log')} stored", evidence=["decoy"])
    assert response.status_code == 413 and _code(response) == "PAYLOAD_TOO_LARGE"
    assert db.count("requests_log") == 0


def test_oversized_chunked_decoy_body_is_413(anon, db, record):
    response = anon.post("/api/v1/login", content=(b"x" * 65536 for _ in range(17)))
    assert "content-length" not in response.request.headers
    record("T-final", input="chunked POST over 1 MiB without Content-Length",
           expected="413 PAYLOAD_TOO_LARGE, not stored",
           actual=f"{response.status_code} {_code(response)}, {db.count('requests_log')} stored",
           evidence=["rejected by the decoy handler after reading (G-16)"])
    assert response.status_code == 413 and db.count("requests_log") == 0


def test_body_at_the_limit_is_accepted(anon):
    assert anon.post("/api/v1/login", content=b"x" * MIB).status_code == 401


@pytest.mark.parametrize("filename", ["big.jsonl", "big.txt"])
def test_oversized_replay_upload_is_413(analyst, db, filename, record):
    """The global Content-Length cap answers before the extension is checked."""
    response = analyst[2](b"x" * (MIB + 1), filename)
    record("T-final", input=f"replay upload {filename} over 1 MiB", expected="413 PAYLOAD_TOO_LARGE",
           actual=f"{response.status_code} {_code(response)}", evidence=["POST /api/replay"])
    assert response.status_code == 413 and _code(response) == "PAYLOAD_TOO_LARGE"
    assert db.count("requests_log") == 0


@pytest.mark.xfail(strict=True, reason="G-16 chunked bodies to JSON endpoints are not capped")
def test_oversized_chunked_login_body_is_413(anon):
    body = [b'{"username": "admin", "password": "x", "pad": "'] + [b"x" * 65536] * 17 + [b'"}']
    response = anon.post("/console/login", content=iter(body), headers={"content-type": "application/json"})
    assert response.status_code == 413


# ---------- unauthorized requests ----------

PROTECTED = ["/api/requests", "/api/requests/x", "/api/fingerprints", "/api/fingerprints/x/timeline",
             "/api/alerts", "/api/stats", "/api/export", "/api/admin/rules/injection", "/api/admin/audit",
             "/console/me"]


@pytest.mark.parametrize("role", [None, "viewer"])
def test_unauthorized_requests_get_generic_errors(anon, login, load_fixture, db, role, record):
    anon.get("/api/v1/users", params={"id": "' OR '1'='1"})
    client = login(role)[0] if role else anon
    denied = PROTECTED if role is None else [
        u for u in PROTECTED if u not in ("/api/requests", "/api/alerts", "/api/stats", "/console/me")]
    responses = [client.get(u) for u in denied] + [
        client.post("/api/replay", files={"file": ("a.jsonl", load_fixture("normal.jsonl"), "text/plain")}),
        client.put("/api/admin/rules/injection", json={}),
        client.delete("/api/admin/users/x"),
    ]
    codes = sorted({r.status_code for r in responses})
    wanted = 401 if role is None else 403
    record("T-final", input=f"{len(responses)} protected calls as {role or 'unauthenticated'}",
           expected=f"all {wanted} with a generic error body",
           actual=f"status codes {codes}", evidence=["see also tests/test_d_rbac.py"])
    # An invalid body may be reported (422) only after authentication has been refused.
    assert codes == [wanted]
    for r in responses:
        assert list(r.json()) == ["error"] and set(r.json()["error"]) == {"code", "message"}
        assert "OR '1'" not in r.text
    assert db.count("requests_log") == 1


# ---------- repeated submission ----------

def test_repeated_replay_is_consistent_and_alerts_are_deduplicated(analyst, load_fixture, db, record):
    first = analyst[2](load_fixture("t1_scanner.jsonl"))
    alerts_first = db.count("alerts")
    second = analyst[2](load_fixture("t1_scanner.jsonl"))
    new_alerts = db.count("alerts") - alerts_first
    ids = [r["request_id"] for body in (first, second) for r in body.json()["results"]]
    record("T-final", input="t1_scanner.jsonl replayed twice",
           expected="both 200, unique request ids, second run raises fewer alerts, counts add up",
           actual=f"{first.status_code} and {second.status_code}; {len(set(ids))} unique ids of {len(ids)}; "
                  f"alerts {alerts_first} then {new_alerts}; rows {db.count('requests_log')}",
           evidence=["POST /api/replay"])
    assert first.status_code == second.status_code == 200
    assert len(set(ids)) == len(ids) == db.count("requests_log") == db.count("decisions") == 20
    assert db.count("rule_results") == 100
    assert alerts_first > 0 and new_alerts < alerts_first
    assert sum(r["request_count"] for r in db.rows("SELECT request_count FROM fingerprints")) == 20


def test_replay_rate_limit(analyst, record):
    codes = [analyst[2](b'{"path": "/r"}').status_code for _ in range(11)]
    record("T-final", input="11 replays within 60 s", expected="ten 200 then 429 RATE_LIMITED",
           actual=f"status codes {codes}", evidence=["in-memory limiter"])
    assert codes == [200] * 10 + [429]
    assert _code(analyst[2](b'{"path": "/r"}')) == "RATE_LIMITED"


# ---------- safe failure ----------

def test_internal_failure_is_safe_and_atomic(raw_client, db, monkeypatch, record):
    import app.pipeline

    def explode(*args, **kwargs):
        raise RuntimeError("secret-internal-detail C:/internal/path")

    with monkeypatch.context() as patched:
        patched.setattr(app.pipeline, "evaluate_rules", explode)
        response = raw_client.get("/admin")
    stored = {t: db.count(t) for t in ("requests_log", "fingerprints", "rule_results", "decisions", "alerts")}
    after = raw_client.get("/admin")
    record("T-final", input="decoy hit while the rule engine raises",
           expected="500 INTERNAL generic message, no partial rows, server keeps serving",
           actual=f"{response.status_code} {response.json()}; rows {sum(stored.values())}; "
                  f"next request {after.status_code}",
           evidence=["monkeypatched app.pipeline.evaluate_rules"])
    assert response.status_code == 500
    assert response.json() == {"error": {"code": "INTERNAL", "message": "An internal error occurred"}}
    assert set(stored.values()) == {0}
    assert after.status_code == 401 and db.count("requests_log") == 1


def test_failure_late_in_the_pipeline_rolls_back_everything(raw_client, db, monkeypatch):
    import app.pipeline

    def explode(*args, **kwargs):
        raise RuntimeError("boom")

    with monkeypatch.context() as patched:
        patched.setattr(app.pipeline, "insert_audit_event", explode)  # after all other inserts
        response = raw_client.get("/api/v1/users", params={"id": "' OR '1'='1"})
    assert response.status_code == 500 and "boom" not in response.text
    assert db.count("requests_log") == db.count("alerts") == db.count("fingerprints") == 0


# ---------- recovery after restart ----------

def _free_port():
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        return sock.getsockname()[1]


class Server:
    def __init__(self, env, port):
        self.env, self.url = env, f"http://127.0.0.1:{port}"
        self.cmd = [sys.executable, "-m", "uvicorn", "app.main:app", "--host", "127.0.0.1", "--port", str(port)]

    def __enter__(self):
        self.process = subprocess.Popen(self.cmd, cwd=ROOT, env=self.env,
                                        stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        deadline = time.time() + 40
        while time.time() < deadline:
            assert self.process.poll() is None, "server exited during startup"
            try:
                if httpx.get(self.url + "/health", timeout=1).status_code == 200:
                    return self
            except httpx.HTTPError:
                time.sleep(0.2)
        self.__exit__()
        raise AssertionError("server did not start")

    def __exit__(self, *exc):
        self.process.terminate()
        self.process.wait(timeout=20)


SNAPSHOT = ["SELECT * FROM users ORDER BY id", "SELECT * FROM rule_config ORDER BY rule_id",
            "SELECT * FROM decoy_endpoints ORDER BY id", "SELECT * FROM requests_log ORDER BY request_id",
            "SELECT * FROM alerts ORDER BY id", "SELECT * FROM audit_events ORDER BY id"]


def _snapshot(path):
    conn = sqlite3.connect(path)
    try:
        return [conn.execute(sql).fetchall() for sql in SNAPSHOT]
    finally:
        conn.close()


def test_state_survives_a_restart(tmp_path, passwords, load_fixture, record):
    db_path = str(tmp_path / "restart.db")
    env = dict(os.environ, HONEYAPI_DB_PATH=db_path)
    port = _free_port()
    files = {"file": ("t4.jsonl", load_fixture("t4_injection.jsonl"), "text/plain")}

    with Server(env, port) as server, httpx.Client(base_url=server.url) as client:
        login = client.post("/console/login", json={"username": "admin", "password": passwords["admin"]})
        headers = {"X-CSRF-Token": login.json()["csrf_token"]}
        assert client.get("/admin").status_code == 401
        assert client.post("/api/replay", files=files, headers=headers).status_code == 200
        rule = {"enabled": True, "threshold": 7.0, "window_s": 20, "confirm": True}
        assert client.put("/api/admin/rules/rate_spike", json=rule, headers=headers).status_code == 200
        user = {"username": "restart-user", "password": "Restart-Pass-123", "role": "viewer"}
        assert client.post("/api/admin/users", json=user, headers=headers).status_code == 201
        codes = [client.post("/api/replay", files=files, headers=headers).status_code for _ in range(10)]
        assert codes[-1] == 429
        cookies = dict(client.cookies)

    before = _snapshot(db_path)
    # A different password in the environment must not reset existing accounts.
    env["HONEYAPI_ADMIN_PASSWORD"] = "Changed-After-Seed-1"

    with Server(env, port) as server, httpx.Client(base_url=server.url, cookies=cookies) as client:
        after = _snapshot(db_path)
        session = client.get("/console/me")
        limited = client.post("/api/replay", files=files,
                              headers={"X-CSRF-Token": session.json()["csrf_token"]})
        old_password = client.post("/console/login", json={"username": "admin", "password": passwords["admin"]})
        audit = {e["action"] for e in client.get("/api/admin/audit").json()["items"]}

    conn = sqlite3.connect(db_path)
    try:
        with pytest.raises(sqlite3.DatabaseError, match="append-only"):
            conn.execute("DELETE FROM audit_events")
    finally:
        conn.close()
    record("T-final", input="uvicorn stopped and started on the same database",
           expected="rows intact, seeding idempotent, session valid, limiter reset, audit kept and protected",
           actual=f"tables unchanged: {before == after}; session {session.status_code}; "
                  f"replay after restart {limited.status_code}; original password {old_password.status_code}; "
                  f"users {len(after[0])}, rules {len(after[1])}, decoys {len(after[2])}",
           evidence=["subprocess uvicorn", f"audit actions before restart visible: "
                     f"{sorted(audit & {'RULE_UPDATE', 'USER_CREATE', 'FIXTURE_REPLAY'})}"])
    assert before == after
    assert (len(after[0]), len(after[1]), len(after[2])) == (4, 5, 8)
    assert session.status_code == 200 and limited.status_code == 200
    assert old_password.status_code == 200
    assert {"RULE_UPDATE", "USER_CREATE", "FIXTURE_REPLAY"} <= audit
