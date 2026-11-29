"""FR-1 fake endpoints and FR-2 synthetic data (D4)."""
import json
import os
import re
import sqlite3
import time

import httpx
import pytest

from tests.test_d_tfinal import Server, _free_port

TAG = re.compile(r"HNY-[0-9a-f]{8}")

DECOYS = [  # method, path, status, decoy id, body marker
    ("GET", "/wp-login.php", 200, "decoy-wp-login-get", "wp-login"),
    ("POST", "/wp-login.php", 401, "decoy-wp-login-post", "invalid_credentials"),
    ("GET", "/admin", 401, "decoy-admin", "login_required"),
    ("GET", "/.env", 200, "decoy-env", "DB_HOST=10.0.0.12"),
    ("GET", "/api/v1/users", 200, "decoy-users-list", '"users"'),
    ("GET", "/api/v1/users/42", 200, "decoy-users-id", '"user"'),
    ("POST", "/api/v1/login", 401, "decoy-api-login", "unauthorized"),
    ("GET", "/backup.zip", 200, "decoy-backup", "SYNTHETIC_BACKUP"),
]


@pytest.mark.parametrize("method,path,status,decoy_id,marker", DECOYS)
def test_decoy_returns_configured_response_and_logs_hit(anon, db, method, path, status, decoy_id, marker):
    response = anon.request(method, path)
    assert response.status_code == status
    assert marker in response.text
    rows = db.rows("SELECT * FROM requests_log")
    assert len(rows) == 1
    assert (rows[0]["method"], rows[0]["path"], rows[0]["decoy_id"]) == (method, path, decoy_id)
    assert db.one("SELECT * FROM decisions WHERE request_id = ?", (rows[0]["request_id"],))


def test_decoys_need_no_authentication_and_set_no_cookie(anon):
    response = anon.get("/.env")
    assert response.status_code == 200 and "set-cookie" not in response.headers


def test_health(anon, db):
    assert anon.get("/health").json() == {"status": "ok"}
    assert db.count("requests_log") == 0


def test_disabled_decoy_is_not_served(anon, db):
    db.run("UPDATE decoy_endpoints SET enabled = 0 WHERE id = 'decoy-env'")
    try:
        response = anon.get("/.env")
        assert response.status_code == 404
        assert response.json()["error"]["code"] == "NOT_FOUND"
        assert db.count("requests_log") == 0
    finally:
        db.run("UPDATE decoy_endpoints SET enabled = 1 WHERE id = 'decoy-env'")


def test_unmatched_nested_id_is_not_a_decoy(anon):
    assert anon.get("/api/v1/users/1/keys").status_code == 404


def test_fr2_responses_are_static_fake_data_without_real_secrets(anon, passwords, db):
    first = [anon.request(m, p).text for m, p, *_ in DECOYS]
    second = [anon.request(m, p).text for m, p, *_ in DECOYS]
    assert first == second
    blob = "".join(first)
    assert not any(password in blob for password in passwords.values())
    assert all(row["pw_hash"] not in blob for row in db.rows("SELECT pw_hash FROM users"))


def test_fr2_decoy_response_carries_a_tripwire_record(anon, db):
    bodies = [anon.request(m, p).text for m, p, *_ in DECOYS]
    assert all(TAG.search(body) for body in bodies)
    assert db.count("synthetic_records") > 0


# ---------- FR-2 synthetic records ----------

SERVED = {  # decoy id -> kinds of the records its response must carry
    "decoy-wp-login-get": ["token"],
    "decoy-wp-login-post": ["token"],
    "decoy-admin": ["token"],
    "decoy-env": ["credential", "token"],
    "decoy-users-list": ["user", "user", "user"],
    "decoy-users-id": ["user"],
    "decoy-api-login": ["token"],
    "decoy-backup": ["credential"],
}
JSON_FIELDS = {  # decoy id -> field of the JSON body holding the record(s)
    "decoy-wp-login-get": "nonce",
    "decoy-wp-login-post": "request_token",
    "decoy-admin": "session",
    "decoy-users-list": "users",
    "decoy-users-id": "user",
    "decoy-api-login": "request_token",
}


def _records(db):
    return db.rows("SELECT * FROM synthetic_records ORDER BY id")


def _hit_all(client):
    return [client.request(method, path) for method, path, *_ in DECOYS]


@pytest.mark.parametrize("method,path,status,decoy_id,marker", DECOYS)
def test_fr2_each_decoy_keeps_status_and_shape_and_serves_stored_records(
        anon, db, method, path, status, decoy_id, marker):
    response = anon.request(method, path)
    assert response.status_code == status and marker in response.text
    records = _records(db)
    assert sorted(r["kind"] for r in records) == sorted(SERVED[decoy_id])
    for row in records:
        payload = json.loads(row["payload_json"])
        assert payload["tripwire_tag"] == row["tripwire_tag"] and TAG.fullmatch(row["tripwire_tag"])
        assert payload["kind"] == row["kind"] and payload["synthetic"] is True
        assert row["tripwire_tag"] in response.text and row["created_at"] > 0
    if decoy_id in JSON_FIELDS:
        assert response.headers["content-type"].startswith("application/json")
        served = response.json()[JSON_FIELDS[decoy_id]]
        served = served if isinstance(served, list) else [served]
        by_tag = sorted(served, key=lambda r: r["tripwire_tag"])
        stored = sorted((json.loads(r["payload_json"]) for r in records), key=lambda r: r["tripwire_tag"])
        assert by_tag == stored
    else:
        assert response.headers["content-type"].startswith("text/plain")
        template = db.one("SELECT response_template FROM decoy_endpoints WHERE id = ?", (decoy_id,))
        assert response.text.startswith(template["response_template"])


def test_fr2_all_three_kinds_are_served(anon, db):
    _hit_all(anon)
    assert {r["kind"] for r in _records(db)} == {"user", "token", "credential"}


def test_fr2_env_file_stays_key_value_text(anon):
    lines = [x for x in anon.get("/.env").text.splitlines() if x]
    assert all(re.fullmatch("[A-Z_]+=[^ ]+", x) for x in lines)
    values = dict(x.split("=", 1) for x in lines)
    assert values["APP_ENV"] == "production" and values["DB_HOST"] == "10.0.0.12"
    assert values["DB_PASSWORD"].startswith("FAKE-HNY-") and values["API_TOKEN"].startswith("FAKE-HNY-")
    assert values["DB_SERVICE_HOST"].endswith(".example.test")


def test_fr2_records_are_clearly_synthetic(anon, db):
    _hit_all(anon)
    for row in _records(db):
        payload = json.loads(row["payload_json"])
        if row["kind"] == "user":
            assert payload["email"].endswith("@example.test")
        elif row["kind"] == "token":
            assert payload["token"].startswith("FAKE-" + row["tripwire_tag"])
        else:
            assert payload["password"].startswith("FAKE-" + row["tripwire_tag"])
            assert payload["host"].endswith(".example.test")


def test_fr2_same_record_is_stored_once(anon, db):
    _hit_all(anon)
    first = _records(db)
    for _ in range(3):
        assert all(r.status_code < 500 for r in _hit_all(anon))
    assert _records(db) == first
    assert len({r["tripwire_tag"] for r in first}) == len(first)


def test_fr2_output_does_not_depend_on_time_or_stored_state(anon, db):
    first = [r.text for r in _hit_all(anon)]
    tags = [r["tripwire_tag"] for r in _records(db)]
    db.run("DELETE FROM synthetic_records")  # as on a fresh database
    time.sleep(0.05)
    assert [r.text for r in _hit_all(anon)] == first
    assert [r["tripwire_tag"] for r in _records(db)] == tags


def test_fr2_each_user_id_has_its_own_record(anon, db):
    one = anon.get("/api/v1/users/1").json()["user"]
    two = anon.get("/api/v1/users/2").json()["user"]
    assert (one["id"], two["id"]) == (1, 2) and one["tripwire_tag"] != two["tripwire_tag"]
    assert anon.get("/api/v1/users/1").json()["user"] == one
    assert db.count("synthetic_records") == 2


def test_fr2_user_list_matches_the_individual_records(anon, db):
    listed = anon.get("/api/v1/users").json()["users"]
    assert [u["id"] for u in listed] == [1, 2, 3]
    for user in listed:
        assert anon.get(f"/api/v1/users/{user['id']}").json()["user"] == user
    assert db.count("synthetic_records") == 3


@pytest.mark.parametrize("item", ["0", "007", "-1", "abc", "1000000", "99999999999999999999", "1e3",
                                  "%00", "%D9%A1", "'%20OR%201=1"])
def test_fr2_invalid_user_id_gets_the_template_and_stores_nothing(anon, db, item):
    response = anon.get(f"/api/v1/users/{item}")
    assert response.status_code == 200 and response.json() == {"user": {}}
    assert db.count("synthetic_records") == 0


def test_fr2_taken_tripwire_tag_does_not_break_serving(anon, db):
    tag = anon.get("/api/v1/users/7").json()["user"]["tripwire_tag"]
    db.run("DELETE FROM synthetic_records")
    db.run("INSERT INTO synthetic_records VALUES ('other', 'user', '{}', ?, 1)", (tag,))
    first = anon.get("/api/v1/users/7")
    assert first.status_code == 200 and first.json()["user"]["tripwire_tag"] != tag
    assert anon.get("/api/v1/users/7").json() == first.json()
    assert db.count("synthetic_records") == 2


def test_fr2_nothing_is_stored_when_the_request_fails(raw_client, db, monkeypatch):
    import app.pipeline

    def explode(*args, **kwargs):
        raise RuntimeError("boom")

    with monkeypatch.context() as patched:
        patched.setattr(app.pipeline, "evaluate_rules", explode)
        assert raw_client.get("/.env").status_code == 500
    assert db.count("synthetic_records") == 0


def test_fr2_disabled_decoy_and_replay_store_nothing(anon, login, replay, db):
    db.run("UPDATE decoy_endpoints SET enabled = 0 WHERE id = 'decoy-env'")
    try:
        assert anon.get("/.env").status_code == 404
    finally:
        db.run("UPDATE decoy_endpoints SET enabled = 1 WHERE id = 'decoy-env'")
    client, csrf = login("analyst")
    assert replay(client, csrf, [{"path": "/.env"}]).status_code == 200
    assert db.count("synthetic_records") == 0


def test_fr2_records_hold_nothing_the_client_sent(anon, db, expected):
    sent = expected["t6_privacy.jsonl"]["forbidden_strings"]
    for method, path, *_ in DECOYS:
        anon.request(method, path, params={"token": sent[1]},
                     headers={"Authorization": "Bearer " + sent[0], "X-API-Key": sent[5]},
                     content="password=" + sent[2])
    stored = json.dumps(_records(db))
    assert db.count("synthetic_records") > 0
    assert [s for s in sent if s in stored] == []


def test_fr2_records_are_not_exposed_by_console_apis(anon, login, db):
    _hit_all(anon)
    tags = [r["tripwire_tag"] for r in _records(db)]
    assert tags
    admin, _ = login("admin")
    urls = ["/api/requests", "/api/alerts", "/api/stats", "/api/fingerprints", "/api/export?format=json",
            "/api/admin/audit"]
    blob = "".join(admin.get(u).text for u in urls)
    assert [t for t in tags if t in blob] == []


def test_fr2_records_survive_a_restart_without_duplicates(tmp_path):
    db_path = str(tmp_path / "fr2.db")
    env = dict(os.environ, HONEYAPI_DB_PATH=db_path)

    def serve_all():
        with Server(env, _free_port()) as server:
            bodies = [httpx.request(m, server.url + p, timeout=10).text for m, p, *_ in DECOYS]
        conn = sqlite3.connect(db_path)
        try:
            return bodies, conn.execute("SELECT * FROM synthetic_records ORDER BY id").fetchall()
        finally:
            conn.close()

    first_bodies, first_rows = serve_all()
    second_bodies, second_rows = serve_all()
    assert first_rows and second_rows == first_rows
    assert second_bodies == first_bodies
