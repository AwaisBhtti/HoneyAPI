"""FR-1 fake endpoints and FR-2 synthetic data (D4)."""
import pytest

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


@pytest.mark.xfail(strict=True, reason="G-01 decoys do not serve tripwire records and synthetic_records is never written")
def test_fr2_decoy_response_carries_a_tripwire_record(anon, db):
    bodies = [anon.request(m, p).text for m, p, *_ in DECOYS]
    assert any("HNY-" in body for body in bodies)
    assert db.count("synthetic_records") > 0
