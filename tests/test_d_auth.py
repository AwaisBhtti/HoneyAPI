"""Authentication, lockout and sessions (D4)."""
import time

import pytest

COOKIE = "honeyapi_session"
GENERIC = {"code": "AUTH_REQUIRED", "message": "Invalid credentials"}


def _attempt(client, username, password):
    return client.post("/console/login", json={"username": username, "password": password})


def _fail(client, times, username="analyst"):
    return [_attempt(client, username, "wrong-password").status_code for _ in range(times)]


@pytest.mark.parametrize("role", ["admin", "analyst", "viewer"])
def test_login_success(anon, passwords, role):
    response = _attempt(anon, role, passwords[role])
    assert response.status_code == 200
    body = response.json()
    assert body["username"] == role and body["role"] == role and body["csrf_token"]
    assert set(body) == {"username", "role", "csrf_token"}


def test_wrong_password_and_unknown_user_give_the_same_message(anon):
    wrong = _attempt(anon, "admin", "wrong-password")
    unknown = _attempt(anon, "nobody-here", "wrong-password")
    for response in (wrong, unknown):
        assert response.status_code == 401
        assert response.json()["error"] == GENERIC
        assert COOKIE not in response.cookies


@pytest.mark.parametrize("payload", [{}, {"username": "admin"}, {"username": "", "password": "x"},
                                     {"username": "a" * 65, "password": "x"},
                                     {"username": "admin", "password": "x" * 257}])
def test_invalid_login_body_is_422(anon, payload):
    response = anon.post("/console/login", json=payload)
    assert response.status_code == 422
    assert response.json()["error"]["code"] == "VALIDATION_FAILED"


def test_lockout_on_fifth_wrong_attempt(anon, db, passwords):
    assert _fail(anon, 5) == [401, 401, 401, 401, 429]
    locked = _attempt(anon, "analyst", passwords["analyst"])
    assert locked.status_code == 429
    assert locked.json()["error"]["code"] == "RATE_LIMITED"
    row = db.one("SELECT failed_logins, locked_until FROM users WHERE username = 'analyst'")
    assert row["failed_logins"] == 5
    assert time.time() + 50 < row["locked_until"] <= time.time() + 60


def test_lockout_is_per_account(anon, passwords):
    _fail(anon, 5)
    assert _attempt(anon, "admin", passwords["admin"]).status_code == 200


def test_success_resets_the_failure_counter(anon, db, passwords):
    _fail(anon, 4)
    assert _attempt(anon, "analyst", passwords["analyst"]).status_code == 200
    assert db.one("SELECT failed_logins FROM users WHERE username = 'analyst'")["failed_logins"] == 0
    assert _fail(anon, 4) == [401] * 4


def test_login_works_again_after_lock_expires(anon, db, passwords):
    _fail(anon, 5)
    db.run("UPDATE users SET locked_until = ? WHERE username = 'analyst'", (time.time() - 1,))
    assert _attempt(anon, "analyst", passwords["analyst"]).status_code == 200


@pytest.mark.xfail(strict=True, reason="G-05 locked account answers 429 while an unknown user answers 401")
def test_locked_account_is_indistinguishable_from_unknown_user(anon):
    _fail(anon, 5)
    existing = _attempt(anon, "analyst", "wrong-password")
    for _ in range(5):
        unknown = _attempt(anon, "nobody-here", "wrong-password")
    assert existing.status_code == unknown.status_code


@pytest.mark.xfail(strict=True, reason="G-05 failed_logins is not reset when the lock expires")
def test_one_wrong_attempt_after_lock_expiry_does_not_relock(anon, db):
    _fail(anon, 5)
    db.run("UPDATE users SET locked_until = ? WHERE username = 'analyst'", (time.time() - 1,))
    assert _attempt(anon, "analyst", "wrong-password").status_code == 401


def test_session_cookie_flags(anon, passwords):
    header = _attempt(anon, "admin", passwords["admin"]).headers["set-cookie"].lower()
    assert header.startswith(COOKIE + "=")
    for flag in ("httponly", "samesite=lax", "path=/", "max-age=1800"):
        assert flag in header


@pytest.mark.xfail(strict=True, reason="G-19 session cookie has no Secure flag (plain HTTP on localhost)")
def test_session_cookie_is_secure(anon, passwords):
    header = _attempt(anon, "admin", passwords["admin"]).headers["set-cookie"].lower()
    assert "; secure" in header


def test_session_id_is_random_and_server_generated(anon, passwords):
    anon.cookies.set(COOKIE, "attacker-chosen-id")
    first = _attempt(anon, "admin", passwords["admin"]).cookies[COOKIE]
    second = _attempt(anon, "admin", passwords["admin"]).cookies[COOKIE]
    assert first != second and len(first) == 64 and first != "attacker-chosen-id"


def test_forged_session_cookie_is_rejected(anon):
    anon.cookies.set(COOKIE, "0" * 64)
    assert anon.get("/console/me").status_code == 401


def test_expired_session_is_rejected(login, db):
    client, _ = login("analyst")
    db.run("UPDATE sessions SET expires_at = ?", (time.time() - 1,))
    response = client.get("/api/requests")
    assert response.status_code == 401
    assert response.json()["error"]["code"] == "AUTH_REQUIRED"


def test_idle_expiry_slides_forward(login, db):
    client, _ = login("analyst")
    db.run("UPDATE sessions SET expires_at = ?", (time.time() + 5,))
    assert client.get("/console/me").status_code == 200
    assert db.one("SELECT expires_at FROM sessions")["expires_at"] > time.time() + 1700


def test_logout_revokes_the_session(login, post_csrf, db):
    client, csrf = login("analyst")
    session_id = client.cookies[COOKIE]
    assert post_csrf(client, csrf, "/console/logout").json() == {"status": "logged_out"}
    assert db.one("SELECT revoked FROM sessions WHERE id = ?", (session_id,))["revoked"] == 1
    client.cookies.set(COOKIE, session_id)  # replay the old cookie
    assert client.get("/console/me").status_code == 401


def test_passwords_are_stored_hashed(db, clean, passwords):
    for row in db.rows("SELECT username, pw_hash FROM users"):
        assert row["pw_hash"].startswith(("$argon2", "$2"))
        assert passwords[row["username"]] not in row["pw_hash"]
