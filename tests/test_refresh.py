from helpers import PASSWORD, login, register, verified_patient

from app.core import config, security

EMAIL = "pat@example.com"


def _setup_verified(client, mail, email=EMAIL):
    register(client, email)
    client.post("/auth/verify-email", json={"email": email, "otp": mail.last_code(email)})


def test_login_sets_httponly_refresh_and_csrf_cookies(client, mail):
    _setup_verified(client, mail)
    res = login(client, EMAIL)
    assert res.status_code == 200
    body = res.json()
    assert body["accessToken"]
    assert body["csrfToken"]
    assert "refreshToken" not in body
    assert "refresh_token" not in body

    set_cookies = res.headers.get_list("set-cookie")
    refresh_cookie = next(c for c in set_cookies if c.startswith("refresh_token="))
    csrf_cookie = next(c for c in set_cookies if c.startswith("csrf_token="))
    assert "HttpOnly" in refresh_cookie
    assert "SameSite=lax" in refresh_cookie
    assert "Path=/auth" in refresh_cookie
    assert "HttpOnly" not in csrf_cookie


def test_expired_access_token_401_then_refresh_succeeds(client, mail, monkeypatch):
    _setup_verified(client, mail)
    t0 = 1_700_000_000.0
    monkeypatch.setattr(security, "now", lambda: t0)

    res = login(client, EMAIL)
    access_1 = res.json()["accessToken"]
    csrf_1 = res.json()["csrfToken"]

    assert client.get("/orders", headers={"Authorization": f"Bearer {access_1}"}).status_code == 200

    # Advance past access token TTL (15m), still within refresh TTL (7d)
    monkeypatch.setattr(security, "now", lambda: t0 + config.ACCESS_TOKEN_EXPIRES_MINUTES * 60 + 1)
    assert client.get("/orders", headers={"Authorization": f"Bearer {access_1}"}).status_code == 401

    refreshed = client.post("/auth/refresh", headers={"X-CSRF-Token": csrf_1})
    assert refreshed.status_code == 200
    access_2 = refreshed.json()["accessToken"]
    assert access_2 != access_1
    assert client.get("/orders", headers={"Authorization": f"Bearer {access_2}"}).status_code == 200


def test_refresh_and_logout_require_valid_csrf(client, mail):
    _setup_verified(client, mail)
    res = login(client, EMAIL)
    csrf = res.json()["csrfToken"]

    assert client.post("/auth/refresh").status_code == 403
    assert client.post("/auth/refresh", headers={"X-CSRF-Token": "wrong"}).status_code == 403
    assert client.post("/auth/logout").status_code == 403
    assert client.post("/auth/logout", headers={"X-CSRF-Token": "wrong"}).status_code == 403

    assert client.post("/auth/logout", headers={"X-CSRF-Token": csrf}).status_code == 200


def test_refresh_rotation_and_reuse_detection_revokes_chain(client, mail):
    _setup_verified(client, mail)
    r1_res = login(client, EMAIL)
    r1_token = r1_res.cookies.get("refresh_token")
    csrf_1 = r1_res.json()["csrfToken"]

    # Rotate R1 -> R2
    r2_res = client.post("/auth/refresh", headers={"X-CSRF-Token": csrf_1})
    assert r2_res.status_code == 200
    r2_token = r2_res.cookies.get("refresh_token")
    csrf_2 = r2_res.json()["csrfToken"]
    assert r2_token and r2_token != r1_token

    # Replay retired R1 -> 401 and revokes entire family (including R2)
    client.cookies.clear()
    client.cookies.set("refresh_token", r1_token, path="/auth")
    client.cookies.set("csrf_token", csrf_1, path="/")
    replay = client.post("/auth/refresh", headers={"X-CSRF-Token": csrf_1})
    assert replay.status_code == 401
    assert "reuse" in replay.json()["detail"].lower()

    # Legitimate R2 is now revoked too
    client.cookies.clear()
    client.cookies.set("refresh_token", r2_token, path="/auth")
    client.cookies.set("csrf_token", csrf_2, path="/")
    after_revoke = client.post("/auth/refresh", headers={"X-CSRF-Token": csrf_2})
    assert after_revoke.status_code == 401


def test_expired_refresh_token_is_rejected(client, mail, monkeypatch):
    _setup_verified(client, mail)
    t0 = 1_700_000_000.0
    monkeypatch.setattr(security, "now", lambda: t0)

    csrf = login(client, EMAIL).json()["csrfToken"]
    monkeypatch.setattr(
        security, "now", lambda: t0 + config.REFRESH_TOKEN_EXPIRES_DAYS * 86400 + 1
    )
    res = client.post("/auth/refresh", headers={"X-CSRF-Token": csrf})
    assert res.status_code == 401


def test_logout_revokes_chain_and_clears_cookies(client, mail):
    _setup_verified(client, mail)
    res = login(client, EMAIL)
    r1 = res.cookies.get("refresh_token")
    csrf = res.json()["csrfToken"]

    logout_res = client.post("/auth/logout", headers={"X-CSRF-Token": csrf})
    assert logout_res.status_code == 200
    assert client.cookies.get("refresh_token") is None
    assert client.cookies.get("csrf_token") is None
    assert client.post("/auth/refresh", headers={"X-CSRF-Token": csrf}).status_code == 403

    # Even if attacker replays the old cookie with matching CSRF, it is revoked
    client.cookies.clear()
    client.cookies.set("refresh_token", r1, path="/auth")
    client.cookies.set("csrf_token", csrf, path="/")
    replay = client.post("/auth/refresh", headers={"X-CSRF-Token": csrf})
    assert replay.status_code == 401


def test_change_and_reset_password_revoke_refresh_tokens(client, mail):
    headers = verified_patient(client, mail, EMAIL)
    # Login creates a refresh session in client.cookies
    login_res = login(client, EMAIL)
    r1 = login_res.cookies.get("refresh_token")
    csrf = login_res.json()["csrfToken"]

    # Changing password revokes all existing refresh tokens
    assert (
        client.patch(
            "/auth/change-password",
            headers=headers,
            json={"currentPassword": PASSWORD, "newPassword": "newpass123"},
        ).status_code
        == 200
    )
    client.cookies.clear()
    client.cookies.set("refresh_token", r1, path="/auth")
    client.cookies.set("csrf_token", csrf, path="/")
    assert client.post("/auth/refresh", headers={"X-CSRF-Token": csrf}).status_code == 401

    # New login, then password reset also revokes all refresh tokens
    login_2 = login(client, EMAIL, "newpass123")
    r2 = login_2.cookies.get("refresh_token")
    csrf_2 = login_2.json()["csrfToken"]
    client.post("/auth/forgot-password", json={"email": EMAIL})
    assert (
        client.post(
            "/auth/reset-password",
            json={"email": EMAIL, "otp": mail.last_code(EMAIL), "newPassword": "finalpass123"},
        ).status_code
        == 200
    )
    client.cookies.clear()
    client.cookies.set("refresh_token", r2, path="/auth")
    client.cookies.set("csrf_token", csrf_2, path="/")
    assert client.post("/auth/refresh", headers={"X-CSRF-Token": csrf_2}).status_code == 401
