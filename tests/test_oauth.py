from urllib.parse import parse_qs, urlsplit

from app.core import config, security
from helpers import PASSWORD, register, verified_patient

CLIENT_ID = "reportbox-web"
REDIRECT_URI = "http://localhost:3000/callback"
EMAIL = "pat@example.com"


def _create_verified_user(client, mail, email=EMAIL):
    register(client, email, PASSWORD)
    client.post(
        "/auth/verify-email",
        json={"email": email, "otp": mail.last_code(email)},
    )


def _authorize(
    client,
    email=EMAIL,
    password=PASSWORD,
    scope="orders:read orders:write",
    state="xyz123",
    decision="approve",
    redirect_uri=REDIRECT_URI,
    client_id=CLIENT_ID,
):
    return client.post(
        "/oauth/authorize",
        data={
            "client_id": client_id,
            "redirect_uri": redirect_uri,
            "response_type": "code",
            "scope": scope,
            "state": state,
            "email": email,
            "password": password,
            "decision": decision,
        },
        follow_redirects=False,
    )


def _query_params(location: str) -> dict[str, str]:
    parsed = urlsplit(location)
    return {k: v[0] for k, v in parse_qs(parsed.query).items()}


def test_authorization_code_full_flow_and_orders_access(client, mail):
    _create_verified_user(client, mail)

    page = client.get(
        "/oauth/authorize",
        params={
            "client_id": CLIENT_ID,
            "redirect_uri": REDIRECT_URI,
            "response_type": "code",
            "scope": "orders:read orders:write",
            "state": "abc",
        },
    )
    assert page.status_code == 200
    assert "Sign in to ReportBox" in page.text

    auth_res = _authorize(client, state="abc")
    assert auth_res.status_code == 302
    params = _query_params(auth_res.headers["location"])
    assert params["state"] == "abc"
    code = params["code"]

    tok = client.post(
        "/oauth/token",
        data={
            "grant_type": "authorization_code",
            "client_id": CLIENT_ID,
            "code": code,
            "redirect_uri": REDIRECT_URI,
        },
    )
    assert tok.status_code == 200
    assert tok.headers["cache-control"] == "no-store"
    body = tok.json()
    assert body["token_type"] == "Bearer"
    assert body["expires_in"] == config.ACCESS_TOKEN_EXPIRES_MINUTES * 60
    assert body["scope"] == "orders:read orders:write"
    assert body["access_token"]
    assert body["refresh_token"]

    orders = client.get(
        "/orders",
        headers={"Authorization": f"Bearer {body['access_token']}"},
    )
    assert orders.status_code == 200


def test_consent_denied_redirects_with_access_denied(client, mail):
    _create_verified_user(client, mail)
    res = _authorize(client, decision="deny", state="st-99")
    assert res.status_code == 302
    params = _query_params(res.headers["location"])
    assert params["error"] == "access_denied"
    assert params["state"] == "st-99"


def test_unknown_client_or_unregistered_redirect_uri_is_400(client):
    res1 = client.get(
        "/oauth/authorize",
        params={
            "client_id": "unknown-client",
            "redirect_uri": REDIRECT_URI,
            "response_type": "code",
        },
    )
    assert res1.status_code == 400

    res2 = client.get(
        "/oauth/authorize",
        params={
            "client_id": CLIENT_ID,
            "redirect_uri": "http://evil.example/cb",
            "response_type": "code",
        },
    )
    assert res2.status_code == 400


def test_authorization_code_is_single_use(client, mail):
    _create_verified_user(client, mail)
    code = _query_params(_authorize(client).headers["location"])["code"]

    payload = {
        "grant_type": "authorization_code",
        "client_id": CLIENT_ID,
        "code": code,
        "redirect_uri": REDIRECT_URI,
    }
    first = client.post("/oauth/token", data=payload)
    assert first.status_code == 200

    replay = client.post("/oauth/token", data=payload)
    assert replay.status_code == 400
    assert replay.json()["error"] == "invalid_grant"


def test_expired_authorization_code_is_rejected(client, mail, monkeypatch):
    _create_verified_user(client, mail)
    code = _query_params(_authorize(client).headers["location"])["code"]

    later = security.now() + config.AUTH_CODE_TTL_SECONDS + 1
    monkeypatch.setattr(security, "now", lambda: later)

    res = client.post(
        "/oauth/token",
        data={
            "grant_type": "authorization_code",
            "client_id": CLIENT_ID,
            "code": code,
            "redirect_uri": REDIRECT_URI,
        },
    )
    assert res.status_code == 400
    assert res.json()["error"] == "invalid_grant"


def test_password_grant_returns_oauth_tokens_and_accesses_orders(client, mail):
    _create_verified_user(client, mail)
    res = client.post(
        "/oauth/token",
        data={
            "grant_type": "password",
            "username": EMAIL,
            "password": PASSWORD,
            "scope": "orders:read orders:write",
        },
    )
    assert res.status_code == 200
    body = res.json()
    assert body["token_type"] == "Bearer"
    assert body["access_token"]
    assert body["refresh_token"]
    assert body["scope"] == "orders:read orders:write"

    orders = client.get(
        "/orders",
        headers={"Authorization": f"Bearer {body['access_token']}"},
    )
    assert orders.status_code == 200


def test_password_grant_rejects_bad_creds_unverified_and_bad_scope(client, mail):
    register(client, "unverified@example.com", PASSWORD)
    res_unverified = client.post(
        "/oauth/token",
        data={
            "grant_type": "password",
            "username": "unverified@example.com",
            "password": PASSWORD,
        },
    )
    assert res_unverified.status_code == 400
    assert res_unverified.json()["error"] == "invalid_grant"

    _create_verified_user(client, mail)
    res_wrong_pw = client.post(
        "/oauth/token",
        data={
            "grant_type": "password",
            "username": EMAIL,
            "password": "wrong-password",
        },
    )
    assert res_wrong_pw.status_code == 400
    assert res_wrong_pw.json()["error"] == "invalid_grant"

    res_bad_scope = client.post(
        "/oauth/token",
        data={
            "grant_type": "password",
            "username": EMAIL,
            "password": PASSWORD,
            "scope": "admin:all",
        },
    )
    assert res_bad_scope.status_code == 400
    assert res_bad_scope.json()["error"] == "invalid_scope"


def test_refresh_token_grant_rotates_and_invalidates_old_token(client, mail):
    _create_verified_user(client, mail)
    tok1 = client.post(
        "/oauth/token",
        data={"grant_type": "password", "username": EMAIL, "password": PASSWORD},
    ).json()

    refreshed = client.post(
        "/oauth/token",
        data={"grant_type": "refresh_token", "refresh_token": tok1["refresh_token"]},
    )
    assert refreshed.status_code == 200
    tok2 = refreshed.json()
    assert tok2["access_token"]
    assert tok2["refresh_token"] != tok1["refresh_token"]

    reuse = client.post(
        "/oauth/token",
        data={"grant_type": "refresh_token", "refresh_token": tok1["refresh_token"]},
    )
    assert reuse.status_code == 400
    assert reuse.json()["error"] == "invalid_grant"


def test_expired_refresh_token_is_rejected(client, mail, monkeypatch):
    _create_verified_user(client, mail)
    tok = client.post(
        "/oauth/token",
        data={"grant_type": "password", "username": EMAIL, "password": PASSWORD},
    ).json()

    later = security.now() + config.REFRESH_TOKEN_EXPIRES_DAYS * 86400 + 1
    monkeypatch.setattr(security, "now", lambda: later)

    res = client.post(
        "/oauth/token",
        data={"grant_type": "refresh_token", "refresh_token": tok["refresh_token"]},
    )
    assert res.status_code == 400
    assert res.json()["error"] == "invalid_grant"


def test_revoke_endpoint_invalidates_refresh_token(client, mail):
    _create_verified_user(client, mail)
    tok = client.post(
        "/oauth/token",
        data={"grant_type": "password", "username": EMAIL, "password": PASSWORD},
    ).json()

    rev = client.post("/oauth/revoke", data={"token": tok["refresh_token"]})
    assert rev.status_code == 200
    assert rev.json() == {"revoked": True}

    res = client.post(
        "/oauth/token",
        data={"grant_type": "refresh_token", "refresh_token": tok["refresh_token"]},
    )
    assert res.status_code == 400
    assert res.json()["error"] == "invalid_grant"


def test_password_reset_and_change_revoke_existing_refresh_tokens(client, mail):
    headers = verified_patient(client, mail, EMAIL)
    tok1 = client.post(
        "/oauth/token",
        data={"grant_type": "password", "username": EMAIL, "password": PASSWORD},
    ).json()

    assert client.patch(
        "/auth/change-password",
        headers=headers,
        json={"currentPassword": PASSWORD, "newPassword": "changed123"},
    ).status_code == 200

    res1 = client.post(
        "/oauth/token",
        data={"grant_type": "refresh_token", "refresh_token": tok1["refresh_token"]},
    )
    assert res1.status_code == 400

    tok2 = client.post(
        "/oauth/token",
        data={"grant_type": "password", "username": EMAIL, "password": "changed123"},
    ).json()

    client.post("/auth/forgot-password", json={"email": EMAIL})
    assert client.post(
        "/auth/reset-password",
        json={
            "email": EMAIL,
            "otp": mail.last_code(EMAIL),
            "newPassword": "resetpass123",
        },
    ).status_code == 200

    res2 = client.post(
        "/oauth/token",
        data={"grant_type": "refresh_token", "refresh_token": tok2["refresh_token"]},
    )
    assert res2.status_code == 400


def test_scope_enforcement_orders_read_cannot_write(client, mail):
    _create_verified_user(client, mail)
    tok = client.post(
        "/oauth/token",
        data={
            "grant_type": "password",
            "username": EMAIL,
            "password": PASSWORD,
            "scope": "orders:read",
        },
    ).json()
    headers = {"Authorization": f"Bearer {tok['access_token']}"}

    assert client.get("/orders", headers=headers).status_code == 200
    post_res = client.post(
        "/orders",
        headers=headers,
        json={"testIds": [1], "slot": "2026-12-20T09:00:00"},
    )
    assert post_res.status_code == 403


def test_unsupported_grant_type_returns_oauth_error(client):
    res = client.post(
        "/oauth/token",
        data={"grant_type": "client_credentials"},
    )
    assert res.status_code == 400
    assert res.json()["error"] == "unsupported_grant_type"
