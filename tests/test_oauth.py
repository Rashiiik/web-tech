import secrets
from urllib.parse import parse_qs, urlsplit

from helpers import PASSWORD, admin_headers, login, register

from app.core import config, security

EMAIL = "oauthpat@example.com"
CLIENT_ID = "reportbox-web"
REDIRECT_URI = "http://localhost:3000/callback"


def _verified_user(client, mail, email=EMAIL):
    register(client, email)
    client.post("/auth/verify-email", json={"email": email, "otp": mail.last_code(email)})


def _pkce_pair():
    verifier = secrets.token_urlsafe(48)
    challenge = security.pkce_s256(verifier)
    return verifier, challenge


def _authorize(
    client,
    *,
    scope="openid profile email orders:read orders:write",
    state="state-123",
    code_challenge=None,
    nonce="nonce-abc",
    email=EMAIL,
    password=PASSWORD,
    decision="approve",
):
    if code_challenge is None:
        _, code_challenge = _pkce_pair()
    return client.post(
        "/oauth/authorize",
        data={
            "client_id": CLIENT_ID,
            "redirect_uri": REDIRECT_URI,
            "response_type": "code",
            "scope": scope,
            "state": state,
            "code_challenge": code_challenge,
            "code_challenge_method": "S256",
            "nonce": nonce,
            "email": email,
            "password": password,
            "decision": decision,
        },
        follow_redirects=False,
    )


def test_oidc_discovery_metadata(client):
    res = client.get("/.well-known/openid-configuration")
    assert res.status_code == 200
    data = res.json()
    assert data["issuer"] == config.ISSUER
    assert data["authorization_endpoint"].endswith("/oauth/authorize")
    assert data["token_endpoint"].endswith("/oauth/token")
    assert data["userinfo_endpoint"].endswith("/oauth/userinfo")
    assert "S256" in data["code_challenge_methods_supported"]
    assert "authorization_code" in data["grant_types_supported"]


def test_full_pkce_oidc_flow(client, mail):
    _verified_user(client, mail)
    verifier, challenge = _pkce_pair()
    state = "xyz-state"
    nonce = "xyz-nonce"

    # Step 1: GET authorize screen
    page = client.get(
        "/oauth/authorize",
        params={
            "client_id": CLIENT_ID,
            "redirect_uri": REDIRECT_URI,
            "response_type": "code",
            "scope": "openid profile email orders:read orders:write",
            "state": state,
            "code_challenge": challenge,
            "code_challenge_method": "S256",
            "nonce": nonce,
        },
    )
    assert page.status_code == 200
    assert "ReportBox Demo Client" in page.text

    # Step 2 & 3: User signs in & consents -> redirect back with code & state
    auth_res = _authorize(
        client,
        state=state,
        code_challenge=challenge,
        nonce=nonce,
    )
    assert auth_res.status_code == 302
    location = auth_res.headers["location"]
    assert location.startswith(REDIRECT_URI)
    params = parse_qs(urlsplit(location).query)
    assert params["state"] == [state]
    code = params["code"][0]

    # Step 4 & 5: Exchange code + code_verifier for tokens
    token_res = client.post(
        "/oauth/token",
        data={
            "grant_type": "authorization_code",
            "client_id": CLIENT_ID,
            "code": code,
            "redirect_uri": REDIRECT_URI,
            "code_verifier": verifier,
        },
    )
    assert token_res.status_code == 200
    assert token_res.headers.get("cache-control") == "no-store"
    tokens = token_res.json()
    assert tokens["token_type"] == "Bearer"
    assert tokens["access_token"]
    assert tokens["refresh_token"]
    assert tokens["id_token"]

    # Validate OIDC ID token claims
    id_claims = security.decode_id_token(tokens["id_token"], audience=CLIENT_ID)
    assert id_claims is not None
    assert id_claims["iss"] == config.ISSUER
    assert id_claims["aud"] == CLIENT_ID
    assert id_claims["nonce"] == nonce
    assert id_claims["name"] == "Test Patient"
    assert id_claims["email"] == EMAIL
    assert id_claims["email_verified"] is True

    # Step 6: Call UserInfo & Resource Server API with Bearer access token
    headers = {"Authorization": f"Bearer {tokens['access_token']}"}
    ui = client.get("/oauth/userinfo", headers=headers)
    assert ui.status_code == 200
    assert ui.json()["email"] == EMAIL

    created = client.post(
        "/orders",
        headers=headers,
        json={"testIds": [1], "slot": "2026-12-20T09:00:00"},
    )
    assert created.status_code == 201
    listed = client.get("/orders", headers=headers)
    assert listed.status_code == 200
    assert len(listed.json()) == 1


def test_scope_enforcement_read_only_token(client, mail):
    _verified_user(client, mail)
    verifier, challenge = _pkce_pair()
    auth_res = _authorize(client, scope="orders:read", code_challenge=challenge)
    code = parse_qs(urlsplit(auth_res.headers["location"]).query)["code"][0]

    tokens = client.post(
        "/oauth/token",
        data={
            "grant_type": "authorization_code",
            "client_id": CLIENT_ID,
            "code": code,
            "redirect_uri": REDIRECT_URI,
            "code_verifier": verifier,
        },
    ).json()
    assert "id_token" not in tokens

    headers = {"Authorization": f"Bearer {tokens['access_token']}"}
    assert client.get("/orders", headers=headers).status_code == 200
    assert (
        client.post(
            "/orders",
            headers=headers,
            json={"testIds": [1], "slot": "2026-12-20T09:00:00"},
        ).status_code
        == 403
    )
    assert client.get("/oauth/userinfo", headers=headers).status_code == 403


def test_consent_denial_redirects_access_denied(client, mail):
    _verified_user(client, mail)
    _, challenge = _pkce_pair()
    res = _authorize(client, state="deny-state", code_challenge=challenge, decision="deny")
    assert res.status_code == 302
    params = parse_qs(urlsplit(res.headers["location"]).query)
    assert params["error"] == ["access_denied"]
    assert params["state"] == ["deny-state"]


def test_oauth_security_checks(client, mail, monkeypatch):
    _verified_user(client, mail)
    verifier, challenge = _pkce_pair()

    # Unregistered redirect_uri -> 400 directly, no redirect
    bad_redirect = client.get(
        "/oauth/authorize",
        params={
            "client_id": CLIENT_ID,
            "redirect_uri": "https://evil.example.com/steal",
            "response_type": "code",
            "scope": "openid",
            "state": "s1",
            "code_challenge": challenge,
            "code_challenge_method": "S256",
        },
    )
    assert bad_redirect.status_code == 400

    # Plain code_challenge_method rejected
    plain = client.get(
        "/oauth/authorize",
        params={
            "client_id": CLIENT_ID,
            "redirect_uri": REDIRECT_URI,
            "response_type": "code",
            "scope": "openid",
            "state": "s1",
            "code_challenge": verifier,
            "code_challenge_method": "plain",
        },
    )
    assert plain.status_code == 400

    # Wrong code_verifier rejected
    auth_res = _authorize(client, code_challenge=challenge)
    code = parse_qs(urlsplit(auth_res.headers["location"]).query)["code"][0]
    wrong_verifier = client.post(
        "/oauth/token",
        data={
            "grant_type": "authorization_code",
            "client_id": CLIENT_ID,
            "code": code,
            "redirect_uri": REDIRECT_URI,
            "code_verifier": secrets.token_urlsafe(48),
        },
    )
    assert wrong_verifier.status_code == 400
    assert wrong_verifier.json()["error"] == "invalid_grant"

    # Mismatched redirect_uri rejected
    wrong_redir = client.post(
        "/oauth/token",
        data={
            "grant_type": "authorization_code",
            "client_id": CLIENT_ID,
            "code": code,
            "redirect_uri": "http://localhost:8000/oauth/callback-demo",
            "code_verifier": verifier,
        },
    )
    assert wrong_redir.status_code == 400
    assert wrong_redir.json()["error"] == "invalid_grant"

    # Valid exchange succeeds, then replay of the same code revokes its refresh family
    ok = client.post(
        "/oauth/token",
        data={
            "grant_type": "authorization_code",
            "client_id": CLIENT_ID,
            "code": code,
            "redirect_uri": REDIRECT_URI,
            "code_verifier": verifier,
        },
    )
    assert ok.status_code == 200
    issued_refresh = ok.json()["refresh_token"]

    replay = client.post(
        "/oauth/token",
        data={
            "grant_type": "authorization_code",
            "client_id": CLIENT_ID,
            "code": code,
            "redirect_uri": REDIRECT_URI,
            "code_verifier": verifier,
        },
    )
    assert replay.status_code == 400
    assert replay.json()["error"] == "invalid_grant"

    # Refresh token issued from that code was revoked on code replay
    after_replay = client.post(
        "/oauth/token",
        data={
            "grant_type": "refresh_token",
            "client_id": CLIENT_ID,
            "refresh_token": issued_refresh,
        },
    )
    assert after_replay.status_code == 400
    assert after_replay.json()["error"] == "invalid_grant"

    # Expired authorization code rejected
    t0 = 1_700_000_000.0
    monkeypatch.setattr(security, "now", lambda: t0)
    verifier2, challenge2 = _pkce_pair()
    auth_res2 = _authorize(client, code_challenge=challenge2)
    code2 = parse_qs(urlsplit(auth_res2.headers["location"]).query)["code"][0]
    monkeypatch.setattr(security, "now", lambda: t0 + config.AUTH_CODE_TTL_SECONDS + 1)
    expired = client.post(
        "/oauth/token",
        data={
            "grant_type": "authorization_code",
            "client_id": CLIENT_ID,
            "code": code2,
            "redirect_uri": REDIRECT_URI,
            "code_verifier": verifier2,
        },
    )
    assert expired.status_code == 400
    assert expired.json()["error"] == "invalid_grant"


def test_oauth_refresh_rotation_reuse_and_token_isolation(client, mail):
    _verified_user(client, mail)
    verifier, challenge = _pkce_pair()
    auth_res = _authorize(client, code_challenge=challenge)
    code = parse_qs(urlsplit(auth_res.headers["location"]).query)["code"][0]

    tok1 = client.post(
        "/oauth/token",
        data={
            "grant_type": "authorization_code",
            "client_id": CLIENT_ID,
            "code": code,
            "redirect_uri": REDIRECT_URI,
            "code_verifier": verifier,
        },
    ).json()
    rt1 = tok1["refresh_token"]

    # Isolation: OAuth refresh token cannot be used on first-party /auth/refresh
    login_res = login(client, EMAIL)
    first_party_csrf = login_res.json()["csrfToken"]
    first_party_rt = login_res.cookies.get("refresh_token")

    client.cookies.clear()
    client.cookies.set("refresh_token", rt1, path="/auth")
    client.cookies.set("csrf_token", first_party_csrf, path="/")
    cross_1 = client.post("/auth/refresh", headers={"X-CSRF-Token": first_party_csrf})
    assert cross_1.status_code == 401

    # Isolation: first-party refresh token cannot be used on /oauth/token
    cross_2 = client.post(
        "/oauth/token",
        data={
            "grant_type": "refresh_token",
            "client_id": CLIENT_ID,
            "refresh_token": first_party_rt,
        },
    )
    assert cross_2.status_code == 400
    assert cross_2.json()["error"] == "invalid_grant"

    # Rotate rt1 -> rt2
    rot = client.post(
        "/oauth/token",
        data={
            "grant_type": "refresh_token",
            "client_id": CLIENT_ID,
            "refresh_token": rt1,
        },
    )
    assert rot.status_code == 200
    rt2 = rot.json()["refresh_token"]
    assert rt2 != rt1

    # Replay rt1 -> invalid_grant and revokes rt2
    replay = client.post(
        "/oauth/token",
        data={
            "grant_type": "refresh_token",
            "client_id": CLIENT_ID,
            "refresh_token": rt1,
        },
    )
    assert replay.status_code == 400
    assert replay.json()["error"] == "invalid_grant"

    after = client.post(
        "/oauth/token",
        data={
            "grant_type": "refresh_token",
            "client_id": CLIENT_ID,
            "refresh_token": rt2,
        },
    )
    assert after.status_code == 400
    assert after.json()["error"] == "invalid_grant"


def test_admin_can_register_oauth_client_patient_forbidden(client, mail):
    _verified_user(client, mail)
    pat_token = login(client, EMAIL).json()["accessToken"]
    pat_res = client.post(
        "/oauth/clients",
        headers={"Authorization": f"Bearer {pat_token}"},
        json={
            "clientId": "mobile-app",
            "name": "Mobile App",
            "redirectUris": ["myapp://callback"],
        },
    )
    assert pat_res.status_code == 403

    adm_res = client.post(
        "/oauth/clients",
        headers=admin_headers(client),
        json={
            "clientId": "mobile-app",
            "name": "Mobile App",
            "redirectUris": ["myapp://callback"],
            "allowedScopes": ["openid", "orders:read"],
        },
    )
    assert adm_res.status_code == 201
    assert adm_res.json()["clientId"] == "mobile-app"
