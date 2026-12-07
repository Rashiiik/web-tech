"""OAuth 2.0 token endpoint (oauthlib): password grant, refresh rotation, revocation, error format."""
from config import ACCESS_TOKEN_MINUTES
from tests.conftest import ADMIN, PATIENT, bearer, patient_token

CLIENT = "reportbox-postman"


def password_grant(client, email, password, client_id=CLIENT):
    return client.post("/oauth/token", data={
        "grant_type": "password", "username": email, "password": password, "client_id": client_id,
    })


def refresh_grant(client, refresh_token, client_id=CLIENT):
    return client.post("/oauth/token", data={
        "grant_type": "refresh_token", "refresh_token": refresh_token, "client_id": client_id,
    })


def test_password_grant_returns_standard_token_response(client, mail):
    patient_token(client, mail)  # registers and verifies the patient
    r = password_grant(client, PATIENT["email"], PATIENT["password"])
    assert r.status_code == 200
    body = r.json()
    assert set(body) == {"access_token", "token_type", "expires_in", "refresh_token", "scope"}
    assert body["token_type"] == "Bearer" and body["expires_in"] == ACCESS_TOKEN_MINUTES * 60 and body["scope"] == "api"
    assert r.headers["cache-control"] == "no-store"  # tokens must never be cached
    # The access token works on the protected API.
    assert client.get("/tests", headers=bearer(body["access_token"])).status_code == 200


def test_wrong_password_unknown_email_and_unverified_all_give_invalid_grant(client, mail):
    patient_token(client, mail)
    client.post("/auth/register", json={"name": "New", "email": "new@example.com", "password": "Newbie@123"})
    for email, password in [
        (PATIENT["email"], "wrong-password"),
        ("nobody@example.com", "whatever123"),
        ("new@example.com", "Newbie@123"),  # registered but not verified
    ]:
        r = password_grant(client, email, password)
        assert r.status_code == 400
        assert r.json()["error"] == "invalid_grant"


def test_oauth_error_format_for_bad_requests(client):
    r = client.post("/oauth/token", data={"grant_type": "password", "client_id": CLIENT})
    assert r.status_code == 400 and r.json()["error"] == "invalid_request"  # username/password missing

    r = client.post("/oauth/token", data={"grant_type": "magic", "client_id": CLIENT,
                                          "username": ADMIN["email"], "password": ADMIN["password"]})
    assert r.status_code == 400 and r.json()["error"] == "unsupported_grant_type"

    r = password_grant(client, ADMIN["email"], ADMIN["password"], client_id="unknown-app")
    assert r.status_code == 401 and r.json()["error"] == "invalid_client"


def test_refresh_gives_new_pair_and_old_refresh_token_is_retired(client, mail):
    patient_token(client, mail)
    first = password_grant(client, PATIENT["email"], PATIENT["password"]).json()

    r = refresh_grant(client, first["refresh_token"])
    assert r.status_code == 200
    second = r.json()
    assert second["refresh_token"] != first["refresh_token"]
    assert client.get("/tests", headers=bearer(second["access_token"])).status_code == 200


def test_reusing_an_old_refresh_token_revokes_the_whole_chain(client, mail):
    patient_token(client, mail)
    first = password_grant(client, PATIENT["email"], PATIENT["password"]).json()
    second = refresh_grant(client, first["refresh_token"]).json()

    # An attacker replays the first (already used) refresh token.
    replay = refresh_grant(client, first["refresh_token"])
    assert replay.status_code == 400 and replay.json()["error"] == "invalid_grant"
    # The newest token in the chain is now dead too.
    assert refresh_grant(client, second["refresh_token"]).json()["error"] == "invalid_grant"


def test_refresh_token_only_works_for_the_client_it_was_issued_to(client, mail):
    patient_token(client, mail)
    pair = password_grant(client, PATIENT["email"], PATIENT["password"]).json()
    assert refresh_grant(client, pair["refresh_token"], client_id="reportbox-docs").json()["error"] == "invalid_grant"


def test_expired_refresh_token_is_refused(client, mail, fake_clock):
    patient_token(client, mail)
    pair = password_grant(client, PATIENT["email"], PATIENT["password"]).json()
    fake_clock.advance(7 * 24 * 60 * 60 + 1)  # 7 days and 1 second later
    assert refresh_grant(client, pair["refresh_token"]).json()["error"] == "invalid_grant"


def test_logout_and_password_change_also_kill_refresh_tokens(client, mail):
    patient_token(client, mail)
    pair = password_grant(client, PATIENT["email"], PATIENT["password"]).json()
    assert client.post("/auth/logout", headers=bearer(pair["access_token"])).status_code == 200
    assert client.get("/tests", headers=bearer(pair["access_token"])).status_code == 401
    assert refresh_grant(client, pair["refresh_token"]).json()["error"] == "invalid_grant"

    pair = password_grant(client, PATIENT["email"], PATIENT["password"]).json()
    body = {"currentPassword": PATIENT["password"], "newPassword": "BrandNew@456"}
    assert client.patch("/auth/change-password", json=body, headers=bearer(pair["access_token"])).status_code == 200
    assert refresh_grant(client, pair["refresh_token"]).json()["error"] == "invalid_grant"


def test_revoke_endpoint(client, mail):
    patient_token(client, mail)
    pair = password_grant(client, PATIENT["email"], PATIENT["password"]).json()

    # Revoking the refresh token: it can't be used any more.
    r = client.post("/oauth/revoke", data={"token": pair["refresh_token"], "client_id": CLIENT})
    assert r.status_code == 200
    assert refresh_grant(client, pair["refresh_token"]).json()["error"] == "invalid_grant"

    # Revoking an access token ends access with it.
    pair = password_grant(client, PATIENT["email"], PATIENT["password"]).json()
    client.post("/oauth/revoke", data={"token": pair["access_token"], "token_type_hint": "access_token",
                                       "client_id": CLIENT})
    assert client.get("/tests", headers=bearer(pair["access_token"])).status_code == 401

    # Unknown tokens are ignored with 200 (RFC 7009), so nothing leaks.
    assert client.post("/oauth/revoke", data={"token": "nonsense", "client_id": CLIENT}).status_code == 200


def test_admin_role_works_through_oauth_and_patient_still_gets_403(client, mail):
    admin = password_grant(client, ADMIN["email"], ADMIN["password"]).json()["access_token"]
    test = {"name": "CBC", "category": "Haematology", "price": 400, "turnaroundHours": 6}
    assert client.post("/tests", json=test, headers=bearer(admin)).status_code == 201

    patient_token(client, mail)
    patient = password_grant(client, PATIENT["email"], PATIENT["password"]).json()["access_token"]
    assert client.post("/tests", json=test, headers=bearer(patient)).status_code == 403


def test_swagger_authorize_button_uses_the_oauth_password_flow(client):
    schemes = client.get("/openapi.json").json()["components"]["securitySchemes"]
    flow = schemes["OAuth2PasswordBearer"]["flows"]["password"]
    assert flow["tokenUrl"] == "oauth/token"


def test_swagger_style_basic_auth_client_is_accepted(client):
    # Swagger UI sends the client_id in an "Authorization: Basic" header.
    import base64
    basic = base64.b64encode(b"reportbox-docs:").decode()
    r = client.post("/oauth/token", headers={"Authorization": f"Basic {basic}"},
                    data={"grant_type": "password", "username": ADMIN["email"], "password": ADMIN["password"]})
    assert r.status_code == 200 and "access_token" in r.json()
