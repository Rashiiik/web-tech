from app.auth import otp as otp_module
from helpers import PASSWORD, admin_headers, login, register, verified_patient

EMAIL = "pat@example.com"


def verify(client, email, code):
    return client.post("/auth/verify-email", json={"email": email, "otp": code})


def wrong_code(code):
    return "000000" if code != "000000" else "111111"


# 1
def test_register_creates_unverified_user(client, mail):
    res = register(client, EMAIL)
    assert res.status_code == 201
    assert res.json()["user"]["isVerified"] is False
    assert mail.last_code(EMAIL) is not None


# 2
def test_duplicate_email_is_rejected(client):
    register(client, EMAIL)
    assert register(client, EMAIL).status_code == 409


# 3
def test_login_before_verifying_is_forbidden(client):
    register(client, EMAIL)
    assert login(client, EMAIL).status_code == 403


# 4
def test_wrong_otp_then_blocked_on_sixth_attempt(client, mail):
    register(client, EMAIL)
    code = mail.last_code(EMAIL)
    for _ in range(5):
        res = verify(client, EMAIL, wrong_code(code))
        assert res.status_code == 400
        assert res.json()["error"]["message"] == "Wrong code"
    # 6th attempt is blocked even with the right code
    res = verify(client, EMAIL, code)
    assert res.status_code == 400
    assert "Too many" in res.json()["error"]["message"]


# 5
def test_expired_otp_is_rejected(client, mail, monkeypatch):
    register(client, EMAIL)
    code = mail.last_code(EMAIL)
    later = otp_module.now() + 10 * 60 + 1
    monkeypatch.setattr(otp_module, "now", lambda: later)  # fake clock: 10 min later
    res = verify(client, EMAIL, code)
    assert res.status_code == 400
    assert res.json()["error"]["message"] == "Code has expired"


# 6
def test_verify_then_login_returns_jwt(client, mail):
    register(client, EMAIL)
    assert verify(client, EMAIL, mail.last_code(EMAIL)).status_code == 200
    res = login(client, EMAIL)
    assert res.status_code == 200
    assert res.json()["accessToken"]


# 7
def test_forgot_password_same_message_for_unknown_email(client, mail):
    verified_patient(client, mail, EMAIL)
    known = client.post("/auth/forgot-password", json={"email": EMAIL})
    unknown = client.post("/auth/forgot-password", json={"email": "nobody@example.com"})
    assert known.status_code == unknown.status_code == 200
    assert known.json() == unknown.json()


def reset(client, code, new_password="newpass123"):
    return client.post("/auth/reset-password",
                       json={"email": EMAIL, "otp": code, "newPassword": new_password})


# 8
def test_reset_password_old_fails_new_works(client, mail):
    verified_patient(client, mail, EMAIL)
    client.post("/auth/forgot-password", json={"email": EMAIL})
    assert reset(client, mail.last_code(EMAIL)).status_code == 200
    assert login(client, EMAIL, PASSWORD).status_code == 401
    assert login(client, EMAIL, "newpass123").status_code == 200


# 9
def test_reset_otp_cannot_be_used_twice(client, mail):
    verified_patient(client, mail, EMAIL)
    client.post("/auth/forgot-password", json={"email": EMAIL})
    code = mail.last_code(EMAIL)
    assert reset(client, code).status_code == 200
    assert reset(client, code, "another123").status_code == 400


def change(client, headers, current, new="changed123"):
    return client.patch("/auth/change-password", headers=headers,
                        json={"currentPassword": current, "newPassword": new})


# 10
def test_change_password_needs_token_and_right_current_password(client, mail):
    headers = verified_patient(client, mail, EMAIL)
    assert change(client, {}, PASSWORD).status_code == 401
    assert change(client, headers, "wrongpass").status_code == 401


# 11
def test_change_password_then_login_with_new_one(client, mail):
    headers = verified_patient(client, mail, EMAIL)
    assert change(client, headers, PASSWORD).status_code == 200
    assert login(client, EMAIL, PASSWORD).status_code == 401
    assert login(client, EMAIL, "changed123").status_code == 200


# 12
def test_crud_endpoint_needs_token_and_right_role(client):
    assert client.get("/orders").status_code == 401
    # POST /orders is patient-only, so the admin gets 403
    res = client.post("/orders", headers=admin_headers(client),
                      json={"testIds": [1], "slot": "2026-12-20T09:00:00"})
    assert res.status_code == 403


# extra
def test_resend_otp_waits_60_seconds(client, mail, monkeypatch):
    register(client, EMAIL)
    assert client.post("/auth/resend-otp", json={"email": EMAIL}).status_code == 429
    later = otp_module.now() + 61
    monkeypatch.setattr(otp_module, "now", lambda: later)
    assert client.post("/auth/resend-otp", json={"email": EMAIL}).status_code == 200
    assert len(mail.sent) == 2
