"""The 12 auth tests from the task sheet (numbered the same), plus the resend rule."""
from auth_router import FORGOT_PASSWORD_MESSAGE
from repositories import users_repo
from tests.conftest import PATIENT, bearer, patient_token

EMAIL, PASSWORD = PATIENT["email"], PATIENT["password"]


def register(client, body=PATIENT):
    return client.post("/auth/register", json=body)


def login(client, email, password):
    return client.post("/auth/login", json={"email": email, "password": password})


def verify(client, otp, email=EMAIL):
    return client.post("/auth/verify-email", json={"email": email, "otp": otp})


def wrong(code):
    return "111111" if code == "000000" else "000000"


def test_01_register_201_user_unverified(client, mail):
    r = register(client)
    assert r.status_code == 201
    assert r.json()["user"]["isVerified"] is False
    assert r.json()["user"]["role"] == "patient"
    assert "password_hash" not in r.json()["user"]
    assert users_repo.find_by_email(EMAIL)["is_verified"] is False
    assert len(mail.last_code(EMAIL, "VERIFY_EMAIL")) == 6


def test_02_duplicate_email_409(client):
    assert register(client).status_code == 201
    assert register(client, {**PATIENT, "email": EMAIL.upper()}).status_code == 409


def test_03_login_before_verifying_403(client):
    register(client)
    assert login(client, EMAIL, PASSWORD).status_code == 403


def test_04_wrong_otp_400_and_6th_attempt_blocked(client, mail):
    register(client)
    code = mail.last_code(EMAIL)
    for _ in range(5):
        assert verify(client, wrong(code)).status_code == 400
    r = verify(client, code)  # 6th attempt: blocked even with the right code
    assert r.status_code == 429
    assert "too many" in r.json()["detail"].lower()
    assert login(client, EMAIL, PASSWORD).status_code == 403


def test_05_expired_otp_400(client, mail, fake_clock):
    register(client)
    code = mail.last_code(EMAIL)
    fake_clock.advance(10 * 60 + 1)  # 10 minutes 1 second later
    assert verify(client, code).status_code == 400


def test_06_verify_then_login_returns_jwt(client, mail):
    register(client)
    assert verify(client, mail.last_code(EMAIL)).status_code == 200
    r = login(client, EMAIL, PASSWORD)
    assert r.status_code == 200
    assert r.json()["accessToken"].count(".") == 2  # header.payload.signature
    assert r.json()["user"]["isVerified"] is True


def test_07_forgot_password_unknown_email_same_200(client, mail):
    patient_token(client, mail)
    known = client.post("/auth/forgot-password", json={"email": EMAIL})
    unknown = client.post("/auth/forgot-password", json={"email": "nobody@example.com"})
    assert known.status_code == unknown.status_code == 200
    assert known.json() == unknown.json() == {"message": FORGOT_PASSWORD_MESSAGE}
    assert not any(m["email"] == "nobody@example.com" for m in mail.sent)


def test_08_reset_old_password_fails_new_works(client, mail):
    patient_token(client, mail)
    client.post("/auth/forgot-password", json={"email": EMAIL})
    otp = mail.last_code(EMAIL, "RESET_PASSWORD")
    r = client.post("/auth/reset-password", json={"email": EMAIL, "otp": otp, "newPassword": "BrandNew@456"})
    assert r.status_code == 200
    assert login(client, EMAIL, PASSWORD).status_code == 401
    assert login(client, EMAIL, "BrandNew@456").status_code == 200


def test_09_reset_otp_cannot_be_used_twice(client, mail):
    patient_token(client, mail)
    client.post("/auth/forgot-password", json={"email": EMAIL})
    otp = mail.last_code(EMAIL, "RESET_PASSWORD")
    body = {"email": EMAIL, "otp": otp, "newPassword": "BrandNew@456"}
    assert client.post("/auth/reset-password", json=body).status_code == 200
    again = client.post("/auth/reset-password", json={**body, "newPassword": "Another@789"})
    assert again.status_code == 400
    assert login(client, EMAIL, "BrandNew@456").status_code == 200


def test_10_change_password_no_token_401_wrong_current_401(client, mail):
    token = patient_token(client, mail)
    body = {"currentPassword": PASSWORD, "newPassword": "BrandNew@456"}
    assert client.patch("/auth/change-password", json=body).status_code == 401
    wrong_body = {"currentPassword": "WrongPass@1", "newPassword": "BrandNew@456"}
    assert client.patch("/auth/change-password", json=wrong_body, headers=bearer(token)).status_code == 401


def test_11_change_password_then_login_with_new(client, mail):
    token = patient_token(client, mail)
    body = {"currentPassword": PASSWORD, "newPassword": "BrandNew@456"}
    assert client.patch("/auth/change-password", json=body, headers=bearer(token)).status_code == 200
    assert login(client, EMAIL, PASSWORD).status_code == 401
    assert login(client, EMAIL, "BrandNew@456").status_code == 200


def test_12_crud_without_token_401_as_non_admin_403(client, mail):
    assert client.get("/tests").status_code == 401
    assert client.post("/tests", json={}).status_code == 401
    token = patient_token(client, mail)
    new_test = {"name": "CBC", "category": "Haematology", "price": 400, "turnaroundHours": 6}
    assert client.post("/tests", json=new_test, headers=bearer(token)).status_code == 403


def test_resend_otp_at_most_once_per_60_seconds(client, mail, fake_clock):
    register(client)
    first = mail.last_code(EMAIL)
    assert client.post("/auth/resend-otp", json={"email": EMAIL}).status_code == 429
    fake_clock.advance(61)
    assert client.post("/auth/resend-otp", json={"email": EMAIL}).status_code == 200
    second = mail.last_code(EMAIL)
    assert len(mail.sent) == 2
    if first != second:
        assert verify(client, first).status_code == 400  # the old code no longer works
    assert verify(client, second).status_code == 200
