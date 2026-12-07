"""Topic 05 lab evidence: expired token, logout, revocation and the ownership rule."""
from datetime import datetime, timedelta, timezone

import jwt

from config import SECRET_KEY
from security import ALGORITHM, AUDIENCE, ISSUER
from tests.conftest import PATIENT, admin_token, bearer, patient_token

OTHER = {"name": "Karim", "email": "karim@example.com", "password": "Karim@12345"}


def my_id(client, token):
    return client.get("/auth/me", headers=bearer(token)).json()["id"]


def test_expired_token_is_refused(client, mail):
    token = patient_token(client, mail)
    user_id = my_id(client, token)
    past = datetime.now(timezone.utc) - timedelta(minutes=5)
    expired = jwt.encode({"sub": str(user_id), "role": "patient", "iat": past - timedelta(minutes=15),
                          "exp": past, "iss": ISSUER, "aud": AUDIENCE, "ver": 0},
                         SECRET_KEY, algorithm=ALGORITHM)
    r = client.get("/tests", headers=bearer(expired))
    assert r.status_code == 401
    assert "expired" in r.json()["detail"].lower()


def test_tampered_or_unsigned_token_is_refused(client, mail):
    token = patient_token(client, mail)
    header, payload, sig = token.split(".")
    assert client.get("/tests", headers=bearer(f"{header}.{payload}.{sig[:-2]}xx")).status_code == 401
    unsigned = jwt.encode({"sub": "1", "role": "admin"}, None, algorithm="none")
    assert client.get("/tests", headers=bearer(unsigned)).status_code == 401


def test_logout_ends_access(client, mail):
    token = patient_token(client, mail)
    assert client.get("/tests", headers=bearer(token)).status_code == 200
    assert client.post("/auth/logout", headers=bearer(token)).status_code == 200
    assert client.get("/tests", headers=bearer(token)).status_code == 401  # old token replayed
    new = client.post("/auth/login", json={"email": PATIENT["email"], "password": PATIENT["password"]})
    assert client.get("/tests", headers=bearer(new.json()["accessToken"])).status_code == 200


def test_password_change_revokes_old_tokens(client, mail):
    token = patient_token(client, mail)
    body = {"currentPassword": PATIENT["password"], "newPassword": "BrandNew@456"}
    assert client.patch("/auth/change-password", json=body, headers=bearer(token)).status_code == 200
    assert client.get("/tests", headers=bearer(token)).status_code == 401


def test_another_users_profile_is_refused(client, mail):
    rahim = patient_token(client, mail)
    karim = patient_token(client, mail, OTHER)
    rahim_id, karim_id = my_id(client, rahim), my_id(client, karim)

    assert client.get(f"/users/{rahim_id}", headers=bearer(rahim)).status_code == 200  # own
    assert client.get(f"/users/{rahim_id}", headers=bearer(karim)).status_code == 403  # someone else's
    assert client.get(f"/users/{karim_id}", headers=bearer(admin_token(client))).status_code == 200  # admin
    assert client.get("/users", headers=bearer(rahim)).status_code == 403  # admin-only list
    assert client.get(f"/users/{rahim_id}").status_code == 401  # no token
