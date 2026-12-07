"""Shared test setup.

- MailService is replaced by FakeMail, which keeps every email in a list; tests read the OTP from it.
- All arrays are cleared before every test (the seeded admin is put back).
- fake_clock moves time forward (like Jest fake timers) by patching clock.now().
"""
import os
import sys
from pathlib import Path

os.environ.setdefault("SECRET_KEY", "test-secret-only-for-pytest-0123456789abcdef")
sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

import pytest  # noqa: E402
from fastapi.testclient import TestClient  # noqa: E402

import clock  # noqa: E402
from mail_service import get_mail_service  # noqa: E402
from main import app, seed_admin  # noqa: E402
from repositories import otp_repo, refresh_tokens_repo, tests_repo, users_repo  # noqa: E402

PATIENT = {"name": "Rahim", "email": "rahim@example.com", "password": "Patient@123"}
ADMIN = {"email": "admin@reportbox.test", "password": "admin123"}


class FakeMail:
    def __init__(self):
        self.sent: list[dict] = []

    def send_otp(self, email, code, purpose="VERIFY_EMAIL"):
        self.sent.append({"email": email, "code": code, "purpose": purpose})

    def last_code(self, email, purpose=None):
        mails = [m for m in self.sent if m["email"] == email and (purpose is None or m["purpose"] == purpose)]
        assert mails, f"No email was sent to {email}"
        return mails[-1]["code"]


@pytest.fixture
def mail():
    return FakeMail()


@pytest.fixture
def client(mail):
    # Clear all arrays before each test.
    users_repo.clear()
    otp_repo.clear()
    tests_repo.clear()
    refresh_tokens_repo.clear()
    seed_admin()
    app.dependency_overrides[get_mail_service] = lambda: mail
    yield TestClient(app)  # no "with": the startup seeding of sample tests does not run
    app.dependency_overrides.clear()


class FakeClock:
    def __init__(self, monkeypatch):
        self.t = clock.now()
        monkeypatch.setattr(clock, "now", lambda: self.t)

    def advance(self, seconds: float):
        self.t += seconds


@pytest.fixture
def fake_clock(monkeypatch):
    return FakeClock(monkeypatch)


def bearer(token: str) -> dict:
    return {"Authorization": f"Bearer {token}"}


def patient_token(client, mail, user=PATIENT) -> str:
    """Register, verify and log in a patient. Returns the JWT."""
    assert client.post("/auth/register", json=user).status_code == 201
    r = client.post("/auth/verify-email", json={"email": user["email"], "otp": mail.last_code(user["email"])})
    assert r.status_code == 200
    r = client.post("/auth/login", json={"email": user["email"], "password": user["password"]})
    assert r.status_code == 200
    return r.json()["accessToken"]


def admin_token(client) -> str:
    r = client.post("/auth/login", json=ADMIN)
    assert r.status_code == 200
    return r.json()["accessToken"]
