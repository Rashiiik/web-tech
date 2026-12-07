import os

os.environ["BCRYPT_ROUNDS"] = "4"  # fast hashing in tests

import pytest
from fastapi.testclient import TestClient

from app.core.deps import get_mail_service
from app.db import seed
from app.main import app


class FakeMailService:
    """Saves sent emails instead of sending them, so tests can read the OTP."""

    def __init__(self):
        self.sent = []

    def send_otp(self, email, code):
        self.sent.append({"to": email, "code": code})

    def last_code(self, email):
        codes = [m["code"] for m in self.sent if m["to"] == email]
        return codes[-1] if codes else None


@pytest.fixture
def mail():
    return FakeMailService()


@pytest.fixture
def client(mail):
    seed.reset()  # clear all arrays before each test
    app.dependency_overrides[get_mail_service] = lambda: mail
    with TestClient(app) as c:
        yield c
    app.dependency_overrides.clear()
