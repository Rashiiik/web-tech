import hashlib
import secrets
import time

from fastapi import HTTPException

from app.auth.repository import OtpRepository, otp_repo
from app.core import config

VERIFY_EMAIL = "VERIFY_EMAIL"
RESET_PASSWORD = "RESET_PASSWORD"


def now() -> float:
    """Current time in seconds. Tests replace this to fake the clock."""
    return time.time()


def hash_code(code: str) -> str:
    return hashlib.sha256(code.encode()).hexdigest()


class OtpService:
    def __init__(self, repo: OtpRepository):
        self.repo = repo

    def generate(self, user_id: int, purpose: str) -> str:
        """Create a new 6-digit code; any older code for the same purpose stops working."""
        self.repo.invalidate_all(user_id, purpose)
        code = f"{secrets.randbelow(1_000_000):06d}"
        t = now()
        self.repo.create(user_id, purpose, hash_code(code), t, t + config.OTP_TTL_SECONDS)
        return code

    def verify(self, user_id: int, code: str, purpose: str) -> None:
        """Raise 400 unless the code is correct, unused, unexpired and not blocked."""
        otp = self.repo.latest(user_id, purpose)
        if otp is None or otp.used:
            raise HTTPException(400, "Invalid or already used code")
        if now() > otp.expires_at:
            raise HTTPException(400, "Code has expired")
        if otp.attempts >= config.OTP_MAX_ATTEMPTS:
            raise HTTPException(400, "Too many wrong attempts, request a new code")
        if hash_code(code) != otp.code_hash:
            otp.attempts += 1
            raise HTTPException(400, "Wrong code")
        otp.used = True

    def seconds_since_last(self, user_id: int, purpose: str) -> float | None:
        otp = self.repo.latest(user_id, purpose)
        return None if otp is None else now() - otp.created_at


otp_service = OtpService(otp_repo)
