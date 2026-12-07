"""OtpService: generate(user_id, purpose) and verify(user_id, code, purpose).
purpose is VERIFY_EMAIL or RESET_PASSWORD."""
import secrets

from fastapi import HTTPException, status

import clock
from repositories import otp_repo
from security import hash_secret, verify_secret

VERIFY_EMAIL = "VERIFY_EMAIL"
RESET_PASSWORD = "RESET_PASSWORD"

OTP_TTL_SECONDS = 10 * 60   # expires after 10 minutes
OTP_MAX_ATTEMPTS = 5        # wrong tries allowed
RESEND_COOLDOWN_SECONDS = 60


class OtpService:
    """OtpService.generate(user_id, purpose) and OtpService.verify(user_id, code, purpose)."""

    def generate(self, user_id: int, purpose: str) -> str:
        """Make a 6-digit code, store only its hash, return the plain code (to email it)."""
        code = f"{secrets.randbelow(1_000_000):06d}"
        otp_repo.invalidate_all(user_id, purpose)
        t = clock.now()
        otp_repo.create(
            user_id=user_id,
            purpose=purpose,
            code_hash=hash_secret(code),  # the code itself is never stored
            expires_at=t + OTP_TTL_SECONDS,
            attempts=0,
            used=False,
            created_at=t,
        )
        return code

    def cooldown_left(self, user_id: int, purpose: str) -> int:
        """Seconds to wait before another code may be sent (0 = send now)."""
        last = otp_repo.find_latest(user_id, purpose)
        if last is None:
            return 0
        left = last["created_at"] + RESEND_COOLDOWN_SECONDS - clock.now()
        return max(0, int(left + 0.999))

    def verify(self, user_id: int, code: str, purpose: str) -> None:
        """400 if wrong, expired or already used; 429 once 5 wrong attempts were made.
        A correct code is burned, so it works only once."""
        bad = HTTPException(status.HTTP_400_BAD_REQUEST, "Invalid or expired OTP")
        otp = otp_repo.find_latest(user_id, purpose)
        if otp is None or otp["used"]:
            raise bad
        if otp["attempts"] >= OTP_MAX_ATTEMPTS:
            raise HTTPException(status.HTTP_429_TOO_MANY_REQUESTS, "Too many wrong attempts. Request a new OTP.")
        if clock.now() > otp["expires_at"]:
            raise bad
        if not verify_secret(otp["code_hash"], code):
            otp["attempts"] += 1
            raise bad
        otp["used"] = True


otp_service = OtpService()

# Shortcuts so other modules can call otp_service.generate(...) after `import otp_service`.
generate = otp_service.generate
verify = otp_service.verify
cooldown_left = otp_service.cooldown_left
