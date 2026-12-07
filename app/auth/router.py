import hmac
import secrets

from fastapi import APIRouter, Depends, HTTPException, Request, Response

from app.auth.mail import MailService
from app.auth.models import User
from app.auth.otp import RESET_PASSWORD, VERIFY_EMAIL, otp_service
from app.auth.repository import refresh_token_repo, user_repo
from app.auth.schemas import (
    ChangePasswordIn,
    EmailIn,
    LoginIn,
    RegisterIn,
    ResetPasswordIn,
    VerifyEmailIn,
)
from app.auth.tokens import (
    issue_token_pair,
    revoke_refresh_token,
    rotate_refresh_token,
)
from app.core import config
from app.core.deps import get_current_user, get_mail_service
from app.core.security import hash_password, verify_password

router = APIRouter(prefix="/auth", tags=["auth"])

REFRESH_COOKIE_NAME = "refresh_token"
CSRF_COOKIE_NAME = "csrf_token"


def user_to_dict(user: User) -> dict:
    return {
        "id": user.id,
        "name": user.name,
        "email": user.email,
        "role": user.role,
        "isVerified": user.is_verified,
    }


def set_session_cookies(response: Response, raw_refresh: str) -> str:
    """Set HttpOnly refresh cookie + readable CSRF double-submit cookie."""
    csrf_token = secrets.token_urlsafe(24)
    max_age = config.REFRESH_TOKEN_EXPIRES_DAYS * 86400
    response.set_cookie(
        key=REFRESH_COOKIE_NAME,
        value=raw_refresh,
        max_age=max_age,
        httponly=True,
        samesite="lax",
        secure=config.COOKIE_SECURE,
        path="/auth",
    )
    response.set_cookie(
        key=CSRF_COOKIE_NAME,
        value=csrf_token,
        max_age=max_age,
        httponly=False,
        samesite="lax",
        secure=config.COOKIE_SECURE,
        path="/",
    )
    return csrf_token


def clear_session_cookies(response: Response) -> None:
    response.delete_cookie(
        key=REFRESH_COOKIE_NAME,
        httponly=True,
        samesite="lax",
        secure=config.COOKIE_SECURE,
        path="/auth",
    )
    response.delete_cookie(
        key=CSRF_COOKIE_NAME,
        httponly=False,
        samesite="lax",
        secure=config.COOKIE_SECURE,
        path="/",
    )


def verify_csrf(request: Request) -> None:
    cookie_csrf = request.cookies.get(CSRF_COOKIE_NAME)
    header_csrf = request.headers.get("X-CSRF-Token")
    if (
        not cookie_csrf
        or not header_csrf
        or not hmac.compare_digest(cookie_csrf, header_csrf)
    ):
        raise HTTPException(403, "Invalid or missing CSRF token")


@router.post("/register", status_code=201)
def register(body: RegisterIn, mail: MailService = Depends(get_mail_service)):
    if user_repo.find_by_email(body.email):
        raise HTTPException(409, "Email is already registered")
    user = user_repo.create(body.name, body.email, hash_password(body.password))
    code = otp_service.generate(user.id, VERIFY_EMAIL)
    mail.send_otp(user.email, code)
    return {
        "message": "Registered. Check your email for the verification code.",
        "user": user_to_dict(user),
    }


@router.post("/verify-email")
def verify_email(body: VerifyEmailIn):
    user = user_repo.find_by_email(body.email)
    if user is None:
        raise HTTPException(400, "Invalid or already used code")
    if user.is_verified:
        raise HTTPException(400, "Email is already verified")
    otp_service.verify(user.id, body.otp, VERIFY_EMAIL)
    user.is_verified = True
    return {"message": "Email verified. You can now log in."}


@router.post("/resend-otp")
def resend_otp(body: EmailIn, mail: MailService = Depends(get_mail_service)):
    user = user_repo.find_by_email(body.email)
    if user is None:
        raise HTTPException(404, "User not found")
    if user.is_verified:
        raise HTTPException(400, "Email is already verified")
    elapsed = otp_service.seconds_since_last(user.id, VERIFY_EMAIL)
    if elapsed is not None and elapsed < config.OTP_RESEND_COOLDOWN_SECONDS:
        wait = int(config.OTP_RESEND_COOLDOWN_SECONDS - elapsed) + 1
        raise HTTPException(
            429, f"Please wait {wait} seconds before asking for a new code"
        )
    code = otp_service.generate(user.id, VERIFY_EMAIL)
    mail.send_otp(user.email, code)
    return {"message": "A new code has been sent."}


@router.post("/login")
def login(body: LoginIn, response: Response):
    user = user_repo.find_by_email(body.email)
    if user is None or not verify_password(body.password, user.password_hash):
        raise HTTPException(401, "Invalid email or password")
    if not user.is_verified:
        raise HTTPException(403, "Please verify your email first")
    access_token, raw_refresh, _ = issue_token_pair(user)
    csrf_token = set_session_cookies(response, raw_refresh)
    return {
        "accessToken": access_token,
        "tokenType": "bearer",
        "expiresIn": config.ACCESS_TOKEN_EXPIRES_MINUTES * 60,
        "csrfToken": csrf_token,
        "user": user_to_dict(user),
    }


@router.post("/refresh")
def refresh(request: Request, response: Response):
    verify_csrf(request)
    raw_refresh = request.cookies.get(REFRESH_COOKIE_NAME)
    if not raw_refresh:
        raise HTTPException(401, "Missing refresh token")
    user, access_token, new_raw_refresh, _ = rotate_refresh_token(
        raw_refresh, expected_client_id=None
    )
    csrf_token = set_session_cookies(response, new_raw_refresh)
    return {
        "accessToken": access_token,
        "tokenType": "bearer",
        "expiresIn": config.ACCESS_TOKEN_EXPIRES_MINUTES * 60,
        "csrfToken": csrf_token,
        "user": user_to_dict(user),
    }


@router.post("/logout")
def logout(request: Request, response: Response):
    verify_csrf(request)
    raw_refresh = request.cookies.get(REFRESH_COOKIE_NAME)
    if raw_refresh:
        revoke_refresh_token(raw_refresh, expected_client_id=None)
    clear_session_cookies(response)
    return {"message": "Logged out."}


FORGOT_MESSAGE = "If that email is registered, a reset code has been sent."


@router.post("/forgot-password")
def forgot_password(body: EmailIn, mail: MailService = Depends(get_mail_service)):
    user = user_repo.find_by_email(body.email)
    if user is not None:
        code = otp_service.generate(user.id, RESET_PASSWORD)
        mail.send_otp(user.email, code)
    # Same answer either way, so nobody can test which emails exist.
    return {"message": FORGOT_MESSAGE}


@router.post("/reset-password")
def reset_password(body: ResetPasswordIn):
    user = user_repo.find_by_email(body.email)
    if user is None:
        raise HTTPException(400, "Invalid or already used code")
    otp_service.verify(user.id, body.otp, RESET_PASSWORD)
    user.password_hash = hash_password(body.newPassword)
    refresh_token_repo.revoke_all_for_user(user.id)
    return {"message": "Password has been reset. You can now log in."}


@router.patch("/change-password")
def change_password(body: ChangePasswordIn, user: User = Depends(get_current_user)):
    if not verify_password(body.currentPassword, user.password_hash):
        raise HTTPException(401, "Current password is wrong")
    user.password_hash = hash_password(body.newPassword)
    refresh_token_repo.revoke_all_for_user(user.id)
    return {"message": "Password changed."}
