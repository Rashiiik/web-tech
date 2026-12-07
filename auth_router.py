"""Task 2: the seven auth endpoints."""
from fastapi import APIRouter, Depends, HTTPException, status

import otp_service
from mail_service import MailService, get_mail_service
from repositories import users_repo
from schemas import ChangePasswordIn, EmailIn, LoginIn, RegisterIn, ResetPasswordIn, VerifyEmailIn
from security import create_access_token, get_current_user, hash_secret, revoke_tokens, verify_secret

router = APIRouter(prefix="/auth", tags=["auth"])

FORGOT_PASSWORD_MESSAGE = "If that email is registered, a password reset code has been sent."
RESEND_MESSAGE = "If that email is registered and not verified, a new code has been sent."


def public_user(u: dict) -> dict:
    """What the API returns: never the password hash."""
    return {"id": u["id"], "name": u["name"], "email": u["email"], "role": u["role"], "isVerified": u["is_verified"]}


def send_code(mail: MailService, user: dict, purpose: str) -> None:
    code = otp_service.generate(user["id"], purpose)
    mail.send_otp(user["email"], code, purpose)


@router.post("/register", status_code=status.HTTP_201_CREATED)
def register(body: RegisterIn, mail: MailService = Depends(get_mail_service)):
    if users_repo.find_by_email(body.email):
        raise HTTPException(status.HTTP_409_CONFLICT, "Email is already registered")
    user = users_repo.create(
        name=(body.name or "").strip() or body.email.split("@")[0],
        email=body.email,
        password_hash=hash_secret(body.password),
        role="patient",  # sign-up is always a patient; the admin is seeded
        is_verified=False,
    )
    try:
        send_code(mail, user, otp_service.VERIFY_EMAIL)
    except HTTPException:
        users_repo.remove(user["id"])  # email failed: undo, so they can register again
        raise
    return {"message": "Registered. Check your email for a 6-digit verification code.", "user": public_user(user)}


@router.post("/verify-email")
def verify_email(body: VerifyEmailIn):
    user = users_repo.find_by_email(body.email)
    if user is None:
        raise HTTPException(status.HTTP_400_BAD_REQUEST, "Invalid or expired OTP")
    if user["is_verified"]:
        return {"message": "Email is already verified."}
    otp_service.verify(user["id"], body.otp, otp_service.VERIFY_EMAIL)
    user["is_verified"] = True
    return {"message": "Email verified. You can now log in."}


@router.post("/resend-otp")
def resend_otp(body: EmailIn, mail: MailService = Depends(get_mail_service)):
    user = users_repo.find_by_email(body.email)
    if user is None or user["is_verified"]:
        return {"message": RESEND_MESSAGE}
    wait = otp_service.cooldown_left(user["id"], otp_service.VERIFY_EMAIL)
    if wait > 0:
        raise HTTPException(status.HTTP_429_TOO_MANY_REQUESTS, f"Please wait {wait} seconds before asking again.")
    send_code(mail, user, otp_service.VERIFY_EMAIL)
    return {"message": RESEND_MESSAGE}


@router.post("/login")
def login(body: LoginIn):
    user = users_repo.find_by_email(body.email)
    if not verify_secret(user["password_hash"] if user else None, body.password):
        # Same message for a wrong email and a wrong password.
        raise HTTPException(status.HTTP_401_UNAUTHORIZED, "Invalid email or password")
    # Checked after the password, so this 403 tells a stranger nothing.
    if not user["is_verified"]:
        raise HTTPException(status.HTTP_403_FORBIDDEN, "Please verify your email before logging in")
    return {"accessToken": create_access_token(user), "tokenType": "bearer", "user": public_user(user)}


@router.post("/forgot-password")
def forgot_password(body: EmailIn, mail: MailService = Depends(get_mail_service)):
    user = users_repo.find_by_email(body.email)
    # Same 60-second rule, but silent, so the response never differs.
    if user and otp_service.cooldown_left(user["id"], otp_service.RESET_PASSWORD) == 0:
        send_code(mail, user, otp_service.RESET_PASSWORD)
    return {"message": FORGOT_PASSWORD_MESSAGE}


@router.post("/reset-password")
def reset_password(body: ResetPasswordIn):
    user = users_repo.find_by_email(body.email)
    if user is None:
        raise HTTPException(status.HTTP_400_BAD_REQUEST, "Invalid or expired OTP")
    otp_service.verify(user["id"], body.otp, otp_service.RESET_PASSWORD)
    user["password_hash"] = hash_secret(body.newPassword)
    revoke_tokens(user)  # sign out everywhere after a reset
    return {"message": "Password has been reset. You can now log in with the new password."}


@router.patch("/change-password")
def change_password(body: ChangePasswordIn, user: dict = Depends(get_current_user)):
    if not verify_secret(user["password_hash"], body.currentPassword):
        raise HTTPException(status.HTTP_401_UNAUTHORIZED, "Current password is incorrect")
    if body.currentPassword == body.newPassword:
        raise HTTPException(status.HTTP_400_BAD_REQUEST, "New password must be different from the current one")
    user["password_hash"] = hash_secret(body.newPassword)
    revoke_tokens(user)  # old tokens stop working; log in again with the new password
    return {"message": "Password changed. Log in again with the new password."}


@router.post("/logout")
def logout(user: dict = Depends(get_current_user)):
    """POST, not GET, so a link can't log you out. Ends access for this user's tokens."""
    revoke_tokens(user)
    return {"message": "Logged out."}
