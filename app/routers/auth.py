from fastapi import APIRouter, Depends, HTTPException

from app.deps import get_mail_service
from app.mail import MailService
from app.models import User
from app.otp import VERIFY_EMAIL, otp_service
from app.repositories import user_repo
from app.schemas import RegisterIn, VerifyEmailIn
from app.security import hash_password

router = APIRouter(prefix="/auth", tags=["auth"])


def user_to_dict(user: User) -> dict:
    return {"id": user.id, "name": user.name, "email": user.email,
            "role": user.role, "isVerified": user.is_verified}


@router.post("/register", status_code=201)
def register(body: RegisterIn, mail: MailService = Depends(get_mail_service)):
    if user_repo.find_by_email(body.email):
        raise HTTPException(409, "Email is already registered")
    user = user_repo.create(body.name, body.email, hash_password(body.password))
    code = otp_service.generate(user.id, VERIFY_EMAIL)
    mail.send_otp(user.email, code)
    return {"message": "Registered. Check your email for the verification code.",
            "user": user_to_dict(user)}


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
