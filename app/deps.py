from fastapi import Depends, HTTPException
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer

from app.mail import MailService, mail_service
from app.models import User
from app.repositories import user_repo
from app.security import decode_access_token

bearer = HTTPBearer(auto_error=False)


def get_mail_service() -> MailService:
    """Tests override this with a fake that stores sent emails."""
    return mail_service


def get_current_user(creds: HTTPAuthorizationCredentials | None = Depends(bearer)) -> User:
    """JWT guard: 401 without a valid token."""
    if creds is None:
        raise HTTPException(401, "Missing access token")
    payload = decode_access_token(creds.credentials)
    if payload is None:
        raise HTTPException(401, "Invalid or expired token")
    user = user_repo.find_by_id(int(payload["sub"]))
    if user is None:
        raise HTTPException(401, "User no longer exists")
    if not user.is_verified:
        raise HTTPException(403, "Please verify your email first")
    return user


def require_roles(*roles: str):
    """Roles guard: 403 if the logged-in user has none of the given roles."""

    def checker(user: User = Depends(get_current_user)) -> User:
        if user.role not in roles:
            raise HTTPException(403, "You do not have permission to do this")
        return user

    return checker
