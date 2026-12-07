from fastapi import Depends, HTTPException
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer

from app.auth.mail import MailService, mail_service
from app.auth.models import User
from app.auth.repository import user_repo
from app.core.security import decode_access_token

bearer = HTTPBearer(auto_error=False)


def get_mail_service() -> MailService:
    """Tests override this with a fake that stores sent emails."""
    return mail_service


def get_token_payload(
    creds: HTTPAuthorizationCredentials | None = Depends(bearer),
) -> dict:
    """JWT guard: 401 without a valid access token."""
    if creds is None:
        raise HTTPException(401, "Missing access token")
    payload = decode_access_token(creds.credentials)
    if payload is None:
        raise HTTPException(401, "Invalid or expired token")
    return payload


def get_current_user(payload: dict = Depends(get_token_payload)) -> User:
    """Resolve the verified User from a validated access token payload."""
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


def require_scopes(*required_scopes: str):
    """OAuth scope guard: 403 if the token lacks any required scope."""

    def checker(
        user: User = Depends(get_current_user),
        payload: dict = Depends(get_token_payload),
    ) -> User:
        granted = set(str(payload.get("scope", "")).split())
        if not set(required_scopes).issubset(granted):
            raise HTTPException(
                403, f"Insufficient scope: requires {' '.join(required_scopes)}"
            )
        return user

    return checker
