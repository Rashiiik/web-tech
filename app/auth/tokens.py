import secrets

from fastapi import HTTPException

from app.auth.models import User
from app.auth.repository import refresh_token_repo, user_repo
from app.core import config, security


def issue_token_pair(
    user: User, scope: str = security.DEFAULT_SCOPES
) -> tuple[str, str]:
    """Create a short-lived access JWT and a persisted refresh token."""
    raw_refresh = secrets.token_urlsafe(32)
    refresh_token_repo.create(
        user_id=user.id,
        token_hash=security.hash_token(raw_refresh),
        scope=scope,
        expires_at=security.now() + config.REFRESH_TOKEN_EXPIRES_DAYS * 86400,
    )
    access_token = security.create_access_token(user, scope=scope)
    return access_token, raw_refresh


def refresh_token_pair(raw_refresh: str) -> tuple[str, str, str]:
    """Validate a refresh token, revoke it, and issue a fresh token pair."""
    record = refresh_token_repo.find_by_hash(security.hash_token(raw_refresh))
    if record is None or record.revoked or security.now() >= record.expires_at:
        raise HTTPException(401, "Invalid or expired refresh token")

    user = user_repo.find_by_id(record.user_id)
    if user is None or not user.is_verified:
        raise HTTPException(401, "Invalid or expired refresh token")

    record.revoked = True
    new_access, new_refresh = issue_token_pair(user, scope=record.scope)
    return new_access, new_refresh, record.scope


def revoke_refresh_token(raw_refresh: str) -> None:
    """Revoke a refresh token if it exists."""
    record = refresh_token_repo.find_by_hash(security.hash_token(raw_refresh))
    if record is not None:
        record.revoked = True
