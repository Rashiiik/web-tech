import secrets

from fastapi import HTTPException

from app.auth.models import RefreshToken, User
from app.auth.repository import refresh_token_repo, user_repo
from app.core import config, security


def issue_token_pair(
    user: User,
    scope: str = security.DEFAULT_SCOPES,
    client_id: str | None = None,
    family_id: str | None = None,
) -> tuple[str, str, RefreshToken]:
    """Create a short-lived access JWT and a new persisted refresh token."""
    raw_refresh = secrets.token_urlsafe(32)
    t = security.now()
    record = refresh_token_repo.create(
        user_id=user.id,
        family_id=family_id or secrets.token_hex(16),
        token_hash=security.hash_token(raw_refresh),
        scope=scope,
        client_id=client_id,
        created_at=t,
        expires_at=t + config.REFRESH_TOKEN_EXPIRES_DAYS * 86400,
    )
    access_token = security.create_access_token(user, scope=scope, client_id=client_id)
    return access_token, raw_refresh, record


def rotate_refresh_token(
    raw_refresh: str, expected_client_id: str | None = None
) -> tuple[User, str, str, RefreshToken]:
    """Rotate a refresh token; revoke the entire family if a retired token is reused."""
    record = refresh_token_repo.find_by_hash(security.hash_token(raw_refresh))
    if record is None or record.client_id != expected_client_id:
        raise HTTPException(401, "Invalid refresh token")
    if record.used:
        refresh_token_repo.revoke_family(record.family_id)
        raise HTTPException(401, "Refresh token reuse detected; session revoked")
    if record.revoked:
        raise HTTPException(401, "Refresh token has been revoked")
    if security.now() >= record.expires_at:
        raise HTTPException(401, "Refresh token has expired")

    user = user_repo.find_by_id(record.user_id)
    if user is None or not user.is_verified:
        refresh_token_repo.revoke_family(record.family_id)
        raise HTTPException(401, "User no longer exists or is unverified")

    record.used = True
    new_access, new_raw_refresh, new_record = issue_token_pair(
        user,
        scope=record.scope,
        client_id=record.client_id,
        family_id=record.family_id,
    )
    record.replaced_by_id = new_record.id
    return user, new_access, new_raw_refresh, new_record


def revoke_refresh_token(
    raw_refresh: str, expected_client_id: str | None = None
) -> None:
    """Revoke the refresh token's entire family if present and matching client_id."""
    record = refresh_token_repo.find_by_hash(security.hash_token(raw_refresh))
    if record is not None and (
        expected_client_id is None or record.client_id == expected_client_id
    ):
        refresh_token_repo.revoke_family(record.family_id)
