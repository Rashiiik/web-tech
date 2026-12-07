"""Passwords, JWTs and the two guards.

- get_current_user  (JwtAuthGuard): checks the token -> 401 if missing, invalid or expired.
- require_role(...) (RolesGuard):   checks the role  -> 403 if the role is wrong.
"""
from datetime import datetime, timedelta, timezone

import jwt  # PyJWT
from argon2 import PasswordHasher
from argon2.exceptions import VerifyMismatchError
from fastapi import Depends, HTTPException, status
from fastapi.security import OAuth2PasswordBearer

from config import ACCESS_TOKEN_MINUTES, SECRET_KEY
from repositories import users_repo

ALGORITHM = "HS256"
ISSUER = "reportbox-api"
AUDIENCE = "reportbox-client"

ph = PasswordHasher()
# Used when the email is unknown, so a wrong email and a wrong password take the same time.
DUMMY_HASH = ph.hash("dummy-password")

# Reads "Authorization: Bearer <token>". tokenUrl points /docs' Authorize button at /oauth/token.
# auto_error=False: we raise our own 401 messages.
oauth2_scheme = OAuth2PasswordBearer(tokenUrl="oauth/token", auto_error=False)


# ---------- hashing (passwords and OTP codes) ----------

def hash_secret(plain: str) -> str:
    return ph.hash(plain)


def verify_secret(hashed: str | None, plain: str) -> bool:
    try:
        return ph.verify(hashed or DUMMY_HASH, plain) and hashed is not None
    except VerifyMismatchError:
        return False


# ---------- tokens ----------

def create_access_token(user: dict) -> str:
    now = datetime.now(timezone.utc)
    payload = {
        "sub": str(user["id"]),
        "role": user["role"],
        "iat": now,
        "exp": now + timedelta(minutes=ACCESS_TOKEN_MINUTES),
        "iss": ISSUER,
        "aud": AUDIENCE,
        # Bumped on logout and password change, so older tokens stop working.
        "ver": user.get("token_version", 0),
    }
    return jwt.encode(payload, SECRET_KEY, algorithm=ALGORITHM)


def unauthorized(detail: str) -> HTTPException:
    return HTTPException(status.HTTP_401_UNAUTHORIZED, detail, headers={"WWW-Authenticate": "Bearer"})


# ---------- Guard 1: authentication (401) ----------

def get_current_user(
    token: str | None = Depends(oauth2_scheme),
) -> dict:
    if token is None:
        raise unauthorized("Missing token")
    try:
        payload = jwt.decode(
            token,
            SECRET_KEY,
            algorithms=[ALGORITHM],  # never let the token choose the algorithm
            issuer=ISSUER,
            audience=AUDIENCE,
        )
    except jwt.ExpiredSignatureError:
        raise unauthorized("Token has expired")
    except jwt.InvalidTokenError:
        raise unauthorized("Invalid token")

    user = users_repo.find_by_id(int(payload["sub"]))
    # Only verified users may use protected routes.
    if user is None or not user["is_verified"]:
        raise unauthorized("Invalid token")
    # A JWT can't be deleted, so logout works by making this user's older tokens invalid.
    if payload.get("ver") != user.get("token_version", 0):
        raise unauthorized("Token has been revoked. Log in again.")
    return user


def revoke_tokens(user: dict) -> None:
    """Logout and password changes: every token issued before now stops working."""
    user["token_version"] = user.get("token_version", 0) + 1


# ---------- Guard 2: authorization (403) ----------

def require_role(*allowed_roles: str):
    def role_checker(user: dict = Depends(get_current_user)) -> dict:
        if user["role"] not in allowed_roles:
            raise HTTPException(status.HTTP_403_FORBIDDEN, f"Role '{user['role']}' is not allowed here")
        return user

    return role_checker
