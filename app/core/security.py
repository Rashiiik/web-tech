import base64
import hashlib
import hmac
import re
import secrets
import time

import bcrypt
import jwt

from app.auth.models import User
from app.core import config

SUPPORTED_SCOPES = ("openid", "profile", "email", "orders:read", "orders:write")
DEFAULT_SCOPES = " ".join(SUPPORTED_SCOPES)
_PKCE_VERIFIER_RE = re.compile(r"^[A-Za-z0-9\-._~]{43,128}$")


def now() -> float:
    """Current time in seconds. Tests replace this to fake the clock."""
    return time.time()


def hash_token(raw: str) -> str:
    return hashlib.sha256(raw.encode()).hexdigest()


def pkce_s256(code_verifier: str) -> str:
    digest = hashlib.sha256(code_verifier.encode("ascii")).digest()
    return base64.urlsafe_b64encode(digest).rstrip(b"=").decode("ascii")


def verify_pkce_s256(code_verifier: str, code_challenge: str) -> bool:
    if not _PKCE_VERIFIER_RE.match(code_verifier):
        return False
    return hmac.compare_digest(pkce_s256(code_verifier), code_challenge)


def hash_password(password: str) -> str:
    salt = bcrypt.gensalt(rounds=config.BCRYPT_ROUNDS)
    return bcrypt.hashpw(password.encode(), salt).decode()


def verify_password(password: str, password_hash: str) -> bool:
    return bcrypt.checkpw(password.encode(), password_hash.encode())


def create_access_token(
    user: User, scope: str = DEFAULT_SCOPES, client_id: str | None = None
) -> str:
    t = now()
    payload: dict = {
        "iss": config.ISSUER,
        "sub": str(user.id),
        "role": user.role,
        "scope": scope,
        "typ": "access",
        "iat": int(t),
        "exp": int(t + config.ACCESS_TOKEN_EXPIRES_MINUTES * 60),
        "jti": secrets.token_hex(12),
    }
    if client_id is not None:
        payload["client_id"] = client_id
    return jwt.encode(payload, config.JWT_SECRET, algorithm="HS256")


def decode_access_token(token: str) -> dict | None:
    try:
        payload = jwt.decode(
            token,
            config.JWT_SECRET,
            algorithms=["HS256"],
            options={"verify_exp": False},
        )
    except jwt.PyJWTError:
        return None
    exp = payload.get("exp")
    if payload.get("typ") != "access" or not isinstance(exp, (int, float)) or now() >= exp:
        return None
    return payload


def create_id_token(
    user: User, client_id: str, scope: str, nonce: str | None = None
) -> str:
    t = now()
    scopes = set(scope.split())
    payload: dict = {
        "iss": config.ISSUER,
        "sub": str(user.id),
        "aud": client_id,
        "iat": int(t),
        "exp": int(t + config.ACCESS_TOKEN_EXPIRES_MINUTES * 60),
        "typ": "id",
    }
    if nonce is not None:
        payload["nonce"] = nonce
    if "profile" in scopes:
        payload["name"] = user.name
        payload["role"] = user.role
    if "email" in scopes:
        payload["email"] = user.email
        payload["email_verified"] = user.is_verified
    return jwt.encode(payload, config.JWT_SECRET, algorithm="HS256")


def decode_id_token(token: str, audience: str | None = None) -> dict | None:
    try:
        payload = jwt.decode(
            token,
            config.JWT_SECRET,
            algorithms=["HS256"],
            options={"verify_exp": False, "verify_aud": False},
        )
    except jwt.PyJWTError:
        return None
    exp = payload.get("exp")
    if payload.get("typ") != "id" or not isinstance(exp, (int, float)) or now() >= exp:
        return None
    if audience is not None and payload.get("aud") != audience:
        return None
    return payload
