import hashlib
import time

import bcrypt
import jwt

from app.auth.models import User
from app.core import config

SUPPORTED_SCOPES = ("orders:read", "orders:write")
DEFAULT_SCOPES = " ".join(SUPPORTED_SCOPES)


def now() -> float:
    """Current time in seconds. Tests replace this to fake the clock."""
    return time.time()


def hash_token(raw: str) -> str:
    return hashlib.sha256(raw.encode()).hexdigest()


def hash_password(password: str) -> str:
    salt = bcrypt.gensalt(rounds=config.BCRYPT_ROUNDS)
    return bcrypt.hashpw(password.encode(), salt).decode()


def verify_password(password: str, password_hash: str) -> bool:
    return bcrypt.checkpw(password.encode(), password_hash.encode())


def create_access_token(user: User, scope: str = DEFAULT_SCOPES) -> str:
    t = now()
    payload = {
        "sub": str(user.id),
        "role": user.role,
        "scope": scope,
        "iat": int(t),
        "exp": int(t + config.ACCESS_TOKEN_EXPIRES_MINUTES * 60),
    }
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
    if not isinstance(exp, (int, float)) or now() >= exp:
        return None
    return payload
