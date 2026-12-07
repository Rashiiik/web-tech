from dataclasses import dataclass

PATIENT = "patient"
ADMIN = "admin"


@dataclass
class User:
    id: int
    name: str
    email: str
    password_hash: str
    role: str = PATIENT
    is_verified: bool = False


@dataclass
class Otp:
    id: int
    user_id: int
    purpose: str
    code_hash: str
    created_at: float
    expires_at: float
    attempts: int = 0
    used: bool = False


@dataclass
class RefreshToken:
    id: int
    user_id: int
    family_id: str
    token_hash: str
    scope: str
    client_id: str | None
    created_at: float
    expires_at: float
    used: bool = False
    revoked: bool = False
    replaced_by_id: int | None = None
