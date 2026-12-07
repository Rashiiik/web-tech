from dataclasses import dataclass


@dataclass
class OAuthClient:
    client_id: str
    name: str
    redirect_uris: list[str]
    allowed_scopes: list[str]
    is_public: bool = True


@dataclass
class AuthorizationCode:
    id: int
    code_hash: str
    client_id: str
    user_id: int
    redirect_uri: str
    scope: str
    code_challenge: str
    code_challenge_method: str
    nonce: str | None
    created_at: float
    expires_at: float
    used: bool = False
    family_id: str | None = None
