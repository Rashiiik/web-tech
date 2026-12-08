from dataclasses import dataclass


@dataclass
class OAuthClient:
    client_id: str
    name: str
    redirect_uris: list[str]
    allowed_scopes: list[str]


@dataclass
class AuthorizationCode:
    id: int
    code_hash: str
    client_id: str
    user_id: int
    redirect_uri: str
    scope: str
    expires_at: float
    used: bool = False
