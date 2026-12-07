from pydantic import BaseModel, Field


class OAuthClientCreate(BaseModel):
    clientId: str = Field(min_length=2)
    name: str = Field(min_length=1)
    redirectUris: list[str] = Field(min_length=1)
    allowedScopes: list[str] = Field(
        default=["openid", "profile", "email", "orders:read", "orders:write"]
    )
