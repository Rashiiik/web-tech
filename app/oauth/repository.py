from app.db import store
from app.oauth.models import AuthorizationCode, OAuthClient


class OAuthClientRepository:
    def create(self, client: OAuthClient) -> OAuthClient:
        store.oauth_clients.append(client)
        return client

    def find_by_client_id(self, client_id: str) -> OAuthClient | None:
        return next(
            (c for c in store.oauth_clients if c.client_id == client_id), None
        )

    def find_all(self) -> list[OAuthClient]:
        return list(store.oauth_clients)


class AuthorizationCodeRepository:
    def create(
        self,
        code_hash: str,
        client_id: str,
        user_id: int,
        redirect_uri: str,
        scope: str,
        code_challenge: str,
        code_challenge_method: str,
        nonce: str | None,
        created_at: float,
        expires_at: float,
    ) -> AuthorizationCode:
        auth_code = AuthorizationCode(
            id=store.next_id(store.auth_codes),
            code_hash=code_hash,
            client_id=client_id,
            user_id=user_id,
            redirect_uri=redirect_uri,
            scope=scope,
            code_challenge=code_challenge,
            code_challenge_method=code_challenge_method,
            nonce=nonce,
            created_at=created_at,
            expires_at=expires_at,
        )
        store.auth_codes.append(auth_code)
        return auth_code

    def find_by_hash(self, code_hash: str) -> AuthorizationCode | None:
        return next((c for c in store.auth_codes if c.code_hash == code_hash), None)


oauth_client_repo = OAuthClientRepository()
auth_code_repo = AuthorizationCodeRepository()
