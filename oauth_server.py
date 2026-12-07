"""OAuth 2.0 token server, built with the oauthlib library (RFC 6749 + RFC 7009).

oauthlib does the protocol: it reads the form body, checks grant_type and the
required fields, builds the JSON response and the standard error bodies
({"error": "invalid_grant", ...}). Like express-oauth-server in Node, it only
asks us for a "model": the ReportBoxValidator class below, which looks up
clients and users, checks passwords and stores refresh tokens.

Grants supported:
- password       : username (= email) + password  -> access_token + refresh_token
- refresh_token  : refresh_token                    -> a NEW pair; the old refresh token is retired
Revocation: POST /oauth/revoke with token=<refresh or access token>.

The access token is the same JWT the rest of the API already accepts.
"""
import base64
import hashlib
import os
import secrets
from types import SimpleNamespace

import jwt
from oauthlib.oauth2 import LegacyApplicationServer, RequestValidator

import clock
from config import ACCESS_TOKEN_MINUTES, OAUTH_ALLOW_HTTP, REFRESH_TOKEN_DAYS, SECRET_KEY
from repositories import refresh_tokens_repo, users_repo
from security import ALGORITHM, AUDIENCE, ISSUER, create_access_token, revoke_tokens, verify_secret

if OAUTH_ALLOW_HTTP:
    # oauthlib refuses plain http:// by default. Allowed for localhost development only.
    os.environ.setdefault("OAUTHLIB_INSECURE_TRANSPORT", "1")

# Registered clients. Public clients (no secret): Postman and the Swagger page at /docs.
CLIENTS = {
    "reportbox-postman": {"grants": ["password", "refresh_token"]},
    "reportbox-docs": {"grants": ["password", "refresh_token"]},
}
SCOPES = ["api"]
REFRESH_TOKEN_SECONDS = REFRESH_TOKEN_DAYS * 24 * 60 * 60


def hash_refresh_token(raw: str) -> str:
    # The token is 256 random bits, so a fast hash is enough here (unlike passwords
    # and 6-digit OTPs, it can't be guessed). Only the hash is stored.
    return hashlib.sha256(raw.encode()).hexdigest()


def _basic_auth(request) -> tuple[str, str] | None:
    """client_id:client_secret from an 'Authorization: Basic ...' header (what Swagger sends)."""
    auth = request.headers.get("Authorization", "")
    if not auth.lower().startswith("basic "):
        return None
    try:
        client_id, _, secret = base64.b64decode(auth[6:]).decode().partition(":")
    except ValueError:
        return None
    return client_id, secret


class ReportBoxValidator(RequestValidator):
    """The 'model' oauthlib calls. Each method answers one question."""

    # ----- clients -----

    def client_authentication_required(self, request, *args, **kwargs):
        # Public clients may send just client_id. If a Basic header is sent, check it.
        return _basic_auth(request) is not None

    def authenticate_client(self, request, *args, **kwargs):
        creds = _basic_auth(request)
        if creds is None:
            return False
        client_id, _secret = creds  # public clients have no secret to compare
        return self.authenticate_client_id(client_id, request)

    def authenticate_client_id(self, client_id, request, *args, **kwargs):
        if client_id not in CLIENTS:
            return False
        request.client = SimpleNamespace(client_id=client_id)
        request.client_id = client_id
        return True

    def validate_grant_type(self, client_id, grant_type, client, request, *args, **kwargs):
        return grant_type in CLIENTS[client_id]["grants"]

    # ----- scopes -----

    def get_default_scopes(self, client_id, request, *args, **kwargs):
        return SCOPES

    def validate_scopes(self, client_id, scopes, client, request, *args, **kwargs):
        return all(s in SCOPES for s in scopes)

    # ----- password grant -----

    def validate_user(self, username, password, client, request, *args, **kwargs):
        user = users_repo.find_by_email(username)
        # Dummy hash for unknown emails: same time, same error (invalid_grant) either way.
        if not verify_secret(user["password_hash"] if user else None, password):
            return False
        if not user["is_verified"]:
            return False
        request.user = user
        return True

    # ----- refresh_token grant -----

    def validate_refresh_token(self, refresh_token, client, request, *args, **kwargs):
        record = refresh_tokens_repo.find_by_hash(hash_refresh_token(refresh_token))
        if record is None or record["client_id"] != client.client_id:
            return False
        if record["used"]:
            # A retired token came back: someone may have stolen it. Kill the whole chain.
            refresh_tokens_repo.revoke_family(record["family_id"])
            return False
        if record["revoked"] or clock.now() >= record["expires_at"]:
            return False
        user = users_repo.find_by_id(record["user_id"])
        # Logout / password change / reset bump token_version, which retires refresh tokens too.
        if user is None or not user["is_verified"] or record["token_version"] != user.get("token_version", 0):
            return False
        request.user = user
        request.refresh_record = record
        return True

    def get_original_scopes(self, refresh_token, request, *args, **kwargs):
        record = refresh_tokens_repo.find_by_hash(hash_refresh_token(refresh_token))
        return record["scope"].split() if record else []

    def rotate_refresh_token(self, request):
        return True  # every refresh hands out a new refresh token

    # ----- storing tokens -----

    def save_bearer_token(self, token, request, *args, **kwargs):
        old = getattr(request, "refresh_record", None)
        if old is not None:
            old["used"] = True  # retire the token that was just exchanged
        now = clock.now()
        refresh_tokens_repo.create(
            token_hash=hash_refresh_token(token["refresh_token"]),
            family_id=old["family_id"] if old else secrets.token_hex(8),
            user_id=request.user["id"],
            client_id=request.client.client_id,
            scope=token.get("scope", " ".join(SCOPES)),
            token_version=request.user.get("token_version", 0),
            created_at=now,
            expires_at=now + REFRESH_TOKEN_SECONDS,
            used=False,
            revoked=False,
        )

    # ----- revocation (RFC 7009) -----

    def revoke_token(self, token, token_type_hint, request, *args, **kwargs):
        record = refresh_tokens_repo.find_by_hash(hash_refresh_token(token))
        if record is not None:
            refresh_tokens_repo.revoke_family(record["family_id"])
            return
        try:  # an access token (JWT): a JWT can't be deleted, so end all of this user's tokens
            payload = jwt.decode(token, SECRET_KEY, algorithms=[ALGORITHM], issuer=ISSUER, audience=AUDIENCE)
        except jwt.InvalidTokenError:
            return  # unknown tokens are ignored, as RFC 7009 says
        user = users_repo.find_by_id(int(payload["sub"]))
        if user is not None and payload.get("ver") == user.get("token_version", 0):
            revoke_tokens(user)


def _access_token(request) -> str:
    return create_access_token(request.user)


def _refresh_token(request) -> str:
    return secrets.token_urlsafe(32)


server = LegacyApplicationServer(
    ReportBoxValidator(),
    token_generator=_access_token,
    refresh_token_generator=_refresh_token,
    token_expires_in=ACCESS_TOKEN_MINUTES * 60,
)
