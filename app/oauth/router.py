import html
import json
import secrets
from urllib.parse import parse_qs, parse_qsl, urlencode, urlsplit, urlunsplit

from fastapi import APIRouter, Depends, HTTPException, Request
from fastapi.responses import HTMLResponse, JSONResponse, RedirectResponse

from app.auth.models import ADMIN, User
from app.auth.repository import refresh_token_repo, user_repo
from app.auth.tokens import (
    issue_token_pair,
    revoke_refresh_token,
    rotate_refresh_token,
)
from app.core import config, security
from app.core.deps import get_token_payload, require_roles, require_scopes
from app.oauth.models import OAuthClient
from app.oauth.repository import auth_code_repo, oauth_client_repo
from app.oauth.schemas import OAuthClientCreate

router = APIRouter(prefix="/oauth", tags=["oauth"])
well_known_router = APIRouter(tags=["oidc"])


async def _parse_body(request: Request) -> dict[str, str]:
    """Parse application/json or application/x-www-form-urlencoded without python-multipart."""
    raw = (await request.body()).decode("utf-8")
    if not raw.strip():
        return {}
    content_type = request.headers.get("content-type", "").split(";")[0].strip().lower()
    if content_type == "application/json":
        try:
            data = json.loads(raw)
        except json.JSONDecodeError:
            return {}
        if not isinstance(data, dict):
            return {}
        return {str(k): "" if v is None else str(v) for k, v in data.items()}
    parsed = parse_qs(raw, keep_blank_values=True)
    return {k: v[0] for k, v in parsed.items() if v}


def _oauth_error(
    error: str, description: str, status_code: int = 400
) -> JSONResponse:
    return JSONResponse(
        status_code=status_code,
        content={"error": error, "error_description": description},
    )


def _append_query(uri: str, params: dict[str, str]) -> str:
    parts = urlsplit(uri)
    existing = dict(parse_qsl(parts.query, keep_blank_values=True))
    existing.update(params)
    return urlunsplit(
        (parts.scheme, parts.netloc, parts.path, urlencode(existing), parts.fragment)
    )


def _validate_authorize_params(
    client_id: str,
    redirect_uri: str,
    response_type: str,
    scope: str,
    state: str,
    code_challenge: str,
    code_challenge_method: str,
) -> tuple[OAuthClient, str]:
    client = oauth_client_repo.find_by_client_id(client_id)
    if client is None:
        raise HTTPException(400, "Unknown client_id")
    if redirect_uri not in client.redirect_uris:
        # Never redirect to an unregistered redirect_uri.
        raise HTTPException(400, "Unregistered redirect_uri")
    if response_type != "code":
        raise HTTPException(400, "Only response_type=code is supported")
    if not state.strip():
        raise HTTPException(400, "Missing state parameter")
    if not code_challenge.strip() or code_challenge_method != "S256":
        raise HTTPException(400, "PKCE with code_challenge_method=S256 is required")

    requested = (
        list(dict.fromkeys(scope.split())) if scope.strip() else list(client.allowed_scopes)
    )
    if not requested or not set(requested).issubset(client.allowed_scopes):
        raise HTTPException(400, "Requested scope is not allowed for this client")
    return client, " ".join(requested)


def _client_to_dict(client: OAuthClient) -> dict:
    return {
        "clientId": client.client_id,
        "name": client.name,
        "redirectUris": client.redirect_uris,
        "allowedScopes": client.allowed_scopes,
        "isPublic": client.is_public,
    }


@router.get("/authorize", response_class=HTMLResponse)
def authorize_page(
    client_id: str,
    redirect_uri: str,
    response_type: str = "code",
    scope: str = "",
    state: str = "",
    code_challenge: str = "",
    code_challenge_method: str = "",
    nonce: str | None = None,
):
    client, normalized_scope = _validate_authorize_params(
        client_id=client_id,
        redirect_uri=redirect_uri,
        response_type=response_type,
        scope=scope,
        state=state,
        code_challenge=code_challenge,
        code_challenge_method=code_challenge_method,
    )
    scope_items = "".join(
        f"<li><code>{html.escape(s)}</code></li>" for s in normalized_scope.split()
    )
    hidden_fields = {
        "client_id": client_id,
        "redirect_uri": redirect_uri,
        "response_type": response_type,
        "scope": normalized_scope,
        "state": state,
        "code_challenge": code_challenge,
        "code_challenge_method": code_challenge_method,
    }
    if nonce is not None:
        hidden_fields["nonce"] = nonce
    hidden_html = "".join(
        f'<input type="hidden" name="{html.escape(k)}" value="{html.escape(v)}" />'
        for k, v in hidden_fields.items()
    )
    page = f"""<!doctype html>
<html lang="en">
<head><meta charset="utf-8"><title>Authorize {html.escape(client.name)}</title></head>
<body>
  <h1>Sign in to ReportBox</h1>
  <p><strong>{html.escape(client.name)}</strong> (<code>{html.escape(client.client_id)}</code>) is requesting access:</p>
  <ul>{scope_items}</ul>
  <form method="post" action="/oauth/authorize">
    {hidden_html}
    <label>Email <input type="email" name="email" required /></label><br />
    <label>Password <input type="password" name="password" required /></label><br />
    <button type="submit" name="decision" value="approve">Approve</button>
    <button type="submit" name="decision" value="deny">Deny</button>
  </form>
</body>
</html>"""
    return HTMLResponse(content=page)


@router.post("/authorize")
async def authorize_submit(request: Request):
    data = await _parse_body(request)
    client_id = data.get("client_id", "")
    redirect_uri = data.get("redirect_uri", "")
    response_type = data.get("response_type", "code")
    scope = data.get("scope", "")
    state = data.get("state", "")
    code_challenge = data.get("code_challenge", "")
    code_challenge_method = data.get("code_challenge_method", "")
    nonce = data.get("nonce") or None

    _, normalized_scope = _validate_authorize_params(
        client_id=client_id,
        redirect_uri=redirect_uri,
        response_type=response_type,
        scope=scope,
        state=state,
        code_challenge=code_challenge,
        code_challenge_method=code_challenge_method,
    )

    email = data.get("email", "")
    password = data.get("password", "")
    user = user_repo.find_by_email(email)
    if user is None or not security.verify_password(password, user.password_hash):
        raise HTTPException(401, "Invalid email or password")
    if not user.is_verified:
        raise HTTPException(403, "Please verify your email first")

    decision = data.get("decision", "approve").lower()
    if decision != "approve":
        target = _append_query(redirect_uri, {"error": "access_denied", "state": state})
        return RedirectResponse(url=target, status_code=302)

    raw_code = secrets.token_urlsafe(32)
    t = security.now()
    auth_code_repo.create(
        code_hash=security.hash_token(raw_code),
        client_id=client_id,
        user_id=user.id,
        redirect_uri=redirect_uri,
        scope=normalized_scope,
        code_challenge=code_challenge,
        code_challenge_method=code_challenge_method,
        nonce=nonce,
        created_at=t,
        expires_at=t + config.AUTH_CODE_TTL_SECONDS,
    )
    target = _append_query(redirect_uri, {"code": raw_code, "state": state})
    return RedirectResponse(url=target, status_code=302)


@router.post("/token")
async def token_endpoint(request: Request):
    data = await _parse_body(request)
    grant_type = data.get("grant_type", "")
    client_id = data.get("client_id", "")

    if grant_type == "authorization_code":
        raw_code = data.get("code", "")
        redirect_uri = data.get("redirect_uri", "")
        code_verifier = data.get("code_verifier", "")
        if not client_id or not raw_code or not redirect_uri or not code_verifier:
            return _oauth_error("invalid_request", "Missing required token parameters")

        auth_code = auth_code_repo.find_by_hash(security.hash_token(raw_code))
        if auth_code is None:
            return _oauth_error("invalid_grant", "Invalid authorization code")
        if auth_code.used:
            if auth_code.family_id is not None:
                refresh_token_repo.revoke_family(auth_code.family_id)
            return _oauth_error("invalid_grant", "Authorization code has already been used")
        if auth_code.client_id != client_id or auth_code.redirect_uri != redirect_uri:
            return _oauth_error("invalid_grant", "Client or redirect_uri mismatch")
        if security.now() >= auth_code.expires_at:
            return _oauth_error("invalid_grant", "Authorization code has expired")
        if not security.verify_pkce_s256(code_verifier, auth_code.code_challenge):
            return _oauth_error("invalid_grant", "Invalid PKCE code_verifier")

        user = user_repo.find_by_id(auth_code.user_id)
        if user is None or not user.is_verified:
            return _oauth_error("invalid_grant", "User is unavailable or unverified")

        auth_code.used = True
        access_token, raw_refresh, refresh_record = issue_token_pair(
            user, scope=auth_code.scope, client_id=client_id
        )
        auth_code.family_id = refresh_record.family_id

        body: dict = {
            "access_token": access_token,
            "refresh_token": raw_refresh,
            "token_type": "Bearer",
            "expires_in": config.ACCESS_TOKEN_EXPIRES_MINUTES * 60,
            "scope": auth_code.scope,
        }
        if "openid" in auth_code.scope.split():
            body["id_token"] = security.create_id_token(
                user, client_id=client_id, scope=auth_code.scope, nonce=auth_code.nonce
            )
        return JSONResponse(
            content=body,
            headers={"Cache-Control": "no-store", "Pragma": "no-cache"},
        )

    if grant_type == "refresh_token":
        raw_refresh = data.get("refresh_token", "")
        if not client_id or not raw_refresh:
            return _oauth_error("invalid_request", "Missing client_id or refresh_token")
        if oauth_client_repo.find_by_client_id(client_id) is None:
            return _oauth_error("invalid_client", "Unknown client_id")
        try:
            user, access_token, new_raw_refresh, new_record = rotate_refresh_token(
                raw_refresh, expected_client_id=client_id
            )
        except HTTPException as exc:
            return _oauth_error("invalid_grant", str(exc.detail))

        body = {
            "access_token": access_token,
            "refresh_token": new_raw_refresh,
            "token_type": "Bearer",
            "expires_in": config.ACCESS_TOKEN_EXPIRES_MINUTES * 60,
            "scope": new_record.scope,
        }
        if "openid" in new_record.scope.split():
            body["id_token"] = security.create_id_token(
                user, client_id=client_id, scope=new_record.scope
            )
        return JSONResponse(
            content=body,
            headers={"Cache-Control": "no-store", "Pragma": "no-cache"},
        )

    return _oauth_error("unsupported_grant_type", "Unsupported grant_type")


@router.post("/revoke")
async def revoke_endpoint(request: Request):
    data = await _parse_body(request)
    token = data.get("token", "")
    client_id = data.get("client_id") or None
    if token:
        revoke_refresh_token(token, expected_client_id=client_id)
    return {"revoked": True}


@router.get("/userinfo")
def userinfo(
    user: User = Depends(require_scopes("openid")),
    payload: dict = Depends(get_token_payload),
):
    scopes = set(str(payload.get("scope", "")).split())
    info: dict = {"sub": str(user.id)}
    if "profile" in scopes:
        info["name"] = user.name
        info["role"] = user.role
    if "email" in scopes:
        info["email"] = user.email
        info["email_verified"] = user.is_verified
    return info


@router.get("/callback-demo")
def callback_demo(
    code: str | None = None,
    state: str | None = None,
    error: str | None = None,
):
    return {"code": code, "state": state, "error": error}


@router.post("/clients", status_code=201)
def register_client(
    body: OAuthClientCreate, _: User = Depends(require_roles(ADMIN))
):
    if oauth_client_repo.find_by_client_id(body.clientId) is not None:
        raise HTTPException(409, "Client ID already exists")
    if not set(body.allowedScopes).issubset(security.SUPPORTED_SCOPES):
        raise HTTPException(400, "allowedScopes contains unsupported scope")
    client = OAuthClient(
        client_id=body.clientId,
        name=body.name,
        redirect_uris=body.redirectUris,
        allowed_scopes=body.allowedScopes,
        is_public=True,
    )
    oauth_client_repo.create(client)
    return _client_to_dict(client)


@well_known_router.get("/.well-known/openid-configuration")
def openid_configuration():
    issuer = config.ISSUER.rstrip("/")
    return {
        "issuer": config.ISSUER,
        "authorization_endpoint": f"{issuer}/oauth/authorize",
        "token_endpoint": f"{issuer}/oauth/token",
        "userinfo_endpoint": f"{issuer}/oauth/userinfo",
        "revocation_endpoint": f"{issuer}/oauth/revoke",
        "response_types_supported": ["code"],
        "grant_types_supported": ["authorization_code", "refresh_token"],
        "code_challenge_methods_supported": ["S256"],
        "scopes_supported": list(security.SUPPORTED_SCOPES),
        "token_endpoint_auth_methods_supported": ["none"],
        "subject_types_supported": ["public"],
        "id_token_signing_alg_values_supported": ["HS256"],
    }
