import html
import json
import secrets
from urllib.parse import parse_qs, parse_qsl, urlencode, urlsplit, urlunsplit

from fastapi import APIRouter, HTTPException, Request
from fastapi.responses import HTMLResponse, JSONResponse, RedirectResponse

from app.auth.repository import user_repo
from app.auth.tokens import (
    issue_token_pair,
    refresh_token_pair,
    revoke_refresh_token,
)
from app.core import config, security
from app.oauth.models import OAuthClient
from app.oauth.repository import auth_code_repo, oauth_client_repo

router = APIRouter(prefix="/oauth", tags=["oauth"])


async def _parse_body(request: Request) -> dict[str, str]:
    """Parse application/x-www-form-urlencoded or application/json request bodies."""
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


def _token_response(access_token: str, refresh_token: str, scope: str) -> JSONResponse:
    return JSONResponse(
        content={
            "access_token": access_token,
            "refresh_token": refresh_token,
            "token_type": "Bearer",
            "expires_in": config.ACCESS_TOKEN_EXPIRES_MINUTES * 60,
            "scope": scope,
        },
        headers={"Cache-Control": "no-store", "Pragma": "no-cache"},
    )


def _validate_authorize(
    client_id: str, redirect_uri: str, response_type: str, scope: str
) -> tuple[OAuthClient, str]:
    client = oauth_client_repo.find_by_client_id(client_id)
    if client is None:
        raise HTTPException(400, "Unknown client_id")
    if redirect_uri not in client.redirect_uris:
        raise HTTPException(400, "Unregistered redirect_uri")
    if response_type != "code":
        raise HTTPException(400, "Only response_type=code is supported")

    requested = (
        list(dict.fromkeys(scope.split())) if scope.strip() else list(client.allowed_scopes)
    )
    if not requested or not set(requested).issubset(client.allowed_scopes):
        raise HTTPException(400, "Requested scope is not allowed for this client")
    return client, " ".join(requested)


@router.get("/authorize", response_class=HTMLResponse)
def authorize_page(
    client_id: str,
    redirect_uri: str,
    response_type: str = "code",
    scope: str = "",
    state: str = "",
):
    client, normalized_scope = _validate_authorize(
        client_id=client_id,
        redirect_uri=redirect_uri,
        response_type=response_type,
        scope=scope,
    )
    scope_items = "".join(
        f"<li><code>{html.escape(s)}</code></li>" for s in normalized_scope.split()
    )
    hidden_fields = {
        "client_id": client_id,
        "redirect_uri": redirect_uri,
        "response_type": response_type,
        "scope": normalized_scope,
    }
    if state:
        hidden_fields["state"] = state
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

    _, normalized_scope = _validate_authorize(
        client_id=client_id,
        redirect_uri=redirect_uri,
        response_type=response_type,
        scope=scope,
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
        params = {"error": "access_denied"}
        if state:
            params["state"] = state
        return RedirectResponse(url=_append_query(redirect_uri, params), status_code=302)

    raw_code = secrets.token_urlsafe(32)
    auth_code_repo.create(
        code_hash=security.hash_token(raw_code),
        client_id=client_id,
        user_id=user.id,
        redirect_uri=redirect_uri,
        scope=normalized_scope,
        expires_at=security.now() + config.AUTH_CODE_TTL_SECONDS,
    )
    params = {"code": raw_code}
    if state:
        params["state"] = state
    return RedirectResponse(url=_append_query(redirect_uri, params), status_code=302)


@router.post("/token")
async def token_endpoint(request: Request):
    data = await _parse_body(request)
    grant_type = data.get("grant_type", "")

    if grant_type == "authorization_code":
        client_id = data.get("client_id", "")
        raw_code = data.get("code", "")
        redirect_uri = data.get("redirect_uri", "")
        if not client_id or not raw_code or not redirect_uri:
            return _oauth_error("invalid_request", "Missing client_id, code, or redirect_uri")

        auth_code = auth_code_repo.find_by_hash(security.hash_token(raw_code))
        if auth_code is None or auth_code.used:
            return _oauth_error("invalid_grant", "Invalid or already used authorization code")
        if auth_code.client_id != client_id or auth_code.redirect_uri != redirect_uri:
            return _oauth_error("invalid_grant", "Client or redirect_uri mismatch")
        if security.now() >= auth_code.expires_at:
            return _oauth_error("invalid_grant", "Authorization code has expired")

        user = user_repo.find_by_id(auth_code.user_id)
        if user is None or not user.is_verified:
            return _oauth_error("invalid_grant", "User is unavailable or unverified")

        auth_code.used = True
        access_token, raw_refresh = issue_token_pair(user, scope=auth_code.scope)
        return _token_response(access_token, raw_refresh, auth_code.scope)

    if grant_type == "password":
        username = data.get("username") or data.get("email", "")
        password = data.get("password", "")
        raw_scope = data.get("scope", "")
        if not username or not password:
            return _oauth_error("invalid_request", "Missing username or password")

        requested = (
            list(dict.fromkeys(raw_scope.split()))
            if raw_scope.strip()
            else list(security.SUPPORTED_SCOPES)
        )
        if not set(requested).issubset(security.SUPPORTED_SCOPES):
            return _oauth_error("invalid_scope", "Unsupported scope requested")
        scope = " ".join(requested)

        user = user_repo.find_by_email(username)
        if user is None or not security.verify_password(password, user.password_hash):
            return _oauth_error("invalid_grant", "Invalid username or password")
        if not user.is_verified:
            return _oauth_error("invalid_grant", "Please verify your email first")

        access_token, raw_refresh = issue_token_pair(user, scope=scope)
        return _token_response(access_token, raw_refresh, scope)

    if grant_type == "refresh_token":
        raw_refresh = data.get("refresh_token", "")
        if not raw_refresh:
            return _oauth_error("invalid_request", "Missing refresh_token")
        try:
            access_token, new_refresh, scope = refresh_token_pair(raw_refresh)
        except HTTPException as exc:
            return _oauth_error("invalid_grant", str(exc.detail))
        return _token_response(access_token, new_refresh, scope)

    return _oauth_error("unsupported_grant_type", "Unsupported grant_type")


@router.post("/revoke")
async def revoke_endpoint(request: Request):
    data = await _parse_body(request)
    token = data.get("token", "")
    if token:
        revoke_refresh_token(token)
    return {"revoked": True}


@router.get("/callback-demo")
def callback_demo(
    code: str | None = None,
    state: str | None = None,
    error: str | None = None,
):
    return {"code": code, "state": state, "error": error}
