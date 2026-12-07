"""The OAuth 2.0 endpoints. FastAPI only hands the raw request to oauthlib
and sends back whatever oauthlib answers (body, status code and headers)."""
from fastapi import APIRouter, Request, Response

from oauth_server import server

router = APIRouter(prefix="/oauth", tags=["oauth"])


async def _run(request: Request, endpoint) -> Response:
    body = (await request.body()).decode()
    headers, response_body, status_code = endpoint(
        str(request.url), http_method="POST", body=body, headers=dict(request.headers)
    )
    return Response(content=response_body or "", status_code=status_code, headers=headers)


def _form(fields: dict, required: list[str]) -> dict:
    """Describes the form body in /docs (the route itself reads the raw body)."""
    return {
        "requestBody": {
            "required": True,
            "content": {"application/x-www-form-urlencoded": {"schema": {
                "type": "object", "properties": fields, "required": required,
            }}},
        }
    }


TOKEN_FORM = _form(
    {
        "grant_type": {"type": "string", "enum": ["password", "refresh_token"]},
        "client_id": {"type": "string", "example": "reportbox-postman"},
        "username": {"type": "string", "description": "email (password grant)"},
        "password": {"type": "string", "description": "password grant"},
        "refresh_token": {"type": "string", "description": "refresh_token grant"},
        "scope": {"type": "string", "example": "api"},
    },
    ["grant_type", "client_id"],
)

REVOKE_FORM = _form(
    {
        "token": {"type": "string"},
        "token_type_hint": {"type": "string", "enum": ["refresh_token", "access_token"]},
        "client_id": {"type": "string", "example": "reportbox-postman"},
    },
    ["token", "client_id"],
)


@router.post("/token", openapi_extra=TOKEN_FORM)
async def token(request: Request):
    """grant_type=password (log in) or grant_type=refresh_token (get a new pair)."""
    return await _run(request, server.create_token_response)


@router.post("/revoke", openapi_extra=REVOKE_FORM)
async def revoke(request: Request):
    """Revoke a refresh token (its whole chain) or an access token. Always 200."""
    return await _run(request, server.create_revocation_response)
