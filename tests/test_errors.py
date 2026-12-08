from fastapi.testclient import TestClient

from app.auth import router as auth_router
from app.main import app


def test_http_exception_returns_structured_error(client):
    res = client.get("/orders")
    assert res.status_code == 401
    assert res.json() == {
        "error": {"status": 401, "message": "Missing access token"}
    }


def test_starlette_404_and_405_return_structured_error(client):
    not_found = client.get("/no-such-route")
    assert not_found.status_code == 404
    assert not_found.json() == {"error": {"status": 404, "message": "Not Found"}}

    method_not_allowed = client.post("/")
    assert method_not_allowed.status_code == 405
    assert method_not_allowed.json() == {
        "error": {"status": 405, "message": "Method Not Allowed"}
    }


def test_validation_error_returns_structured_422(client):
    res = client.post(
        "/auth/register",
        json={"name": "Pat", "email": "not-an-email", "password": "123"},
    )
    assert res.status_code == 422
    body = res.json()
    assert body["error"]["status"] == 422
    assert body["error"]["message"] == "Validation failed"
    assert isinstance(body["error"]["details"], list)
    assert len(body["error"]["details"]) >= 2


def test_unhandled_exception_returns_500_without_leaking_details(monkeypatch):
    def boom(_email: str):
        raise RuntimeError("secret db details")

    monkeypatch.setattr(auth_router.user_repo, "find_by_email", boom)

    with TestClient(app, raise_server_exceptions=False) as c:
        res = c.post(
            "/auth/login",
            json={"email": "pat@example.com", "password": "secret123"},
        )

    assert res.status_code == 500
    assert res.json() == {
        "error": {"status": 500, "message": "Internal server error"}
    }
    assert "secret db details" not in res.text
