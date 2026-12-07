"""ReportBox API: full auth flow + test catalogue CRUD (FastAPI).

Run:  uvicorn main:app --reload
Docs: http://127.0.0.1:8000/docs
"""
from contextlib import asynccontextmanager

from fastapi import FastAPI

import tests_service
from auth_router import router as auth_router
from oauth_router import router as oauth_router
from config import ADMIN_EMAIL, ADMIN_PASSWORD, SEED_TESTS
from repositories import users_repo
from security import hash_secret
from tests_router import router as tests_router
from users_router import router as users_router


def seed_admin() -> None:
    """The verified admin, so Postman can log in as admin straight away."""
    if not users_repo.find_by_email(ADMIN_EMAIL):
        users_repo.create(name="Lab Admin", email=ADMIN_EMAIL, password_hash=hash_secret(ADMIN_PASSWORD),
                          role="admin", is_verified=True)


@asynccontextmanager
async def lifespan(_: FastAPI):
    seed_admin()
    if SEED_TESTS:
        tests_service.seed()
    yield


app = FastAPI(
    title="ReportBox API (Auth + Test catalogue)",
    lifespan=lifespan,
    # Pre-fills the client_id in the Authorize pop-up at /docs.
    swagger_ui_init_oauth={"clientId": "reportbox-docs"},
)
app.include_router(auth_router)
app.include_router(oauth_router)
app.include_router(tests_router)
app.include_router(users_router)


@app.get("/")
def home():
    return {"message": "ReportBox is running. Docs at /docs. Start with POST /auth/register."}
