from app.auth.models import ADMIN
from app.auth.repository import user_repo
from app.core import config
from app.core.security import SUPPORTED_SCOPES, hash_password
from app.db import store
from app.oauth.models import OAuthClient
from app.oauth.repository import oauth_client_repo
from app.orders.catalogue import seed_tests


def seed_admin() -> None:
    user_repo.create(
        "Lab Admin",
        config.ADMIN_EMAIL,
        hash_password(config.ADMIN_PASSWORD),
        role=ADMIN,
        is_verified=True,
    )


def seed_oauth_clients() -> None:
    oauth_client_repo.create(
        OAuthClient(
            client_id="reportbox-web",
            name="ReportBox Demo Client",
            redirect_uris=[
                "http://localhost:3000/callback",
                "http://localhost:8000/oauth/callback-demo",
            ],
            allowed_scopes=list(SUPPORTED_SCOPES),
            is_public=True,
        )
    )


def reset() -> None:
    """Empty every array and add the seeded admin, tests, and OAuth clients again."""
    store.clear()
    seed_admin()
    seed_tests()
    seed_oauth_clients()
