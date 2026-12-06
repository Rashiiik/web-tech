from app import config, store
from app.catalogue import seed_tests
from app.models import ADMIN, LabTest
from app.repositories import user_repo
from app.security import hash_password


def seed_admin() -> None:
    user_repo.create("Lab Admin", config.ADMIN_EMAIL, hash_password(config.ADMIN_PASSWORD),
                     role=ADMIN, is_verified=True)


def reset() -> None:
    """Empty every array and add the seeded admin and tests again."""
    store.clear()
    seed_admin()
    seed_tests()
