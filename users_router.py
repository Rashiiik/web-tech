"""User profiles, with an ownership rule: you may read only your own profile, unless you are an admin."""
from fastapi import APIRouter, Depends, HTTPException, status

from auth_router import public_user
from repositories import users_repo
from security import get_current_user, require_role

router = APIRouter(tags=["users"])


@router.get("/auth/me")
def me(user: dict = Depends(get_current_user)):
    return public_user(user)


@router.get("/users", dependencies=[Depends(require_role("admin"))])
def list_users():
    return [public_user(u) for u in users_repo.users]


@router.get("/users/{user_id}")
def get_user(user_id: int, current: dict = Depends(get_current_user)):
    # Order of checks: logged in (401) -> owner or admin (403) -> exists (404).
    if current["id"] != user_id and current["role"] != "admin":
        raise HTTPException(status.HTTP_403_FORBIDDEN, "You can only view your own profile")
    user = users_repo.find_by_id(user_id)
    if user is None:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "User not found")
    return public_user(user)
