"""The test catalogue endpoints.
Every route needs a JWT from a verified user; writes also need the admin role."""
from fastapi import APIRouter, Depends, Query, Response, status

import tests_service
from schemas import SortField, TestCreate, TestUpdate
from security import get_current_user, require_role

router = APIRouter(prefix="/tests", tags=["test catalogue"])

admin_only = Depends(require_role("admin"))
verified_user = Depends(get_current_user)


@router.post("", status_code=status.HTTP_201_CREATED, dependencies=[admin_only])
def create_test(body: TestCreate):
    return tests_service.create(body)


@router.get("", dependencies=[verified_user])
def list_tests(
    category: str | None = None,
    sort: SortField | None = Query(default=None, description="price = cheapest first, -price = dearest first"),
    page: int = Query(default=1, ge=1),
    limit: int = Query(default=10, ge=1, le=100),
):
    return tests_service.find_all(category, sort, page, limit)


@router.get("/{test_id}", dependencies=[verified_user])
def get_test(test_id: int):
    return tests_service.find_by_id(test_id)


@router.patch("/{test_id}", dependencies=[admin_only])
def update_test(test_id: int, body: TestUpdate):
    return tests_service.update(test_id, body)


@router.delete("/{test_id}", status_code=status.HTTP_204_NO_CONTENT, dependencies=[admin_only])
def delete_test(test_id: int):
    tests_service.remove(test_id)
    return Response(status_code=status.HTTP_204_NO_CONTENT)
