"""TestsService: the catalogue logic. The orders feature calls find_by_id()."""
from datetime import datetime, timezone

from fastapi import HTTPException, status

from repositories import tests_repo
from schemas import Fasting, TestCreate, TestUpdate


def _now() -> str:
    return datetime.now(timezone.utc).isoformat()


def _fasting(f: Fasting | None) -> dict:
    if f is None or not f.required:
        return {"required": False, "hours": 0, "instructions": f.instructions if f else None}
    return {"required": True, "hours": f.hours if f.hours is not None else 8, "instructions": f.instructions}


def create(data: TestCreate) -> dict:
    t = _now()
    return tests_repo.insert(
        name=data.name.strip(),
        category=data.category.strip(),
        price=data.price,
        turnaroundHours=data.turnaroundHours,
        fasting=_fasting(data.fasting),
        createdAt=t,
        updatedAt=t,
    )


def find_all(category: str | None, sort: str | None, page: int, limit: int) -> dict:
    items = list(tests_repo.tests)
    if category:
        c = category.strip().lower()
        items = [t for t in items if t["category"].lower() == c]
    if sort:
        field = sort.lstrip("-")
        key = (lambda t: t["price"]) if field == "price" else (lambda t: t["name"].lower())
        items.sort(key=key, reverse=sort.startswith("-"))
    total = len(items)
    start = (page - 1) * limit
    return {
        "data": items[start:start + limit],
        "meta": {"total": total, "page": page, "limit": limit, "totalPages": -(-total // limit)},
    }


def find_by_id(test_id: int) -> dict:
    """Returns the test, or raises 404. Orders: catch this and raise 400."""
    test = tests_repo.find_by_id(test_id)
    if test is None:
        raise HTTPException(status.HTTP_404_NOT_FOUND, f"Test {test_id} not found")
    return test


def update(test_id: int, data: TestUpdate) -> dict:
    test = find_by_id(test_id)
    changes = data.model_dump(exclude_unset=True)
    for field in ("name", "category"):
        if changes.get(field) is not None:
            test[field] = changes[field].strip()
    for field in ("price", "turnaroundHours"):
        if changes.get(field) is not None:
            test[field] = changes[field]
    if "fasting" in changes:
        test["fasting"] = _fasting(data.fasting)
    test["updatedAt"] = _now()
    return test


def remove(test_id: int) -> None:
    if not tests_repo.remove(test_id):
        raise HTTPException(status.HTTP_404_NOT_FOUND, f"Test {test_id} not found")


def seed() -> None:
    """A few catalogue entries so the API (and the orders feature) have data after a restart."""
    create(TestCreate(name="Complete Blood Count (CBC)", category="Haematology", price=400, turnaroundHours=6))
    create(TestCreate(name="Lipid Profile", category="Biochemistry", price=900, turnaroundHours=24,
                      fasting=Fasting(required=True, hours=12, instructions="Water only after 8 PM")))
    create(TestCreate(name="Fasting Blood Sugar", category="Biochemistry", price=150, turnaroundHours=4,
                      fasting=Fasting(required=True, hours=8)))
    create(TestCreate(name="Dengue NS1 Antigen", category="Serology", price=500, turnaroundHours=6))
