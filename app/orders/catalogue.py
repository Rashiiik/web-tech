"""Stand-in for Student B's test catalogue.

Orders only need TestsService.find_by_id. Until Student B's catalogue is merged,
a few tests are seeded here so orders can be created.
"""
from app.db import store
from app.orders.models import LabTest

SEED_TESTS = [
    LabTest(
        id=1,
        name="Complete Blood Count (CBC)",
        category="Haematology",
        price=400,
        turnaround_hours=6,
    ),
    LabTest(
        id=2,
        name="Lipid Profile",
        category="Biochemistry",
        price=1200,
        turnaround_hours=24,
        fasting_required=True,
    ),
    LabTest(
        id=3,
        name="Thyroid (TSH)",
        category="Hormone",
        price=800,
        turnaround_hours=24,
    ),
]


class TestsService:
    def find_by_id(self, test_id: int) -> LabTest | None:
        return next((t for t in store.tests if t.id == test_id), None)


def seed_tests() -> None:
    for t in SEED_TESTS:
        store.tests.append(LabTest(**t.__dict__))


tests_service = TestsService()
