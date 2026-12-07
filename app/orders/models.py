from dataclasses import dataclass
from datetime import datetime


@dataclass
class LabTest:
    id: int
    name: str
    category: str
    price: float
    turnaround_hours: int
    fasting_required: bool = False


@dataclass
class Order:
    id: int
    user_id: int
    test_ids: list[int]
    slot: datetime
    total: float
    status: str = "booked"
