from dataclasses import dataclass
from datetime import datetime

PATIENT = "patient"
ADMIN = "admin"


@dataclass
class User:
    id: int
    name: str
    email: str
    password_hash: str
    role: str = PATIENT
    is_verified: bool = False


@dataclass
class Otp:
    id: int
    user_id: int
    purpose: str
    code_hash: str
    created_at: float
    expires_at: float
    attempts: int = 0
    used: bool = False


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
