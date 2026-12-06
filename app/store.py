"""In-memory storage. A server restart clears everything."""
from app.models import LabTest, Order, Otp, User

users: list[User] = []
otps: list[Otp] = []
tests: list[LabTest] = []
orders: list[Order] = []


def next_id(items: list) -> int:
    return max((item.id for item in items), default=0) + 1


def clear() -> None:
    users.clear()
    otps.clear()
    tests.clear()
    orders.clear()
