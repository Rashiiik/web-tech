"""In-memory storage. A server restart clears everything."""
from app.auth.models import Otp, RefreshToken, User
from app.oauth.models import AuthorizationCode, OAuthClient
from app.orders.models import LabTest, Order

users: list[User] = []
otps: list[Otp] = []
tests: list[LabTest] = []
orders: list[Order] = []
refresh_tokens: list[RefreshToken] = []
oauth_clients: list[OAuthClient] = []
auth_codes: list[AuthorizationCode] = []


def next_id(items: list) -> int:
    return max((item.id for item in items), default=0) + 1


def clear() -> None:
    users.clear()
    otps.clear()
    tests.clear()
    orders.clear()
    refresh_tokens.clear()
    oauth_clients.clear()
    auth_codes.clear()
