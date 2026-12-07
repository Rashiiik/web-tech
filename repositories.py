"""In-memory storage: users[], otps[], tests[], refresh tokens[] behind small repository classes.
A server restart clears everything."""
import itertools


class UsersRepository:
    def __init__(self):
        self.users: list[dict] = []
        self._ids = itertools.count(1)

    def create(self, **data) -> dict:
        user = {"id": next(self._ids), **data}
        self.users.append(user)
        return user

    def find_by_email(self, email: str):
        email = email.strip().lower()
        return next((u for u in self.users if u["email"] == email), None)

    def find_by_id(self, user_id: int):
        return next((u for u in self.users if u["id"] == user_id), None)

    def remove(self, user_id: int) -> None:
        self.users = [u for u in self.users if u["id"] != user_id]

    def clear(self) -> None:
        self.users = []
        self._ids = itertools.count(1)


class OtpRepository:
    def __init__(self):
        self.otps: list[dict] = []
        self._ids = itertools.count(1)

    def create(self, **data) -> dict:
        otp = {"id": next(self._ids), **data}
        self.otps.append(otp)
        return otp

    def find_latest(self, user_id: int, purpose: str):
        """The newest code for this user and purpose (used or not)."""
        mine = [o for o in self.otps if o["user_id"] == user_id and o["purpose"] == purpose]
        return max(mine, key=lambda o: o["created_at"], default=None)

    def invalidate_all(self, user_id: int, purpose: str) -> None:
        """Old codes stop working when a new one is sent."""
        for o in self.otps:
            if o["user_id"] == user_id and o["purpose"] == purpose:
                o["used"] = True

    def clear(self) -> None:
        self.otps = []
        self._ids = itertools.count(1)


class TestsRepository:
    __test__ = False  # tell pytest this is not a test class

    def __init__(self):
        self.tests: list[dict] = []
        self._ids = itertools.count(1)

    def insert(self, **data) -> dict:
        test = {"id": next(self._ids), **data}
        self.tests.append(test)
        return test

    def find_by_id(self, test_id: int):
        return next((t for t in self.tests if t["id"] == test_id), None)

    def remove(self, test_id: int) -> bool:
        before = len(self.tests)
        self.tests = [t for t in self.tests if t["id"] != test_id]
        return len(self.tests) < before

    def clear(self) -> None:
        self.tests = []
        self._ids = itertools.count(1)


class RefreshTokensRepository:
    """OAuth refresh tokens. Only a hash of each token is kept.
    family_id links a token to the ones it was rotated into, so a whole chain can be revoked."""

    def __init__(self):
        self.tokens: list[dict] = []
        self._ids = itertools.count(1)

    def create(self, **data) -> dict:
        record = {"id": next(self._ids), **data}
        self.tokens.append(record)
        return record

    def find_by_hash(self, token_hash: str):
        return next((t for t in self.tokens if t["token_hash"] == token_hash), None)

    def revoke_family(self, family_id: str) -> None:
        for t in self.tokens:
            if t["family_id"] == family_id:
                t["revoked"] = True

    def clear(self) -> None:
        self.tokens = []
        self._ids = itertools.count(1)


# One shared instance of each (the "database").
users_repo = UsersRepository()
otp_repo = OtpRepository()
tests_repo = TestsRepository()
refresh_tokens_repo = RefreshTokensRepository()
