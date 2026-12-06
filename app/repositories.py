from app import store
from app.models import Order, Otp, User


class UserRepository:
    def find_by_id(self, user_id: int) -> User | None:
        return next((u for u in store.users if u.id == user_id), None)

    def find_by_email(self, email: str) -> User | None:
        email = email.lower()
        return next((u for u in store.users if u.email == email), None)

    def create(self, name: str, email: str, password_hash: str, role: str = "patient",
               is_verified: bool = False) -> User:
        user = User(id=store.next_id(store.users), name=name, email=email.lower(),
                    password_hash=password_hash, role=role, is_verified=is_verified)
        store.users.append(user)
        return user


class OtpRepository:
    def create(self, user_id: int, purpose: str, code_hash: str,
               created_at: float, expires_at: float) -> Otp:
        otp = Otp(id=store.next_id(store.otps), user_id=user_id, purpose=purpose,
                  code_hash=code_hash, created_at=created_at, expires_at=expires_at)
        store.otps.append(otp)
        return otp

    def latest(self, user_id: int, purpose: str) -> Otp | None:
        """Newest OTP for this user and purpose, used or not."""
        matches = [o for o in store.otps if o.user_id == user_id and o.purpose == purpose]
        return matches[-1] if matches else None

    def invalidate_all(self, user_id: int, purpose: str) -> None:
        for o in store.otps:
            if o.user_id == user_id and o.purpose == purpose:
                o.used = True


class OrderRepository:
    def create(self, order: Order) -> Order:
        order.id = store.next_id(store.orders)
        store.orders.append(order)
        return order

    def find_by_id(self, order_id: int) -> Order | None:
        return next((o for o in store.orders if o.id == order_id), None)

    def find_all(self) -> list[Order]:
        return list(store.orders)

    def find_by_user(self, user_id: int) -> list[Order]:
        return [o for o in store.orders if o.user_id == user_id]


user_repo = UserRepository()
otp_repo = OtpRepository()
order_repo = OrderRepository()
