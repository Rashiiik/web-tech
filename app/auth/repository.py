from app.auth.models import Otp, RefreshToken, User
from app.db import store


class UserRepository:
    def find_by_id(self, user_id: int) -> User | None:
        return next((u for u in store.users if u.id == user_id), None)

    def find_by_email(self, email: str) -> User | None:
        email = email.lower()
        return next((u for u in store.users if u.email == email), None)

    def create(
        self,
        name: str,
        email: str,
        password_hash: str,
        role: str = "patient",
        is_verified: bool = False,
    ) -> User:
        user = User(
            id=store.next_id(store.users),
            name=name,
            email=email.lower(),
            password_hash=password_hash,
            role=role,
            is_verified=is_verified,
        )
        store.users.append(user)
        return user


class OtpRepository:
    def create(
        self,
        user_id: int,
        purpose: str,
        code_hash: str,
        created_at: float,
        expires_at: float,
    ) -> Otp:
        otp = Otp(
            id=store.next_id(store.otps),
            user_id=user_id,
            purpose=purpose,
            code_hash=code_hash,
            created_at=created_at,
            expires_at=expires_at,
        )
        store.otps.append(otp)
        return otp

    def latest(self, user_id: int, purpose: str) -> Otp | None:
        """Newest OTP for this user and purpose, used or not."""
        matches = [
            o for o in store.otps if o.user_id == user_id and o.purpose == purpose
        ]
        return matches[-1] if matches else None

    def invalidate_all(self, user_id: int, purpose: str) -> None:
        for o in store.otps:
            if o.user_id == user_id and o.purpose == purpose:
                o.used = True


class RefreshTokenRepository:
    def create(
        self,
        user_id: int,
        family_id: str,
        token_hash: str,
        scope: str,
        client_id: str | None,
        created_at: float,
        expires_at: float,
    ) -> RefreshToken:
        token = RefreshToken(
            id=store.next_id(store.refresh_tokens),
            user_id=user_id,
            family_id=family_id,
            token_hash=token_hash,
            scope=scope,
            client_id=client_id,
            created_at=created_at,
            expires_at=expires_at,
        )
        store.refresh_tokens.append(token)
        return token

    def find_by_hash(self, token_hash: str) -> RefreshToken | None:
        return next(
            (t for t in store.refresh_tokens if t.token_hash == token_hash), None
        )

    def revoke_family(self, family_id: str) -> None:
        for t in store.refresh_tokens:
            if t.family_id == family_id:
                t.revoked = True

    def revoke_all_for_user(self, user_id: int) -> None:
        for t in store.refresh_tokens:
            if t.user_id == user_id:
                t.revoked = True


user_repo = UserRepository()
otp_repo = OtpRepository()
refresh_token_repo = RefreshTokenRepository()
