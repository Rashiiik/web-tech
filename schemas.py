"""Request bodies, checked by Pydantic. A bad body gets 422 automatically."""
import re
from typing import Annotated, Literal

from pydantic import AfterValidator, BaseModel, ConfigDict, Field

EMAIL_RE = re.compile(r"^[^@\s]+@[^@\s]+\.[^@\s]+$")


def _email(v: str) -> str:
    v = v.strip().lower()
    if not EMAIL_RE.match(v):
        raise ValueError("not a valid email address")
    return v


Email = Annotated[str, AfterValidator(_email)]
Otp = Annotated[str, Field(pattern=r"^\d{6}$", description="6-digit code from the email")]
Password = Annotated[str, Field(min_length=8, max_length=128)]


class Strict(BaseModel):
    model_config = ConfigDict(extra="forbid")  # unknown fields -> 422


# ---------- auth ----------

class RegisterIn(Strict):
    name: str | None = Field(default=None, max_length=100)
    email: Email
    password: Password


class VerifyEmailIn(Strict):
    email: Email
    otp: Otp


class EmailIn(Strict):
    email: Email


class LoginIn(Strict):
    email: Email
    password: str


class ResetPasswordIn(Strict):
    email: Email
    otp: Otp
    newPassword: Password


class ChangePasswordIn(Strict):
    currentPassword: str
    newPassword: Password


# ---------- test catalogue ----------

class Fasting(Strict):
    required: bool
    hours: int | None = Field(default=None, ge=0, le=24)
    instructions: str | None = Field(default=None, max_length=300)


class TestCreate(Strict):
    __test__ = False  # not a pytest test class
    name: str = Field(min_length=1, max_length=100)
    category: str = Field(min_length=1, max_length=50)
    price: float = Field(ge=0)               # BDT
    turnaroundHours: int = Field(ge=1, le=720)
    fasting: Fasting | None = None


class TestUpdate(Strict):
    __test__ = False
    name: str | None = Field(default=None, min_length=1, max_length=100)
    category: str | None = Field(default=None, min_length=1, max_length=50)
    price: float | None = Field(default=None, ge=0)
    turnaroundHours: int | None = Field(default=None, ge=1, le=720)
    fasting: Fasting | None = None


SortField = Literal["price", "-price", "name", "-name"]
