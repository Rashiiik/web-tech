from datetime import datetime

from pydantic import BaseModel, EmailStr, Field

Password = Field(min_length=6, max_length=72)


class RegisterIn(BaseModel):
    name: str = Field(min_length=1)
    email: EmailStr
    password: str = Password


class EmailIn(BaseModel):
    email: EmailStr


class VerifyEmailIn(BaseModel):
    email: EmailStr
    otp: str


class LoginIn(BaseModel):
    email: EmailStr
    password: str


class ResetPasswordIn(BaseModel):
    email: EmailStr
    otp: str
    newPassword: str = Password


class ChangePasswordIn(BaseModel):
    currentPassword: str
    newPassword: str = Password


class OrderCreate(BaseModel):
    testIds: list[int] = Field(min_length=1)
    slot: datetime


class OrderUpdate(BaseModel):
    testIds: list[int] | None = Field(default=None, min_length=1)
    slot: datetime | None = None
