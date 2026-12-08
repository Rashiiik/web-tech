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


class LogoutIn(BaseModel):
    refreshToken: str | None = None
    allDevices: bool = False


class ChangePasswordIn(BaseModel):
    currentPassword: str
    newPassword: str = Password
