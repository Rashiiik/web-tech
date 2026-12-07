from datetime import datetime

from pydantic import BaseModel, Field


class OrderCreate(BaseModel):
    testIds: list[int] = Field(min_length=1)
    slot: datetime


class OrderUpdate(BaseModel):
    testIds: list[int] | None = Field(default=None, min_length=1)
    slot: datetime | None = None
