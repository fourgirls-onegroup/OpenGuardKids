from typing import Literal

from pydantic import BaseModel, Field, model_validator

from agent.ogk_common.schemas import PolicyBody


EMAIL_RE = r"^[^@\s]+@[^@\s]+\.[^@\s]+$"

class RegisterIn(BaseModel):
    email: str = Field(max_length=254, pattern=EMAIL_RE)
    password: str = Field(max_length=128)     # chặn mật khẩu quá dài làm Argon2 tốn tài nguyên

class LoginIn(BaseModel):
    email: str = Field(max_length=254)
    password: str = Field(max_length=128)


class ChildIn(BaseModel):
    display_name: str = Field(min_length=1, max_length=50)
    birth_year: int | None = Field(default=None, ge=2000, le=2100)

class CodeIn(BaseModel):
    child_id: str = Field(max_length=32)

class RedeemIn(BaseModel):
    code: str = Field(min_length=8, max_length=8)
    fingerprint: str = Field(min_length=1, max_length=256)
    device_name: str = Field(min_length=1, max_length=80)

class RefreshIn(BaseModel):
    refresh_token: str = Field(max_length=200)


class PolicyUpdateIn(BaseModel):
    expected_version: int = Field(ge=0)       # phiên bản mà giao diện đang xem
    policy: PolicyBody




class CommandCreateIn(BaseModel):
    device_id: str | None = Field(default=None, max_length=32)
    child_id: str | None = Field(default=None, max_length=32)
    type: Literal["lock", "unlock", "add_time", "pause"]
    minutes: int | None = Field(default=None, ge=1, le=240)

    @model_validator(mode="after")
    def check(self):
        if bool(self.device_id) == bool(self.child_id):
            raise ValueError("Chỉ điền một trong hai: device_id hoặc child_id")
        if self.type == "add_time":
            if self.minutes is None:
                self.minutes = 15
            elif self.minutes > 120:
                raise ValueError("add_time tối đa 120 phút")
        elif self.type == "pause" and self.minutes is None:
            self.minutes = 120
        return self


class DeleteDataIn(BaseModel):
    password: str = Field(max_length=128)    # phải nhập lại mật khẩu mới được xóa


class UninstallIn(BaseModel):
    email: str = Field(max_length=254)
    password: str = Field(max_length=128)    # xác thực mật khẩu phụ huynh trước khi gỡ hợp pháp (F4)