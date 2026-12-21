import re
from typing import Literal

from pydantic import BaseModel, Field, field_validator, model_validator

from agent.ogk_common.schemas import PolicyBody


EMAIL_RE = re.compile(r"^[^@\s]+@[^@\s]+\.[^@\s]+$")

class RegisterIn(BaseModel):
    email: str = Field(max_length=254)
    password: str

    @field_validator("email")
    @classmethod
    def check_email(cls, v: str) -> str:
        s = (v or "").strip()
        if not EMAIL_RE.match(s):
            raise ValueError("Email không hợp lệ (ví dụ: phuhuynh@example.com)")
        return s

    @field_validator("password")
    @classmethod
    def check_password_len(cls, v: str) -> str:
        if len(v) > 128:
            raise ValueError("Mật khẩu tối đa 128 ký tự")
        return v

class LoginIn(BaseModel):
    email: str = Field(max_length=254)
    password: str = Field(max_length=128)
    totp_code: str | None = Field(default=None, max_length=12)


class TotpVerifyIn(BaseModel):
    code: str = Field(min_length=6, max_length=12)


class TotpDisableIn(BaseModel):
    password: str = Field(max_length=128)
    code: str = Field(min_length=6, max_length=12)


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