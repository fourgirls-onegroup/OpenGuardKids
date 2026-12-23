from datetime import date, datetime
from typing import Annotated, Literal

from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator

from .enums import Category, EventType

class Strict(BaseModel):
    model_config = ConfigDict(extra="forbid")

# ---------- Sự kiện (đúng 7 trường) ----------
class EventIn(Strict):
    ts: datetime
    device_id: str
    child_id: str
    type: EventType
    subject: str = Field(max_length=253)
    duration_sec: int = Field(ge=0, le=86400)
    policy_id: int | None = None

    @field_validator("subject")
    @classmethod
    def no_url(cls, v: str) -> str:
        if any(c in v for c in "/?#:@"):
            raise ValueError("subject không được là URL đầy đủ")
        return v.lower()

class EventEnvelope(Strict):
    uid: str = Field(min_length=8, max_length=64)
    event: EventIn

class EventBatch(Strict):
    items: list[EventEnvelope] = Field(max_length=500)

# ---------- Chính sách ----------
Action = Literal["allow", "block", "budget"]

class AppRule(Strict):
    name: str = Field(max_length=260)
    sha256: str | None = Field(default=None, pattern=r"^[0-9a-f]{64}$")
    action: Action
    group: str | None = Field(default=None, max_length=50)

class PolicyBody(Strict):
    child_id: str
    quota_weekday_min: int = Field(ge=0, le=1440)
    quota_weekend_min: int = Field(ge=0, le=1440)
    schedule: list[str]                       # 7 chuỗi x 48 ký tự '0'/'1' (mỗi ô 30 phút)
    group_budgets: dict[str, int] = Field(default_factory=dict)        # nhóm ứng dụng -> số phút
    app_rules: list[AppRule] = Field(default_factory=list)
    domain_rules: dict[str, Literal["allow", "block"]] = Field(default_factory=dict)
    category_actions: dict[Category, Action] = Field(default_factory=dict)
    safesearch: bool = True
    exempt_domains: list[str] = Field(default_factory=list)
    offline_grace_days: int = Field(default=3, ge=1, le=30)
    on_expire: Literal["fail_closed_limited", "fail_closed", "fail_open"] = "fail_closed_limited"

    @field_validator("schedule")
    @classmethod
    def check_schedule(cls, v: list[str]) -> list[str]:
        if len(v) != 7 or any(len(r) != 48 or set(r) - {"0", "1"} for r in v):
            raise ValueError("schedule phải là ma trận 7x48 gồm ký tự 0/1")
        return v

    
    @field_validator("exempt_domains")
    @classmethod
    def norm_exempt(cls, v):
        out = []
        for d in v:
            d = d.strip().lower().rstrip(".")
            if not d or any(c in d for c in "/?#:@ "):
                raise ValueError("exempt_domains chỉ nhận tên miền")
            out.append(d)
        return out

    @model_validator(mode="after")
    def budget_groups_exist(self):
        for r in self.app_rules:
            if r.action == "budget" and r.group not in self.group_budgets:
                raise ValueError(f"group '{r.group}' chưa có trong group_budgets")
        return self

class PolicyDoc(PolicyBody):
    """Bản chính sách gửi cho thiết bị: có phiên bản và thời hạn."""
    version: int
    issued_at: datetime
    expires_at: datetime



# ---------- Heartbeat và lệnh ----------
class ClockAnomalyIn(Strict):
    kind: Literal["wall_back", "wall_forward", "resync"]
    delta_sec: int
    at_utc: str = Field(max_length=64)

class HeartbeatIn(Strict):
    status: str = Field(max_length=20)
    quota_used_sec: int = Field(ge=0, le=86400)
    usage_by_day: dict[date, Annotated[int, Field(strict=True, ge=0, le=86400)]] = Field(
        default_factory=dict, max_length=90)
    policy_version: int = Field(ge=0)
    agent_time: datetime | None = None        # để server đo độ lệch đồng hồ (M6)
    agent_monotonic: float | None = None
    tray_visible: bool = True
    clock_anomalies: list[ClockAnomalyIn] = Field(default_factory=list, max_length=50)
    bypass_alerts: list[str] = Field(default_factory=list, max_length=20)


    
class CommandOut(Strict):
    id: str
    type: str
    payload: dict = {}
    issued_at: str
    expires_at: str | None = None
    sig: str                                  # HMAC bằng khóa riêng của thiết bị

class HeartbeatOut(Strict):
    server_time: str
    policy_version: int
    skew_sec: int | None = None
    commands: list[CommandOut]
