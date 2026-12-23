import uuid
from datetime import date, datetime, timezone
from sqlalchemy import ForeignKey, Index, String, Text, UniqueConstraint
from sqlalchemy.orm import DeclarativeBase, Mapped, mapped_column

from .security import EncStr

def uid() -> str:
    return uuid.uuid4().hex

def utcnow() -> datetime:
    return datetime.now(timezone.utc).replace(tzinfo=None)   # lưu UTC, dạng naive

class Base(DeclarativeBase):
    pass

class Parent(Base):
    __tablename__ = "parent"
    id: Mapped[str] = mapped_column(String(32), primary_key=True, default=uid)
    email: Mapped[str] = mapped_column(String(254), unique=True, index=True)
    pw_hash: Mapped[str]
    role: Mapped[str] = mapped_column(default="parent")        # parent | admin
    failed_count: Mapped[int] = mapped_column(default=0)
    locked_until: Mapped[datetime | None]
    totp_secret: Mapped[str | None] = mapped_column(EncStr, nullable=True)
    totp_enabled: Mapped[bool] = mapped_column(default=False)
    created_at: Mapped[datetime] = mapped_column(default=utcnow)

class Session(Base):
    __tablename__ = "session"
    id: Mapped[int] = mapped_column(primary_key=True)
    token_hash: Mapped[str] = mapped_column(String(64), unique=True)
    parent_id: Mapped[str] = mapped_column(ForeignKey("parent.id"), index=True)
    csrf: Mapped[str] = mapped_column(EncStr)
    expires_at: Mapped[datetime]

class Child(Base):
    __tablename__ = "child"
    id: Mapped[str] = mapped_column(String(32), primary_key=True, default=uid)
    parent_id: Mapped[str] = mapped_column(ForeignKey("parent.id"), index=True)
    display_name: Mapped[str] = mapped_column(EncStr)
    birth_year: Mapped[int | None]

class Device(Base):
    __tablename__ = "device"
    id: Mapped[str] = mapped_column(String(32), primary_key=True, default=uid)
    child_id: Mapped[str] = mapped_column(ForeignKey("child.id"), index=True)
    name: Mapped[str] = mapped_column(EncStr)
    fingerprint_hash: Mapped[str | None]
    revoked: Mapped[bool] = mapped_column(default=False)
    last_seen: Mapped[datetime | None]
    applied_policy_version: Mapped[int] = mapped_column(default=0)

class DailyUsage(Base):
    """Tổng giây hoạt động tính từ lần xóa gần nhất, một dòng mỗi máy và ngày Việt Nam."""
    __tablename__ = "daily_usage"
    device_id: Mapped[str] = mapped_column(ForeignKey("device.id", ondelete="CASCADE"), primary_key=True)
    day: Mapped[date] = mapped_column(primary_key=True, index=True)
    seconds: Mapped[int]


class DeviceReset(Base):
    """Mốc xóa gần nhất, tồn tại độc lập với thời hạn lưu lệnh."""
    __tablename__ = "device_reset"
    device_id: Mapped[str] = mapped_column(ForeignKey("device.id", ondelete="CASCADE"), primary_key=True)
    reset_id: Mapped[str] = mapped_column(String(32))


class PairingCode(Base):
    __tablename__ = "pairing_code"
    id: Mapped[int] = mapped_column(primary_key=True)
    code_hash: Mapped[str] = mapped_column(String(64), unique=True)
    parent_id: Mapped[str] = mapped_column(ForeignKey("parent.id"))
    child_id: Mapped[str] = mapped_column(ForeignKey("child.id"))
    expires_at: Mapped[datetime]
    used: Mapped[bool] = mapped_column(default=False)

class RefreshToken(Base):
    __tablename__ = "refresh_token"
    id: Mapped[int] = mapped_column(primary_key=True)
    token_hash: Mapped[str] = mapped_column(String(64), unique=True)
    device_id: Mapped[str] = mapped_column(ForeignKey("device.id"), index=True)
    expires_at: Mapped[datetime]
    revoked: Mapped[bool] = mapped_column(default=False)

class Policy(Base):
    __tablename__ = "policy"
    __table_args__ = (UniqueConstraint("child_id", "version"),)
    id: Mapped[int] = mapped_column(primary_key=True)
    child_id: Mapped[str] = mapped_column(ForeignKey("child.id"), index=True)
    version: Mapped[int]
    body_json: Mapped[str] = mapped_column(Text)
    created_by: Mapped[str]
    created_at: Mapped[datetime] = mapped_column(default=utcnow)

class Event(Base):
    __tablename__ = "event"
    __table_args__ = (UniqueConstraint("device_id", "uid"),
                      Index("ix_ev_child_ts", "child_id", "ts"))
    id: Mapped[int] = mapped_column(primary_key=True)
    uid: Mapped[str] = mapped_column(String(64))              # khóa chống trùng
    device_id: Mapped[str] = mapped_column(ForeignKey("device.id"))
    child_id: Mapped[str] = mapped_column(ForeignKey("child.id"))
    ts: Mapped[datetime]
    type: Mapped[str]
    subject: Mapped[str]
    duration_sec: Mapped[int]
    policy_id: Mapped[int | None]

class Command(Base):
    __tablename__ = "command"
    id: Mapped[str] = mapped_column(String(32), primary_key=True, default=uid)
    device_id: Mapped[str] = mapped_column(ForeignKey("device.id"), index=True)
    type: Mapped[str]
    payload_json: Mapped[str] = mapped_column(Text, default="{}")
    status: Mapped[str] = mapped_column(default="pending")    # pending | acked | expired
    created_at: Mapped[datetime] = mapped_column(default=utcnow)
    delivered_at: Mapped[datetime | None]
    acked_at: Mapped[datetime | None]
    expires_at: Mapped[datetime]

class ChildRequest(Base):
    __tablename__ = "child_request"
    __table_args__ = (UniqueConstraint("device_id", "client_uid"),)
    id: Mapped[int] = mapped_column(primary_key=True)
    child_id: Mapped[str] = mapped_column(ForeignKey("child.id"), index=True)
    device_id: Mapped[str] = mapped_column(ForeignKey("device.id"))
    kind: Mapped[str]                                          # more_time | unblock
    subject: Mapped[str | None]
    status: Mapped[str] = mapped_column(default="pending")
    decided_by: Mapped[str | None]
    reason: Mapped[str | None] = mapped_column(EncStr, nullable=True)   # lời nhắn phản hồi của phụ huynh
    created_at: Mapped[datetime] = mapped_column(default=utcnow)
    # --- thêm cho Dashboard / Tray (cần ALTER TABLE hoặc xóa DB dev, xem README_PHAN_B.md)
    minutes: Mapped[int | None]                                # more_time: số phút xin thêm
    note: Mapped[str | None] = mapped_column(EncStr, nullable=True)     # điều trẻ viết (lý do / ghi chú)
    client_uid: Mapped[str | None] = mapped_column(String(64)) # khóa chống gửi trùng khi agent gửi lại
    decided_at: Mapped[datetime | None]

class RewardTask(Base):
    __tablename__ = "reward_task"
    id: Mapped[int] = mapped_column(primary_key=True)
    child_id: Mapped[str] = mapped_column(ForeignKey("child.id"), index=True)
    title: Mapped[str] = mapped_column(EncStr)
    reward_minutes: Mapped[int]
    status: Mapped[str] = mapped_column(default="assigned")    # assigned | submitted | completed | cancelled
    created_by: Mapped[str]
    created_at: Mapped[datetime] = mapped_column(default=utcnow)
    submitted_at: Mapped[datetime | None]
    completed_at: Mapped[datetime | None]


class AuditLog(Base):
    __tablename__ = "audit_log"
    id: Mapped[int] = mapped_column(primary_key=True)
    ts: Mapped[datetime] = mapped_column(default=utcnow)
    actor_type: Mapped[str]
    actor_id: Mapped[str]
    ip: Mapped[str | None]
    action: Mapped[str]
    target: Mapped[str | None]
    old_json: Mapped[str | None] = mapped_column(Text)
    new_json: Mapped[str | None] = mapped_column(Text)


