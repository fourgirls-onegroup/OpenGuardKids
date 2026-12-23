from datetime import timedelta

from sqlalchemy import delete
from sqlalchemy.orm import Session

from ..config import settings
from .reports import VN_OFFSET
from ..models import (ChildRequest, Command, DailyUsage, Event, PairingCode, RefreshToken,
                      RewardTask, Session as SessionRow, utcnow)

def purge_old(db: Session, days: int | None = None) -> dict:
    """Xóa dữ liệu quá hạn. Trả về số dòng đã xóa ở mỗi bảng."""
    days = settings.RETENTION_DAYS if days is None else days
    now = utcnow()
    cutoff = now - timedelta(days=days)

    def run(stmt) -> int:
        return db.execute(stmt).rowcount

    counts = {
        "daily_usage": run(delete(DailyUsage).where(DailyUsage.day <= (cutoff + VN_OFFSET).date())),
        "events": run(delete(Event).where(Event.ts < cutoff)),
        "child_requests": run(delete(ChildRequest).where(ChildRequest.created_at < cutoff)),
        "reward_tasks": run(delete(RewardTask).where(RewardTask.created_at < cutoff)),
        "commands": run(delete(Command).where(Command.created_at < cutoff)),
        "sessions": run(delete(SessionRow).where(SessionRow.expires_at < now)),
        "pairing_codes": run(delete(PairingCode).where(PairingCode.expires_at < now)),
        # Chỉ xóa refresh token đã HẾT HẠN. Token đã thu hồi mà chưa hết hạn phải giữ lại,
        # nếu không thì không còn phát hiện được việc ai đó đưa lại token cũ (bước 5).
        "refresh_tokens": run(delete(RefreshToken).where(RefreshToken.expires_at < now)),
    }
    db.commit()
    return counts