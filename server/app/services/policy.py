from datetime import datetime, timedelta, timezone

from sqlalchemy import select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from agent.ogk_common.constants import MANDATORY_EXEMPT_DOMAINS
from agent.ogk_common.enums import Category
from agent.ogk_common.schemas import PolicyBody, PolicyDoc

from ..models import Policy

def default_policy(child_id: str) -> PolicyBody:
    """Chính sách mặc định cho trẻ 6-11 tuổi."""
    day = "0" * 14 + "1" * 28 + "0" * 6          # chỉ cho dùng 07:00-21:00 (ô 14 -> ô 42)
    return PolicyBody(
        child_id=child_id,
        quota_weekday_min=90,
        quota_weekend_min=120,
        schedule=[day] * 7,
        group_budgets={"games": 45},
        category_actions={
            Category.education: "allow",
            Category.entertainment: "allow",
            Category.social: "block",
            Category.games: "block",   # Ngân sách ứng dụng độc lập với chặn website.
            Category.inappropriate: "block",
            Category.uncategorized: "allow",
        },
        safesearch=True,
        exempt_domains=[],
        offline_grace_days=3,
        on_expire="fail_closed_limited",
    )

def with_mandatory(body: PolicyBody) -> PolicyBody:
    """Luôn nối danh sách miễn chặn bắt buộc, không tin client."""
    merged = sorted({d.strip().lower() for d in body.exempt_domains}
                    | set(MANDATORY_EXEMPT_DOMAINS))
    return body.model_copy(update={"exempt_domains": merged})

def latest_policy(db: Session, child_id: str) -> Policy | None:
    return db.scalar(select(Policy).where(Policy.child_id == child_id)
                     .order_by(Policy.version.desc()).limit(1))

def ensure_policy(db: Session, child_id: str) -> Policy:
    """Trẻ chưa có chính sách nào thì tạo phiên bản 1 mặc định."""
    row = latest_policy(db, child_id)
    if row:
        return row
    db.add(Policy(child_id=child_id, version=1, created_by="system",
                  body_json=with_mandatory(default_policy(child_id)).model_dump_json()))
    try:
        db.commit()
    except IntegrityError:            # hai request cùng tạo: một bên thua, đọc lại là được
        db.rollback()
    return latest_policy(db, child_id)

def build_doc(row: Policy) -> PolicyDoc:
    body = with_mandatory(PolicyBody.model_validate_json(row.body_json))
    now = datetime.now(timezone.utc).replace(microsecond=0)
    return PolicyDoc(**body.model_dump(), version=row.version, issued_at=now,
                     expires_at=now + timedelta(days=body.offline_grace_days))