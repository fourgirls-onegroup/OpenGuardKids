from datetime import date, datetime, time, timedelta

from sqlalchemy import func, select
from sqlalchemy.orm import Session

from ..models import DailyUsage, Device, Event, utcnow

VN_OFFSET = timedelta(hours=7)        # Việt Nam là UTC+7, không có giờ mùa hè
VN_SQL = "+7 hours"
MAX_RANGE_DAYS = 90

def vn_today() -> date:
    return (utcnow() + VN_OFFSET).date()

def utc_range(d_from: date, d_to: date) -> tuple[datetime, datetime]:
    """Đổi khoảng ngày giờ Việt Nam sang khoảng UTC [start, end)."""
    start = datetime.combine(d_from, time.min) - VN_OFFSET
    end = datetime.combine(d_to + timedelta(days=1), time.min) - VN_OFFSET
    return start, end

def _days(d_from: date, d_to: date):
    d = d_from
    while d <= d_to:
        yield d
        d += timedelta(days=1)

def daily_usage(db: Session, child_id: str, d_from: date, d_to: date) -> list[dict]:
    start, end = utc_range(d_from, d_to)
    day = func.date(Event.ts, VN_SQL)
    # Bộ đếm hoạt động là nguồn chuẩn. Máy cũ chỉ có sự kiện ứng dụng,
    # nên thay thế theo từng cặp (máy, ngày), không cộng hai nguồn với nhau.
    by_device = {(device, d): int(s) for device, d, s in db.execute(
        select(Event.device_id, day, func.sum(Event.duration_sec))
        .where(Event.child_id == child_id, Event.type == "app_stop",
               Event.ts >= start, Event.ts < end)
        .group_by(Event.device_id, day))}
    for device, local_day, seconds in db.execute(
            select(DailyUsage.device_id, DailyUsage.day, DailyUsage.seconds)
            .join(Device, Device.id == DailyUsage.device_id)
            .where(Device.child_id == child_id, DailyUsage.day.between(d_from, d_to))):
        by_device[(device, local_day.isoformat())] = seconds
    got: dict[str, list[int]] = {}
    for (_, local_day), seconds in by_device.items():
        got.setdefault(local_day, []).append(seconds)
    return [{"day": d.isoformat(), "seconds": sum(got.get(d.isoformat(), [])),
             "max_device_seconds": max(got.get(d.isoformat(), []), default=0)}
            for d in _days(d_from, d_to)]

def weekly_usage(days: list[dict]) -> list[dict]:
    """Gộp từ số liệu theo ngày; tuần bắt đầu từ thứ Hai."""
    weeks: dict[date, int] = {}
    for r in days:
        d = date.fromisoformat(r["day"])
        monday = d - timedelta(days=d.weekday())
        weeks[monday] = weeks.get(monday, 0) + r["seconds"]
    return [{"week_start": m.isoformat(), "seconds": s} for m, s in sorted(weeks.items())]

def top_subjects(db: Session, child_id: str, kind: str, limit: int,
                 d_from: date, d_to: date) -> list[dict]:
    start, end = utc_range(d_from, d_to)
    if kind == "app":
        etype, agg, key = "app_stop", func.sum(Event.duration_sec), "seconds"
    else:
        etype, agg, key = "domain_query", func.count(), "count"
    rows = db.execute(
        select(Event.subject, agg.label("v"))
        .where(Event.child_id == child_id, Event.type == etype,
               Event.ts >= start, Event.ts < end)
        .group_by(Event.subject)
        .order_by(agg.desc(), Event.subject)
        .limit(limit)).all()
    return [{"subject": s, key: int(v)} for s, v in rows]

def block_counts(db: Session, child_id: str, d_from: date, d_to: date) -> list[dict]:
    start, end = utc_range(d_from, d_to)
    day = func.date(Event.ts, VN_SQL)
    rows = db.execute(
        select(day, Event.type, func.count())
        .where(Event.child_id == child_id,
               Event.type.in_(("blocked_app", "blocked_domain")),
               Event.ts >= start, Event.ts < end)
        .group_by(day, Event.type)).all()
    per: dict[str, dict] = {}
    for d, t, n in rows:
        per.setdefault(d, {"blocked_app": 0, "blocked_domain": 0})[t] = n
    out = []
    for d in _days(d_from, d_to):
        v = per.get(d.isoformat(), {"blocked_app": 0, "blocked_domain": 0})
        out.append({"day": d.isoformat(), "blocked_apps": v["blocked_app"],
                    "blocked_domains": v["blocked_domain"]})
    return out