from datetime import datetime, timezone

CLOCK_SKEW_LIMIT = 300        # lệch quá 5 phút thì ghi audit

def to_utc_naive(dt: datetime) -> datetime:
    if dt.tzinfo is None:                      # không ghi múi giờ -> coi là UTC
        return dt
    return dt.astimezone(timezone.utc).replace(tzinfo=None)

def iso_z(dt: datetime) -> str:
    return dt.isoformat(timespec="seconds") + "Z"