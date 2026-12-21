import csv
import io
from datetime import date, timedelta
from typing import Literal

from fastapi import APIRouter, Depends, HTTPException, Query, Response
from sqlalchemy.orm import Session

from ..db import get_db
from ..deps import Principal, current_any, scoped_child_or_me
from ..services.pdf_report import render_weekly_pdf
from ..services.reports import (MAX_RANGE_DAYS, block_counts, daily_usage,
                                top_subjects, vn_today, weekly_usage)

router = APIRouter(prefix="/reports", tags=["reports"])

def _range(d_from: date | None, d_to: date | None, default_days: int):
    d_to = d_to or vn_today()
    d_from = d_from or (d_to - timedelta(days=default_days - 1))
    if d_from > d_to:
        raise HTTPException(422, "'from' phải trước hoặc bằng 'to'")
    if (d_to - d_from).days + 1 > MAX_RANGE_DAYS:
        raise HTTPException(422, f"Chỉ xem tối đa {MAX_RANGE_DAYS} ngày mỗi lần")
    return d_from, d_to

FROM = Query(None, alias="from")
TO = Query(None, alias="to")

@router.get("/children/{child_id}/daily")
def daily(child_id: str, d_from: date | None = FROM, d_to: date | None = TO,
          who: Principal = Depends(current_any), db: Session = Depends(get_db)):
    child = scoped_child_or_me(db, who, child_id)         # chống IDOR
    a, b = _range(d_from, d_to, 7)
    days = daily_usage(db, child.id, a, b)
    return {"from": a.isoformat(), "to": b.isoformat(),
            "total_seconds": sum(d["seconds"] for d in days), "days": days}

@router.get("/children/{child_id}/weekly")
def weekly(child_id: str, d_from: date | None = FROM, d_to: date | None = TO,
           who: Principal = Depends(current_any), db: Session = Depends(get_db)):
    child = scoped_child_or_me(db, who, child_id)
    a, b = _range(d_from, d_to, 28)
    return {"from": a.isoformat(), "to": b.isoformat(),
            "weeks": weekly_usage(daily_usage(db, child.id, a, b))}

@router.get("/children/{child_id}/top")
def top(child_id: str, kind: Literal["app", "domain"] = "app",
        limit: int = Query(10, ge=1, le=50),
        d_from: date | None = FROM, d_to: date | None = TO,
        who: Principal = Depends(current_any), db: Session = Depends(get_db)):
    child = scoped_child_or_me(db, who, child_id)
    a, b = _range(d_from, d_to, 7)
    return {"kind": kind, "from": a.isoformat(), "to": b.isoformat(),
            "items": top_subjects(db, child.id, kind, limit, a, b)}

@router.get("/children/{child_id}/blocks")
def blocks(child_id: str, d_from: date | None = FROM, d_to: date | None = TO,
           who: Principal = Depends(current_any), db: Session = Depends(get_db)):
    child = scoped_child_or_me(db, who, child_id)
    a, b = _range(d_from, d_to, 7)
    days = block_counts(db, child.id, a, b)
    return {"from": a.isoformat(), "to": b.isoformat(),
            "total_apps": sum(d["blocked_apps"] for d in days),
            "total_domains": sum(d["blocked_domains"] for d in days),
            "days": days}

@router.get("/children/{child_id}/export.csv")
def export_csv(child_id: str, d_from: date | None = FROM, d_to: date | None = TO,
               who: Principal = Depends(current_any), db: Session = Depends(get_db)):
    child = scoped_child_or_me(db, who, child_id)
    a, b = _range(d_from, d_to, 7)
    usage = daily_usage(db, child.id, a, b)
    blk = {r["day"]: r for r in block_counts(db, child.id, a, b)}
    buf = io.StringIO()
    w = csv.writer(buf)
    w.writerow(["day", "usage_minutes", "blocked_apps", "blocked_domains"])
    for r in usage:
        k = blk[r["day"]]
        w.writerow([r["day"], round(r["seconds"] / 60), k["blocked_apps"], k["blocked_domains"]])
    return Response(buf.getvalue(), media_type="text/csv",
                    headers={"Content-Disposition": 'attachment; filename="report.csv"'})


@router.get("/children/{child_id}/export.pdf")
def export_pdf(child_id: str, d_from: date | None = FROM, d_to: date | None = TO,
               who: Principal = Depends(current_any), db: Session = Depends(get_db)):
    child = scoped_child_or_me(db, who, child_id)
    a, b = _range(d_from, d_to, 7)
    usage = daily_usage(db, child.id, a, b)
    blk = block_counts(db, child.id, a, b)
    apps = top_subjects(db, child.id, "app", 10, a, b)
    doms = top_subjects(db, child.id, "domain", 10, a, b)
    pdf_bytes = render_weekly_pdf(child.display_name, a, b, usage, blk, apps, doms)
    return Response(pdf_bytes, media_type="application/pdf",
                    headers={"Content-Disposition": 'attachment; filename="report.pdf"'})