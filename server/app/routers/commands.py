import asyncio
import json
from datetime import timedelta, datetime

import jwt
from fastapi import (APIRouter, Depends, HTTPException, Request, WebSocket,
                     WebSocketDisconnect)
from sqlalchemy import select, update
from sqlalchemy.dialects.sqlite import insert
from sqlalchemy.orm import Session
from starlette.concurrency import run_in_threadpool

from agent.ogk_common.schemas import HeartbeatIn

from ..audit import write_audit
from ..db import SessionLocal, get_db
from ..deps import (Principal, current_device, current_parent, scoped_child,
                    scoped_device)
from ..hub import hub
from ..models import Command, DailyUsage, Device, DeviceReset, utcnow
from ..config import settings
from ..services.reports import VN_OFFSET
from ..schemas import CommandCreateIn
from ..security import decode_access_token
from ..services.commands import command_out, pending_commands
from ..services.policy import ensure_policy
from ..timeutil import CLOCK_SKEW_LIMIT, iso_z, to_utc_naive

router = APIRouter(prefix="/commands", tags=["commands"])

COMMAND_TTL = timedelta(minutes=10)
WS_IDLE_TIMEOUT = 90          # giây; agent ping khoảng 30 giây một lần

# ---------------------------------------------------------------- tạo lệnh
_last_flag: dict[tuple[str, str], datetime] = {}
FLAG_INTERVAL = timedelta(minutes=30)

def _should_log(device_id: str, kind: str, now: datetime) -> bool:
    last = _last_flag.get((device_id, kind))
    if last and now - last < FLAG_INTERVAL:
        return False
    _last_flag[(device_id, kind)] = now
    return True


def _create(body: CommandCreateIn, request: Request, who: Principal,
            db: Session) -> list[tuple[str, dict]]:
    if body.device_id:
        dev = scoped_device(db, who, body.device_id)          # chống IDOR
        if dev.revoked:
            raise HTTPException(404, "Không tìm thấy")
        devices = [dev]
    else:
        child = scoped_child(db, who, body.child_id)          # chống IDOR
        devices = list(db.scalars(select(Device).where(
            Device.child_id == child.id, Device.revoked.is_(False))))
        if not devices:
            raise HTTPException(404, "Trẻ chưa có thiết bị nào")

    payload = {"minutes": body.minutes} if body.type in ("add_time", "pause") else {}
    created = []
    for d in devices:
        cmd = Command(device_id=d.id, type=body.type,
                      payload_json=json.dumps(payload),
                      expires_at=utcnow() + COMMAND_TTL)
        db.add(cmd)
        db.flush()
        write_audit(db, request, who, "command_create", d.id,
                    new={"type": body.type, "payload": payload})
        created.append((d.id, cmd))
    db.commit()
    return [(did, command_out(cmd, did)) for did, cmd in created]

def _mark_delivered(device_id: str, command_id: str) -> None:
    with SessionLocal() as db:
        db.execute(update(Command)
                   .where(Command.id == command_id, Command.device_id == device_id,
                          Command.delivered_at.is_(None))
                   .values(delivered_at=utcnow()))
        db.commit()

@router.post("", status_code=201)
async def create_command(body: CommandCreateIn, request: Request,
                         who: Principal = Depends(current_parent),
                         db: Session = Depends(get_db)):
    created = await run_in_threadpool(_create, body, request, who, db)
    result = []
    for device_id, msg in created:
        pushed = await hub.push(device_id, {"op": "cmd", **msg})   # đẩy ngay nếu máy đang online
        if pushed:
            await run_in_threadpool(_mark_delivered, device_id, msg["id"])
        result.append({"id": msg["id"], "device_id": device_id, "pushed": pushed})
    return {"commands": result}

# ---------------------------------------------------------------- heartbeat
@router.post("/heartbeat")
def heartbeat(body: HeartbeatIn, request: Request,
              who: Principal = Depends(current_device), db: Session = Depends(get_db)):
    dev = db.get(Device, who.id)
    now = utcnow()
    dev.last_seen = now
    dev.applied_policy_version = body.policy_version

    skew = None
    if body.agent_time is not None:                           # đối chiếu đồng hồ (M6)
        skew = int((to_utc_naive(body.agent_time) - now).total_seconds())

        if abs(skew) > CLOCK_SKEW_LIMIT and _should_log(dev.id, "clock_skew", now):
            write_audit(db, request, who, "clock_skew", dev.id, new={"skew_sec": skew})

    if body.clock_anomalies:
        write_audit(db, request, who, "clock_skew", dev.id,
                    new={"anomalies": [a.model_dump() for a in body.clock_anomalies]})

    if not body.tray_visible and _should_log(dev.id, "tray_hidden", now):
        write_audit(db, request, who, "tray_hidden", dev.id, new={"tray_visible": False})

    if body.bypass_alerts and _should_log(dev.id, "bypass_detected", now):
        write_audit(db, request, who, "bypass_detected", dev.id,
                    new={"alerts": [str(a)[:100] for a in body.bypass_alerts[:20]]})

    pol = ensure_policy(db, dev.child_id)
    cmds = pending_commands(db, dev.id)
    db.flush()  # tuần tự hóa ghi với lệnh xóa trước khi đọc mốc gần nhất
    marker = db.get(DeviceReset, dev.id)
    stale = marker and request.headers.get("x-ogk-reset") != marker.reset_id
    if not stale and body.usage_by_day:
        today = (now + VN_OFFSET).date()
        rows = [{"device_id": dev.id, "day": day, "seconds": seconds}
                for day, seconds in body.usage_by_day.items()
                if 0 <= (today - day).days < min(settings.RETENTION_DAYS, 90)]
        if rows:
            # Gửi lại sau mất mạng hoặc nhận sai thứ tự không làm giảm/tăng gấp đôi tổng.
            stmt = insert(DailyUsage).values(rows)
            db.execute(stmt.on_conflict_do_update(
                index_elements=[DailyUsage.device_id, DailyUsage.day],
                set_={"seconds": stmt.excluded.seconds},
                where=stmt.excluded.seconds > DailyUsage.seconds))
    if stale and not any(
            c.id == marker.reset_id for c in cmds):
        # Máy offline quá TTL hoặc mất state sau một lần khôi phục. Ký lại cùng mã xóa.
        cmds.append(Command(id=marker.reset_id, device_id=dev.id, type="wipe_cache",
                            payload_json="{}", created_at=now, expires_at=now + COMMAND_TTL))
    for c in cmds:
        if c.delivered_at is None:
            c.delivered_at = now
    db.commit()
    return {"server_time": iso_z(now),
            "policy_version": pol.version,
            "skew_sec": skew,
            "commands": [command_out(c, dev.id) for c in cmds]}

# ---------------------------------------------------------------- ack (REST)
@router.post("/{command_id}/ack")
def ack(command_id: str, who: Principal = Depends(current_device),
        db: Session = Depends(get_db)):
    cmd = db.scalar(select(Command).where(Command.id == command_id,
                                          Command.device_id == who.id))
    if not cmd:
        raise HTTPException(404, "Không tìm thấy")
    if cmd.status != "acked":
        cmd.status = "acked"
        cmd.acked_at = utcnow()
        db.commit()
    return {"status": "acked"}

# ---------------------------------------------------------------- WebSocket
def _auth_ws(auth: str) -> str | None:
    if not auth.lower().startswith("bearer "):
        return None
    try:
        data = decode_access_token(auth[7:].strip())
    except jwt.PyJWTError:
        return None
    with SessionLocal() as db:
        dev = db.get(Device, data["sub"])
        if not dev or dev.revoked:
            return None
        return dev.id

def _load_pending(device_id: str) -> list[dict]:
    with SessionLocal() as db:
        cmds = pending_commands(db, device_id)
        now = utcnow()
        for c in cmds:
            if c.delivered_at is None:
                c.delivered_at = now
        db.commit()
        return [command_out(c, device_id) for c in cmds]

def _mark_acked(device_id: str, command_id: str) -> bool:
    with SessionLocal() as db:
        cmd = db.scalar(select(Command).where(Command.id == command_id,
                                              Command.device_id == device_id))
        if not cmd:
            return False
        if cmd.status != "acked":
            cmd.status = "acked"
            cmd.acked_at = utcnow()
            db.commit()
        return True

@router.websocket("/ws")
async def ws_endpoint(ws: WebSocket):
    await ws.accept()
    # Xác thực bằng header Authorization, KHÔNG đưa token vào URL (URL hay bị ghi vào log)
    device_id = await run_in_threadpool(_auth_ws, ws.headers.get("authorization", ""))
    if device_id is None:
        await ws.close(code=4401)
        return

    await hub.register(device_id, ws)
    try:
        # Gửi các lệnh còn tồn đọng khi vừa kết nối (hoặc kết nối lại)
        for msg in await run_in_threadpool(_load_pending, device_id):
            await ws.send_json({"op": "cmd", **msg})

        while True:
            m = await asyncio.wait_for(ws.receive_json(), timeout=WS_IDLE_TIMEOUT)
            op = m.get("op") if isinstance(m, dict) else None
            if op == "ack" and isinstance(m.get("id"), str):
                ok = await run_in_threadpool(_mark_acked, device_id, m["id"])
                await ws.send_json({"op": "acked", "id": m["id"], "ok": ok})
            elif op == "ping":
                await ws.send_json({"op": "pong"})
    except WebSocketDisconnect:
        pass
    except asyncio.TimeoutError:
        try:
            await ws.close(code=4408)
        except Exception:
            pass
    except Exception:                         # JSON hỏng hoặc lỗi bất ngờ
        try:
            await ws.close(code=4400)
        except Exception:
            pass
    finally:
        hub.drop(device_id, ws)