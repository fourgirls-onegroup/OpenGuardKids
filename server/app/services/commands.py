import json

from sqlalchemy import select
from sqlalchemy.orm import Session

from agent.ogk_common.signing import device_key, sign

from ..config import policy_master
from ..models import Command, utcnow
from ..timeutil import iso_z

def command_doc(cmd: Command) -> dict:
    return {"id": cmd.id, "type": cmd.type,
            "payload": json.loads(cmd.payload_json),
            "issued_at": iso_z(cmd.created_at),
            "expires_at": iso_z(cmd.expires_at)}

def command_out(cmd: Command, device_id: str) -> dict:
    """Lệnh kèm chữ ký, ký bằng khóa riêng của đúng thiết bị nhận."""
    doc = command_doc(cmd)
    return {**doc, "sig": sign(doc, device_key(policy_master(), device_id))}

def pending_commands(db: Session, device_id: str) -> list[Command]:
    return list(db.scalars(
        select(Command)
        .where(Command.device_id == device_id,
               Command.status == "pending",
               Command.expires_at > utcnow())
        .order_by(Command.created_at)))