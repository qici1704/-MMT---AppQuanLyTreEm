import json
import uuid
from typing import Any, Literal

from fastapi import APIRouter, Depends, Request, WebSocket, WebSocketDisconnect
from pydantic import BaseModel, Field
from sqlalchemy import select
from sqlalchemy.orm import Session

from server.audit import record_audit
from server.db import get_db
from server.deps import (
    AuthContext,
    get_authorized_device,
    get_client_ip,
    get_current_device,
    require_roles,
    resolve_device_from_bearer,
)
from server.errors import APIError
from server.models import Child, Device, DeviceCommand, format_utc, utcnow
from server.routers.policy import get_or_create_policy
from server.ws_manager import ws_manager

router = APIRouter(prefix="/api/v1", tags=["agent_sync"])


class HeartbeatRequest(BaseModel):
    device_id: str = Field(min_length=1, max_length=64)
    policy_version: int = Field(ge=0)
    quota_used_sec: int = Field(ge=0)
    agent_state: str = Field(default="active", max_length=32)
    client_time: str = Field(min_length=1, max_length=64)
    clock_tamper_detected: bool = False


class CreateCommandRequest(BaseModel):
    type: Literal["lock_now", "unlock", "add_time", "wipe_cache"]
    payload: dict[str, Any] = Field(default_factory=dict)


class CommandAckRequest(BaseModel):
    status: Literal["applied", "failed", "duplicate_ignored"] = "applied"
    applied_at: str | None = None
    detail: str = Field(default="", max_length=500)


def _serialize_command(cmd: DeviceCommand) -> dict[str, Any]:
    return {
        "command_id": cmd.command_id,
        "type": cmd.command_type,
        "payload": json.loads(cmd.payload_json),
        "issued_by": cmd.issued_by,
        "issued_at": format_utc(cmd.issued_at),
    }


@router.post("/heartbeat")
def agent_heartbeat(
    body: HeartbeatRequest,
    request: Request,
    device: Device = Depends(get_current_device),
    db: Session = Depends(get_db),
):
    """POST /api/v1/heartbeat matching docs/api_contract.md section 2.3."""
    if body.device_id != device.id:
        raise APIError(403, "forbidden", "device_id trong body không khớp với token thiết bị.")

    now = utcnow()
    device.last_seen_at = now
    device.last_policy_version = body.policy_version
    device.last_quota_used_sec = body.quota_used_sec
    device.last_agent_state = body.agent_state

    if body.clock_tamper_detected:
        record_audit(
            db,
            action="clock_tamper_detected",
            actor_username=device.device_name,
            actor_role="agent",
            child_id=device.child_id,
            ip_address=get_client_ip(request),
            new_value={"device_id": device.id, "client_time": body.client_time, "server_time": format_utc(now)},
        )

    child = db.get(Child, device.child_id)
    if child is None:
        raise APIError(404, "not_found", "Không tìm thấy hồ sơ trẻ.")
    policy = get_or_create_policy(db, child)

    pending = db.scalars(
        select(DeviceCommand)
        .where(DeviceCommand.device_id == device.id, DeviceCommand.acked_at.is_(None))
        .order_by(DeviceCommand.issued_at.asc())
    ).all()

    db.commit()

    return {
        "server_time": format_utc(now),
        "latest_policy_version": policy.policy_version,
        "pending_commands": [_serialize_command(c) for c in pending],
    }


@router.post("/devices/{device_id}/commands", status_code=201)
async def issue_device_command(
    device_id: str,
    body: CreateCommandRequest,
    request: Request,
    auth: AuthContext = Depends(require_roles("parent", "admin", check_csrf=True)),
    db: Session = Depends(get_db),
):
    device = get_authorized_device(db, auth.user, device_id)
    if device.revoked_at is not None:
        raise APIError(400, "invalid_payload", "Không thể gửi lệnh cho thiết bị đã bị thu hồi.")

    if body.type == "add_time":
        minutes = body.payload.get("minutes")
        if not isinstance(minutes, int) or minutes <= 0 or minutes > 240:
            raise APIError(400, "invalid_payload", "Lệnh add_time yêu cầu payload.minutes là số nguyên 1..240.")

    now = utcnow()
    cmd = DeviceCommand(
        command_id=f"cmd_{uuid.uuid4().hex[:12]}",
        device_id=device.id,
        child_id=device.child_id,
        command_type=body.type,
        payload_json=json.dumps(body.payload, ensure_ascii=False),
        issued_by=auth.user.username,
        issued_at=now,
    )
    db.add(cmd)

    record_audit(
        db,
        action="command_issued",
        actor_user_id=auth.user.id,
        actor_username=auth.user.username,
        actor_role=auth.user.role,
        child_id=device.child_id,
        ip_address=get_client_ip(request),
        new_value={"command_id": cmd.command_id, "device_id": device.id, "type": body.type, "payload": body.payload},
    )
    db.commit()

    # Push immediately via WebSocket (docs/api_contract.md section 3)
    delivered_ws = await ws_manager.send_to_device(
        device.id,
        {
            "event": "command",
            "command_id": cmd.command_id,
            "type": cmd.command_type,
            "payload": body.payload,
            "issued_by": cmd.issued_by,
        },
    )

    return {
        **_serialize_command(cmd),
        "delivered_via_ws": delivered_ws,
    }


@router.post("/commands/{command_id}/ack")
def ack_command(
    command_id: str,
    body: CommandAckRequest,
    device: Device = Depends(get_current_device),
    db: Session = Depends(get_db),
):
    """POST /api/v1/commands/{command_id}/ack matching docs/api_contract.md section 2.6."""
    cmd = db.scalar(
        select(DeviceCommand).where(
            DeviceCommand.command_id == command_id,
            DeviceCommand.device_id == device.id,
        )
    )
    if cmd is None:
        raise APIError(404, "not_found", "Không tìm thấy lệnh cho thiết bị này.")

    now = utcnow()
    # Idempotent: only set first acknowledgement timestamp if not yet acked
    if cmd.acked_at is None:
        cmd.ack_status = body.status
        cmd.acked_at = now
        cmd.ack_detail = body.detail
        db.commit()

    return {
        "command_id": cmd.command_id,
        "status": cmd.ack_status,
        "acked_at": format_utc(cmd.acked_at),
    }


@router.websocket("/ws/agent")
async def agent_websocket(websocket: WebSocket, db: Session = Depends(get_db)):
    """WSS /api/v1/ws/agent matching docs/api_contract.md section 3."""
    auth_header = websocket.headers.get("authorization", "")
    token = ""
    if auth_header.startswith("Bearer "):
        token = auth_header.removeprefix("Bearer ").strip()
    elif websocket.query_params.get("token"):
        token = websocket.query_params["token"].strip()

    if not token:
        await websocket.close(code=4401, reason="token_invalid")
        return

    try:
        device = resolve_device_from_bearer(token, db)
    except APIError as exc:
        await websocket.close(code=4401, reason=exc.code)
        return

    await ws_manager.connect(device.id, device.child_id, websocket)
    try:
        while True:
            msg = await websocket.receive_text()
            if msg.strip().lower() == "ping":
                await websocket.send_json({"event": "pong", "server_time": format_utc(utcnow())})
    except WebSocketDisconnect:
        ws_manager.disconnect(device.id, websocket)
    except Exception:
        ws_manager.disconnect(device.id, websocket)
