import json
import uuid
from datetime import timedelta

from fastapi import APIRouter, Depends, Request
from sqlalchemy import delete, select
from sqlalchemy.orm import Session

from server.audit import record_audit
from server.db import get_db
from server.deps import AuthContext, get_authorized_child, get_client_ip, require_roles
from server.models import (
    ChildRequest,
    Device,
    DeviceCommand,
    EventBatch,
    EventRecord,
    format_utc,
    utcnow,
)
from server.ws_manager import ws_manager

router = APIRouter(prefix="/api/v1", tags=["data_retention"])

RETENTION_DAYS = 90


def purge_expired_data(db: Session, retention_days: int = RETENTION_DAYS) -> dict:
    """Purge events and batch markers older than retention_days (default 90 days, F3/F5)."""
    cutoff = utcnow() - timedelta(days=retention_days)
    ev_res = db.execute(delete(EventRecord).where(EventRecord.ts < cutoff))
    batch_res = db.execute(delete(EventBatch).where(EventBatch.received_at < cutoff))
    db.commit()
    return {
        "deleted_events": int(ev_res.rowcount or 0),
        "deleted_batches": int(batch_res.rowcount or 0),
        "cutoff": format_utc(cutoff),
    }


@router.post("/admin/maintenance/purge-expired")
def trigger_retention_purge(
    request: Request,
    auth: AuthContext = Depends(require_roles("admin", check_csrf=True)),
    db: Session = Depends(get_db),
):
    result = purge_expired_data(db, retention_days=RETENTION_DAYS)
    record_audit(
        db,
        action="retention_purge",
        actor_user_id=auth.user.id,
        actor_username=auth.user.username,
        actor_role=auth.user.role,
        ip_address=get_client_ip(request),
        new_value=result,
    )
    db.commit()
    return result


@router.delete("/children/{child_id}/data")
async def delete_child_data(
    child_id: str,
    request: Request,
    auth: AuthContext = Depends(require_roles("parent", "admin", check_csrf=True)),
    db: Session = Depends(get_db),
):
    """Delete all child activity data on server + enqueue wipe_cache for all devices (F3, F5)."""
    child = get_authorized_child(db, auth.user, child_id)
    now = utcnow()

    ev_res = db.execute(delete(EventRecord).where(EventRecord.child_id == child.id))
    db.execute(delete(EventBatch).where(EventBatch.child_id == child.id))
    req_res = db.execute(delete(ChildRequest).where(ChildRequest.child_id == child.id))

    child.data_wiped_at = now

    active_devices = db.scalars(
        select(Device).where(Device.child_id == child.id, Device.revoked_at.is_(None))
    ).all()

    wipe_cmds: list[DeviceCommand] = []
    for dev in active_devices:
        cmd = DeviceCommand(
            command_id=f"cmd_{uuid.uuid4().hex[:12]}",
            device_id=dev.id,
            child_id=child.id,
            command_type="wipe_cache",
            payload_json=json.dumps({"wiped_at": format_utc(now)}),
            issued_by=auth.user.username,
            issued_at=now,
        )
        db.add(cmd)
        wipe_cmds.append(cmd)

    deleted_events = int(ev_res.rowcount or 0)
    deleted_requests = int(req_res.rowcount or 0)

    record_audit(
        db,
        action="data_wiped",
        actor_user_id=auth.user.id,
        actor_username=auth.user.username,
        actor_role=auth.user.role,
        child_id=child.id,
        ip_address=get_client_ip(request),
        new_value={
            "data_wiped_at": format_utc(now),
            "deleted_events": deleted_events,
            "deleted_requests": deleted_requests,
            "wipe_command_ids": [c.command_id for c in wipe_cmds],
        },
    )
    db.commit()

    results = []
    for cmd in wipe_cmds:
        delivered = await ws_manager.send_to_device(
            cmd.device_id,
            {
                "event": "command",
                "command_id": cmd.command_id,
                "type": "wipe_cache",
                "payload": json.loads(cmd.payload_json),
                "issued_by": cmd.issued_by,
            },
        )
        results.append(
            {
                "device_id": cmd.device_id,
                "command_id": cmd.command_id,
                "delivered_via_ws": delivered,
            }
        )

    return {
        "child_id": child.id,
        "data_wiped_at": format_utc(now),
        "deleted_events": deleted_events,
        "deleted_requests": deleted_requests,
        "wipe_commands": results,
    }


@router.get("/children/{child_id}/data-deletion-status")
def get_data_deletion_status(
    child_id: str,
    auth: AuthContext = Depends(require_roles("parent", "admin")),
    db: Session = Depends(get_db),
):
    child = get_authorized_child(db, auth.user, child_id)
    devices = db.scalars(
        select(Device).where(Device.child_id == child.id, Device.revoked_at.is_(None))
    ).all()

    device_statuses = []
    for dev in devices:
        latest_wipe = db.scalar(
            select(DeviceCommand)
            .where(DeviceCommand.device_id == dev.id, DeviceCommand.command_type == "wipe_cache")
            .order_by(DeviceCommand.issued_at.desc())
        )
        if latest_wipe is None:
            status = "no_wipe_requested"
        elif latest_wipe.acked_at is not None:
            status = "confirmed"
        else:
            status = "pending"
        device_statuses.append(
            {
                "device_id": dev.id,
                "device_name": dev.device_name,
                "status": status,
                "command_id": latest_wipe.command_id if latest_wipe else None,
                "issued_at": format_utc(latest_wipe.issued_at) if latest_wipe else None,
                "acked_at": format_utc(latest_wipe.acked_at) if latest_wipe else None,
                "ack_detail": latest_wipe.ack_detail if latest_wipe else None,
            }
        )

    return {
        "child_id": child.id,
        "data_wiped_at": format_utc(child.data_wiped_at),
        "devices": device_statuses,
    }
