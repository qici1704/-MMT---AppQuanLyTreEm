import json
import uuid
from typing import Literal

from fastapi import APIRouter, Depends, Query, Request
from pydantic import BaseModel, Field
from sqlalchemy import select
from sqlalchemy.orm import Session

from server.audit import record_audit
from server.db import get_db
from server.deps import (
    AuthContext,
    get_auth_context,
    get_authorized_child,
    get_client_ip,
    get_current_device,
    require_roles,
)
from server.errors import APIError
from server.models import Child, ChildRequest, Device, DeviceCommand, format_utc, utcnow
from server.routers.policy import build_policy_payload, get_or_create_policy
from server.ws_manager import ws_manager

router = APIRouter(prefix="/api/v1", tags=["requests"])


class SubmitChildRequest(BaseModel):
    type: Literal["extra_time", "unblock_domain"]
    subject: str = Field(min_length=1, max_length=255)
    message: str = Field(default="", max_length=1000)


class DecisionRequest(BaseModel):
    decision: Literal["approved", "rejected"]
    parent_reply: str = Field(default="", max_length=1000)
    grant_minutes: int | None = Field(default=None, ge=1, le=240)
    unblock_domain: bool = True


def _serialize_request(req: ChildRequest) -> dict:
    return {
        "request_id": req.request_id,
        "child_id": req.child_id,
        "device_id": req.device_id,
        "type": req.request_type,
        "subject": req.subject,
        "message": req.message,
        "status": req.status,
        "parent_reply": req.parent_reply or "",
        "resolved_by": req.resolved_by,
        "created_at": format_utc(req.created_at),
        "resolved_at": format_utc(req.resolved_at),
    }


@router.post("/requests", status_code=201)
def create_child_request(
    body: SubmitChildRequest,
    device: Device = Depends(get_current_device),
    db: Session = Depends(get_db),
):
    """POST /api/v1/requests matching docs/api_contract.md section 2.7."""
    subject = body.subject.strip()
    if body.type == "unblock_domain":
        if "://" in subject or "/" in subject or "?" in subject:
            raise APIError(400, "invalid_payload", "Chỉ nhập tên miền hợp lệ, không nhập URL đầy đủ.")
        subject = subject.lower().rstrip(".")

    now = utcnow()
    req = ChildRequest(
        request_id=f"req_{uuid.uuid4().hex[:12]}",
        child_id=device.child_id,
        device_id=device.id,
        request_type=body.type,
        subject=subject,
        message=body.message.strip(),
        status="pending",
        created_at=now,
    )
    db.add(req)
    db.commit()

    return {"request_id": req.request_id, "status": req.status}


@router.get("/requests")
def list_agent_requests(
    limit: int = Query(default=10, ge=1, le=100),
    device: Device = Depends(get_current_device),
    db: Session = Depends(get_db),
):
    """GET /api/v1/requests?limit=10 matching docs/api_contract.md section 2.7."""
    rows = db.scalars(
        select(ChildRequest)
        .where(ChildRequest.child_id == device.child_id)
        .order_by(ChildRequest.created_at.desc())
        .limit(limit)
    ).all()
    return {"items": [_serialize_request(r) for r in rows]}


@router.get("/children/{child_id}/requests")
def list_child_requests_web(
    child_id: str,
    limit: int = Query(default=50, ge=1, le=200),
    auth: AuthContext = Depends(get_auth_context),
    db: Session = Depends(get_db),
):
    child = get_authorized_child(db, auth.user, child_id, allow_child_view=True)
    rows = db.scalars(
        select(ChildRequest)
        .where(ChildRequest.child_id == child.id)
        .order_by(ChildRequest.created_at.desc())
        .limit(limit)
    ).all()
    return {"items": [_serialize_request(r) for r in rows]}


@router.post("/requests/{request_id}/decision")
async def resolve_child_request(
    request_id: str,
    body: DecisionRequest,
    request: Request,
    auth: AuthContext = Depends(require_roles("parent", "admin", check_csrf=True)),
    db: Session = Depends(get_db),
):
    req = db.get(ChildRequest, request_id)
    if req is None:
        raise APIError(404, "not_found", "Không tìm thấy yêu cầu của trẻ.")

    # Enforce ownership at query layer
    child = get_authorized_child(db, auth.user, req.child_id)

    if req.status != "pending":
        raise APIError(409, "already_resolved", "Yêu cầu này đã được phản hồi trước đó.")

    now = utcnow()
    old_state = {"status": req.status, "parent_reply": req.parent_reply}
    reply_text = body.parent_reply.strip() or (
        "Phụ huynh đã đồng ý yêu cầu." if body.decision == "approved" else "Phụ huynh chưa đồng ý yêu cầu này."
    )

    req.status = body.decision
    req.parent_reply = reply_text
    req.resolved_by = auth.user.username
    req.resolved_at = now

    record_audit(
        db,
        action="request_resolved",
        actor_user_id=auth.user.id,
        actor_username=auth.user.username,
        actor_role=auth.user.role,
        child_id=child.id,
        ip_address=get_client_ip(request),
        old_value=old_state,
        new_value={"request_id": req.request_id, "status": req.status, "parent_reply": reply_text},
    )

    created_commands: list[DeviceCommand] = []
    new_policy_version: int | None = None

    if body.decision == "approved":
        if req.request_type == "extra_time":
            minutes = body.grant_minutes
            if minutes is None:
                try:
                    minutes = max(1, min(240, int(req.subject)))
                except ValueError:
                    minutes = 15

            target_devices = []
            if req.device_id:
                dev = db.get(Device, req.device_id)
                if dev is not None and dev.revoked_at is None:
                    target_devices = [dev]
            if not target_devices:
                target_devices = list(
                    db.scalars(
                        select(Device).where(Device.child_id == child.id, Device.revoked_at.is_(None))
                    ).all()
                )
            for dev in target_devices:
                cmd = DeviceCommand(
                    command_id=f"cmd_{uuid.uuid4().hex[:12]}",
                    device_id=dev.id,
                    child_id=child.id,
                    command_type="add_time",
                    payload_json=json.dumps({"minutes": minutes}),
                    issued_by=auth.user.username,
                    issued_at=now,
                )
                db.add(cmd)
                created_commands.append(cmd)

        elif req.request_type == "unblock_domain" and body.unblock_domain:
            domain = req.subject.strip().lower().rstrip(".")
            policy = get_or_create_policy(db, child)
            old_policy = build_policy_payload(policy)
            content = json.loads(policy.content_json)
            dns_cfg = content.setdefault("dns", {})
            allowed = list(dns_cfg.get("allowed_domains", []))
            blocked = list(dns_cfg.get("blocked_domains", []))
            if domain not in allowed:
                allowed.append(domain)
            blocked = [d for d in blocked if d.lower() != domain]
            dns_cfg["allowed_domains"] = allowed
            dns_cfg["blocked_domains"] = blocked

            policy.policy_version += 1
            policy.updated_by = auth.user.username
            policy.updated_at = now
            policy.content_json = json.dumps(content, ensure_ascii=False)
            new_policy_version = policy.policy_version

            record_audit(
                db,
                action="policy_updated",
                actor_user_id=auth.user.id,
                actor_username=auth.user.username,
                actor_role=auth.user.role,
                child_id=child.id,
                ip_address=get_client_ip(request),
                old_value=old_policy,
                new_value=build_policy_payload(policy),
            )

    db.commit()

    # Push WS notifications (docs/api_contract.md section 3)
    await ws_manager.broadcast_to_child(
        child.id,
        {
            "event": "request_resolved",
            "request_id": req.request_id,
            "status": req.status,
            "parent_reply": reply_text,
        },
    )
    for cmd in created_commands:
        await ws_manager.send_to_device(
            cmd.device_id,
            {
                "event": "command",
                "command_id": cmd.command_id,
                "type": cmd.command_type,
                "payload": json.loads(cmd.payload_json),
                "issued_by": cmd.issued_by,
            },
        )
    if new_policy_version is not None:
        await ws_manager.broadcast_to_child(
            child.id,
            {"event": "policy_updated", "policy_version": new_policy_version},
        )

    return {
        **_serialize_request(req),
        "issued_command_ids": [c.command_id for c in created_commands],
        "new_policy_version": new_policy_version,
    }
