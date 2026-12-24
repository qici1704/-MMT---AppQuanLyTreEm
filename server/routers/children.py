import json
import uuid
from typing import Literal

from fastapi import APIRouter, Depends, Request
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
    require_roles,
)
from server.errors import APIError
from server.models import Child, Device, Policy, User, build_default_policy_content, format_utc, utcnow
from server.security import hash_password

router = APIRouter(prefix="/api/v1/children", tags=["children"])


class CreateChildRequest(BaseModel):
    name: str = Field(min_length=1, max_length=100)
    age_group: Literal["6-11", "12-15", "16-17"] = "6-11"
    child_username: str | None = Field(default=None, min_length=3, max_length=64)
    child_password: str | None = Field(default=None, min_length=10, max_length=128)


def _serialize_child(child: Child) -> dict:
    return {
        "id": child.id,
        "parent_id": child.parent_id,
        "child_user_id": child.child_user_id,
        "name": child.name,
        "age_group": child.age_group,
        "policy_version": child.policy.policy_version if child.policy else 1,
        "created_at": format_utc(child.created_at),
    }


def _serialize_device(device: Device) -> dict:
    return {
        "device_id": device.id,
        "child_id": device.child_id,
        "device_name": device.device_name,
        "os_version": device.os_version,
        "consent_recorded_at": format_utc(device.consent_recorded_at),
        "revoked_at": format_utc(device.revoked_at),
        "last_seen_at": format_utc(device.last_seen_at),
        "last_policy_version": device.last_policy_version,
        "last_agent_state": device.last_agent_state,
        "status": "revoked" if device.revoked_at else "active",
        "created_at": format_utc(device.created_at),
    }


@router.get("")
def list_children(
    auth: AuthContext = Depends(get_auth_context),
    db: Session = Depends(get_db),
):
    if auth.user.role == "parent":
        stmt = select(Child).where(Child.parent_id == auth.user.id).order_by(Child.created_at.asc())
    elif auth.user.role == "child-view":
        stmt = select(Child).where(Child.child_user_id == auth.user.id)
    elif auth.user.role == "admin":
        stmt = select(Child).order_by(Child.created_at.asc())
    else:
        raise APIError(403, "forbidden", "Vai trò không hợp lệ.")

    children = db.scalars(stmt).all()
    return {"items": [_serialize_child(c) for c in children]}


@router.post("", status_code=201)
def create_child(
    body: CreateChildRequest,
    request: Request,
    auth: AuthContext = Depends(require_roles("parent", check_csrf=True)),
    db: Session = Depends(get_db),
):
    child_user_id = None
    if body.child_username or body.child_password:
        if not body.child_username or not body.child_password:
            raise APIError(
                400,
                "invalid_payload",
                "Cần cung cấp cả child_username và child_password khi tạo tài khoản trẻ.",
            )
        existing = db.scalar(select(User).where(User.username == body.child_username.strip()))
        if existing is not None:
            raise APIError(409, "username_exists", "Tên đăng nhập cho trẻ đã tồn tại.")

        child_user = User(
            id=f"usr_{uuid.uuid4().hex[:12]}",
            username=body.child_username.strip(),
            password_hash=hash_password(body.child_password),
            role="child-view",
        )
        db.add(child_user)
        db.flush()
        child_user_id = child_user.id

    now = utcnow()
    child = Child(
        id=f"ch_{uuid.uuid4().hex[:12]}",
        parent_id=auth.user.id,
        child_user_id=child_user_id,
        name=body.name.strip(),
        age_group=body.age_group,
        created_at=now,
    )
    db.add(child)
    db.flush()

    default_content = build_default_policy_content(body.age_group)
    policy = Policy(
        policy_id=f"pol_{uuid.uuid4().hex[:12]}",
        child_id=child.id,
        policy_version=1,
        updated_by=auth.user.username,
        updated_at=now,
        content_json=json.dumps(default_content, ensure_ascii=False),
    )
    db.add(policy)

    record_audit(
        db,
        action="child_created",
        actor_user_id=auth.user.id,
        actor_username=auth.user.username,
        actor_role=auth.user.role,
        child_id=child.id,
        ip_address=get_client_ip(request),
        new_value={"name": child.name, "age_group": child.age_group},
    )
    db.commit()
    db.refresh(child)
    return _serialize_child(child)


@router.get("/{child_id}/devices")
def list_child_devices(
    child_id: str,
    auth: AuthContext = Depends(require_roles("parent", "admin")),
    db: Session = Depends(get_db),
):
    child = get_authorized_child(db, auth.user, child_id)
    devices = db.scalars(
        select(Device).where(Device.child_id == child.id).order_by(Device.created_at.desc())
    ).all()
    return {"items": [_serialize_device(d) for d in devices]}
