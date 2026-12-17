import json
import uuid
from typing import Literal

from fastapi import APIRouter, Depends, Request
from pydantic import BaseModel, Field, field_validator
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
from server.models import Child, Device, Policy, build_default_policy_content, format_utc, utcnow
from server.security import compute_policy_hmac, decrypt_aes_gcm
from server.ws_manager import ws_manager

router = APIRouter(prefix="/api/v1", tags=["policy"])


class QuotaConfig(BaseModel):
    weekday_minutes: int = Field(ge=0, le=1440)
    weekend_minutes: int = Field(ge=0, le=1440)
    idle_timeout_sec: int = Field(default=300, ge=30, le=3600)
    warn_minutes: list[int] = Field(default_factory=lambda: [10, 5, 1])
    grace_period_sec: int = Field(default=60, ge=0, le=600)


class AppRule(BaseModel):
    name: str = Field(min_length=1, max_length=120)
    sha256: str = Field(default="", max_length=64)
    action: Literal["block", "allow"] = "block"
    reason: str = Field(default="", max_length=300)


class AppsConfig(BaseModel):
    mode: Literal["blocklist", "allowlist"] = "blocklist"
    rules: list[AppRule] = Field(default_factory=list)


class DnsConfig(BaseModel):
    safe_search: bool = True
    always_allow_domains: list[str] = Field(default_factory=lambda: ["111.gov.vn", "moet.gov.vn", "edu.vn"])
    allowed_domains: list[str] = Field(default_factory=list)
    blocked_domains: list[str] = Field(default_factory=list)
    blocked_categories: list[str] = Field(default_factory=list)
    doh_blocklist: list[str] = Field(default_factory=lambda: ["dns.google", "cloudflare-dns.com"])


class UpdatePolicyRequest(BaseModel):
    offline_max_days: int = Field(default=7, ge=1, le=30)
    quota: QuotaConfig
    schedule_7x48: list[str] = Field(min_length=7, max_length=7)
    apps: AppsConfig = Field(default_factory=AppsConfig)
    dns: DnsConfig = Field(default_factory=DnsConfig)

    @field_validator("schedule_7x48")
    @classmethod
    def validate_schedule(cls, value: list[str]) -> list[str]:
        if len(value) != 7:
            raise ValueError("schedule_7x48 phải có đúng 7 chuỗi (Thứ 2 -> Chủ nhật).")
        for day_str in value:
            if len(day_str) != 48 or any(ch not in ("0", "1") for ch in day_str):
                raise ValueError("Mỗi ngày trong schedule_7x48 phải có đúng 48 ký tự '0' hoặc '1'.")
        return value


def get_or_create_policy(db: Session, child: Child) -> Policy:
    policy = db.scalar(select(Policy).where(Policy.child_id == child.id))
    if policy is None:
        now = utcnow()
        policy = Policy(
            policy_id=f"pol_{uuid.uuid4().hex[:12]}",
            child_id=child.id,
            policy_version=1,
            updated_by="system",
            updated_at=now,
            content_json=json.dumps(build_default_policy_content(child.age_group), ensure_ascii=False),
        )
        db.add(policy)
        db.commit()
        db.refresh(policy)
    return policy


def build_policy_payload(policy: Policy) -> dict:
    """Builds the exact policy object specified in docs/api_contract.md section 2.4."""
    content = json.loads(policy.content_json)
    return {
        "policy_id": policy.policy_id,
        "policy_version": policy.policy_version,
        "child_id": policy.child_id,
        "updated_by": policy.updated_by,
        "updated_at": format_utc(policy.updated_at),
        "offline_max_days": content.get("offline_max_days", 7),
        "quota": content["quota"],
        "schedule_7x48": content["schedule_7x48"],
        "apps": content["apps"],
        "dns": content["dns"],
    }


@router.get("/children/{child_id}/policy")
def get_child_policy(
    child_id: str,
    auth: AuthContext = Depends(get_auth_context),
    db: Session = Depends(get_db),
):
    child = get_authorized_child(db, auth.user, child_id, allow_child_view=True)
    policy = get_or_create_policy(db, child)
    return {"policy": build_policy_payload(policy)}


@router.put("/children/{child_id}/policy")
async def update_child_policy(
    child_id: str,
    body: UpdatePolicyRequest,
    request: Request,
    auth: AuthContext = Depends(require_roles("parent", "admin", check_csrf=True)),
    db: Session = Depends(get_db),
):
    child = get_authorized_child(db, auth.user, child_id)
    policy = get_or_create_policy(db, child)

    old_payload = build_policy_payload(policy)
    new_content = body.model_dump()
    now = utcnow()

    policy.policy_version += 1
    policy.updated_by = auth.user.username
    policy.updated_at = now
    policy.content_json = json.dumps(new_content, ensure_ascii=False)

    new_payload = build_policy_payload(policy)

    record_audit(
        db,
        action="policy_updated",
        actor_user_id=auth.user.id,
        actor_username=auth.user.username,
        actor_role=auth.user.role,
        child_id=child.id,
        ip_address=get_client_ip(request),
        old_value=old_payload,
        new_value=new_payload,
    )
    db.commit()

    # Push live policy update notification via WebSocket (docs/api_contract.md section 3)
    notified = await ws_manager.broadcast_to_child(
        child.id,
        {"event": "policy_updated", "policy_version": policy.policy_version},
    )

    return {
        "policy": new_payload,
        "ws_notified_devices": notified,
    }


@router.get("/policy")
def get_agent_policy(
    device: Device = Depends(get_current_device),
    db: Session = Depends(get_db),
):
    """GET /api/v1/policy matching docs/api_contract.md section 2.4."""
    child = db.get(Child, device.child_id)
    if child is None:
        raise APIError(404, "not_found", "Không tìm thấy hồ sơ trẻ.")

    policy = get_or_create_policy(db, child)
    policy_payload = build_policy_payload(policy)
    hmac_secret = decrypt_aes_gcm(device.hmac_secret_enc)
    signature = compute_policy_hmac(policy_payload, hmac_secret)

    return {
        "policy": policy_payload,
        "hmac_sha256": signature,
    }
