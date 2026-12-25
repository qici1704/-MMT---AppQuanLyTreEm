import secrets
import uuid
from datetime import timedelta

from fastapi import APIRouter, Depends, Request
from pydantic import BaseModel, Field
from sqlalchemy.orm import Session

from server.audit import record_audit
from server.config import settings
from server.db import get_db
from server.deps import (
    AuthContext,
    get_authorized_child,
    get_authorized_device,
    get_client_ip,
    require_roles,
)
from server.errors import APIError
from server.models import Child, Device, EnrollCode, format_utc, utcnow
from server.security import (
    create_device_access_token,
    encrypt_aes_gcm,
    generate_enroll_code,
    generate_hmac_secret_hex,
    generate_token,
    sha256_hex,
)
from server.ws_manager import ws_manager

router = APIRouter(prefix="/api/v1", tags=["enroll"])


class CreateEnrollCodeRequest(BaseModel):
    consent_accepted: bool = False
    consent_note: str | None = Field(default=None, max_length=500)


class EnrollDeviceRequest(BaseModel):
    enroll_code: str = Field(min_length=8, max_length=16)
    device_fingerprint: str = Field(min_length=1, max_length=128)
    device_name: str = Field(min_length=1, max_length=120)
    os_version: str = Field(min_length=1, max_length=120)


class RefreshTokenRequest(BaseModel):
    device_id: str = Field(min_length=1, max_length=64)
    refresh_token: str = Field(min_length=1, max_length=256)


@router.post("/children/{child_id}/enroll-codes", status_code=201)
def create_enroll_code(
    child_id: str,
    request: Request,
    body: CreateEnrollCodeRequest | None = None,
    auth: AuthContext = Depends(require_roles("parent", "admin", check_csrf=True)),
    db: Session = Depends(get_db),
):
    child = get_authorized_child(db, auth.user, child_id)
    payload = body or CreateEnrollCodeRequest()
    if not payload.consent_accepted:
        raise APIError(
            400,
            "invalid_payload",
            "Phụ huynh bắt buộc xác nhận đồng ý (consent_accepted=true) theo NĐ 13/2023 khi tạo mã ghép.",
        )

    now = utcnow()
    expires_at = now + timedelta(minutes=settings.enroll_code_ttl_minutes)

    code = generate_enroll_code()
    while db.get(EnrollCode, code) is not None:
        code = generate_enroll_code()

    enroll = EnrollCode(
        code=code,
        child_id=child.id,
        created_by=auth.user.id,
        consent_accepted=True,
        consent_note=payload.consent_note,
        created_at=now,
        expires_at=expires_at,
    )
    db.add(enroll)

    record_audit(
        db,
        action="enroll_code_created",
        actor_user_id=auth.user.id,
        actor_username=auth.user.username,
        actor_role=auth.user.role,
        child_id=child.id,
        ip_address=get_client_ip(request),
        new_value={"expires_at": format_utc(expires_at), "consent_accepted": True},
    )
    db.commit()

    return {
        "enroll_code": enroll.code,
        "child_id": child.id,
        "expires_at": format_utc(enroll.expires_at),
        "consent_recorded_at": format_utc(enroll.created_at),
    }


@router.post("/enroll")
def enroll_device(
    body: EnrollDeviceRequest,
    request: Request,
    db: Session = Depends(get_db),
):
    """POST /api/v1/enroll matching docs/api_contract.md section 2.1."""
    now = utcnow()
    normalized_code = body.enroll_code.strip().upper()
    enroll = db.get(EnrollCode, normalized_code)
    if enroll is None:
        raise APIError(400, "enroll_code_expired", "Mã ghép đôi không tồn tại hoặc đã hết hạn.")

    if enroll.used_at is not None:
        raise APIError(409, "enroll_code_used", "Mã ghép đôi đã được sử dụng trước đó.")

    if enroll.expires_at <= now:
        raise APIError(400, "enroll_code_expired", "Mã ghép đôi đã quá hạn 10 phút.")

    child = db.get(Child, enroll.child_id)
    if child is None:
        raise APIError(404, "not_found", "Hồ sơ trẻ gắn với mã ghép không còn tồn tại.")

    device_id = f"dev_{uuid.uuid4().hex[:12]}"
    hmac_secret = generate_hmac_secret_hex()
    refresh_token = f"rt_{generate_token(32)}"

    device = Device(
        id=device_id,
        child_id=child.id,
        device_fingerprint=body.device_fingerprint.strip(),
        device_name=body.device_name.strip(),
        os_version=body.os_version.strip(),
        hmac_secret_enc=encrypt_aes_gcm(hmac_secret),
        refresh_token_hash=sha256_hex(refresh_token),
        consent_recorded_at=enroll.created_at,
        consent_note=enroll.consent_note,
        last_seen_at=now,
        created_at=now,
    )
    db.add(device)

    enroll.used_at = now
    enroll.used_by_device_id = device.id

    record_audit(
        db,
        action="device_enrolled",
        actor_username=device.device_name,
        actor_role="agent",
        child_id=child.id,
        ip_address=get_client_ip(request),
        new_value={
            "device_id": device.id,
            "device_name": device.device_name,
            "os_version": device.os_version,
        },
    )
    db.commit()

    access_token = create_device_access_token(device.id, child.id)
    return {
        "device_id": device.id,
        "child_id": child.id,
        "child_name": child.name,
        "access_token": access_token,
        "refresh_token": refresh_token,
        "hmac_secret": hmac_secret,
        "server_time": format_utc(now),
    }


@router.post("/auth/refresh")
def refresh_device_token(
    body: RefreshTokenRequest,
    db: Session = Depends(get_db),
):
    """POST /api/v1/auth/refresh matching docs/api_contract.md section 2.2."""
    device = db.get(Device, body.device_id)
    if device is None:
        raise APIError(401, "token_invalid", "Thiết bị hoặc refresh_token không hợp lệ.")

    if device.revoked_at is not None:
        raise APIError(401, "device_revoked", "Thiết bị đã bị phụ huynh thu hồi quyền truy cập.")

    provided_hash = sha256_hex(body.refresh_token)
    if not secrets.compare_digest(provided_hash, device.refresh_token_hash):
        raise APIError(401, "token_invalid", "refresh_token không hợp lệ.")

    now = utcnow()
    new_refresh = f"rt_{generate_token(32)}"
    device.refresh_token_hash = sha256_hex(new_refresh)
    device.last_seen_at = now
    db.commit()

    access_token = create_device_access_token(device.id, device.child_id)
    return {
        "access_token": access_token,
        "refresh_token": new_refresh,
    }


@router.post("/devices/{device_id}/revoke")
async def revoke_device(
    device_id: str,
    request: Request,
    auth: AuthContext = Depends(require_roles("parent", "admin", check_csrf=True)),
    db: Session = Depends(get_db),
):
    device = get_authorized_device(db, auth.user, device_id)
    now = utcnow()
    if device.revoked_at is None:
        device.revoked_at = now
        record_audit(
            db,
            action="device_revoked",
            actor_user_id=auth.user.id,
            actor_username=auth.user.username,
            actor_role=auth.user.role,
            child_id=device.child_id,
            ip_address=get_client_ip(request),
            old_value={"status": "active"},
            new_value={"status": "revoked", "device_id": device.id},
        )
        db.commit()

    await ws_manager.disconnect_device(device.id, code=4401, reason="device_revoked")
    return {
        "device_id": device.id,
        "status": "revoked",
        "revoked_at": format_utc(device.revoked_at),
    }
