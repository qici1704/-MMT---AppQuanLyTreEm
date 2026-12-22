from typing import Literal

from fastapi import APIRouter, Depends
from pydantic import BaseModel, ConfigDict, Field, field_validator
from sqlalchemy.orm import Session

from server.db import get_db
from server.deps import get_current_device
from server.errors import APIError
from server.models import Child, Device, EventBatch, EventRecord, parse_utc, utcnow

router = APIRouter(prefix="/api/v1", tags=["events"])

ValidEventType = Literal[
    "app_start",
    "app_stop",
    "domain_query",
    "blocked_app",
    "blocked_domain",
    "quota_warning",
    "locked",
    "unlock_request",
    "override_granted",
]


class EventItem(BaseModel):
    """Strict 7-field F3/NT2 event schema — rejects extra fields (no URLs, no window titles)."""

    model_config = ConfigDict(extra="forbid")

    ts: str = Field(min_length=10, max_length=64)
    device_id: str = Field(min_length=1, max_length=64)
    child_id: str = Field(min_length=1, max_length=64)
    type: ValidEventType
    subject: str = Field(min_length=1, max_length=255)
    duration_sec: int = Field(ge=0, le=86400)
    policy_id: str = Field(max_length=64)

    @field_validator("subject")
    @classmethod
    def sanitize_subject(cls, value: str, info) -> str:
        cleaned = value.strip()
        if not cleaned:
            raise ValueError("subject không được rỗng.")
        ev_type = info.data.get("type")
        if ev_type in ("domain_query", "blocked_domain"):
            if "://" in cleaned or "/" in cleaned or "?" in cleaned or "&" in cleaned:
                raise ValueError("Vi phạm NT2: chỉ cho phép tên miền, không gửi URL đầy đủ hoặc tham số.")
            cleaned = cleaned.lower().rstrip(".")
        return cleaned


class EventBatchRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    idempotency_key: str = Field(min_length=1, max_length=128)
    events: list[EventItem] = Field(min_length=1, max_length=1000)


@router.post("/events")
def ingest_events(
    body: EventBatchRequest,
    device: Device = Depends(get_current_device),
    db: Session = Depends(get_db),
):
    """POST /api/v1/events matching docs/api_contract.md section 2.5 (F3, NT2, F5)."""
    existing_batch = db.get(EventBatch, body.idempotency_key)
    if existing_batch is not None:
        return {"accepted": 0, "deduplicated": True}

    child = db.get(Child, device.child_id)
    if child is None:
        raise APIError(404, "not_found", "Không tìm thấy hồ sơ trẻ.")

    now = utcnow()
    records: list[EventRecord] = []
    for item in body.events:
        if item.device_id != device.id or item.child_id != device.child_id:
            raise APIError(403, "forbidden", "Sự kiện chứa device_id hoặc child_id không khớp với thiết bị.")
        try:
            event_ts = parse_utc(item.ts)
        except ValueError:
            raise APIError(400, "invalid_payload", f"Định dạng thời gian ts không hợp lệ: {item.ts}")

        # Anti-resurrection (F3/F5): ignore stale offline events recorded before data wipe
        if child.data_wiped_at is not None and event_ts <= child.data_wiped_at:
            continue

        records.append(
            EventRecord(
                ts=event_ts,
                device_id=device.id,
                child_id=device.child_id,
                event_type=item.type,
                subject=item.subject,
                duration_sec=item.duration_sec,
                policy_id=item.policy_id,
                received_at=now,
            )
        )

    db.add(
        EventBatch(
            idempotency_key=body.idempotency_key,
            device_id=device.id,
            child_id=device.child_id,
            accepted_count=len(records),
            received_at=now,
        )
    )
    if records:
        db.add_all(records)
    device.last_seen_at = now
    db.commit()

    return {"accepted": len(records), "deduplicated": False}
