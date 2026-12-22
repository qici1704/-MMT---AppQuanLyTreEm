from datetime import datetime, timezone
from typing import Any

from sqlalchemy import Boolean, DateTime, ForeignKey, Integer, String, Text
from sqlalchemy.orm import Mapped, mapped_column, relationship

from server.db import Base


def utcnow() -> datetime:
    """Naive UTC datetime for clean SQLite storage and consistent comparisons."""
    return datetime.now(timezone.utc).replace(tzinfo=None)


def format_utc(dt: datetime | None) -> str | None:
    if dt is None:
        return None
    return dt.replace(microsecond=0).isoformat() + "Z"


def parse_utc(ts: str) -> datetime:
    """Parse ISO-8601 timestamp string into naive UTC datetime."""
    raw = ts.strip()
    if raw.endswith("Z"):
        raw = raw[:-1] + "+00:00"
    dt = datetime.fromisoformat(raw)
    if dt.tzinfo is not None:
        dt = dt.astimezone(timezone.utc).replace(tzinfo=None)
    return dt


def build_default_policy_content(age_group: str = "6-11") -> dict[str, Any]:
    """Default policy sections matching docs/api_contract.md section 2.4."""
    # 07:00 - 21:00 allowed (slots 14..41 = '1')
    default_day = ("0" * 14) + ("1" * 28) + ("0" * 6)
    weekday_min = 90 if age_group == "6-11" else (120 if age_group == "12-15" else 180)
    weekend_min = 120 if age_group == "6-11" else (180 if age_group == "12-15" else 240)
    blocked_cats = (
        ["adult_sim", "gambling", "violence", "malware", "social", "gaming"]
        if age_group == "6-11"
        else ["adult_sim", "gambling", "violence", "malware"]
    )
    return {
        "offline_max_days": 7,
        "quota": {
            "weekday_minutes": weekday_min,
            "weekend_minutes": weekend_min,
            "idle_timeout_sec": 300,
            "warn_minutes": [10, 5, 1],
            "grace_period_sec": 60,
        },
        "schedule_7x48": [default_day] * 7,
        "apps": {
            "mode": "blocklist",
            "rules": [],
        },
        "dns": {
            "safe_search": True,
            "always_allow_domains": ["111.gov.vn", "moet.gov.vn", "edu.vn"],
            "allowed_domains": [],
            "blocked_domains": [],
            "blocked_categories": blocked_cats,
            "doh_blocklist": ["dns.google", "cloudflare-dns.com"],
        },
    }


class User(Base):
    __tablename__ = "users"

    id: Mapped[str] = mapped_column(String(64), primary_key=True)
    username: Mapped[str] = mapped_column(String(64), unique=True, index=True, nullable=False)
    password_hash: Mapped[str] = mapped_column(String(255), nullable=False)
    role: Mapped[str] = mapped_column(String(20), nullable=False)  # parent | child-view | admin
    failed_attempts: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    locked_until: Mapped[datetime | None] = mapped_column(DateTime, nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime, default=utcnow, nullable=False)

    sessions: Mapped[list["UserSession"]] = relationship(
        back_populates="user", cascade="all, delete-orphan"
    )
    children: Mapped[list["Child"]] = relationship(
        back_populates="parent", foreign_keys="Child.parent_id", cascade="all, delete-orphan"
    )
    child_profile: Mapped["Child | None"] = relationship(
        back_populates="child_user", foreign_keys="Child.child_user_id", uselist=False
    )


class UserSession(Base):
    __tablename__ = "sessions"

    id: Mapped[str] = mapped_column(String(128), primary_key=True)
    user_id: Mapped[str] = mapped_column(
        String(64), ForeignKey("users.id", ondelete="CASCADE"), index=True, nullable=False
    )
    csrf_token: Mapped[str] = mapped_column(String(128), nullable=False)
    ip_address: Mapped[str | None] = mapped_column(String(64), nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime, default=utcnow, nullable=False)
    expires_at: Mapped[datetime] = mapped_column(DateTime, nullable=False)

    user: Mapped["User"] = relationship(back_populates="sessions")


class Child(Base):
    __tablename__ = "children"

    id: Mapped[str] = mapped_column(String(64), primary_key=True)
    parent_id: Mapped[str] = mapped_column(
        String(64), ForeignKey("users.id", ondelete="CASCADE"), index=True, nullable=False
    )
    child_user_id: Mapped[str | None] = mapped_column(
        String(64), ForeignKey("users.id", ondelete="SET NULL"), unique=True, nullable=True
    )
    name: Mapped[str] = mapped_column(String(100), nullable=False)
    age_group: Mapped[str] = mapped_column(String(16), default="6-11", nullable=False)
    data_wiped_at: Mapped[datetime | None] = mapped_column(DateTime, nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime, default=utcnow, nullable=False)

    parent: Mapped["User"] = relationship(back_populates="children", foreign_keys=[parent_id])
    child_user: Mapped["User | None"] = relationship(
        back_populates="child_profile", foreign_keys=[child_user_id]
    )
    policy: Mapped["Policy | None"] = relationship(
        back_populates="child", uselist=False, cascade="all, delete-orphan"
    )
    enroll_codes: Mapped[list["EnrollCode"]] = relationship(
        back_populates="child", cascade="all, delete-orphan"
    )
    devices: Mapped[list["Device"]] = relationship(
        back_populates="child", cascade="all, delete-orphan"
    )


class Policy(Base):
    __tablename__ = "policies"

    policy_id: Mapped[str] = mapped_column(String(64), primary_key=True)
    child_id: Mapped[str] = mapped_column(
        String(64), ForeignKey("children.id", ondelete="CASCADE"), unique=True, index=True, nullable=False
    )
    policy_version: Mapped[int] = mapped_column(Integer, default=1, nullable=False)
    updated_by: Mapped[str] = mapped_column(String(64), nullable=False)
    updated_at: Mapped[datetime] = mapped_column(DateTime, default=utcnow, nullable=False)
    content_json: Mapped[str] = mapped_column(Text, nullable=False)

    child: Mapped["Child"] = relationship(back_populates="policy")


class EnrollCode(Base):
    __tablename__ = "enroll_codes"

    code: Mapped[str] = mapped_column(String(16), primary_key=True)
    child_id: Mapped[str] = mapped_column(
        String(64), ForeignKey("children.id", ondelete="CASCADE"), index=True, nullable=False
    )
    created_by: Mapped[str] = mapped_column(
        String(64), ForeignKey("users.id", ondelete="CASCADE"), nullable=False
    )
    consent_accepted: Mapped[bool] = mapped_column(Boolean, default=True, nullable=False)
    consent_note: Mapped[str | None] = mapped_column(Text, nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime, default=utcnow, nullable=False)
    expires_at: Mapped[datetime] = mapped_column(DateTime, nullable=False)
    used_at: Mapped[datetime | None] = mapped_column(DateTime, nullable=True)
    used_by_device_id: Mapped[str | None] = mapped_column(String(64), nullable=True)

    child: Mapped["Child"] = relationship(back_populates="enroll_codes")


class Device(Base):
    __tablename__ = "devices"

    id: Mapped[str] = mapped_column(String(64), primary_key=True)
    child_id: Mapped[str] = mapped_column(
        String(64), ForeignKey("children.id", ondelete="CASCADE"), index=True, nullable=False
    )
    device_fingerprint: Mapped[str] = mapped_column(String(128), nullable=False)
    device_name: Mapped[str] = mapped_column(String(120), nullable=False)
    os_version: Mapped[str | None] = mapped_column(String(120), nullable=True)
    hmac_secret_enc: Mapped[str] = mapped_column(Text, nullable=False)
    refresh_token_hash: Mapped[str] = mapped_column(String(64), nullable=False)
    consent_recorded_at: Mapped[datetime] = mapped_column(DateTime, default=utcnow, nullable=False)
    consent_note: Mapped[str | None] = mapped_column(Text, nullable=True)
    revoked_at: Mapped[datetime | None] = mapped_column(DateTime, nullable=True)
    last_seen_at: Mapped[datetime | None] = mapped_column(DateTime, nullable=True)
    last_policy_version: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    last_quota_used_sec: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    last_agent_state: Mapped[str | None] = mapped_column(String(32), nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime, default=utcnow, nullable=False)

    child: Mapped["Child"] = relationship(back_populates="devices")
    commands: Mapped[list["DeviceCommand"]] = relationship(
        back_populates="device", cascade="all, delete-orphan"
    )


class DeviceCommand(Base):
    __tablename__ = "device_commands"

    command_id: Mapped[str] = mapped_column(String(64), primary_key=True)
    device_id: Mapped[str] = mapped_column(
        String(64), ForeignKey("devices.id", ondelete="CASCADE"), index=True, nullable=False
    )
    child_id: Mapped[str] = mapped_column(
        String(64), ForeignKey("children.id", ondelete="CASCADE"), index=True, nullable=False
    )
    command_type: Mapped[str] = mapped_column(String(32), nullable=False)  # lock_now | unlock | add_time | wipe_cache
    payload_json: Mapped[str] = mapped_column(Text, default="{}", nullable=False)
    issued_by: Mapped[str] = mapped_column(String(64), nullable=False)
    issued_at: Mapped[datetime] = mapped_column(DateTime, default=utcnow, nullable=False)
    ack_status: Mapped[str | None] = mapped_column(String(32), nullable=True)  # applied | failed | duplicate_ignored
    acked_at: Mapped[datetime | None] = mapped_column(DateTime, nullable=True)
    ack_detail: Mapped[str | None] = mapped_column(Text, nullable=True)

    device: Mapped["Device"] = relationship(back_populates="commands")


class AuditLog(Base):
    __tablename__ = "audit_logs"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    child_id: Mapped[str | None] = mapped_column(
        String(64), ForeignKey("children.id", ondelete="SET NULL"), index=True, nullable=True
    )
    actor_user_id: Mapped[str | None] = mapped_column(
        String(64), ForeignKey("users.id", ondelete="SET NULL"), nullable=True
    )
    actor_username: Mapped[str] = mapped_column(String(64), nullable=False)
    actor_role: Mapped[str] = mapped_column(String(20), nullable=False)
    action: Mapped[str] = mapped_column(String(64), nullable=False)
    ip_address: Mapped[str | None] = mapped_column(String(64), nullable=True)
    old_value_json: Mapped[str | None] = mapped_column(Text, nullable=True)
    new_value_json: Mapped[str | None] = mapped_column(Text, nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime, default=utcnow, nullable=False)


class EventBatch(Base):
    __tablename__ = "event_batches"

    idempotency_key: Mapped[str] = mapped_column(String(128), primary_key=True)
    device_id: Mapped[str] = mapped_column(
        String(64), ForeignKey("devices.id", ondelete="CASCADE"), index=True, nullable=False
    )
    child_id: Mapped[str] = mapped_column(
        String(64), ForeignKey("children.id", ondelete="CASCADE"), index=True, nullable=False
    )
    accepted_count: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    received_at: Mapped[datetime] = mapped_column(DateTime, default=utcnow, nullable=False)


class EventRecord(Base):
    __tablename__ = "events"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    ts: Mapped[datetime] = mapped_column(DateTime, index=True, nullable=False)
    device_id: Mapped[str] = mapped_column(
        String(64), ForeignKey("devices.id", ondelete="CASCADE"), index=True, nullable=False
    )
    child_id: Mapped[str] = mapped_column(
        String(64), ForeignKey("children.id", ondelete="CASCADE"), index=True, nullable=False
    )
    event_type: Mapped[str] = mapped_column(String(32), index=True, nullable=False)
    subject: Mapped[str] = mapped_column(String(255), nullable=False)
    duration_sec: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    policy_id: Mapped[str] = mapped_column(String(64), nullable=False)
    received_at: Mapped[datetime] = mapped_column(DateTime, default=utcnow, nullable=False)


class ChildRequest(Base):
    __tablename__ = "child_requests"

    request_id: Mapped[str] = mapped_column(String(64), primary_key=True)
    child_id: Mapped[str] = mapped_column(
        String(64), ForeignKey("children.id", ondelete="CASCADE"), index=True, nullable=False
    )
    device_id: Mapped[str | None] = mapped_column(
        String(64), ForeignKey("devices.id", ondelete="SET NULL"), nullable=True
    )
    request_type: Mapped[str] = mapped_column(String(32), nullable=False)  # extra_time | unblock_domain
    subject: Mapped[str] = mapped_column(String(255), nullable=False)
    message: Mapped[str] = mapped_column(Text, default="", nullable=False)
    status: Mapped[str] = mapped_column(String(20), default="pending", nullable=False)  # pending | approved | rejected
    parent_reply: Mapped[str | None] = mapped_column(Text, nullable=True)
    resolved_by: Mapped[str | None] = mapped_column(String(64), nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime, default=utcnow, nullable=False)
    resolved_at: Mapped[datetime | None] = mapped_column(DateTime, nullable=True)
