import json
from collections import defaultdict
from datetime import date, datetime, time, timedelta
from typing import Literal

from fastapi import APIRouter, Depends, Query
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from server.db import get_db
from server.deps import AuthContext, get_auth_context, get_authorized_child
from server.errors import APIError
from server.models import AuditLog, ChildRequest, EventRecord, format_utc, utcnow
from server.routers.policy import get_or_create_policy

router = APIRouter(prefix="/api/v1", tags=["reports"])

DATA_COLLECTION_NOTICE = (
    "Ứng dụng chỉ ghi nhận tổng thời gian sử dụng, tên ứng dụng, tên miền cấp hai và các lần bị chặn; "
    "KHÔNG chụp màn hình, KHÔNG ghi phím gõ, KHÔNG lưu đường dẫn URL đầy đủ hay nội dung tin nhắn."
)


@router.get("/reports/children/{child_id}")
def get_child_report(
    child_id: str,
    range_type: Literal["day", "week"] = Query(default="day", alias="range"),
    target_date: str | None = Query(default=None, alias="date"),
    auth: AuthContext = Depends(get_auth_context),
    db: Session = Depends(get_db),
):
    """Shared report endpoint for both parent and child-view (NT1, NT2, NT5, F3-F4)."""
    child = get_authorized_child(db, auth.user, child_id, allow_child_view=True)

    if target_date:
        try:
            end_day = date.fromisoformat(target_date)
        except ValueError:
            raise APIError(400, "invalid_payload", "Tham số date phải có định dạng YYYY-MM-DD.")
    else:
        end_day = utcnow().date()

    start_day = end_day if range_type == "day" else (end_day - timedelta(days=6))
    start_dt = datetime.combine(start_day, time.min)
    end_dt = datetime.combine(end_day, time.max)

    events = db.scalars(
        select(EventRecord)
        .where(
            EventRecord.child_id == child.id,
            EventRecord.ts >= start_dt,
            EventRecord.ts <= end_dt,
        )
        .order_by(EventRecord.ts.desc())
    ).all()

    total_active_sec = 0
    app_stats: dict[str, dict[str, int]] = defaultdict(lambda: {"duration_sec": 0, "count": 0})
    domain_stats: dict[str, dict[str, int]] = defaultdict(lambda: {"query_count": 0, "blocked_count": 0})
    blocked_app_count = 0
    blocked_domain_count = 0
    recent_blocks: list[dict] = []

    for ev in events:
        if ev.event_type in ("app_start", "app_stop"):
            total_active_sec += ev.duration_sec
            app_stats[ev.subject]["duration_sec"] += ev.duration_sec
            app_stats[ev.subject]["count"] += 1
        elif ev.event_type == "blocked_app":
            blocked_app_count += 1
            if len(recent_blocks) < 20:
                recent_blocks.append(
                    {
                        "ts": format_utc(ev.ts),
                        "type": ev.event_type,
                        "subject": ev.subject,
                        "device_id": ev.device_id,
                    }
                )
        elif ev.event_type == "domain_query":
            domain_stats[ev.subject]["query_count"] += 1
        elif ev.event_type == "blocked_domain":
            blocked_domain_count += 1
            domain_stats[ev.subject]["blocked_count"] += 1
            if len(recent_blocks) < 20:
                recent_blocks.append(
                    {
                        "ts": format_utc(ev.ts),
                        "type": ev.event_type,
                        "subject": ev.subject,
                        "device_id": ev.device_id,
                    }
                )

    top_apps = sorted(
        (
            {
                "app_name": name,
                "duration_sec": st["duration_sec"],
                "minutes": round(st["duration_sec"] / 60.0, 1),
                "count": st["count"],
            }
            for name, st in app_stats.items()
        ),
        key=lambda x: (-x["duration_sec"], -x["count"], x["app_name"]),
    )[:10]

    top_domains = sorted(
        (
            {
                "domain": dom,
                "query_count": st["query_count"],
                "blocked_count": st["blocked_count"],
                "total_count": st["query_count"] + st["blocked_count"],
            }
            for dom, st in domain_stats.items()
        ),
        key=lambda x: (-x["total_count"], -x["blocked_count"], x["domain"]),
    )[:10]

    # Requests summary within selected date range
    req_rows = db.scalars(
        select(ChildRequest).where(
            ChildRequest.child_id == child.id,
            ChildRequest.created_at >= start_dt,
            ChildRequest.created_at <= end_dt,
        )
    ).all()
    requests_summary = {"pending": 0, "approved": 0, "rejected": 0}
    for r in req_rows:
        if r.status in requests_summary:
            requests_summary[r.status] += 1

    policy = get_or_create_policy(db, child)
    policy_content = json.loads(policy.content_json)
    quota_cfg = policy_content.get("quota", {})
    is_weekend = end_day.weekday() >= 5
    daily_quota_min = int(quota_cfg.get("weekend_minutes" if is_weekend else "weekday_minutes", 90))

    return {
        "child_id": child.id,
        "child_name": child.name,
        "range": range_type,
        "from_date": start_day.isoformat(),
        "to_date": end_day.isoformat(),
        "total_active_sec": total_active_sec,
        "total_active_minutes": round(total_active_sec / 60.0, 1),
        "quota_minutes": daily_quota_min,
        "blocked_counts": {
            "app": blocked_app_count,
            "domain": blocked_domain_count,
            "total": blocked_app_count + blocked_domain_count,
        },
        "top_apps": top_apps,
        "top_domains": top_domains,
        "recent_blocks": recent_blocks,
        "requests_summary": requests_summary,
        "data_collection_notice": DATA_COLLECTION_NOTICE,
    }


@router.get("/children/{child_id}/audit-logs")
def get_child_audit_logs(
    child_id: str,
    limit: int = Query(default=50, ge=1, le=200),
    offset: int = Query(default=0, ge=0),
    auth: AuthContext = Depends(get_auth_context),
    db: Session = Depends(get_db),
):
    """Audit log endpoint shared by parent and child-view (NT5, F4)."""
    child = get_authorized_child(db, auth.user, child_id, allow_child_view=True)

    total = db.scalar(
        select(func.count()).select_from(AuditLog).where(AuditLog.child_id == child.id)
    ) or 0
    rows = db.scalars(
        select(AuditLog)
        .where(AuditLog.child_id == child.id)
        .order_by(AuditLog.created_at.desc(), AuditLog.id.desc())
        .offset(offset)
        .limit(limit)
    ).all()

    return {
        "items": [
            {
                "id": row.id,
                "actor_username": row.actor_username,
                "actor_role": row.actor_role,
                "action": row.action,
                "timestamp": format_utc(row.created_at),
                "ip_address": row.ip_address,
                "old_value": json.loads(row.old_value_json) if row.old_value_json else None,
                "new_value": json.loads(row.new_value_json) if row.new_value_json else None,
            }
            for row in rows
        ],
        "total": total,
    }
