import csv
import io
import json
import unicodedata
from collections import defaultdict
from datetime import date, datetime, time, timedelta
from typing import Any, Literal

from fastapi import APIRouter, Depends, Query
from fastapi.responses import Response
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from server.db import get_db
from server.deps import AuthContext, get_auth_context, get_authorized_child
from server.errors import APIError
from server.models import AuditLog, ChildRequest, DeviceCommand, EventRecord, format_utc, utcnow
from server.routers.policy import get_or_create_policy

router = APIRouter(prefix="/api/v1", tags=["reports"])

DATA_COLLECTION_NOTICE = (
    "Ứng dụng chỉ ghi nhận tổng thời gian sử dụng, tên ứng dụng, tên miền cấp hai và các lần bị chặn; "
    "KHÔNG chụp màn hình, KHÔNG ghi phím gõ, KHÔNG lưu đường dẫn URL đầy đủ hay nội dung tin nhắn."
)

VI_WEEKDAYS = ["T2", "T3", "T4", "T5", "T6", "T7", "CN"]


def _ascii_safe(text: str) -> str:
    """Transliterate Vietnamese to clean ASCII for built-in Type1 PDF Helvetica font."""
    replaced = text.replace("đ", "d").replace("Đ", "D")
    nfkd = unicodedata.normalize("NFKD", replaced)
    cleaned = "".join(ch for ch in nfkd if not unicodedata.combining(ch))
    return cleaned.encode("ascii", errors="ignore").decode("ascii")


def _pdf_escape(text: str) -> str:
    return text.replace("\\", "\\\\").replace("(", "\\(").replace(")", "\\)")


_CSV_FORMULA_PREFIXES = ("=", "+", "-", "@", "\t", "\r")


def _csv_safe_cell(value: Any) -> Any:
    """Neutralize CSV/Excel formula injection (OWASP CSV Injection)."""
    if isinstance(value, str) and value:
        stripped = value.lstrip(" ")
        if value[0] in _CSV_FORMULA_PREFIXES or (stripped and stripped[0] in _CSV_FORMULA_PREFIXES):
            return "'" + value
    return value


def _write_csv_row(writer: csv.writer, row: list[Any]) -> None:
    writer.writerow([_csv_safe_cell(cell) for cell in row])


def _build_report_csv(report: dict[str, Any]) -> bytes:
    buf = io.StringIO()
    writer = csv.writer(buf)

    _write_csv_row(writer, ["OpenGuard Kids — Báo cáo hoạt động"])
    _write_csv_row(writer, ["Hồ sơ trẻ", report["child_name"], "Mã hồ sơ", report["child_id"]])
    _write_csv_row(writer, ["Kỳ báo cáo", report["range"], "Từ ngày", report["from_date"], "Đến ngày", report["to_date"]])
    _write_csv_row(writer, ["Tổng thời gian (phút)", report["total_active_minutes"], "Hạn mức ngày (phút)", report["quota_minutes"]])
    _write_csv_row(
        writer,
        [
            "Chặn ứng dụng",
            report["blocked_counts"]["app"],
            "Chặn website",
            report["blocked_counts"]["domain"],
            "Tổng lần chặn",
            report["blocked_counts"]["total"],
        ],
    )
    writer.writerow([])

    _write_csv_row(writer, ["PHÂN BỔ THỜI LƯỢNG", "Thời lượng (phút)", "Thời lượng (giây)", "Số lần bị chặn"])
    for slot in report["timeline"]:
        _write_csv_row(writer, [slot["label"], slot["minutes"], slot["duration_sec"], slot["blocked_count"]])
    writer.writerow([])

    _write_csv_row(writer, ["TOP 10 ỨNG DỤNG", "Thời lượng (phút)", "Thời lượng (giây)", "Số phiên"])
    for app in report["top_apps"]:
        _write_csv_row(writer, [app["app_name"], app["minutes"], app["duration_sec"], app["count"]])
    writer.writerow([])

    _write_csv_row(writer, ["TOP 10 TÊN MIỀN", "Tổng lượt", "Lượt truy vấn", "Lượt bị chặn"])
    for dom in report["top_domains"]:
        _write_csv_row(writer, [dom["domain"], dom["total_count"], dom["query_count"], dom["blocked_count"]])
    writer.writerow([])

    _write_csv_row(writer, ["CÁC LẦN CHẶN GẦN NHẤT", "Loại", "Đối tượng", "Thiết bị"])
    for b in report["recent_blocks"]:
        _write_csv_row(writer, [b["ts"], b["type"], b["subject"], b["device_id"]])

    # UTF-8 BOM so Microsoft Excel displays Vietnamese diacritics properly
    return ("\ufeff" + buf.getvalue()).encode("utf-8")


def _build_report_pdf(report: dict[str, Any]) -> bytes:
    """Build a clean, valid single/multi-page PDF 1.4 summary report without external deps."""
    lines: list[tuple[int, str]] = []  # (font_size, text)
    lines.append((15, "OpenGuard Kids - Activity Report"))
    lines.append(
        (
            10,
            f"Child: {_ascii_safe(report['child_name'])} ({report['child_id']}) | "
            f"Range: {report['range']} ({report['from_date']} -> {report['to_date']})",
        )
    )
    lines.append(
        (
            10,
            f"Active time: {report['total_active_minutes']} min (Daily quota: {report['quota_minutes']} min) | "
            f"Blocked apps: {report['blocked_counts']['app']} | Blocked domains: {report['blocked_counts']['domain']}",
        )
    )
    lines.append((10, "-" * 86))

    header_tl = "Usage Timeline by Day (7 days):" if report["range"] == "week" else "Usage Timeline by Hour (24h):"
    lines.append((12, header_tl))
    for slot in report["timeline"]:
        if report["range"] == "week" or slot["duration_sec"] > 0 or slot["blocked_count"] > 0:
            lines.append(
                (
                    9,
                    f"  {_ascii_safe(slot['label']):<12} : {slot['minutes']:>6.1f} min  |  blocked: {slot['blocked_count']}",
                )
            )
    if report["range"] == "day" and all(s["duration_sec"] == 0 and s["blocked_count"] == 0 for s in report["timeline"]):
        lines.append((9, "  (No activity recorded for this day)"))

    lines.append((10, "-" * 86))
    lines.append((12, "Top 10 Applications:"))
    if report["top_apps"]:
        for idx, app in enumerate(report["top_apps"], 1):
            lines.append((9, f"  {idx:>2}. {_ascii_safe(app['app_name']):<32} {app['minutes']:>6.1f} min ({app['count']} sessions)"))
    else:
        lines.append((9, "  (None)"))

    lines.append((10, "-" * 86))
    lines.append((12, "Top 10 Domains:"))
    if report["top_domains"]:
        for idx, dom in enumerate(report["top_domains"], 1):
            lines.append(
                (
                    9,
                    f"  {idx:>2}. {_ascii_safe(dom['domain']):<32} total: {dom['total_count']:>4} (blocked: {dom['blocked_count']})",
                )
            )
    else:
        lines.append((9, "  (None)"))

    lines.append((10, "-" * 86))
    lines.append((8, "Privacy (NT2): Metadata only (7 fixed F3 fields). No screenshots, no keystrokes, no full URLs."))

    # Paginate cleanly (A4: 595 x 842 pt)
    pages_ops: list[str] = []
    cur_ops: list[str] = []
    y = 800
    for font_size, text in lines:
        step = font_size + 5
        if y - step < 50:
            pages_ops.append("\n".join(cur_ops))
            cur_ops = []
            y = 800
        font_ref = "/F2" if font_size >= 12 else "/F1"
        safe = _pdf_escape(_ascii_safe(text)[:105])
        cur_ops.append(f"BT {font_ref} {font_size} Tf 42 {y} Td ({safe}) Tj ET")
        y -= step
    if cur_ops:
        pages_ops.append("\n".join(cur_ops))

    # Assemble PDF objects: 1=Catalog, 2=Pages, 3=F1(Courier/Helvetica), 4=F2(Bold), then Page+Content pairs
    objects: list[bytes] = []
    page_obj_ids: list[int] = []

    objects.append(b"1 0 obj << /Type /Catalog /Pages 2 0 R >> endobj\n")
    objects.append(b"")  # placeholder for Pages (id 2)
    objects.append(b"3 0 obj << /Type /Font /Subtype /Type1 /BaseFont /Courier >> endobj\n")
    objects.append(b"4 0 obj << /Type /Font /Subtype /Type1 /BaseFont /Helvetica-Bold >> endobj\n")

    next_id = 5
    for ops in pages_ops:
        page_id = next_id
        content_id = next_id + 1
        next_id += 2
        page_obj_ids.append(page_id)
        stream_bytes = ops.encode("latin-1")
        objects.append(
            f"{page_id} 0 obj << /Type /Page /Parent 2 0 R /MediaBox [0 0 595 842] "
            f"/Resources << /Font << /F1 3 0 R /F2 4 0 R >> >> /Contents {content_id} 0 R >> endobj\n".encode("ascii")
        )
        objects.append(
            f"{content_id} 0 obj << /Length {len(stream_bytes)} >> stream\n".encode("ascii")
            + stream_bytes
            + b"\nendstream endobj\n"
        )

    kids = " ".join(f"{pid} 0 R" for pid in page_obj_ids)
    objects[1] = f"2 0 obj << /Type /Pages /Kids [{kids}] /Count {len(page_obj_ids)} >> endobj\n".encode("ascii")

    out = bytearray(b"%PDF-1.4\n")
    offsets: list[int] = [0]
    for obj in objects:
        offsets.append(len(out))
        out.extend(obj)

    xref_pos = len(out)
    out.extend(f"xref\n0 {len(objects) + 1}\n".encode("ascii"))
    out.extend(b"0000000000 65535 f \n")
    for off in offsets[1:]:
        out.extend(f"{off:010d} 00000 n \n".encode("ascii"))
    out.extend(
        f"trailer << /Size {len(objects) + 1} /Root 1 0 R >>\nstartxref\n{xref_pos}\n%%EOF\n".encode("ascii")
    )
    return bytes(out)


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

    # Initialize timeline buckets (24 hours for day, 7 days for week)
    timeline_buckets: dict[str, dict[str, Any]] = {}
    if range_type == "day":
        for hr in range(24):
            key = f"{hr:02d}"
            timeline_buckets[key] = {
                "key": key,
                "label": f"{hr:02d}h",
                "duration_sec": 0,
                "blocked_count": 0,
            }
    else:
        for offset in range(7):
            d = start_day + timedelta(days=offset)
            key = d.isoformat()
            timeline_buckets[key] = {
                "key": key,
                "label": f"{VI_WEEKDAYS[d.weekday()]} {d.strftime('%d/%m')}",
                "duration_sec": 0,
                "blocked_count": 0,
            }

    total_active_sec = 0
    app_stats: dict[str, dict[str, int]] = defaultdict(lambda: {"duration_sec": 0, "count": 0})
    domain_stats: dict[str, dict[str, int]] = defaultdict(lambda: {"query_count": 0, "blocked_count": 0})
    blocked_app_count = 0
    blocked_domain_count = 0
    recent_blocks: list[dict] = []

    for ev in events:
        bucket_key = f"{ev.ts.hour:02d}" if range_type == "day" else ev.ts.date().isoformat()
        bucket = timeline_buckets.get(bucket_key)

        if ev.event_type in ("app_start", "app_stop"):
            total_active_sec += ev.duration_sec
            app_stats[ev.subject]["duration_sec"] += ev.duration_sec
            app_stats[ev.subject]["count"] += 1
            if bucket is not None:
                bucket["duration_sec"] += ev.duration_sec
        elif ev.event_type == "blocked_app":
            blocked_app_count += 1
            if bucket is not None:
                bucket["blocked_count"] += 1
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
            if bucket is not None:
                bucket["blocked_count"] += 1
            if len(recent_blocks) < 20:
                recent_blocks.append(
                    {
                        "ts": format_utc(ev.ts),
                        "type": ev.event_type,
                        "subject": ev.subject,
                        "device_id": ev.device_id,
                    }
                )

    timeline = [
        {
            "key": b["key"],
            "label": b["label"],
            "duration_sec": b["duration_sec"],
            "minutes": round(b["duration_sec"] / 60.0, 1),
            "blocked_count": b["blocked_count"],
        }
        for b in timeline_buckets.values()
    ]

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

    # Sync report quota with add_time commands applied on end_day (matches Tray remaining time)
    end_day_start = datetime.combine(end_day, time.min)
    end_day_end = datetime.combine(end_day, time.max)
    bonus_cmds = db.scalars(
        select(DeviceCommand).where(
            DeviceCommand.child_id == child.id,
            DeviceCommand.command_type == "add_time",
            DeviceCommand.ack_status == "applied",
            DeviceCommand.acked_at >= end_day_start,
            DeviceCommand.acked_at <= end_day_end,
        )
    ).all()
    bonus_by_device: dict[str, int] = defaultdict(int)
    for cmd in bonus_cmds:
        try:
            mins = int(json.loads(cmd.payload_json).get("minutes", 0))
        except (ValueError, TypeError, AttributeError):
            mins = 0
        if mins > 0:
            bonus_by_device[cmd.device_id] += mins
    daily_quota_min += max(bonus_by_device.values(), default=0)

    return {
        "child_id": child.id,
        "child_name": child.name,
        "range": range_type,
        "timeline_unit": "hour" if range_type == "day" else "day",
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
        "timeline": timeline,
        "top_apps": top_apps,
        "top_domains": top_domains,
        "recent_blocks": recent_blocks,
        "requests_summary": requests_summary,
        "data_collection_notice": DATA_COLLECTION_NOTICE,
    }


@router.get("/reports/children/{child_id}/export")
def export_child_report(
    child_id: str,
    export_format: Literal["csv", "pdf"] = Query(default="csv", alias="format"),
    range_type: Literal["day", "week"] = Query(default="week", alias="range"),
    target_date: str | None = Query(default=None, alias="date"),
    auth: AuthContext = Depends(get_auth_context),
    db: Session = Depends(get_db),
):
    """Export daily/weekly report as CSV (UTF-8 BOM) or PDF (F3 bonus)."""
    report = get_child_report(
        child_id=child_id,
        range_type=range_type,
        target_date=target_date,
        auth=auth,
        db=db,
    )
    filename = f"report_{child_id}_{range_type}_{report['to_date']}.{export_format}"
    if export_format == "csv":
        content = _build_report_csv(report)
        return Response(
            content=content,
            media_type="text/csv; charset=utf-8",
            headers={"Content-Disposition": f'attachment; filename="{filename}"'},
        )
    content = _build_report_pdf(report)
    return Response(
        content=content,
        media_type="application/pdf",
        headers={"Content-Disposition": f'attachment; filename="{filename}"'},
    )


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
