"""Dashboard phụ huynh (Jinja2 + HTMX, tối ưu điện thoại) — Người 2."""

from __future__ import annotations

import asyncio
import json
import secrets
import uuid
from datetime import timedelta
from pathlib import Path
from typing import Any

from fastapi import APIRouter, Depends, Form, Query, Request
from fastapi.responses import HTMLResponse, RedirectResponse, Response
from fastapi.templating import Jinja2Templates
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from server.audit import record_audit
from server.config import settings
from server.db import get_db
from server.deps import AuthContext, get_authorized_child, get_authorized_device, get_client_ip
from server.errors import APIError
from server.models import (
    AuditLog,
    Child,
    ChildRequest,
    Device,
    DeviceCommand,
    EnrollCode,
    Policy,
    User,
    UserSession,
    build_default_policy_content,
    format_utc,
    utcnow,
)
from server.routers.data_retention import delete_child_data, get_data_deletion_status
from server.routers.policy import build_policy_payload, get_or_create_policy
from server.routers.reports import get_child_report
from server.routers.requests import DecisionRequest, resolve_child_request
from server.rate_limit import login_ip_limiter
from server.security import generate_enroll_code, generate_token, hash_password, verify_password
from server.ws_manager import ws_manager

DASHBOARD_DIR = Path(__file__).resolve().parent
TEMPLATES_DIR = DASHBOARD_DIR / "templates"
STATIC_DIR = DASHBOARD_DIR / "static"

templates = Jinja2Templates(directory=str(TEMPLATES_DIR))
router = APIRouter(prefix="/dashboard", tags=["dashboard"])

DAY_NAMES = ["Thứ 2", "Thứ 3", "Thứ 4", "Thứ 5", "Thứ 6", "Thứ 7", "Chủ nhật"]
SCHEDULE_SLOTS = [
    ("06:00–08:00", 12, 16),
    ("08:00–11:00", 16, 22),
    ("11:00–14:00", 22, 28),
    ("14:00–17:00", 28, 34),
    ("17:00–20:00", 34, 40),
    ("20:00–21:00", 40, 42),
    ("21:00–23:00", 42, 46),
]
CATEGORY_OPTIONS = [
    ("adult_sim", "Không phù hợp lứa tuổi"),
    ("social", "Mạng xã hội"),
    ("gaming", "Trò chơi"),
    ("entertainment", "Video / Giải trí"),
    ("uncategorized", "Chưa phân loại"),
]


def _format_minutes_vi(minutes_val: float | int) -> str:
    total = max(0, int(round(float(minutes_val))))
    hours, mins = divmod(total, 60)
    if hours > 0 and mins > 0:
        return f"{hours} giờ {mins} phút"
    if hours > 0:
        return f"{hours} giờ"
    return f"{mins} phút"


templates.env.filters["minutes_vi"] = _format_minutes_vi


def _build_schedule_grid(schedule_7x48: list[str]) -> list[list[bool]]:
    grid: list[list[bool]] = []
    for d in range(7):
        mask = schedule_7x48[d] if d < len(schedule_7x48) and len(schedule_7x48[d]) == 48 else ("0" * 48)
        row = ["1" in mask[s:e] for _lbl, s, e in SCHEDULE_SLOTS]
        grid.append(row)
    return grid


def _canonical_blocked_set(cats: list[str]) -> set[str]:
    aliases = {"inappropriate_sim": "adult_sim", "games": "gaming"}
    out = {str(c) for c in cats}
    for c in list(out):
        if c in aliases:
            out.add(aliases[c])
    return out


def _half_hour_options() -> list[dict[str, Any]]:
    opts = []
    for idx in range(49):
        hh = idx // 2
        mm = "30" if idx % 2 else "00"
        opts.append({"idx": idx, "label": f"{hh:02d}:{mm}"})
    return opts


def _extract_day_range(mask: str) -> tuple[int, int]:
    first = mask.find("1")
    last = mask.rfind("1")
    if first == -1:
        return 14, 42
    return first, last + 1


def _build_day_mask(start_idx: int, end_idx: int) -> str:
    start = max(0, min(48, start_idx))
    end = max(0, min(48, end_idx))
    if end <= start:
        return "0" * 48
    return ("0" * start) + ("1" * (end - start)) + ("0" * (48 - end))


def _parse_lines(raw: str) -> list[str]:
    out = []
    for line in (raw or "").splitlines():
        item = line.strip().lower().rstrip(".")
        if item and item not in out:
            out.append(item)
    return out


def _get_optional_auth(request: Request, db: Session) -> AuthContext | None:
    sid = request.cookies.get(settings.session_cookie_name)
    if not sid:
        return None
    sess = db.get(UserSession, sid)
    if sess is None:
        return None
    if sess.expires_at <= utcnow():
        db.delete(sess)
        db.commit()
        return None
    user = db.get(User, sess.user_id)
    if user is None:
        return None
    return AuthContext(user=user, session=sess)


def _redirect_login(request: Request) -> Response:
    if request.headers.get("HX-Request") == "true":
        resp = HTMLResponse("", status_code=401)
        resp.headers["HX-Redirect"] = "/dashboard/login"
        return resp
    return RedirectResponse("/dashboard/login", status_code=303)


def _require_parent_auth(request: Request, db: Session) -> tuple[AuthContext | None, Response | None]:
    auth = _get_optional_auth(request, db)
    if auth is None:
        return None, _redirect_login(request)
    if auth.user.role not in ("parent", "admin"):
        return None, HTMLResponse(
            "<div style='font-family:sans-serif;padding:24px;'>"
            "<h2>Không có quyền truy cập Dashboard phụ huynh</h2>"
            "<p>Tài khoản <code>child-view</code> chỉ được phép xem trang báo cáo của trẻ.</p>"
            "</div>",
            status_code=403,
        )
    return auth, None


def _check_csrf_token(request: Request, auth: AuthContext, form_csrf: str | None = None) -> bool:
    token = request.headers.get("X-CSRF-Token") or form_csrf or ""
    return bool(token) and secrets.compare_digest(token, auth.session.csrf_token)


def _list_accessible_children(db: Session, user: User) -> list[Child]:
    if user.role == "admin":
        stmt = select(Child).order_by(Child.created_at.asc())
    else:
        stmt = select(Child).where(Child.parent_id == user.id).order_by(Child.created_at.asc())
    return list(db.scalars(stmt).all())


def _select_child(db: Session, user: User, child_id: str | None) -> tuple[list[Child], Child | None]:
    children = _list_accessible_children(db, user)
    if not children:
        return [], None
    if child_id:
        for c in children:
            if c.id == child_id:
                return children, c
        raise APIError(404, "not_found", "Không tìm thấy hồ sơ trẻ thuộc quyền quản lý của bạn.")
    return children, children[0]


def _pending_requests_count(db: Session, child_id: str | None) -> int:
    if not child_id:
        return 0
    return int(
        db.scalar(
            select(func.count())
            .select_from(ChildRequest)
            .where(ChildRequest.child_id == child_id, ChildRequest.status == "pending")
        )
        or 0
    )


def _device_view_list(db: Session, child_id: str) -> list[dict[str, Any]]:
    devices = db.scalars(
        select(Device).where(Device.child_id == child_id).order_by(Device.created_at.desc())
    ).all()
    now = utcnow()
    stale_cutoff = now - timedelta(days=7)
    out: list[dict[str, Any]] = []
    for d in devices:
        ws_online = ws_manager.is_connected(d.id) and d.revoked_at is None
        is_sync_stale = (
            d.revoked_at is None
            and not ws_online
            and (d.last_agent_state == "offline_expired" or (d.last_seen_at is not None and d.last_seen_at < stale_cutoff))
        )
        out.append(
            {
                "device_id": d.id,
                "device_name": d.device_name,
                "os_version": d.os_version,
                "last_seen_at": format_utc(d.last_seen_at),
                "last_policy_version": d.last_policy_version,
                "last_agent_state": d.last_agent_state,
                "status": "revoked" if d.revoked_at else "active",
                "ws_online": ws_online,
                "sync_stale": is_sync_stale,
                "created_at": format_utc(d.created_at),
            }
        )
    return out


def _requests_view_list(db: Session, child_id: str) -> list[dict[str, Any]]:
    rows = db.scalars(
        select(ChildRequest)
        .where(ChildRequest.child_id == child_id)
        .order_by(ChildRequest.created_at.desc())
        .limit(50)
    ).all()
    return [
        {
            "request_id": r.request_id,
            "type": r.request_type,
            "subject": r.subject,
            "message": r.message,
            "status": r.status,
            "parent_reply": r.parent_reply or "",
            "resolved_by": r.resolved_by,
            "created_at": format_utc(r.created_at),
            "resolved_at": format_utc(r.resolved_at),
        }
        for r in rows
    ]


def _audit_view_list(db: Session, child_id: str) -> list[dict[str, Any]]:
    rows = db.scalars(
        select(AuditLog)
        .where(AuditLog.child_id == child_id)
        .order_by(AuditLog.created_at.desc(), AuditLog.id.desc())
        .limit(50)
    ).all()
    out = []
    for r in rows:
        new_val = json.loads(r.new_value_json) if r.new_value_json else None
        old_val = json.loads(r.old_value_json) if r.old_value_json else None
        if r.action == "policy_updated" and isinstance(new_val, dict):
            old_q = (old_val or {}).get("quota", {}).get("weekday_minutes")
            new_q = new_val.get("quota", {}).get("weekday_minutes")
            summary = f"v{new_val.get('policy_version')}: quota ngày thường {old_q}p → {new_q}p"
        elif isinstance(new_val, dict):
            summary = json.dumps(new_val, ensure_ascii=False)
        else:
            summary = "-"
        out.append(
            {
                "timestamp": format_utc(r.created_at),
                "actor_username": r.actor_username,
                "actor_role": r.actor_role,
                "action": r.action,
                "ip_address": r.ip_address,
                "summary": summary,
            }
        )
    return out


# ---------------- Auth pages ----------------

@router.get("", response_class=HTMLResponse)
def dashboard_root():
    return RedirectResponse("/dashboard/overview", status_code=303)


@router.get("/login", response_class=HTMLResponse)
def login_page(request: Request, db: Session = Depends(get_db)):
    auth = _get_optional_auth(request, db)
    if auth and auth.user.role in ("parent", "admin"):
        return RedirectResponse("/dashboard/overview", status_code=303)
    return templates.TemplateResponse(request, "login.html", {"error": None})


@router.post("/login", response_class=HTMLResponse)
def login_submit(
    request: Request,
    username: str = Form(...),
    password: str = Form(...),
    db: Session = Depends(get_db),
):
    now = utcnow()
    ip = get_client_ip(request)

    ip_blocked, ip_retry = login_ip_limiter.check_blocked(ip)
    if ip_blocked:
        return templates.TemplateResponse(
            request,
            "login.html",
            {"error": f"Địa chỉ IP này đã vượt quá giới hạn đăng nhập sai. Vui lòng thử lại sau {ip_retry} giây."},
            status_code=429,
            headers={"Retry-After": str(ip_retry)},
        )

    user = db.scalar(select(User).where(User.username == username.strip()))

    if user is not None and user.locked_until is not None:
        if user.locked_until > now:
            retry = max(1, int((user.locked_until - now).total_seconds()))
            return templates.TemplateResponse(
                request,
                "login.html",
                {"error": f"Tài khoản đang bị tạm khóa do nhập sai 5 lần. Thử lại sau {retry} giây."},
                status_code=429,
                headers={"Retry-After": str(retry)},
            )
        user.failed_attempts = 0
        user.locked_until = None

    if user is None or not verify_password(user.password_hash, password):
        ip_count, ip_retry_after = login_ip_limiter.record_failure(ip)
        if ip_retry_after > 0:
            record_audit(
                db,
                action="ip_rate_limited",
                actor_username=username.strip() or "unknown",
                actor_role="anonymous",
                ip_address=ip,
                new_value={"failed_attempts_from_ip": ip_count, "retry_after": ip_retry_after},
            )
        if user is not None:
            user.failed_attempts += 1
            if user.failed_attempts >= settings.max_failed_logins:
                user.locked_until = now + timedelta(minutes=settings.lockout_minutes)
                record_audit(
                    db,
                    action="account_locked",
                    actor_user_id=user.id,
                    actor_username=user.username,
                    actor_role=user.role,
                    ip_address=ip,
                    new_value={"failed_attempts": user.failed_attempts},
                )
        db.commit()
        return templates.TemplateResponse(
            request,
            "login.html",
            {"error": "Tên đăng nhập hoặc mật khẩu không đúng."},
            status_code=401,
        )

    if user.role not in ("parent", "admin"):
        return templates.TemplateResponse(
            request,
            "login.html",
            {"error": "Tài khoản này dành cho trẻ (child-view), không thể vào Dashboard phụ huynh."},
            status_code=403,
        )

    user.failed_attempts = 0
    user.locked_until = None
    sid = generate_token(32)
    csrf = generate_token(32)
    expires_at = now + timedelta(hours=settings.session_ttl_hours)

    db.add(
        UserSession(
            id=sid,
            user_id=user.id,
            csrf_token=csrf,
            ip_address=ip,
            created_at=now,
            expires_at=expires_at,
        )
    )
    db.commit()

    resp = RedirectResponse("/dashboard/overview", status_code=303)
    resp.set_cookie(
        key=settings.session_cookie_name,
        value=sid,
        httponly=True,
        samesite="lax",
        secure=settings.cookie_secure,
        max_age=settings.session_ttl_hours * 3600,
        path="/",
    )
    return resp


@router.post("/logout")
def logout_submit(
    request: Request,
    csrf_token: str = Form(default=""),
    db: Session = Depends(get_db),
):
    auth = _get_optional_auth(request, db)
    if auth is not None:
        if not _check_csrf_token(request, auth, csrf_token):
            return HTMLResponse("Thiếu hoặc sai CSRF token.", status_code=403)
        db.delete(auth.session)
        db.commit()
    resp = RedirectResponse("/dashboard/login", status_code=303)
    resp.delete_cookie(key=settings.session_cookie_name, path="/")
    return resp


# ---------------- Tab 1: Overview (Children, Enroll, Devices, Commands) ----------------

def _overview_usage_summary(
    db: Session, auth: AuthContext, child: Child | None
) -> dict[str, Any]:
    if child is None:
        return {
            "used_minutes": 0,
            "quota_minutes": 90,
            "remaining_minutes": 90,
            "pct": 0,
            "used_label": "0 phút",
            "quota_label": "1 giờ 30 phút",
            "remaining_label": "1 giờ 30 phút",
        }
    report = get_child_report(child.id, range_type="day", target_date=None, auth=auth, db=db)
    used_min = int(round(float(report.get("total_active_minutes", 0))))
    quota_min = int(report.get("quota_minutes", 90) or 90)
    remaining_min = max(0, quota_min - used_min)
    pct = min(100, int(round((used_min / quota_min) * 100))) if quota_min > 0 else 0
    return {
        "used_minutes": used_min,
        "quota_minutes": quota_min,
        "remaining_minutes": remaining_min,
        "pct": pct,
        "used_label": _format_minutes_vi(used_min),
        "quota_label": _format_minutes_vi(quota_min),
        "remaining_label": _format_minutes_vi(remaining_min),
    }


@router.get("/overview", response_class=HTMLResponse)
def overview_page(
    request: Request,
    child_id: str | None = Query(default=None),
    device_id: str | None = Query(default=None),
    db: Session = Depends(get_db),
):
    auth, err_resp = _require_parent_auth(request, db)
    if err_resp:
        return err_resp
    assert auth is not None
    children, selected = _select_child(db, auth.user, child_id)
    devices = _device_view_list(db, selected.id) if selected else []
    primary_device = next((d for d in devices if device_id and d["device_id"] == device_id), None)
    if primary_device is None:
        primary_device = next((d for d in devices if d["status"] == "active"), devices[0] if devices else None)
    return templates.TemplateResponse(
        request,
        "overview.html",
        {
            "user": auth.user,
            "csrf_token": auth.session.csrf_token,
            "children": children,
            "selected_child": selected,
            "active_tab": "overview",
            "pending_requests_count": _pending_requests_count(db, selected.id if selected else None),
            "devices": devices,
            "primary_device": primary_device,
            "usage_summary": _overview_usage_summary(db, auth, selected),
            "flash": None,
            "feedback": None,
        },
    )


@router.post("/children")
def dashboard_create_child(
    request: Request,
    csrf_token: str = Form(default=""),
    name: str = Form(...),
    age_group: str = Form(default="6-11"),
    child_username: str = Form(default=""),
    child_password: str = Form(default=""),
    db: Session = Depends(get_db),
):
    auth, err_resp = _require_parent_auth(request, db)
    if err_resp:
        return err_resp
    assert auth is not None
    if not _check_csrf_token(request, auth, csrf_token):
        return HTMLResponse("Thiếu hoặc sai CSRF token.", status_code=403)
    if age_group not in ("6-11", "12-15", "16-17"):
        age_group = "6-11"

    child_user_id = None
    cu = child_username.strip()
    if cu or child_password:
        if not cu or len(child_password) < settings.min_password_length:
            return HTMLResponse(
                f"Mật khẩu tài khoản trẻ phải có tối thiểu {settings.min_password_length} ký tự (yêu cầu F5).",
                status_code=400,
            )
        if db.scalar(select(User).where(User.username == cu)) is None:
            child_user = User(
                id=f"usr_{uuid.uuid4().hex[:12]}",
                username=cu,
                password_hash=hash_password(child_password),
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
        name=name.strip(),
        age_group=age_group,
        created_at=now,
    )
    db.add(child)
    db.flush()
    db.add(
        Policy(
            policy_id=f"pol_{uuid.uuid4().hex[:12]}",
            child_id=child.id,
            policy_version=1,
            updated_by=auth.user.username,
            updated_at=now,
            content_json=json.dumps(build_default_policy_content(age_group), ensure_ascii=False),
        )
    )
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
    return RedirectResponse(f"/dashboard/overview?child_id={child.id}", status_code=303)


@router.post("/children/{child_id}/enroll-codes", response_class=HTMLResponse)
def dashboard_create_enroll_code(
    child_id: str,
    request: Request,
    csrf_token: str = Form(default=""),
    consent_accepted: str | None = Form(default=None),
    consent_note: str = Form(default=""),
    db: Session = Depends(get_db),
):
    auth, err_resp = _require_parent_auth(request, db)
    if err_resp:
        return err_resp
    assert auth is not None
    if not _check_csrf_token(request, auth, csrf_token):
        return templates.TemplateResponse(
            request, "partials/alert.html", {"level": "danger", "message": "Thiếu hoặc sai CSRF token."}, status_code=403
        )
    if consent_accepted not in ("true", "on", "1"):
        return templates.TemplateResponse(
            request,
            "partials/alert.html",
            {"level": "danger", "message": "Vui lòng đánh dấu đồng ý minh bạch (NĐ 13/2023) trước khi tạo mã."},
            status_code=400,
        )

    child = get_authorized_child(db, auth.user, child_id)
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
        consent_note=consent_note.strip() or None,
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

    return templates.TemplateResponse(
        request,
        "partials/enroll_code.html",
        {
            "enroll_code": enroll.code,
            "expires_at": format_utc(enroll.expires_at),
            "consent_recorded_at": format_utc(enroll.created_at),
        },
    )


@router.get("/children/{child_id}/devices-partial", response_class=HTMLResponse)
def dashboard_devices_partial(
    child_id: str,
    request: Request,
    db: Session = Depends(get_db),
):
    auth, err_resp = _require_parent_auth(request, db)
    if err_resp:
        return err_resp
    assert auth is not None
    child = get_authorized_child(db, auth.user, child_id)
    return templates.TemplateResponse(
        request,
        "partials/devices_list.html",
        {"selected_child": child, "devices": _device_view_list(db, child.id), "feedback": None},
    )


@router.post("/devices/{device_id}/command", response_class=HTMLResponse)
async def dashboard_issue_command(
    device_id: str,
    request: Request,
    cmd_type: str = Query(...),
    minutes: int = Query(default=15),
    db: Session = Depends(get_db),
):
    auth, err_resp = _require_parent_auth(request, db)
    if err_resp:
        return err_resp
    assert auth is not None
    if not _check_csrf_token(request, auth):
        return templates.TemplateResponse(
            request, "partials/alert.html", {"level": "danger", "message": "Thiếu hoặc sai CSRF token."}, status_code=403
        )
    if cmd_type not in ("lock_now", "unlock", "add_time", "wipe_cache"):
        return templates.TemplateResponse(
            request, "partials/alert.html", {"level": "danger", "message": "Loại lệnh không hợp lệ."}, status_code=400
        )

    device = get_authorized_device(db, auth.user, device_id)
    if device.revoked_at is not None:
        return templates.TemplateResponse(
            request, "partials/alert.html", {"level": "danger", "message": "Thiết bị đã bị thu hồi."}, status_code=400
        )

    payload = {"minutes": max(1, min(240, minutes))} if cmd_type == "add_time" else {}
    now = utcnow()
    cmd = DeviceCommand(
        command_id=f"cmd_{uuid.uuid4().hex[:12]}",
        device_id=device.id,
        child_id=device.child_id,
        command_type=cmd_type,
        payload_json=json.dumps(payload, ensure_ascii=False),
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
        new_value={"command_id": cmd.command_id, "device_id": device.id, "type": cmd_type, "payload": payload},
    )
    db.commit()

    delivered = await ws_manager.send_to_device(
        device.id,
        {
            "event": "command",
            "command_id": cmd.command_id,
            "type": cmd.command_type,
            "payload": payload,
            "issued_by": cmd.issued_by,
        },
    )
    via = "đã đẩy tức thì qua WebSocket (< 5s)" if delivered else "đã xếp hàng chờ máy online (Heartbeat)"
    alert_html = templates.get_template("partials/alert.html").render(
        level="success",
        message=f"Đã phát lệnh {cmd_type} tới {device.device_name} ({via}) lúc {format_utc(now)}.",
    )
    if cmd_type == "add_time":
        if delivered:
            for _ in range(15):
                await asyncio.sleep(0.1)
                db.expire_all()
                cmd = db.get(DeviceCommand, cmd.command_id)
                if cmd is not None and cmd.ack_status == "applied":
                    break
        child = db.get(Child, device.child_id)
        usage_summary = _overview_usage_summary(db, auth, child)
        alert_html += templates.get_template("partials/usage_summary.html").render(
            usage_summary=usage_summary,
            oob=True,
        )
    return HTMLResponse(alert_html)


@router.post("/devices/{device_id}/revoke", response_class=HTMLResponse)
async def dashboard_revoke_device(
    device_id: str,
    request: Request,
    child_id: str = Query(...),
    db: Session = Depends(get_db),
):
    auth, err_resp = _require_parent_auth(request, db)
    if err_resp:
        return err_resp
    assert auth is not None
    if not _check_csrf_token(request, auth):
        return templates.TemplateResponse(
            request, "partials/alert.html", {"level": "danger", "message": "Thiếu hoặc sai CSRF token."}, status_code=403
        )

    device = get_authorized_device(db, auth.user, device_id)
    child = get_authorized_child(db, auth.user, child_id)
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
    return templates.TemplateResponse(
        request,
        "partials/devices_list.html",
        {
            "selected_child": child,
            "devices": _device_view_list(db, child.id),
            "feedback": {"level": "warn", "message": f"Đã thu hồi thiết bị {device.device_name}."},
        },
    )


# ---------------- Tab 2: Policy & Schedule ----------------

@router.get("/policy", response_class=HTMLResponse)
def policy_page(
    request: Request,
    child_id: str | None = Query(default=None),
    db: Session = Depends(get_db),
):
    auth, err_resp = _require_parent_auth(request, db)
    if err_resp:
        return err_resp
    assert auth is not None
    children, selected = _select_child(db, auth.user, child_id)
    if selected is None:
        return RedirectResponse("/dashboard/overview", status_code=303)

    policy_row = get_or_create_policy(db, selected)
    pol = build_policy_payload(policy_row)

    wd_start, wd_end = _extract_day_range(pol["schedule_7x48"][0])
    we_start, we_end = _extract_day_range(pol["schedule_7x48"][5])
    app_lines = [
        f"{r.get('name', '')} | {r.get('sha256', '')} | {r.get('reason', '')}"
        for r in pol["apps"].get("rules", [])
    ]

    return templates.TemplateResponse(
        request,
        "policy.html",
        {
            "user": auth.user,
            "csrf_token": auth.session.csrf_token,
            "children": children,
            "selected_child": selected,
            "active_tab": "policy",
            "pending_requests_count": _pending_requests_count(db, selected.id),
            "policy": pol,
            "half_hour_options": _half_hour_options(),
            "day_names": DAY_NAMES,
            "schedule_slots": SCHEDULE_SLOTS,
            "schedule_grid": _build_schedule_grid(pol["schedule_7x48"]),
            "category_options": CATEGORY_OPTIONS,
            "checked_categories": _canonical_blocked_set(pol["dns"].get("blocked_categories", [])),
            "sched_form": {
                "weekday_start": wd_start,
                "weekday_end": wd_end,
                "weekend_start": we_start,
                "weekend_end": we_end,
            },
            "app_rules": pol["apps"].get("rules", []),
            "app_rules_text": "\n".join(app_lines),
            "blocked_domains": pol["dns"].get("blocked_domains", []),
            "allowed_domains": pol["dns"].get("allowed_domains", []),
            "always_allow_domains": pol["dns"].get("always_allow_domains", []),
            "blocked_domains_text": "\n".join(pol["dns"].get("blocked_domains", [])),
            "allowed_domains_text": "\n".join(pol["dns"].get("allowed_domains", [])),
            "always_allow_domains_text": "\n".join(pol["dns"].get("always_allow_domains", [])),
            "doh_blocklist_text": "\n".join(pol["dns"].get("doh_blocklist", [])),
            "flash": None,
        },
    )


@router.post("/children/{child_id}/policy", response_class=HTMLResponse)
async def dashboard_save_policy(
    child_id: str,
    request: Request,
    db: Session = Depends(get_db),
):
    auth, err_resp = _require_parent_auth(request, db)
    if err_resp:
        return err_resp
    assert auth is not None

    form = await request.form()
    if not _check_csrf_token(request, auth, str(form.get("csrf_token", ""))):
        return templates.TemplateResponse(
            request, "partials/alert.html", {"level": "danger", "message": "Thiếu hoặc sai CSRF token."}, status_code=403
        )

    child = get_authorized_child(db, auth.user, child_id)
    policy_row = get_or_create_policy(db, child)
    old_payload = build_policy_payload(policy_row)

    try:
        weekday_min = max(0, min(1440, int(form.get("weekday_minutes", 90))))
        weekend_min = max(0, min(1440, int(form.get("weekend_minutes", 120))))
        idle_sec = max(30, min(3600, int(form.get("idle_timeout_sec", 300))))
        grace_sec = max(0, min(600, int(form.get("grace_period_sec", 60))))
        offline_days = max(1, min(30, int(form.get("offline_max_days", 7))))
        wd_start = int(form.get("weekday_start", 14))
        wd_end = int(form.get("weekday_end", 42))
        we_start = int(form.get("weekend_start", 14))
        we_end = int(form.get("weekend_end", 42))
    except ValueError:
        return templates.TemplateResponse(
            request, "partials/alert.html", {"level": "danger", "message": "Giá trị số không hợp lệ."}, status_code=400
        )

    day_masks: list[str] = []
    for idx in range(7):
        raw_mask = str(form.get(f"schedule_day_{idx}", "")).strip()
        if len(raw_mask) == 48 and all(ch in ("0", "1") for ch in raw_mask):
            day_masks.append(raw_mask)
        else:
            day_masks = []
            break

    if day_masks:
        schedule_7x48 = day_masks
    else:
        wd_mask = _build_day_mask(wd_start, wd_end)
        we_mask = _build_day_mask(we_start, we_end)
        schedule_7x48 = [wd_mask, wd_mask, wd_mask, wd_mask, wd_mask, we_mask, we_mask]

    app_rules = []
    for raw_line in str(form.get("app_rules_text", "")).splitlines():
        line = raw_line.strip()
        if not line:
            continue
        parts = [p.strip() for p in line.split("|")]
        proc = parts[0]
        if not proc:
            continue
        sha = parts[1] if len(parts) > 1 else ""
        reason = parts[2] if len(parts) > 2 else "Ứng dụng bị giới hạn bởi phụ huynh"
        app_rules.append({"name": proc, "sha256": sha, "action": "block", "reason": reason})

    safe_search = form.get("safe_search") in ("true", "on", "1")
    blocked_categories = [str(v) for v in form.getlist("blocked_categories")]
    always_allow = _parse_lines(str(form.get("always_allow_domains_text", ""))) or [
        "111.gov.vn",
        "moet.gov.vn",
        "edu.vn",
    ]

    new_content = {
        "offline_max_days": offline_days,
        "quota": {
            "weekday_minutes": weekday_min,
            "weekend_minutes": weekend_min,
            "idle_timeout_sec": idle_sec,
            "warn_minutes": [10, 5, 1],
            "grace_period_sec": grace_sec,
        },
        "schedule_7x48": schedule_7x48,
        "apps": {"mode": "blocklist", "rules": app_rules},
        "dns": {
            "safe_search": safe_search,
            "always_allow_domains": always_allow,
            "allowed_domains": _parse_lines(str(form.get("allowed_domains_text", ""))),
            "blocked_domains": _parse_lines(str(form.get("blocked_domains_text", ""))),
            "blocked_categories": blocked_categories,
            "doh_blocklist": _parse_lines(str(form.get("doh_blocklist_text", ""))),
        },
    }

    now = utcnow()
    policy_row.policy_version += 1
    policy_row.updated_by = auth.user.username
    policy_row.updated_at = now
    policy_row.content_json = json.dumps(new_content, ensure_ascii=False)

    record_audit(
        db,
        action="policy_updated",
        actor_user_id=auth.user.id,
        actor_username=auth.user.username,
        actor_role=auth.user.role,
        child_id=child.id,
        ip_address=get_client_ip(request),
        old_value=old_payload,
        new_value=build_policy_payload(policy_row),
    )
    db.commit()

    notified = await ws_manager.broadcast_to_child(
        child.id, {"event": "policy_updated", "policy_version": policy_row.policy_version}
    )

    return templates.TemplateResponse(
        request,
        "partials/alert.html",
        {
            "level": "success",
            "message": (
                f"Đã lưu chính sách v{policy_row.policy_version} lúc {format_utc(now)} "
                f"(đã báo qua WebSocket cho {notified} thiết bị đang online)."
            ),
        },
    )


# ---------------- Tab 3: Child Requests ----------------

@router.get("/requests", response_class=HTMLResponse)
def requests_page(
    request: Request,
    child_id: str | None = Query(default=None),
    db: Session = Depends(get_db),
):
    auth, err_resp = _require_parent_auth(request, db)
    if err_resp:
        return err_resp
    assert auth is not None
    children, selected = _select_child(db, auth.user, child_id)
    if selected is None:
        return RedirectResponse("/dashboard/overview", status_code=303)

    return templates.TemplateResponse(
        request,
        "requests.html",
        {
            "user": auth.user,
            "csrf_token": auth.session.csrf_token,
            "children": children,
            "selected_child": selected,
            "active_tab": "requests",
            "pending_requests_count": _pending_requests_count(db, selected.id),
            "requests_list": _requests_view_list(db, selected.id),
            "feedback": None,
            "flash": None,
        },
    )


@router.get("/children/{child_id}/requests-partial", response_class=HTMLResponse)
def dashboard_requests_partial(
    child_id: str,
    request: Request,
    db: Session = Depends(get_db),
):
    auth, err_resp = _require_parent_auth(request, db)
    if err_resp:
        return err_resp
    assert auth is not None
    child = get_authorized_child(db, auth.user, child_id)
    return templates.TemplateResponse(
        request,
        "partials/requests_list.html",
        {
            "csrf_token": auth.session.csrf_token,
            "selected_child": child,
            "requests_list": _requests_view_list(db, child.id),
            "feedback": None,
        },
    )


@router.post("/requests/{request_id}/decision", response_class=HTMLResponse)
async def dashboard_decide_request(
    request_id: str,
    request: Request,
    child_id: str = Query(...),
    db: Session = Depends(get_db),
):
    auth, err_resp = _require_parent_auth(request, db)
    if err_resp:
        return err_resp
    assert auth is not None

    form = await request.form()
    if not _check_csrf_token(request, auth, str(form.get("csrf_token", ""))):
        return templates.TemplateResponse(
            request, "partials/alert.html", {"level": "danger", "message": "Thiếu hoặc sai CSRF token."}, status_code=403
        )

    child = get_authorized_child(db, auth.user, child_id)
    decision_str = str(form.get("decision") or form.get("decision_val") or "approved")
    if decision_str not in ("approved", "rejected"):
        decision_str = "approved"
    parent_reply = str(form.get("parent_reply") or "")
    grant_raw = str(form.get("grant_minutes") or "").strip()
    grant_minutes = int(grant_raw) if grant_raw.isdigit() else None

    try:
        res = await resolve_child_request(
            request_id=request_id,
            body=DecisionRequest(
                decision=decision_str,
                parent_reply=parent_reply,
                grant_minutes=grant_minutes,
                unblock_domain=True,
            ),
            request=request,
            auth=auth,
            db=db,
        )
        fb = {
            "level": "success",
            "message": f"Đã phản hồi yêu cầu ({res['status']}). Kết quả đã gửi về máy của trẻ.",
        }
    except APIError as exc:
        fb = {"level": "danger", "message": exc.detail}

    return templates.TemplateResponse(
        request,
        "partials/requests_list.html",
        {
            "csrf_token": auth.session.csrf_token,
            "selected_child": child,
            "requests_list": _requests_view_list(db, child.id),
            "feedback": fb,
        },
    )


# ---------------- Tab 4: Reports & Audit ----------------

@router.get("/reports", response_class=HTMLResponse)
def reports_page(
    request: Request,
    child_id: str | None = Query(default=None),
    range_type: str = Query(default="day", alias="range"),
    target_date: str | None = Query(default=None, alias="date"),
    db: Session = Depends(get_db),
):
    auth, err_resp = _require_parent_auth(request, db)
    if err_resp:
        return err_resp
    assert auth is not None
    children, selected = _select_child(db, auth.user, child_id)
    if selected is None:
        return RedirectResponse("/dashboard/overview", status_code=303)

    rt = "week" if range_type == "week" else "day"
    td = target_date or utcnow().date().isoformat()
    report = get_child_report(selected.id, range_type=rt, target_date=td, auth=auth, db=db)
    deletion_status = get_data_deletion_status(selected.id, auth=auth, db=db)

    return templates.TemplateResponse(
        request,
        "reports.html",
        {
            "user": auth.user,
            "csrf_token": auth.session.csrf_token,
            "children": children,
            "selected_child": selected,
            "active_tab": "reports",
            "pending_requests_count": _pending_requests_count(db, selected.id),
            "range_type": rt,
            "target_date": td,
            "report": report,
            "audit_logs": _audit_view_list(db, selected.id),
            "status": deletion_status,
            "feedback": None,
            "flash": None,
        },
    )


@router.get("/children/{child_id}/report-partial", response_class=HTMLResponse)
def dashboard_report_partial(
    child_id: str,
    request: Request,
    range_type: str = Query(default="day", alias="range"),
    target_date: str | None = Query(default=None, alias="date"),
    db: Session = Depends(get_db),
):
    auth, err_resp = _require_parent_auth(request, db)
    if err_resp:
        return err_resp
    assert auth is not None
    rt = "week" if range_type == "week" else "day"
    td = target_date or utcnow().date().isoformat()
    report = get_child_report(child_id, range_type=rt, target_date=td, auth=auth, db=db)
    return templates.TemplateResponse(request, "partials/report_body.html", {"report": report})


# ---------------- Tab 5: Data Deletion ----------------

@router.get("/data")
def data_page(
    request: Request,
    child_id: str | None = Query(default=None),
    db: Session = Depends(get_db),
):
    auth, err_resp = _require_parent_auth(request, db)
    if err_resp:
        return err_resp
    target = f"/dashboard/reports?child_id={child_id}#privacy" if child_id else "/dashboard/reports#privacy"
    return RedirectResponse(target, status_code=303)


@router.post("/children/{child_id}/wipe-data", response_class=HTMLResponse)
async def dashboard_wipe_data(
    child_id: str,
    request: Request,
    csrf_token: str = Form(default=""),
    db: Session = Depends(get_db),
):
    auth, err_resp = _require_parent_auth(request, db)
    if err_resp:
        return err_resp
    assert auth is not None
    if not _check_csrf_token(request, auth, csrf_token):
        return templates.TemplateResponse(
            request, "partials/alert.html", {"level": "danger", "message": "Thiếu hoặc sai CSRF token."}, status_code=403
        )

    res = await delete_child_data(child_id=child_id, request=request, auth=auth, db=db)
    status = get_data_deletion_status(child_id, auth=auth, db=db)
    return templates.TemplateResponse(
        request,
        "partials/deletion_status.html",
        {
            "status": status,
            "feedback": {
                "level": "success",
                "message": (
                    f"Đã xóa {res['deleted_events']} sự kiện và {res['deleted_requests']} yêu cầu trên máy chủ; "
                    f"đã phát lệnh xóa cache tới {len(res['wipe_commands'])} thiết bị."
                ),
            },
        },
    )


@router.get("/children/{child_id}/deletion-status-partial", response_class=HTMLResponse)
def dashboard_deletion_status_partial(
    child_id: str,
    request: Request,
    db: Session = Depends(get_db),
):
    auth, err_resp = _require_parent_auth(request, db)
    if err_resp:
        return err_resp
    assert auth is not None
    status = get_data_deletion_status(child_id, auth=auth, db=db)
    return templates.TemplateResponse(
        request,
        "partials/deletion_status.html",
        {"status": status, "feedback": None},
    )
