"""Cổng minh bạch cho trẻ — 'Hôm nay em đã dùng gì?' (/child/login, /child/report) — Người 3."""

from __future__ import annotations

import json
import secrets
import uuid
from datetime import timedelta
from pathlib import Path
from typing import Any
from urllib.parse import urlparse

from fastapi import APIRouter, Depends, Form, Query, Request
from fastapi.responses import HTMLResponse, RedirectResponse, Response
from fastapi.templating import Jinja2Templates
from sqlalchemy import select
from sqlalchemy.orm import Session

from agent.dns.domain_utils import extract_sld, is_valid_domain, normalize_domain
from server.audit import record_audit
from server.config import settings
from server.db import get_db
from server.deps import AuthContext, get_client_ip
from server.models import (
    Child,
    ChildRequest,
    Device,
    User,
    UserSession,
    format_utc,
    utcnow,
)
from server.rate_limit import login_ip_limiter
from server.routers.policy import build_policy_payload, get_or_create_policy
from server.routers.reports import get_child_audit_logs, get_child_report
from server.security import generate_token, verify_password

DASHBOARD_DIR = Path(__file__).resolve().parent
TEMPLATES_DIR = DASHBOARD_DIR / "templates"

templates = Jinja2Templates(directory=str(TEMPLATES_DIR))
router = APIRouter(prefix="/child", tags=["child-portal"])


def _format_minutes_vi(minutes_val: float | int) -> str:
    total = max(0, int(round(float(minutes_val))))
    hours, mins = divmod(total, 60)
    if hours > 0 and mins > 0:
        return f"{hours} giờ {mins} phút"
    if hours > 0:
        return f"{hours} giờ"
    return f"{mins} phút"


templates.env.filters["minutes_vi"] = _format_minutes_vi

CHILD_SCHEDULE_SLOTS = [
    ("06:00–08:00", 12, 16),
    ("08:00–11:00", 16, 22),
    ("11:00–14:00", 22, 28),
    ("14:00–17:00", 28, 34),
    ("17:00–20:00", 34, 40),
    ("20:00–21:00", 40, 42),
    ("21:00–23:00", 42, 46),
]

CATEGORY_LABELS_VI: dict[str, str] = {
    "education": "Giáo dục",
    "entertainment": "Giải trí",
    "social": "Mạng xã hội",
    "games": "Trò chơi",
    "gaming": "Trò chơi trực tuyến",
    "adult_sim": "Nội dung không phù hợp lứa tuổi",
    "inappropriate_sim": "Nội dung không phù hợp lứa tuổi",
    "gambling": "Cờ bạc / Cá cược",
    "violence": "Bạo lực",
    "malware": "Mã độc / Lừa đảo",
    "uncategorized": "Chưa phân loại",
}

ACTION_LABELS_VI: dict[str, str] = {
    "policy_updated": "Cập nhật luật sử dụng",
    "request_resolved": "Phản hồi yêu cầu của em",
    "command_issued": "Gửi lệnh điều khiển máy",
    "device_command": "Gửi lệnh điều khiển máy",
    "device_enrolled": "Ghép đôi máy tính",
    "device_revoked": "Gỡ liên kết máy tính",
    "data_wiped": "Xóa dữ liệu hoạt động",
    "child_data_deleted": "Xóa dữ liệu hoạt động",
    "child_created": "Tạo hồ sơ học sinh",
    "enroll_code_created": "Tạo mã ghép đôi thiết bị",
    "clock_tamper_detected": "Phát hiện lệch đồng hồ hệ thống",
    "retention_purge": "Dọn dữ liệu hết hạn lưu trữ",
    "account_locked": "Tạm khóa đăng nhập do nhập sai nhiều lần",
    "ip_rate_limited": "Tạm chặn IP đăng nhập sai nhiều lần",
}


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


def _redirect_child_login(request: Request) -> Response:
    if request.headers.get("HX-Request") == "true":
        resp = HTMLResponse("", status_code=401)
        resp.headers["HX-Redirect"] = "/child/login"
        return resp
    return RedirectResponse("/child/login", status_code=303)


def _check_csrf_token(request: Request, auth: AuthContext, form_csrf: str | None = None) -> bool:
    token = request.headers.get("X-CSRF-Token") or form_csrf or ""
    return bool(token) and secrets.compare_digest(token, auth.session.csrf_token)


def _require_child_auth(
    request: Request,
    db: Session,
    requested_child_id: str | None = None,
) -> tuple[AuthContext | None, Child | None, Response | None]:
    auth = _get_optional_auth(request, db)
    if auth is None:
        return None, None, _redirect_child_login(request)

    if auth.user.role != "child-view":
        return (
            None,
            None,
            HTMLResponse(
                "<div style='font-family:sans-serif;padding:24px;'>"
                "<h2>Trang này dành riêng cho tài khoản trẻ (child-view)</h2>"
                "<p>Tài khoản phụ huynh hoặc quản trị vui lòng xem tại "
                "<a href='/dashboard/reports'>Dashboard phụ huynh</a>.</p>"
                "</div>",
                status_code=403,
            ),
        )

    child = db.scalar(select(Child).where(Child.child_user_id == auth.user.id))
    if child is None:
        return (
            None,
            None,
            HTMLResponse(
                "<div style='font-family:sans-serif;padding:24px;'>"
                "<h2>Chưa có hồ sơ trẻ gắn với tài khoản này</h2>"
                "<p>Nhờ bố mẹ kiểm tra lại tài khoản trên Dashboard phụ huynh nhé.</p>"
                "</div>",
                status_code=404,
            ),
        )

    # Chống truy cập chéo hồ sơ (IDOR / F5): trẻ chỉ xem được đúng hồ sơ của mình
    if requested_child_id and requested_child_id.strip() != child.id:
        return (
            None,
            None,
            HTMLResponse(
                "<div style='font-family:sans-serif;padding:24px;'>"
                "<h2>Không có quyền xem hồ sơ của bạn khác</h2>"
                "<p>Tài khoản của em chỉ được phép xem báo cáo và lịch sử luật của chính mình.</p>"
                "</div>",
                status_code=403,
            ),
        )

    return auth, child, None


def _format_audit_summary(item: dict[str, Any]) -> str:
    action = str(item.get("action") or "")
    old_val = item.get("old_value")
    new_val = item.get("new_value")

    if action == "policy_updated" and isinstance(new_val, dict):
        ver = new_val.get("policy_version", "?")
        old_q = (old_val or {}).get("quota", {}) if isinstance(old_val, dict) else {}
        new_q = new_val.get("quota", {}) if isinstance(new_val, dict) else {}
        wd_old = old_q.get("weekday_minutes")
        wd_new = new_q.get("weekday_minutes")
        we_old = old_q.get("weekend_minutes")
        we_new = new_q.get("weekend_minutes")
        parts = [f"Phiên bản luật v{ver}"]
        if wd_old is not None and wd_new is not None and wd_old != wd_new:
            parts.append(f"hạn mức ngày thường {wd_old}p → {wd_new}p")
        elif wd_new is not None:
            parts.append(f"hạn mức ngày thường {wd_new}p")
        if we_old is not None and we_new is not None and we_old != we_new:
            parts.append(f"cuối tuần {we_old}p → {we_new}p")
        new_dns = new_val.get("dns", {}) if isinstance(new_val, dict) else {}
        if "safe_search" in new_dns:
            parts.append("SafeSearch: " + ("Bật" if new_dns.get("safe_search") else "Tắt"))
        return "; ".join(parts)

    if action == "request_resolved" and isinstance(new_val, dict):
        status = new_val.get("status", "")
        status_vi = "đồng ý" if status == "approved" else "chưa đồng ý"
        reply = new_val.get("parent_reply") or ""
        return f"Bố mẹ {status_vi}" + (f": “{reply}”" if reply else "")

    if action in ("command_issued", "device_command") and isinstance(new_val, dict):
        cmd_type = str(new_val.get("type") or "")
        payload = new_val.get("payload") if isinstance(new_val.get("payload"), dict) else {}
        if cmd_type == "add_time" and payload.get("minutes") is not None:
            return f"Cộng thêm {payload['minutes']} phút sử dụng"
        mapping = {
            "lock_now": "Khóa máy ngay",
            "unlock": "Mở khóa máy",
            "add_time": "Cộng thêm giờ sử dụng",
            "wipe_cache": "Xóa bộ nhớ đệm cục bộ",
        }
        return mapping.get(cmd_type, f"Lệnh {cmd_type}")

    if action in ("data_wiped", "child_data_deleted"):
        return "Đã xóa dữ liệu hoạt động của em theo yêu cầu phụ huynh"

    if action == "child_created" and isinstance(new_val, dict):
        name = new_val.get("name") or "học sinh"
        age_group = new_val.get("age_group")
        return f"Tạo hồ sơ {name}" + (f" (nhóm {age_group} tuổi)" if age_group else "")

    if action == "enroll_code_created":
        return "Phụ huynh tạo mã ghép đôi (đã xác nhận đồng thuận)"

    if action == "device_enrolled" and isinstance(new_val, dict):
        dev_name = new_val.get("device_name") or "máy tính mới"
        return f"Đã kết nối thiết bị {dev_name}"

    if action == "device_revoked":
        return "Đã gỡ liên kết thiết bị khỏi hồ sơ"

    if action == "clock_tamper_detected":
        return "Đồng hồ máy tính lệch so với máy chủ"

    if action == "retention_purge":
        return "Hệ thống dọn các bản ghi đã quá thời hạn lưu trữ"

    if action in ("account_locked", "ip_rate_limited"):
        return "Tạm khóa đăng nhập để bảo vệ tài khoản"

    if isinstance(new_val, dict):
        return json.dumps(new_val, ensure_ascii=False)
    return "-"


def _child_audit_view(db: Session, auth: AuthContext, child_id: str) -> list[dict[str, Any]]:
    raw = get_child_audit_logs(child_id=child_id, limit=50, offset=0, auth=auth, db=db)
    out: list[dict[str, Any]] = []
    for item in raw.get("items", []):
        action = str(item.get("action") or "")
        out.append(
            {
                "timestamp": item.get("timestamp", ""),
                "actor_username": item.get("actor_username", ""),
                "actor_role": item.get("actor_role", ""),
                "action": action,
                "action_label": ACTION_LABELS_VI.get(action, action),
                "summary": _format_audit_summary(item),
            }
        )
    return out


def _child_requests_view(db: Session, child_id: str) -> list[dict[str, Any]]:
    rows = db.scalars(
        select(ChildRequest)
        .where(ChildRequest.child_id == child_id)
        .order_by(ChildRequest.created_at.desc())
        .limit(20)
    ).all()
    status_vi = {
        "pending": "Đang chờ bố mẹ duyệt",
        "approved": "Bố mẹ đã đồng ý",
        "rejected": "Chưa đồng ý",
    }
    type_vi = {
        "extra_time": "Xin thêm giờ",
        "unblock_domain": "Báo trang web bị chặn nhầm",
    }
    return [
        {
            "request_id": r.request_id,
            "type": r.request_type,
            "type_label": type_vi.get(r.request_type, r.request_type),
            "subject": r.subject,
            "message": r.message,
            "status": r.status,
            "status_label": status_vi.get(r.status, r.status),
            "parent_reply": r.parent_reply or "",
            "created_at": format_utc(r.created_at),
            "resolved_at": format_utc(r.resolved_at),
        }
        for r in rows
    ]


def _policy_summary_view(db: Session, child: Child) -> dict[str, Any]:
    policy_row = get_or_create_policy(db, child)
    pol = build_policy_payload(policy_row)
    quota = pol.get("quota", {})
    dns_cfg = pol.get("dns", {})
    raw_cats = dns_cfg.get("blocked_categories", []) or []
    blocked_cats_vi = [CATEGORY_LABELS_VI.get(str(c), str(c)) for c in raw_cats]

    sched = pol.get("schedule_7x48") or []
    weekday_idx = utcnow().weekday()
    today_mask = sched[weekday_idx] if weekday_idx < len(sched) and len(sched[weekday_idx]) == 48 else ("0" * 48)
    today_schedule = [
        {
            "label": lbl,
            "allowed": "1" in today_mask[s:e],
        }
        for lbl, s, e in CHILD_SCHEDULE_SLOTS
    ]
    last_one = today_mask.rfind("1")
    if last_one != -1:
        end_slot = last_one + 1
        curfew_label = f"{end_slot // 2:02d}:{'30' if end_slot % 2 else '00'}"
    else:
        curfew_label = "Đang khóa hôm nay"

    active_dev = db.scalar(
        select(Device)
        .where(Device.child_id == child.id, Device.revoked_at.is_(None))
        .order_by(Device.created_at.desc())
    )

    return {
        "policy_version": pol.get("policy_version", 1),
        "updated_by": pol.get("updated_by", ""),
        "weekday_minutes": int(quota.get("weekday_minutes", 90)),
        "weekend_minutes": int(quota.get("weekend_minutes", 120)),
        "safe_search": bool(dns_cfg.get("safe_search", True)),
        "always_allow_domains": list(dns_cfg.get("always_allow_domains", [])),
        "allowed_domains": list(dns_cfg.get("allowed_domains", [])),
        "blocked_categories_vi": blocked_cats_vi,
        "blocked_domains": list(dns_cfg.get("blocked_domains", [])),
        "today_schedule": today_schedule,
        "curfew_label": curfew_label,
        "primary_device_name": active_dev.device_name if active_dev else "Máy tính của em",
    }


def _normalize_child_domain(raw: str) -> str:
    text = (raw or "").strip()
    if not text:
        return ""
    candidate = text if "://" in text else f"https://{text}"
    host = urlparse(candidate).hostname or ""
    if not host:
        host = text.split("/", 1)[0].split("?", 1)[0].split("#", 1)[0].split(":", 1)[0]
    cleaned = normalize_domain(host)
    if not cleaned or "." not in cleaned or not is_valid_domain(cleaned):
        return ""
    sld = extract_sld(cleaned)
    if not sld or "." not in sld or not is_valid_domain(sld):
        return ""
    return sld


# ---------------- Auth pages for child-view ----------------


@router.get("", response_class=HTMLResponse)
def child_root():
    return RedirectResponse("/child/report", status_code=303)


@router.get("/login", response_class=HTMLResponse)
def child_login_page(request: Request, db: Session = Depends(get_db)):
    auth = _get_optional_auth(request, db)
    if auth and auth.user.role == "child-view":
        return RedirectResponse("/child/report", status_code=303)
    return templates.TemplateResponse(request, "child/login.html", {"error": None})


@router.post("/login", response_class=HTMLResponse)
def child_login_submit(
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
            "child/login.html",
            {
                "error": f"Địa chỉ IP này đã nhập sai quá nhiều lần. Em thử lại sau {ip_retry} giây nhé."
            },
            status_code=429,
            headers={"Retry-After": str(ip_retry)},
        )

    user = db.scalar(select(User).where(User.username == username.strip()))

    if user is not None and user.locked_until is not None:
        if user.locked_until > now:
            retry = max(1, int((user.locked_until - now).total_seconds()))
            return templates.TemplateResponse(
                request,
                "child/login.html",
                {
                    "error": f"Tài khoản đang tạm khóa do nhập sai 5 lần. Em thử lại sau {retry} giây nhé."
                },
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
            "child/login.html",
            {"error": "Tên đăng nhập hoặc mật khẩu chưa đúng."},
            status_code=401,
        )

    if user.role != "child-view":
        return templates.TemplateResponse(
            request,
            "child/login.html",
            {
                "error": "Tài khoản này là tài khoản phụ huynh/quản trị. Vui lòng đăng nhập ở Dashboard phụ huynh (/dashboard/login)."
            },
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

    resp = RedirectResponse("/child/report", status_code=303)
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
def child_logout_submit(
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
    resp = RedirectResponse("/child/login", status_code=303)
    resp.delete_cookie(key=settings.session_cookie_name, path="/")
    return resp


# ---------------- Main child transparency report ----------------


@router.get("/report", response_class=HTMLResponse)
def child_report_page(
    request: Request,
    child_id: str | None = Query(default=None),
    range_type: str = Query(default="day", alias="range"),
    target_date: str | None = Query(default=None, alias="date"),
    db: Session = Depends(get_db),
):
    """Trang 'Hôm nay em đã dùng gì?' dành riêng cho trẻ (NT1, NT2, NT3, NT5, F3-F4)."""
    auth, child, err_resp = _require_child_auth(request, db, requested_child_id=child_id)
    if err_resp:
        return err_resp
    assert auth is not None and child is not None

    rt = "week" if range_type == "week" else "day"
    td = target_date or utcnow().date().isoformat()

    # Gọi trực tiếp hàm báo cáo dùng chung của server để đảm bảo số liệu khớp 100% phụ huynh
    report = get_child_report(child.id, range_type=rt, target_date=td, auth=auth, db=db)

    return templates.TemplateResponse(
        request,
        "child/report.html",
        {
            "user": auth.user,
            "csrf_token": auth.session.csrf_token,
            "child": child,
            "range_type": rt,
            "target_date": td,
            "report": report,
            "policy_summary": _policy_summary_view(db, child),
            "requests_list": _child_requests_view(db, child.id),
            "audit_logs": _child_audit_view(db, auth, child.id),
        },
    )


@router.get("/report-partial", response_class=HTMLResponse)
def child_report_partial(
    request: Request,
    child_id: str | None = Query(default=None),
    range_type: str = Query(default="day", alias="range"),
    target_date: str | None = Query(default=None, alias="date"),
    db: Session = Depends(get_db),
):
    """Fragment HTMX đổi nhanh giữa báo cáo 'Hôm nay' và '7 ngày qua'."""
    auth, child, err_resp = _require_child_auth(request, db, requested_child_id=child_id)
    if err_resp:
        return err_resp
    assert auth is not None and child is not None

    rt = "week" if range_type == "week" else "day"
    td = target_date or utcnow().date().isoformat()
    report = get_child_report(child.id, range_type=rt, target_date=td, auth=auth, db=db)

    return templates.TemplateResponse(
        request,
        "child/partials/report_body.html",
        {
            "child": child,
            "range_type": rt,
            "target_date": td,
            "report": report,
            "policy_summary": _policy_summary_view(db, child),
            "requests_list": _child_requests_view(db, child.id),
            "feedback": None,
        },
    )


@router.post("/requests", response_class=HTMLResponse)
def child_submit_request(
    request: Request,
    csrf_token: str = Form(default=""),
    req_type: str = Form(...),
    subject: str = Form(...),
    message: str = Form(default=""),
    db: Session = Depends(get_db),
):
    """Cho phép trẻ gửi 'Xin thêm giờ' hoặc 'Báo trang bị chặn nhầm' ngay từ Cổng trẻ em (NT3)."""
    auth, child, err_resp = _require_child_auth(request, db)
    if err_resp:
        return err_resp
    assert auth is not None and child is not None

    if not _check_csrf_token(request, auth, csrf_token):
        return templates.TemplateResponse(
            request,
            "child/partials/requests_list.html",
            {
                "requests_list": _child_requests_view(db, child.id),
                "feedback": {"level": "danger", "message": "Thiếu hoặc sai CSRF token."},
            },
            status_code=403,
        )

    cleaned_type = req_type.strip()
    if cleaned_type not in ("extra_time", "unblock_domain"):
        return templates.TemplateResponse(
            request,
            "child/partials/requests_list.html",
            {
                "requests_list": _child_requests_view(db, child.id),
                "feedback": {"level": "danger", "message": "Loại yêu cầu không hợp lệ."},
            },
            status_code=400,
        )

    if cleaned_type == "extra_time":
        try:
            mins = int(subject.strip())
        except ValueError:
            mins = 0
        if mins <= 0 or mins > 240:
            return templates.TemplateResponse(
                request,
                "child/partials/requests_list.html",
                {
                    "requests_list": _child_requests_view(db, child.id),
                    "feedback": {"level": "danger", "message": "Số phút xin thêm phải từ 1 đến 240 phút."},
                },
                status_code=400,
            )
        final_subject = str(mins)
    else:
        sld = _normalize_child_domain(subject)
        if not sld:
            return templates.TemplateResponse(
                request,
                "child/partials/requests_list.html",
                {
                    "requests_list": _child_requests_view(db, child.id),
                    "feedback": {"level": "danger", "message": "Vui lòng nhập tên miền hợp lệ (ví dụ: khoahoc.edu.vn)."},
                },
                status_code=400,
            )
        final_subject = sld

    active_dev = db.scalar(
        select(Device)
        .where(Device.child_id == child.id, Device.revoked_at.is_(None))
        .order_by(Device.created_at.desc())
    )
    req = ChildRequest(
        request_id=f"req_{uuid.uuid4().hex[:12]}",
        child_id=child.id,
        device_id=active_dev.id if active_dev else None,
        request_type=cleaned_type,
        subject=final_subject,
        message=message.strip(),
        status="pending",
        created_at=utcnow(),
    )
    db.add(req)
    db.commit()

    return templates.TemplateResponse(
        request,
        "child/partials/requests_list.html",
        {
            "requests_list": _child_requests_view(db, child.id),
            "feedback": {
                "level": "success",
                "message": "Đã gửi yêu cầu tới bố/mẹ thành công! Khi có phản hồi, trạng thái sẽ hiện tại đây.",
            },
        },
    )


@router.get("/privacy", response_class=HTMLResponse)
def child_privacy_page(request: Request, db: Session = Depends(get_db)):
    """Trang 'Ứng dụng này ghi nhận gì về em?' (Stitch Screen 7, NT1/NT2)."""
    auth = _get_optional_auth(request, db)
    is_child = auth is not None and auth.user.role == "child-view"
    return templates.TemplateResponse(
        request,
        "child/privacy.html",
        {"is_child_authenticated": is_child},
    )
