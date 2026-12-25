from datetime import timedelta

from fastapi import APIRouter, Depends, Request, Response
from pydantic import BaseModel, Field
from sqlalchemy import select
from sqlalchemy.orm import Session

from server.audit import record_audit
from server.config import settings
from server.db import get_db
from server.deps import AuthContext, get_auth_context, get_client_ip, verify_csrf
from server.errors import APIError
from server.models import Child, User, UserSession, format_utc, utcnow
from server.rate_limit import login_ip_limiter
from server.security import generate_token, verify_password

router = APIRouter(prefix="/api/v1/auth", tags=["auth"])


class LoginRequest(BaseModel):
    username: str = Field(min_length=1, max_length=64)
    password: str = Field(min_length=1, max_length=128)


def _build_user_payload(db: Session, user: User) -> dict:
    child_id = None
    if user.role == "child-view":
        child = db.scalar(select(Child).where(Child.child_user_id == user.id))
        child_id = child.id if child else None
    return {
        "id": user.id,
        "username": user.username,
        "role": user.role,
        "child_id": child_id,
    }


@router.post("/login")
def login(
    body: LoginRequest,
    request: Request,
    response: Response,
    db: Session = Depends(get_db),
):
    now = utcnow()
    ip = get_client_ip(request)

    # IP-based login rate limiting (F5)
    ip_blocked, ip_retry = login_ip_limiter.check_blocked(ip)
    if ip_blocked:
        raise APIError(
            429,
            "rate_limited",
            "Địa chỉ IP này đã vượt quá giới hạn số lần đăng nhập sai. Vui lòng thử lại sau.",
            headers={"Retry-After": str(ip_retry)},
        )

    user = db.scalar(select(User).where(User.username == body.username.strip()))

    if user is not None and user.locked_until is not None:
        if user.locked_until > now:
            retry_after = max(1, int((user.locked_until - now).total_seconds()))
            raise APIError(
                429,
                "rate_limited",
                "Tài khoản đang bị tạm khóa 15 phút do nhập sai mật khẩu quá 5 lần.",
                headers={"Retry-After": str(retry_after)},
            )
        user.failed_attempts = 0
        user.locked_until = None

    if user is None or not verify_password(user.password_hash, body.password):
        ip_count, ip_retry_after = login_ip_limiter.record_failure(ip)
        if ip_retry_after > 0:
            record_audit(
                db,
                action="ip_rate_limited",
                actor_username=body.username.strip() or "unknown",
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
                    new_value={"failed_attempts": user.failed_attempts, "locked_until": format_utc(user.locked_until)},
                )
        db.commit()
        raise APIError(401, "invalid_credentials", "Tên đăng nhập hoặc mật khẩu không đúng.")

    user.failed_attempts = 0
    user.locked_until = None

    session_id = generate_token(32)
    csrf_token = generate_token(32)
    expires_at = now + timedelta(hours=settings.session_ttl_hours)

    db_session = UserSession(
        id=session_id,
        user_id=user.id,
        csrf_token=csrf_token,
        ip_address=ip,
        created_at=now,
        expires_at=expires_at,
    )
    db.add(db_session)
    db.commit()

    response.set_cookie(
        key=settings.session_cookie_name,
        value=session_id,
        httponly=True,
        samesite="lax",
        secure=settings.cookie_secure,
        max_age=settings.session_ttl_hours * 3600,
        path="/",
    )

    return {
        "user": _build_user_payload(db, user),
        "csrf_token": csrf_token,
        "session_expires_at": format_utc(expires_at),
    }


@router.post("/logout")
def logout(
    response: Response,
    auth: AuthContext = Depends(verify_csrf),
    db: Session = Depends(get_db),
):
    db.delete(auth.session)
    db.commit()
    response.delete_cookie(key=settings.session_cookie_name, path="/")
    return {"status": "logged_out"}


@router.get("/me")
def me(
    auth: AuthContext = Depends(get_auth_context),
    db: Session = Depends(get_db),
):
    return {
        "user": _build_user_payload(db, auth.user),
        "csrf_token": auth.session.csrf_token,
        "session_expires_at": format_utc(auth.session.expires_at),
    }
