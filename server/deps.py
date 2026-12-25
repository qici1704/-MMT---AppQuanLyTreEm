import secrets
from dataclasses import dataclass

import jwt
from fastapi import Depends, Header, Request
from sqlalchemy import select
from sqlalchemy.orm import Session

from server.config import settings
from server.db import get_db
from server.errors import APIError
from server.models import Child, Device, User, UserSession, utcnow
from server.security import decode_device_access_token


@dataclass
class AuthContext:
    user: User
    session: UserSession


def get_client_ip(request: Request) -> str:
    if settings.trust_proxy_headers:
        forwarded = request.headers.get("X-Forwarded-For")
        if forwarded:
            return forwarded.split(",")[0].strip()
    return request.client.host if request.client else "unknown"


def get_auth_context(request: Request, db: Session = Depends(get_db)) -> AuthContext:
    session_id = request.cookies.get(settings.session_cookie_name)
    if not session_id:
        raise APIError(401, "token_invalid", "Bạn chưa đăng nhập.")

    session = db.get(UserSession, session_id)
    if session is None:
        raise APIError(401, "token_invalid", "Phiên đăng nhập không hợp lệ hoặc đã đăng xuất.")

    if session.expires_at <= utcnow():
        db.delete(session)
        db.commit()
        raise APIError(401, "token_expired", "Phiên đăng nhập đã hết hạn (tối đa 12 giờ).")

    user = db.get(User, session.user_id)
    if user is None:
        raise APIError(401, "token_invalid", "Tài khoản không tồn tại.")

    return AuthContext(user=user, session=session)


def verify_csrf(request: Request, auth: AuthContext = Depends(get_auth_context)) -> AuthContext:
    if request.method in ("POST", "PUT", "PATCH", "DELETE"):
        header_token = request.headers.get("X-CSRF-Token")
        if not header_token or not secrets.compare_digest(header_token, auth.session.csrf_token):
            raise APIError(403, "csrf_invalid", "Thiếu hoặc sai X-CSRF-Token.")
    return auth


def require_roles(*allowed_roles: str, check_csrf: bool = False):
    base_dep = verify_csrf if check_csrf else get_auth_context

    def _checker(auth: AuthContext = Depends(base_dep)) -> AuthContext:
        if auth.user.role not in allowed_roles:
            raise APIError(403, "forbidden", "Vai trò của bạn không có quyền thực hiện thao tác này.")
        return auth

    return _checker


def get_authorized_child(
    db: Session,
    user: User,
    child_id: str,
    *,
    allow_child_view: bool = False,
) -> Child:
    """Enforce ownership strictly at the SQL query layer (F5 - anti-IDOR)."""
    if user.role == "parent":
        stmt = select(Child).where(Child.id == child_id, Child.parent_id == user.id)
    elif user.role == "child-view":
        if not allow_child_view:
            raise APIError(403, "forbidden", "Tài khoản trẻ không có quyền thực hiện thao tác này.")
        stmt = select(Child).where(Child.id == child_id, Child.child_user_id == user.id)
    elif user.role == "admin":
        stmt = select(Child).where(Child.id == child_id)
    else:
        raise APIError(403, "forbidden", "Vai trò không hợp lệ.")

    child = db.scalar(stmt)
    if child is None:
        raise APIError(404, "not_found", "Không tìm thấy hồ sơ trẻ thuộc quyền quản lý của bạn.")
    return child


def get_authorized_device(db: Session, user: User, device_id: str) -> Device:
    if user.role == "parent":
        stmt = (
            select(Device)
            .join(Child, Device.child_id == Child.id)
            .where(Device.id == device_id, Child.parent_id == user.id)
        )
    elif user.role == "admin":
        stmt = select(Device).where(Device.id == device_id)
    else:
        raise APIError(403, "forbidden", "Vai trò của bạn không có quyền quản lý thiết bị.")

    device = db.scalar(stmt)
    if device is None:
        raise APIError(404, "not_found", "Không tìm thấy thiết bị thuộc quyền quản lý của bạn.")
    return device


def resolve_device_from_bearer(token: str, db: Session) -> Device:
    """Decode Bearer JWT and check revocation status with exact agent error codes."""
    try:
        payload = decode_device_access_token(token)
    except jwt.ExpiredSignatureError:
        raise APIError(401, "token_expired", "access_token của thiết bị đã hết hạn.")
    except jwt.InvalidTokenError:
        raise APIError(401, "token_invalid", "access_token của thiết bị không hợp lệ.")

    device = db.get(Device, payload["sub"])
    if device is None:
        raise APIError(401, "token_invalid", "Thiết bị không tồn tại.")

    if device.revoked_at is not None:
        raise APIError(401, "device_revoked", "Thiết bị đã bị phụ huynh thu hồi quyền truy cập.")

    return device


def get_current_device(
    authorization: str | None = Header(default=None),
    db: Session = Depends(get_db),
) -> Device:
    if not authorization or not authorization.startswith("Bearer "):
        raise APIError(401, "token_invalid", "Thiếu Authorization: Bearer <access_token>.")
    token = authorization.removeprefix("Bearer ").strip()
    return resolve_device_from_bearer(token, db)
