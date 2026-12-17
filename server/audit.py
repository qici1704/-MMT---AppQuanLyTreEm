import json
from typing import Any

from sqlalchemy.orm import Session

from server.models import AuditLog


def record_audit(
    db: Session,
    *,
    action: str,
    actor_username: str,
    actor_role: str,
    actor_user_id: str | None = None,
    child_id: str | None = None,
    ip_address: str | None = None,
    old_value: dict[str, Any] | None = None,
    new_value: dict[str, Any] | None = None,
) -> AuditLog:
    entry = AuditLog(
        child_id=child_id,
        actor_user_id=actor_user_id,
        actor_username=actor_username,
        actor_role=actor_role,
        action=action,
        ip_address=ip_address,
        old_value_json=json.dumps(old_value, ensure_ascii=False) if old_value is not None else None,
        new_value_json=json.dumps(new_value, ensure_ascii=False) if new_value is not None else None,
    )
    db.add(entry)
    return entry
