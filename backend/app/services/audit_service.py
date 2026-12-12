from typing import Any, Dict, Optional
from sqlalchemy.orm import Session
from app.models.operations import AuditLog


def record_audit_log(
    db: Session,
    *,
    action: str,
    resource_type: str,
    resource_id: str = "",
    user_id: Optional[int] = None,
    actor_email: str = "system",
    ip_address: str = "",
    details: Optional[Dict[str, Any]] = None,
) -> AuditLog:
    entry = AuditLog(
        user_id=user_id,
        actor_email=actor_email,
        action=action,
        resource_type=resource_type,
        resource_id=str(resource_id),
        ip_address=ip_address,
        details=details or {},
    )
    db.add(entry)
    return entry
