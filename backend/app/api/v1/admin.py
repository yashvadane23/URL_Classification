from typing import Any, Dict, Optional
from fastapi import APIRouter, Depends, HTTPException, Query, Request
from pydantic import BaseModel, Field
from sqlalchemy.orm import Session, joinedload

from app.api.deps import get_client_ip, require_admin, require_permission
from app.core.database import get_db
from app.core.redis_client import cache_manager
from app.core.security import decrypt_secret, encrypt_secret, mask_secret
from app.models.auth import LoginHistory, Role, User
from app.models.operations import APIIntegrationConfig, AuditLog, SystemSetting
from app.services.audit_service import record_audit_log

router = APIRouter(prefix="/admin", tags=["Administration, Settings & Audit"])


class UserUpdateRequest(BaseModel):
    role_name: Optional[str] = None
    is_active: Optional[bool] = None
    is_verified: Optional[bool] = None
    full_name: Optional[str] = None


class SettingUpdateRequest(BaseModel):
    value: Any
    description: Optional[str] = None


class APIIntegrationRequest(BaseModel):
    name: str = Field(..., min_length=2, max_length=150)
    integration_type: str = Field(..., pattern=r"^(webhook|siem|dns_resolver|enforcement_gateway)$")
    endpoint_url: str = Field(..., max_length=512)
    token: str = Field(default="")
    is_enabled: bool = True
    timeout_seconds: float = Field(default=5.0, ge=1.0, le=30.0)


@router.get("/users")
def list_users(
    user: User = Depends(require_admin),
    db: Session = Depends(get_db),
):
    users = db.query(User).options(joinedload(User.role)).order_by(User.id.asc()).all()
    return [
        {
            "id": u.id,
            "email": u.email,
            "username": u.username,
            "full_name": u.full_name,
            "role": u.role.name if u.role else "analyst",
            "is_active": u.is_active,
            "is_verified": u.is_verified,
            "last_login_at": u.last_login_at.isoformat() if u.last_login_at else None,
            "created_at": u.created_at.isoformat() if u.created_at else None,
        }
        for u in users
    ]


@router.get("/roles")
def list_roles(
    user: User = Depends(require_admin),
    db: Session = Depends(get_db),
):
    roles = db.query(Role).all()
    return [{"id": r.id, "name": r.name, "description": r.description} for r in roles]


@router.patch("/users/{target_user_id}")
def update_user(
    target_user_id: int,
    payload: UserUpdateRequest,
    request: Request,
    user: User = Depends(require_admin),
    db: Session = Depends(get_db),
):
    target = db.query(User).filter(User.id == target_user_id).first()
    if not target:
        raise HTTPException(status_code=404, detail="User not found")

    if payload.role_name is not None:
        role = db.query(Role).filter(Role.name == payload.role_name).first()
        if not role:
            raise HTTPException(status_code=400, detail=f"Unknown role '{payload.role_name}'")
        target.role_id = role.id
    if payload.is_active is not None:
        if target.id == user.id and not payload.is_active:
            raise HTTPException(status_code=400, detail="Cannot deactivate your own admin account")
        target.is_active = payload.is_active
    if payload.is_verified is not None:
        target.is_verified = payload.is_verified
    if payload.full_name is not None:
        target.full_name = payload.full_name

    record_audit_log(
        db,
        action="admin.user_update",
        resource_type="user",
        resource_id=str(target.id),
        user_id=user.id,
        actor_email=user.email,
        ip_address=get_client_ip(request),
        details=payload.model_dump(exclude_none=True),
    )
    db.commit()
    return {"message": "User updated", "id": target.id}


@router.get("/settings")
def list_settings(
    user: User = Depends(require_permission("scan:read")),
    db: Session = Depends(get_db),
):
    rows = db.query(SystemSetting).order_by(SystemSetting.category.asc(), SystemSetting.key.asc()).all()
    return [
        {
            "key": r.key,
            "value": r.value.get("value") if isinstance(r.value, dict) and "value" in r.value else r.value,
            "category": r.category,
            "description": r.description,
            "updated_at": r.updated_at.isoformat() if r.updated_at else None,
        }
        for r in rows
    ]


@router.put("/settings/{key}")
def update_setting(
    key: str,
    payload: SettingUpdateRequest,
    request: Request,
    user: User = Depends(require_admin),
    db: Session = Depends(get_db),
):
    row = db.query(SystemSetting).filter(SystemSetting.key == key).first()
    if not row:
        row = SystemSetting(key=key, value={"value": payload.value}, category="general", description=payload.description or "")
        db.add(row)
    else:
        row.value = {"value": payload.value}
        if payload.description is not None:
            row.description = payload.description

    record_audit_log(
        db,
        action="admin.setting_update",
        resource_type="system_setting",
        resource_id=key,
        user_id=user.id,
        actor_email=user.email,
        ip_address=get_client_ip(request),
        details={"key": key, "value": payload.value},
    )
    db.commit()
    return {"key": key, "value": payload.value}


@router.get("/api-integrations")
def list_api_integrations(
    user: User = Depends(require_permission("vendors:manage")),
    db: Session = Depends(get_db),
):
    rows = db.query(APIIntegrationConfig).order_by(APIIntegrationConfig.id.asc()).all()
    return [
        {
            "id": r.id,
            "name": r.name,
            "integration_type": r.integration_type,
            "endpoint_url": r.endpoint_url,
            "masked_token": mask_secret(decrypt_secret(r.encrypted_token)) if r.encrypted_token else "",
            "is_enabled": r.is_enabled,
            "timeout_seconds": r.timeout_seconds,
            "last_status": r.last_status,
        }
        for r in rows
    ]


@router.post("/api-integrations", status_code=201)
def upsert_api_integration(
    payload: APIIntegrationRequest,
    request: Request,
    user: User = Depends(require_admin),
    db: Session = Depends(get_db),
):
    existing = db.query(APIIntegrationConfig).filter(APIIntegrationConfig.name == payload.name).first()
    if not existing:
        existing = APIIntegrationConfig(
            name=payload.name,
            integration_type=payload.integration_type,
            endpoint_url=payload.endpoint_url,
            encrypted_token=encrypt_secret(payload.token) if payload.token else "",
            is_enabled=payload.is_enabled,
            timeout_seconds=payload.timeout_seconds,
            last_status="configured",
        )
        db.add(existing)
    else:
        existing.integration_type = payload.integration_type
        existing.endpoint_url = payload.endpoint_url
        if payload.token:
            existing.encrypted_token = encrypt_secret(payload.token)
        existing.is_enabled = payload.is_enabled
        existing.timeout_seconds = payload.timeout_seconds
        existing.last_status = "configured"

    record_audit_log(
        db,
        action="admin.api_integration_upsert",
        resource_type="api_integration",
        resource_id=payload.name,
        user_id=user.id,
        actor_email=user.email,
        ip_address=get_client_ip(request),
    )
    db.commit()
    return {"id": existing.id, "name": existing.name}


@router.post("/cache/flush")
def flush_url_cache(
    request: Request,
    user: User = Depends(require_admin),
    db: Session = Depends(get_db),
):
    removed = cache_manager.flush_prefix("url_rep:")
    record_audit_log(
        db,
        action="admin.cache_flush",
        resource_type="cache",
        resource_id="url_rep",
        user_id=user.id,
        actor_email=user.email,
        ip_address=get_client_ip(request),
        details={"keys_removed": removed},
    )
    db.commit()
    return {"message": "URL reputation cache cleared", "keys_removed": removed}


@router.get("/audit-logs")
def list_audit_logs(
    action: Optional[str] = None,
    limit: int = Query(100, ge=1, le=500),
    user: User = Depends(require_permission("admin:audit")),
    db: Session = Depends(get_db),
):
    query = db.query(AuditLog)
    if action:
        query = query.filter(AuditLog.action.ilike(f"%{action}%"))
    rows = query.order_by(AuditLog.created_at.desc()).limit(limit).all()
    return [
        {
            "id": r.id,
            "user_id": r.user_id,
            "actor_email": r.actor_email,
            "action": r.action,
            "resource_type": r.resource_type,
            "resource_id": r.resource_id,
            "ip_address": r.ip_address,
            "details": r.details,
            "created_at": r.created_at.isoformat() if r.created_at else None,
        }
        for r in rows
    ]


@router.get("/login-history")
def list_all_login_history(
    limit: int = Query(100, ge=1, le=500),
    user: User = Depends(require_admin),
    db: Session = Depends(get_db),
):
    rows = db.query(LoginHistory).order_by(LoginHistory.created_at.desc()).limit(limit).all()
    return [
        {
            "id": r.id,
            "email": r.email,
            "success": r.success,
            "ip_address": r.ip_address,
            "user_agent": r.user_agent,
            "failure_reason": r.failure_reason,
            "created_at": r.created_at.isoformat() if r.created_at else None,
        }
        for r in rows
    ]
