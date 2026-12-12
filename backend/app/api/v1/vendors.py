from typing import Optional
from fastapi import APIRouter, Depends, HTTPException, Request
from pydantic import BaseModel, Field
from sqlalchemy import func
from sqlalchemy.orm import Session, joinedload

from app.api.deps import get_client_ip, require_permission
from app.core.database import get_db
from app.core.security import decrypt_secret, encrypt_secret, mask_secret
from app.models.auth import User
from app.models.vendor import Vendor, VendorIntegration, VendorRequestLog, VendorResponse
from app.services.audit_service import record_audit_log
from app.services.vendor_connectors import test_vendor_connection

router = APIRouter(prefix="/vendors", tags=["Worldwide Security Vendors"])


class VendorConfigureRequest(BaseModel):
    api_key: Optional[str] = None
    api_secret: Optional[str] = None
    is_enabled: Optional[bool] = None
    timeout_seconds: Optional[float] = Field(default=None, ge=1.0, le=30.0)
    rate_limit_per_min: Optional[int] = Field(default=None, ge=1, le=10000)


def _serialize_vendor(v: Vendor) -> dict:
    integ = v.integration
    raw_key = decrypt_secret(integ.encrypted_api_key) if (integ and integ.encrypted_api_key) else ""
    return {
        "id": v.id,
        "slug": v.slug,
        "name": v.name,
        "vendor_group": v.vendor_group,
        "vendor_category": v.vendor_category,
        "supports_url_reputation": v.supports_url_reputation,
        "integration_availability": v.integration_availability,
        "official_api_available": v.official_api_available,
        "requires_subscription": v.requires_subscription,
        "auth_requirements": v.auth_requirements,
        "supported_capabilities": v.supported_capabilities,
        "api_base_url": v.api_base_url,
        "docs_url": v.docs_url,
        "reliability_weight": v.reliability_weight,
        "integration": {
            "is_enabled": integ.is_enabled if integ else False,
            "is_configured": integ.is_configured if integ else False,
            "has_api_key": bool(raw_key),
            "masked_api_key": mask_secret(raw_key) if raw_key else "",
            "timeout_seconds": integ.timeout_seconds if integ else 5.0,
            "rate_limit_per_min": integ.rate_limit_per_min if integ else 60,
            "connection_health": integ.connection_health if integ else "unconfigured",
            "last_successful_check": integ.last_successful_check.isoformat() if (integ and integ.last_successful_check) else None,
            "last_error": integ.last_error if integ else None,
            "avg_response_time_ms": integ.avg_response_time_ms if integ else 0.0,
            "total_requests": integ.total_requests if integ else 0,
            "successful_requests": integ.successful_requests if integ else 0,
            "failed_requests": integ.failed_requests if integ else 0,
        },
    }


@router.get("/summary")
def vendor_center_summary(
    user: User = Depends(require_permission("scan:read")),
    db: Session = Depends(get_db),
):
    total_vendors = db.query(Vendor).count()
    configured = db.query(VendorIntegration).filter(VendorIntegration.is_configured.is_(True)).count()
    active = db.query(VendorIntegration).filter(VendorIntegration.is_enabled.is_(True), VendorIntegration.is_configured.is_(True)).count()
    unavailable = db.query(Vendor).filter(Vendor.supports_url_reputation.is_(False)).count()

    total_success = db.query(func.sum(VendorIntegration.successful_requests)).scalar() or 0
    total_failed = db.query(func.sum(VendorIntegration.failed_requests)).scalar() or 0
    total_requests = db.query(func.sum(VendorIntegration.total_requests)).scalar() or 0

    malicious_findings = db.query(VendorResponse).filter(VendorResponse.verdict.in_(["Malicious", "Phishing", "Malware"])).count()
    suspicious_findings = db.query(VendorResponse).filter(VendorResponse.verdict.in_(["Suspicious", "Spam"])).count()
    clean_findings = db.query(VendorResponse).filter(VendorResponse.verdict == "Clean").count()

    group_rows = (
        db.query(Vendor.vendor_group, Vendor.vendor_category, func.count(Vendor.id).label("cnt"))
        .group_by(Vendor.vendor_group, Vendor.vendor_category)
        .order_by(Vendor.vendor_group.asc())
        .all()
    )

    return {
        "total_registered_vendors": total_vendors,
        "configured_vendors": configured,
        "active_integrations": active,
        "unavailable_url_integrations": unavailable,
        "successful_checks": int(total_success),
        "failed_checks": int(total_failed),
        "api_request_usage": int(total_requests),
        "malicious_findings": malicious_findings,
        "suspicious_findings": suspicious_findings,
        "clean_findings": clean_findings,
        "category_distribution": [
            {"group": r.vendor_group, "category": r.vendor_category, "count": r.cnt}
            for r in group_rows
        ],
    }


@router.get("")
def list_vendors(
    q: Optional[str] = None,
    vendor_group: Optional[str] = None,
    url_capable_only: bool = False,
    configured_only: bool = False,
    user: User = Depends(require_permission("scan:read")),
    db: Session = Depends(get_db),
):
    query = db.query(Vendor).options(joinedload(Vendor.integration))
    if q:
        like_q = f"%{q.strip()}%"
        query = query.filter((Vendor.name.ilike(like_q)) | (Vendor.vendor_category.ilike(like_q)))
    if vendor_group:
        query = query.filter(Vendor.vendor_group == vendor_group.upper())
    if url_capable_only:
        query = query.filter(Vendor.supports_url_reputation.is_(True))

    vendors = query.order_by(Vendor.vendor_group.asc(), Vendor.id.asc()).all()
    if configured_only:
        vendors = [v for v in vendors if v.integration and v.integration.is_configured]

    return {
        "total": len(vendors),
        "vendors": [_serialize_vendor(v) for v in vendors],
    }


@router.get("/{vendor_id}")
def get_vendor_detail(
    vendor_id: int,
    user: User = Depends(require_permission("scan:read")),
    db: Session = Depends(get_db),
):
    vendor = db.query(Vendor).options(joinedload(Vendor.integration)).filter(Vendor.id == vendor_id).first()
    if not vendor:
        raise HTTPException(status_code=404, detail="Vendor not found")
    logs = (
        db.query(VendorRequestLog)
        .filter(VendorRequestLog.vendor_id == vendor_id)
        .order_by(VendorRequestLog.created_at.desc())
        .limit(30)
        .all()
    )
    data = _serialize_vendor(vendor)
    data["request_logs"] = [
        {
            "id": l.id,
            "target": l.target,
            "status_code": l.status_code,
            "verdict": l.verdict,
            "response_time_ms": l.response_time_ms,
            "error_message": l.error_message,
            "created_at": l.created_at.isoformat() if l.created_at else None,
        }
        for l in logs
    ]
    return data


@router.put("/{vendor_id}/configure")
def configure_vendor(
    vendor_id: int,
    payload: VendorConfigureRequest,
    request: Request,
    user: User = Depends(require_permission("vendors:manage")),
    db: Session = Depends(get_db),
):
    vendor = db.query(Vendor).options(joinedload(Vendor.integration)).filter(Vendor.id == vendor_id).first()
    if not vendor or not vendor.integration:
        raise HTTPException(status_code=404, detail="Vendor not found")

    integ = vendor.integration
    if payload.api_key is not None:
        cleaned = payload.api_key.strip()
        integ.encrypted_api_key = encrypt_secret(cleaned) if cleaned else ""
        integ.is_configured = bool(cleaned) or vendor.integration_availability == "public_free"
        if integ.is_configured and vendor.supports_url_reputation:
            integ.connection_health = "healthy" if (payload.is_enabled if payload.is_enabled is not None else integ.is_enabled) else "unconfigured"
    if payload.api_secret is not None:
        cleaned_s = payload.api_secret.strip()
        integ.encrypted_api_secret = encrypt_secret(cleaned_s) if cleaned_s else ""
    if payload.is_enabled is not None:
        integ.is_enabled = payload.is_enabled
    if payload.timeout_seconds is not None:
        integ.timeout_seconds = payload.timeout_seconds
    if payload.rate_limit_per_min is not None:
        integ.rate_limit_per_min = payload.rate_limit_per_min

    record_audit_log(
        db,
        action="vendor.configure",
        resource_type="vendor",
        resource_id=str(vendor.id),
        user_id=user.id,
        actor_email=user.email,
        ip_address=get_client_ip(request),
        details={"vendor": vendor.name, "is_enabled": integ.is_enabled, "is_configured": integ.is_configured},
    )
    db.commit()
    db.refresh(vendor)
    return _serialize_vendor(vendor)


@router.post("/{vendor_id}/test")
def test_vendor(
    vendor_id: int,
    request: Request,
    user: User = Depends(require_permission("vendors:manage")),
    db: Session = Depends(get_db),
):
    vendor = db.query(Vendor).options(joinedload(Vendor.integration)).filter(Vendor.id == vendor_id).first()
    if not vendor or not vendor.integration:
        raise HTTPException(status_code=404, detail="Vendor not found")
    res = test_vendor_connection(db, vendor, vendor.integration)
    record_audit_log(
        db,
        action="vendor.test",
        resource_type="vendor",
        resource_id=str(vendor.id),
        user_id=user.id,
        actor_email=user.email,
        ip_address=get_client_ip(request),
        details={"vendor": vendor.name, "verdict": res["verdict"], "response_time_ms": res["response_time_ms"]},
    )
    db.commit()
    return {
        "vendor": _serialize_vendor(vendor),
        "test_result": res,
    }
