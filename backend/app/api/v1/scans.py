from typing import Optional
from fastapi import APIRouter, Depends, HTTPException, Query, Request
from pydantic import BaseModel, Field
from sqlalchemy.orm import Session, joinedload

from app.api.deps import get_client_ip, get_current_user, require_permission
from app.core.database import get_db
from app.models.auth import User
from app.models.classification import CategoryDefinition, URLClassification
from app.models.scan import Domain, IPIntelligence, URLScan
from app.models.vendor import VendorResponse
from app.services.audit_service import record_audit_log
from app.services.network_analyzer import (
    fetch_url_safely,
    inspect_ssl_certificate,
    lookup_ip_basic,
    lookup_rdap_domain,
    resolve_dns_records,
)
from app.services.scan_service import _serialize_scan_detail, execute_url_scan, fast_cached_lookup
from app.services.url_processor import validate_and_normalize_url

router = APIRouter(tags=["URL Scanning & Intelligence"])


class SingleScanRequest(BaseModel):
    url: str = Field(..., min_length=3, max_length=4096)
    use_cache: bool = True
    run_live_network: bool = True


class DomainLookupRequest(BaseModel):
    domain: str = Field(..., min_length=3, max_length=255)


class IPLookupRequest(BaseModel):
    ip_address: str = Field(..., min_length=3, max_length=64)


@router.post("/scans")
def create_single_scan(
    payload: SingleScanRequest,
    request: Request,
    user: User = Depends(require_permission("scan:create")),
    db: Session = Depends(get_db),
):
    try:
        res = execute_url_scan(
            db,
            payload.url,
            user_id=user.id,
            use_cache=payload.use_cache,
            run_live_network=payload.run_live_network,
        )
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc

    record_audit_log(
        db,
        action="scan.single",
        resource_type="url_scan",
        resource_id=str(res.get("id", "")),
        user_id=user.id,
        actor_email=user.email,
        ip_address=get_client_ip(request),
        details={"url": res.get("normalized_url"), "verdict": res.get("verdict_status"), "risk_score": res.get("risk_score")},
    )
    db.commit()
    return res


@router.get("/scans/lookup")
def cached_url_lookup(
    url: str = Query(..., min_length=3),
    user: User = Depends(require_permission("scan:read")),
    db: Session = Depends(get_db),
):
    try:
        cached = fast_cached_lookup(db, url)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    if not cached:
        return {"found": False, "cache_hit": False}
    return {"found": True, **cached}


@router.get("/scans")
def list_scan_history(
    q: Optional[str] = None,
    verdict: Optional[str] = None,
    blocked: Optional[bool] = None,
    category_id: Optional[int] = None,
    limit: int = Query(50, ge=1, le=500),
    offset: int = Query(0, ge=0),
    user: User = Depends(require_permission("scan:read")),
    db: Session = Depends(get_db),
):
    query = db.query(URLScan)
    if q:
        like_q = f"%{q.strip()}%"
        query = query.filter(
            (URLScan.normalized_url.ilike(like_q)) | (URLScan.domain_name.ilike(like_q))
        )
    if verdict:
        query = query.filter(URLScan.verdict_status == verdict.lower())
    if blocked is not None:
        query = query.filter(URLScan.is_blocked.is_(blocked))
    if category_id:
        query = query.filter(URLScan.primary_category_id == category_id)

    total = query.count()
    rows = query.order_by(URLScan.created_at.desc()).offset(offset).limit(limit).all()
    cat_map = {c.id: c.name for c in db.query(CategoryDefinition).all()}

    return {
        "total": total,
        "items": [
            {
                "id": s.id,
                "submitted_url": s.submitted_url,
                "normalized_url": s.normalized_url,
                "domain_name": s.domain_name,
                "resolved_ip": s.resolved_ip,
                "verdict_status": s.verdict_status,
                "risk_score": s.risk_score,
                "risk_level": s.risk_level,
                "confidence_score": s.confidence_score,
                "analysis_completeness": s.analysis_completeness,
                "primary_category_id": s.primary_category_id,
                "primary_category_name": cat_map.get(s.primary_category_id, "Unknown or Unclassified"),
                "is_blocked": s.is_blocked,
                "cache_hit": s.cache_hit,
                "scan_duration_ms": s.scan_duration_ms,
                "created_at": s.created_at.isoformat() if s.created_at else None,
            }
            for s in rows
        ],
    }


@router.get("/scans/{scan_id}")
def get_scan_detail(
    scan_id: int,
    user: User = Depends(require_permission("scan:read")),
    db: Session = Depends(get_db),
):
    scan = (
        db.query(URLScan)
        .options(
            joinedload(URLScan.result),
            joinedload(URLScan.classifications).joinedload(URLClassification.category),
            joinedload(URLScan.classifications).joinedload(URLClassification.evidence_items),
            joinedload(URLScan.vendor_responses).joinedload(VendorResponse.vendor),
        )
        .filter(URLScan.id == scan_id)
        .first()
    )
    if not scan:
        raise HTTPException(status_code=404, detail="Scan record not found")
    return _serialize_scan_detail(scan, db)


@router.delete("/scans/{scan_id}")
def delete_scan(
    scan_id: int,
    user: User = Depends(require_permission("scan:create")),
    db: Session = Depends(get_db),
):
    scan = db.query(URLScan).filter(URLScan.id == scan_id).first()
    if not scan:
        raise HTTPException(status_code=404, detail="Scan not found")
    db.delete(scan)
    db.commit()
    return {"message": "Scan deleted"}


@router.post("/intelligence/domain")
def analyze_domain_intelligence(
    payload: DomainLookupRequest,
    user: User = Depends(require_permission("scan:read")),
    db: Session = Depends(get_db),
):
    try:
        info = validate_and_normalize_url(payload.domain)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc

    dns_data = resolve_dns_records(info.ascii_hostname)
    ssl_data = inspect_ssl_certificate(info.ascii_hostname)
    rdap_data = lookup_rdap_domain(info.domain_name)
    redirect_check = fetch_url_safely(info.normalized_url)

    domain_row = db.query(Domain).filter(Domain.domain_name == info.domain_name).first()
    ip_intel = lookup_ip_basic(dns_data["resolved_ips"][0]) if dns_data["resolved_ips"] else None

    return {
        "domain_name": info.domain_name,
        "hostname": info.ascii_hostname,
        "tld": info.tld,
        "tld_reputation": info.tld_reputation,
        "is_homograph": info.is_homograph,
        "homograph_reasons": info.homograph_reasons,
        "typosquat_target": info.typosquat_target,
        "subdomain_depth": info.subdomain_depth,
        "structural_signals": info.structural_signals,
        "dns": dns_data,
        "ssl": ssl_data,
        "rdap": rdap_data,
        "redirect_analysis": {
            "final_url": redirect_check.get("final_url"),
            "http_status": redirect_check.get("http_status"),
            "redirect_chain": redirect_check.get("redirect_chain", []),
            "ssrf_blocked": redirect_check.get("ssrf_blocked", False),
            "fetch_error": redirect_check.get("fetch_error"),
            "page_title": redirect_check.get("page_title"),
        },
        "ip_intelligence": ip_intel,
        "historical_reputation_score": domain_row.reputation_score if domain_row else None,
    }


@router.post("/intelligence/ip")
def analyze_ip_intelligence(
    payload: IPLookupRequest,
    user: User = Depends(require_permission("scan:read")),
    db: Session = Depends(get_db),
):
    info = lookup_ip_basic(payload.ip_address.strip())
    existing = db.query(IPIntelligence).filter(IPIntelligence.ip_address == info["ip_address"]).first()
    if not existing:
        existing = IPIntelligence(
            ip_address=info["ip_address"],
            ip_version=info.get("ip_version", 4),
            asn=info.get("asn"),
            as_org=info.get("as_org"),
            isp=info.get("isp"),
            country_code=info.get("country_code"),
            city=info.get("city"),
            is_private=bool(info.get("is_private", False)),
        )
        db.add(existing)
    else:
        if info.get("asn"):
            existing.asn = info["asn"]
        if info.get("as_org"):
            existing.as_org = info["as_org"]
        if info.get("country_code"):
            existing.country_code = info["country_code"]
        if info.get("city"):
            existing.city = info["city"]
    db.commit()

    related_scans = (
        db.query(URLScan)
        .filter(URLScan.resolved_ip == info["ip_address"])
        .order_by(URLScan.created_at.desc())
        .limit(20)
        .all()
    )
    return {
        **info,
        "related_scans": [
            {
                "id": s.id,
                "normalized_url": s.normalized_url,
                "verdict_status": s.verdict_status,
                "risk_score": s.risk_score,
                "created_at": s.created_at.isoformat() if s.created_at else None,
            }
            for s in related_scans
        ],
    }
