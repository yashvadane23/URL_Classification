from typing import List, Optional
from fastapi import APIRouter, Depends, HTTPException, Query
from pydantic import BaseModel, Field
from sqlalchemy import func
from sqlalchemy.orm import Session

from app.api.deps import require_permission
from app.core.database import get_db
from app.models.auth import User
from app.models.scan import URLScan
from app.models.threat import ThreatIntelligence

router = APIRouter(prefix="/threats", tags=["Threat Intelligence Center"])


class IOCCreateRequest(BaseModel):
    indicator: str = Field(..., min_length=3, max_length=512)
    indicator_type: str = Field(..., pattern=r"^(url|domain|ip)$")
    threat_type: str = Field(..., min_length=2, max_length=64)
    severity: str = Field(default="high", pattern=r"^(critical|high|medium|low)$")
    confidence: float = Field(default=85.0, ge=1.0, le=100.0)
    source: str = Field(default="SOC Analyst Entry", max_length=128)
    tags: List[str] = Field(default_factory=list)
    description: str = Field(default="", max_length=1000)


@router.get("/summary")
def threat_center_summary(
    user: User = Depends(require_permission("scan:read")),
    db: Session = Depends(get_db),
):
    total_iocs = db.query(ThreatIntelligence).filter(ThreatIntelligence.is_active.is_(True)).count()
    by_type = dict(
        db.query(ThreatIntelligence.threat_type, func.count(ThreatIntelligence.id))
        .filter(ThreatIntelligence.is_active.is_(True))
        .group_by(ThreatIntelligence.threat_type)
        .all()
    )
    phishing_scans = db.query(URLScan).filter(URLScan.primary_category_id.in_([1, 2, 3, 39])).count()
    malware_scans = db.query(URLScan).filter(URLScan.primary_category_id.in_([4, 5, 6, 7, 9, 10, 11, 12])).count()
    adult_scans = db.query(URLScan).filter(URLScan.primary_category_id.in_(list(range(41, 54)))).count()

    return {
        "total_active_iocs": total_iocs,
        "ioc_by_threat_type": by_type,
        "detected_phishing_scans": phishing_scans,
        "detected_malware_scans": malware_scans,
        "detected_adult_restricted_scans": adult_scans,
    }


@router.get("/iocs")
def list_iocs(
    q: Optional[str] = None,
    threat_type: Optional[str] = None,
    limit: int = Query(100, ge=1, le=500),
    user: User = Depends(require_permission("scan:read")),
    db: Session = Depends(get_db),
):
    query = db.query(ThreatIntelligence)
    if q:
        query = query.filter(ThreatIntelligence.indicator.ilike(f"%{q.strip()}%"))
    if threat_type:
        query = query.filter(ThreatIntelligence.threat_type == threat_type.lower())
    rows = query.order_by(ThreatIntelligence.last_seen.desc()).limit(limit).all()
    return [
        {
            "id": r.id,
            "indicator": r.indicator,
            "indicator_type": r.indicator_type,
            "threat_type": r.threat_type,
            "severity": r.severity,
            "confidence": r.confidence,
            "source": r.source,
            "tags": r.tags,
            "description": r.description,
            "is_active": r.is_active,
            "first_seen": r.first_seen.isoformat() if r.first_seen else None,
            "last_seen": r.last_seen.isoformat() if r.last_seen else None,
        }
        for r in rows
    ]


@router.post("/iocs", status_code=201)
def create_ioc(
    payload: IOCCreateRequest,
    user: User = Depends(require_permission("blocking:manage")),
    db: Session = Depends(get_db),
):
    ioc = ThreatIntelligence(
        indicator=payload.indicator.strip().lower(),
        indicator_type=payload.indicator_type,
        threat_type=payload.threat_type.lower(),
        severity=payload.severity,
        confidence=payload.confidence,
        source=payload.source,
        tags=payload.tags,
        description=payload.description,
        is_active=True,
    )
    db.add(ioc)
    db.commit()
    db.refresh(ioc)
    return {"id": ioc.id, "indicator": ioc.indicator}


@router.delete("/iocs/{ioc_id}")
def delete_ioc(
    ioc_id: int,
    user: User = Depends(require_permission("blocking:manage")),
    db: Session = Depends(get_db),
):
    ioc = db.query(ThreatIntelligence).filter(ThreatIntelligence.id == ioc_id).first()
    if not ioc:
        raise HTTPException(status_code=404, detail="IOC not found")
    db.delete(ioc)
    db.commit()
    return {"message": "IOC deleted"}
