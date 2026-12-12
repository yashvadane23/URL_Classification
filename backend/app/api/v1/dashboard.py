import psutil
from pathlib import Path
from fastapi import APIRouter, Depends
from sqlalchemy import case, func
from sqlalchemy.orm import Session

from app.api.deps import get_current_user
from app.core.config import get_settings
from app.core.database import check_database_health, get_db
from app.core.redis_client import cache_manager
from app.models.auth import User
from app.models.classification import CategoryDefinition
from app.models.operations import BackgroundJob
from app.models.scan import URLScan
from app.models.vendor import Vendor, VendorIntegration, VendorResponse

router = APIRouter(tags=["Dashboard & Health"])
settings = get_settings()


@router.get("/health")
def system_health(db: Session = Depends(get_db)):
    db_health = check_database_health()
    redis_health = cache_manager.health()

    celery_status = "standby_local_async"
    celery_workers = []
    if redis_health.get("connected"):
        try:
            from app.services.celery_app import celery_app
            insp = celery_app.control.inspect(timeout=0.4)
            ping = insp.ping() if insp else None
            if ping:
                celery_status = "healthy"
                celery_workers = list(ping.keys())
        except Exception:
            celery_status = "unreachable"

    data_path = Path(settings.DATA_DIR)
    data_size_bytes = sum(f.stat().st_size for f in data_path.rglob("*") if f.is_file()) if data_path.exists() else 0
    disk = psutil.disk_usage(str(data_path.resolve() if data_path.exists() else Path(".").resolve()))
    mem = psutil.virtual_memory()

    return {
        "status": "healthy" if db_health["connected"] else "degraded",
        "version": settings.APP_VERSION,
        "backend": {"status": "healthy", "environment": settings.APP_ENV},
        "database": db_health,
        "redis": redis_health,
        "worker_queue": {
            "status": celery_status,
            "celery_workers": celery_workers,
            "active_jobs": db.query(BackgroundJob).filter(BackgroundJob.status.in_(["queued", "processing"])).count(),
        },
        "storage": {
            "data_dir_bytes": data_size_bytes,
            "disk_total_gb": round(disk.total / (1024 ** 3), 2),
            "disk_used_pct": disk.percent,
            "memory_used_pct": mem.percent,
            "cpu_percent": psutil.cpu_percent(interval=0.05),
        },
    }


@router.get("/dashboard/summary")
def dashboard_summary(
    user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    scan_agg = db.query(
        func.count(URLScan.id).label("total"),
        func.coalesce(func.sum(case((URLScan.verdict_status == "safe", 1), else_=0)), 0).label("safe"),
        func.coalesce(func.sum(case((URLScan.verdict_status == "suspicious", 1), else_=0)), 0).label("suspicious"),
        func.coalesce(func.sum(case((URLScan.verdict_status == "malicious", 1), else_=0)), 0).label("malicious"),
        func.coalesce(func.sum(case((URLScan.verdict_status == "unknown", 1), else_=0)), 0).label("unknown"),
        func.coalesce(func.sum(case((URLScan.is_blocked.is_(True), 1), else_=0)), 0).label("blocked"),
    ).one()

    total_scans = int(scan_agg.total or 0)
    safe_count = int(scan_agg.safe or 0)
    suspicious_count = int(scan_agg.suspicious or 0)
    malicious_count = int(scan_agg.malicious or 0)
    unknown_count = int(scan_agg.unknown or 0)
    blocked_count = int(scan_agg.blocked or 0)

    detection_rate = round(((malicious_count + suspicious_count) / total_scans) * 100.0, 2) if total_scans else 0.0

    # Classification group distribution
    cat_rows = (
        db.query(
            CategoryDefinition.group_name,
            CategoryDefinition.name,
            func.count(URLScan.id).label("cnt"),
        )
        .join(URLScan, URLScan.primary_category_id == CategoryDefinition.id)
        .group_by(CategoryDefinition.group_name, CategoryDefinition.name)
        .order_by(func.count(URLScan.id).desc())
        .limit(10)
        .all()
    )
    top_categories = [
        {"group_name": r.group_name, "category_name": r.name, "count": r.cnt}
        for r in cat_rows
    ]

    threat_cat_rows = (
        db.query(CategoryDefinition.name, func.count(URLScan.id).label("cnt"))
        .join(URLScan, URLScan.primary_category_id == CategoryDefinition.id)
        .filter(CategoryDefinition.is_threat.is_(True))
        .group_by(CategoryDefinition.name)
        .order_by(func.count(URLScan.id).desc())
        .limit(8)
        .all()
    )
    top_threats = [{"name": r.name, "count": r.cnt} for r in threat_cat_rows]

    # Vendor stats (aggregated)
    total_vendors = db.query(Vendor).count()
    integ_agg = db.query(
        func.coalesce(func.sum(case((VendorIntegration.is_configured.is_(True), 1), else_=0)), 0).label("configured"),
        func.coalesce(
            func.sum(case(((VendorIntegration.is_enabled.is_(True)) & (VendorIntegration.is_configured.is_(True)), 1), else_=0)),
            0,
        ).label("active"),
    ).one()
    configured_vendors = int(integ_agg.configured or 0)
    active_vendors = int(integ_agg.active or 0)

    vr_agg = db.query(
        func.coalesce(func.sum(case((VendorResponse.verdict.in_(["Malicious", "Phishing", "Malware"]), 1), else_=0)), 0).label("malicious"),
        func.coalesce(func.sum(case((VendorResponse.verdict.in_(["Suspicious", "Spam"]), 1), else_=0)), 0).label("suspicious"),
        func.coalesce(func.sum(case((VendorResponse.verdict == "Clean", 1), else_=0)), 0).label("clean"),
    ).one()
    vendor_malicious = int(vr_agg.malicious or 0)
    vendor_suspicious = int(vr_agg.suspicious or 0)
    vendor_clean = int(vr_agg.clean or 0)

    recent_scans = (
        db.query(URLScan)
        .order_by(URLScan.created_at.desc())
        .limit(10)
        .all()
    )
    cat_lookup = {c.id: c.name for c in db.query(CategoryDefinition).all()}

    active_jobs = (
        db.query(BackgroundJob)
        .order_by(BackgroundJob.created_at.desc())
        .limit(5)
        .all()
    )

    health = system_health(db)

    return {
        "metrics": {
            "total_urls_analyzed": total_scans,
            "safe_urls": safe_count,
            "suspicious_urls": suspicious_count,
            "malicious_urls": malicious_count,
            "unknown_urls": unknown_count,
            "blocked_urls": blocked_count,
            "detection_rate_pct": detection_rate,
        },
        "verdict_distribution": [
            {"name": "Safe", "value": safe_count, "color": "#91B9A0"},
            {"name": "Suspicious", "value": suspicious_count, "color": "#C8CDD4"},
            {"name": "Malicious", "value": malicious_count, "color": "#C75B65"},
            {"name": "Unknown", "value": unknown_count, "color": "#9299A3"},
        ],
        "classification_distribution": top_categories,
        "top_threat_categories": top_threats,
        "vendor_overview": {
            "total_registered": total_vendors,
            "configured": configured_vendors,
            "active_integrations": active_vendors,
            "malicious_findings": vendor_malicious,
            "suspicious_findings": vendor_suspicious,
            "clean_findings": vendor_clean,
        },
        "recent_scans": [
            {
                "id": s.id,
                "normalized_url": s.normalized_url,
                "domain_name": s.domain_name,
                "verdict_status": s.verdict_status,
                "risk_score": s.risk_score,
                "risk_level": s.risk_level,
                "primary_category": cat_lookup.get(s.primary_category_id, "Unknown or Unclassified"),
                "is_blocked": s.is_blocked,
                "created_at": s.created_at.isoformat() if s.created_at else None,
            }
            for s in recent_scans
        ],
        "active_jobs": [
            {
                "id": j.id,
                "title": j.title,
                "status": j.status,
                "total_items": j.total_items,
                "processed_items": j.processed_items,
                "success_count": j.success_count,
                "failure_count": j.failure_count,
            }
            for j in active_jobs
        ],
        "system_health": health,
    }
