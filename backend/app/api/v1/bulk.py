from typing import List, Optional
from fastapi import APIRouter, Depends, File, Form, HTTPException, Query, Request, UploadFile
from pydantic import BaseModel, Field
from sqlalchemy.orm import Session, joinedload

from app.api.deps import get_client_ip, require_permission
from app.core.database import get_db
from app.models.auth import User
from app.models.classification import CategoryDefinition
from app.models.operations import BackgroundJob, BulkJobItem
from app.models.scan import URLScan
from app.services.audit_service import record_audit_log
from app.services.bulk_service import (
    analyze_bulk_input,
    create_bulk_job,
    extract_urls_from_bytes,
    retry_failed_bulk_items,
)
from app.services.settings_helper import get_runtime_setting

router = APIRouter(prefix="/bulk", tags=["Bulk URL Processing"])


class BulkTextRequest(BaseModel):
    title: str = Field(default="Bulk URL Submission", max_length=255)
    urls: List[str] = Field(..., min_length=1)
    run_live_network: bool = True


class BulkValidateTextRequest(BaseModel):
    urls: List[str] = Field(default_factory=list)


def _serialize_job(job: BackgroundJob) -> dict:
    progress_pct = round((job.processed_items / job.total_items) * 100.0, 2) if job.total_items else 0.0
    remaining = max(0, (job.total_items or 0) - (job.processed_items or 0))
    return {
        "id": job.id,
        "job_type": job.job_type,
        "title": job.title,
        "source_type": job.source_type,
        "source_filename": job.source_filename,
        "status": job.status,
        "total_items": job.total_items,
        "processed_items": job.processed_items,
        "remaining_items": remaining,
        "success_count": job.success_count,
        "failure_count": job.failure_count,
        "duplicate_count": job.duplicate_count,
        "progress_pct": min(100.0, progress_pct),
        "cancel_requested": job.cancel_requested,
        "error_summary": job.error_summary,
        "started_at": job.started_at.isoformat() if job.started_at else None,
        "completed_at": job.completed_at.isoformat() if job.completed_at else None,
        "created_at": job.created_at.isoformat() if job.created_at else None,
    }


@router.post("/validate")
def validate_bulk_text(
    payload: BulkValidateTextRequest,
    user: User = Depends(require_permission("scan:create")),
    db: Session = Depends(get_db),
):
    max_rows = int(get_runtime_setting(db, "bulk_max_rows", 5000) or 5000)
    try:
        return analyze_bulk_input(payload.urls, max_rows=max_rows)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc


@router.post("/validate-file")
async def validate_bulk_file(
    file: UploadFile = File(...),
    user: User = Depends(require_permission("scan:create")),
    db: Session = Depends(get_db),
):
    fname = file.filename or "upload.txt"
    if not fname.lower().endswith((".csv", ".txt", ".xlsx")):
        raise HTTPException(status_code=400, detail="Only .csv, .txt, and .xlsx files are supported")
    raw_bytes = await file.read()
    try:
        max_mb = int(get_runtime_setting(db, "upload_max_mb", 10) or 10)
        max_rows = int(get_runtime_setting(db, "bulk_max_rows", 5000) or 5000)
        source_type, urls = extract_urls_from_bytes(
            fname,
            raw_bytes,
            max_bytes=max_mb * 1024 * 1024,
            max_rows=max_rows,
        )
        summary = analyze_bulk_input(urls, max_rows=max_rows)
        return {"filename": fname, "source_type": source_type, **summary}
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc


@router.post("/submit")
def submit_bulk_urls(
    payload: BulkTextRequest,
    request: Request,
    user: User = Depends(require_permission("scan:create")),
    db: Session = Depends(get_db),
):
    try:
        job = create_bulk_job(
            db,
            urls=payload.urls,
            title=payload.title,
            source_type="text",
            source_filename=None,
            user_id=user.id,
            run_live_network=payload.run_live_network,
        )
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc

    record_audit_log(
        db,
        action="bulk.submit",
        resource_type="background_job",
        resource_id=str(job.id),
        user_id=user.id,
        actor_email=user.email,
        ip_address=get_client_ip(request),
        details={"total_items": job.total_items, "duplicates": job.duplicate_count, "invalid": job.failure_count},
    )
    db.commit()
    return _serialize_job(job)


@router.post("/upload")
async def upload_bulk_file(
    request: Request,
    file: UploadFile = File(...),
    title: str = Form("Uploaded Bulk Scan"),
    run_live_network: bool = Form(True),
    user: User = Depends(require_permission("scan:create")),
    db: Session = Depends(get_db),
):
    fname = file.filename or "upload.txt"
    if not fname.lower().endswith((".csv", ".txt", ".xlsx")):
        raise HTTPException(status_code=400, detail="Only .csv, .txt, and .xlsx files are supported")

    raw_bytes = await file.read()
    try:
        max_mb = int(get_runtime_setting(db, "upload_max_mb", 10) or 10)
        max_rows = int(get_runtime_setting(db, "bulk_max_rows", 5000) or 5000)
        source_type, urls = extract_urls_from_bytes(
            fname,
            raw_bytes,
            max_bytes=max_mb * 1024 * 1024,
            max_rows=max_rows,
        )
        job = create_bulk_job(
            db,
            urls=urls,
            title=title or f"Import: {fname}",
            source_type=source_type,
            source_filename=fname,
            user_id=user.id,
            run_live_network=run_live_network,
        )
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc

    record_audit_log(
        db,
        action="bulk.upload",
        resource_type="background_job",
        resource_id=str(job.id),
        user_id=user.id,
        actor_email=user.email,
        ip_address=get_client_ip(request),
        details={"filename": fname, "total_items": job.total_items},
    )
    db.commit()
    return _serialize_job(job)


@router.get("/jobs")
def list_bulk_jobs(
    user: User = Depends(require_permission("scan:read")),
    db: Session = Depends(get_db),
):
    jobs = db.query(BackgroundJob).order_by(BackgroundJob.created_at.desc()).limit(50).all()
    return [_serialize_job(j) for j in jobs]


@router.get("/jobs/{job_id}")
def get_bulk_job_detail(
    job_id: int,
    q: Optional[str] = None,
    status: Optional[str] = None,
    verdict: Optional[str] = None,
    sort_by: str = Query("row_number", pattern=r"^(row_number|risk_score|status|url)$"),
    sort_dir: str = Query("asc", pattern=r"^(asc|desc)$"),
    page: int = Query(1, ge=1),
    page_size: int = Query(50, ge=1, le=500),
    user: User = Depends(require_permission("scan:read")),
    db: Session = Depends(get_db),
):
    job = db.query(BackgroundJob).filter(BackgroundJob.id == job_id).first()
    if not job:
        raise HTTPException(status_code=404, detail="Bulk job not found")

    items = (
        db.query(BulkJobItem)
        .filter(BulkJobItem.job_id == job_id)
        .order_by(BulkJobItem.row_number.asc())
        .all()
    )
    scan_ids = [it.scan_id for it in items if it.scan_id]
    cat_map = {c.id: c for c in db.query(CategoryDefinition).all()}

    scan_map = {}
    if scan_ids:
        # Chunk query to avoid SQLite 999 parameter limit on very large bulk jobs
        for i in range(0, len(scan_ids), 400):
            chunk = scan_ids[i : i + 400]
            scans = (
                db.query(URLScan)
                .options(joinedload(URLScan.result))
                .filter(URLScan.id.in_(chunk))
                .all()
            )
            for s in scans:
                cat_obj = cat_map.get(s.primary_category_id)
                res = s.result
                scan_map[s.id] = {
                    "verdict_status": s.verdict_status,
                    "risk_score": s.risk_score,
                    "risk_level": s.risk_level,
                    "confidence_score": s.confidence_score,
                    "analysis_completeness": s.analysis_completeness,
                    "primary_category_id": s.primary_category_id,
                    "primary_category_name": cat_obj.name if cat_obj else "Unknown or Unclassified",
                    "primary_group_name": cat_obj.group_name if cat_obj else "Additional Categories",
                    "is_blocked": s.is_blocked,
                    "evidence": (res.risk_reasons[:4] if res and res.risk_reasons else []),
                    "vendor_summary": res.vendor_summary if res else {},
                }

    enriched = []
    for it in items:
        sc = scan_map.get(it.scan_id) if it.scan_id else None
        enriched.append({
            "id": it.id,
            "row_number": it.row_number,
            "raw_url": it.raw_url,
            "normalized_url": it.normalized_url,
            "status": it.status,
            "scan_id": it.scan_id,
            "scan_summary": sc,
            "error_message": it.error_message,
            "processed_at": it.processed_at.isoformat() if it.processed_at else None,
        })

    # Search & Filtering
    if q and q.strip():
        ql = q.strip().lower()
        enriched = [
            it for it in enriched
            if ql in (it["normalized_url"] or it["raw_url"]).lower()
            or (it["scan_summary"] and ql in it["scan_summary"]["primary_category_name"].lower())
        ]
    if status:
        enriched = [it for it in enriched if it["status"] == status]
    if verdict:
        vl = verdict.lower()
        enriched = [it for it in enriched if it["scan_summary"] and it["scan_summary"]["verdict_status"] == vl]

    # Sorting
    reverse = sort_dir == "desc"
    if sort_by == "risk_score":
        enriched.sort(
            key=lambda it: (it["scan_summary"]["risk_score"] if it["scan_summary"] else -1.0),
            reverse=reverse,
        )
    elif sort_by == "status":
        enriched.sort(key=lambda it: it["status"], reverse=reverse)
    elif sort_by == "url":
        enriched.sort(key=lambda it: (it["normalized_url"] or it["raw_url"]).lower(), reverse=reverse)
    else:
        enriched.sort(key=lambda it: it["row_number"], reverse=reverse)

    total_filtered = len(enriched)
    start_idx = (page - 1) * page_size
    paged_items = enriched[start_idx : start_idx + page_size]

    return {
        "job": _serialize_job(job),
        "total_items_matched": total_filtered,
        "page": page,
        "page_size": page_size,
        "total_pages": max(1, (total_filtered + page_size - 1) // page_size),
        "items": paged_items,
    }


@router.post("/jobs/{job_id}/cancel")
def cancel_bulk_job(
    job_id: int,
    user: User = Depends(require_permission("scan:create")),
    db: Session = Depends(get_db),
):
    job = db.query(BackgroundJob).filter(BackgroundJob.id == job_id).first()
    if not job:
        raise HTTPException(status_code=404, detail="Bulk job not found")
    if job.status in ("completed", "cancelled", "failed"):
        return _serialize_job(job)
    job.cancel_requested = True
    if job.status == "queued":
        job.status = "cancelled"
    db.commit()
    return _serialize_job(job)


@router.post("/jobs/{job_id}/retry")
def retry_bulk_job(
    job_id: int,
    run_live_network: bool = True,
    user: User = Depends(require_permission("scan:create")),
    db: Session = Depends(get_db),
):
    try:
        job = retry_failed_bulk_items(db, job_id, run_live_network=run_live_network)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    return _serialize_job(job)
