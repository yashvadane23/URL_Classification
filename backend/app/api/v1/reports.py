from pathlib import Path
from typing import Optional
from fastapi import APIRouter, Depends, HTTPException, Request
from fastapi.responses import FileResponse
from pydantic import BaseModel, Field
from sqlalchemy.orm import Session

from app.api.deps import get_client_ip, require_permission
from app.core.database import get_db
from app.models.auth import User
from app.models.operations import Report
from app.services.audit_service import record_audit_log
from app.services.report_service import generate_report_file

router = APIRouter(prefix="/reports", tags=["Automated Report Center"])


class GenerateReportRequest(BaseModel):
    title: str = Field(..., min_length=2, max_length=255)
    scope: str = Field(..., pattern=r"^(individual|bulk|consolidated)$")
    format: str = Field(..., pattern=r"^(pdf|xlsx|csv|json)$")
    scan_id: Optional[int] = None
    bulk_job_id: Optional[int] = None


@router.post("/generate", status_code=201)
def generate_report(
    payload: GenerateReportRequest,
    request: Request,
    user: User = Depends(require_permission("reports:generate")),
    db: Session = Depends(get_db),
):
    if payload.scope == "individual" and not payload.scan_id:
        raise HTTPException(status_code=400, detail="scan_id is required for individual reports")
    if payload.scope == "bulk" and not payload.bulk_job_id:
        raise HTTPException(status_code=400, detail="bulk_job_id is required for bulk reports")

    try:
        rep = generate_report_file(
            db,
            title=payload.title,
            scope=payload.scope,
            fmt=payload.format,
            user_id=user.id,
            scan_id=payload.scan_id,
            bulk_job_id=payload.bulk_job_id,
        )
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc

    record_audit_log(
        db,
        action="report.generate",
        resource_type="report",
        resource_id=str(rep.id),
        user_id=user.id,
        actor_email=user.email,
        ip_address=get_client_ip(request),
        details={"format": rep.format, "scope": rep.report_scope, "size_bytes": rep.file_size_bytes},
    )
    db.commit()

    return {
        "id": rep.id,
        "title": rep.title,
        "scope": rep.report_scope,
        "format": rep.format,
        "file_size_bytes": rep.file_size_bytes,
        "summary_stats": rep.summary_stats,
        "created_at": rep.created_at.isoformat() if rep.created_at else None,
    }


@router.get("")
def list_reports(
    user: User = Depends(require_permission("scan:read")),
    db: Session = Depends(get_db),
):
    reports = db.query(Report).order_by(Report.created_at.desc()).limit(100).all()
    return [
        {
            "id": r.id,
            "title": r.title,
            "scope": r.report_scope,
            "format": r.format,
            "scan_id": r.scan_id,
            "bulk_job_id": r.bulk_job_id,
            "file_size_bytes": r.file_size_bytes,
            "summary_stats": r.summary_stats,
            "created_at": r.created_at.isoformat() if r.created_at else None,
        }
        for r in reports
    ]


@router.get("/{report_id}/download")
def download_report(
    report_id: int,
    user: User = Depends(require_permission("scan:read")),
    db: Session = Depends(get_db),
):
    rep = db.query(Report).filter(Report.id == report_id).first()
    if not rep:
        raise HTTPException(status_code=404, detail="Report not found")
    fpath = Path(rep.file_path)
    if not fpath.exists():
        raise HTTPException(status_code=404, detail="Report artifact missing from disk")

    media_map = {
        "pdf": "application/pdf",
        "xlsx": "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
        "csv": "text/csv",
        "json": "application/json",
    }
    return FileResponse(
        path=str(fpath),
        media_type=media_map.get(rep.format, "application/octet-stream"),
        filename=fpath.name,
    )
