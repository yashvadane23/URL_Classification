import csv
import io
from datetime import datetime, timezone
from typing import List, Optional
from fastapi import APIRouter, Depends, HTTPException, Query, Request
from fastapi.responses import PlainTextResponse
from pydantic import BaseModel, Field
from sqlalchemy.orm import Session

from app.api.deps import get_client_ip, require_permission
from app.core.database import get_db
from app.models.auth import User
from app.models.blocking import (
    AllowlistEntry,
    BlockingAuditLog,
    BlockingRule,
    BlocklistEntry,
    FalsePositiveReport,
)
from app.models.classification import CategoryDefinition
from app.models.scan import URLScan
from app.services.blocking_service import evaluate_blocking_policy, log_blocking_event
from app.services.url_processor import validate_and_normalize_url

router = APIRouter(prefix="/blocking", tags=["URL Blocking Engine"])


class BlockingRuleCreate(BaseModel):
    name: str = Field(..., min_length=2, max_length=150)
    rule_type: str = Field(..., pattern=r"^(malicious|phishing|suspicious_domain|adult_18_plus|category|custom_pattern)$")
    match_pattern: str = Field(default="*", max_length=512)
    action: str = Field(default="block", pattern=r"^(block|warn|allow)$")
    priority: int = Field(default=100, ge=1, le=9999)
    is_enabled: bool = True
    notes: str = Field(default="", max_length=500)


class ListEntryRequest(BaseModel):
    pattern: str = Field(..., min_length=2, max_length=512)
    entry_type: str = Field(default="domain", pattern=r"^(url|domain|ip)$")
    category_tag: str = Field(default="malicious", max_length=64)
    reason: str = Field(default="", max_length=512)
    is_override: bool = False


class FalsePositiveCreate(BaseModel):
    url: str = Field(..., min_length=3)
    scan_id: Optional[int] = None
    reason: str = Field(..., min_length=5, max_length=1000)


class FalsePositiveResolve(BaseModel):
    status: str = Field(..., pattern=r"^(approved_override|rejected)$")
    resolution_notes: str = Field(default="", max_length=1000)


class EvaluateRequest(BaseModel):
    url: str


@router.get("/rules")
def list_rules(
    user: User = Depends(require_permission("scan:read")),
    db: Session = Depends(get_db),
):
    rules = db.query(BlockingRule).order_by(BlockingRule.priority.asc(), BlockingRule.id.asc()).all()
    return [
        {
            "id": r.id,
            "name": r.name,
            "rule_type": r.rule_type,
            "match_pattern": r.match_pattern,
            "action": r.action,
            "priority": r.priority,
            "is_enabled": r.is_enabled,
            "enforcement_target": r.enforcement_target,
            "enforcement_confirmed": r.enforcement_confirmed,
            "notes": r.notes,
        }
        for r in rules
    ]


@router.post("/rules", status_code=201)
def create_rule(
    payload: BlockingRuleCreate,
    request: Request,
    user: User = Depends(require_permission("blocking:manage")),
    db: Session = Depends(get_db),
):
    rule = BlockingRule(
        name=payload.name,
        rule_type=payload.rule_type,
        match_pattern=payload.match_pattern,
        action=payload.action,
        priority=payload.priority,
        is_enabled=payload.is_enabled,
        enforcement_target="local_policy_engine",
        enforcement_confirmed=True,
        notes=payload.notes,
        created_by=user.id,
    )
    db.add(rule)
    db.flush()
    log_blocking_event(
        db,
        action="rule.create",
        target=rule.name,
        decision=rule.action,
        enforcement_confirmed=True,
        actor_user_id=user.id,
        details={"rule_id": rule.id, "rule_type": rule.rule_type, "ip": get_client_ip(request)},
    )
    db.commit()
    db.refresh(rule)
    return {"id": rule.id, "name": rule.name, "is_enabled": rule.is_enabled}


@router.patch("/rules/{rule_id}/toggle")
def toggle_rule(
    rule_id: int,
    user: User = Depends(require_permission("blocking:manage")),
    db: Session = Depends(get_db),
):
    rule = db.query(BlockingRule).filter(BlockingRule.id == rule_id).first()
    if not rule:
        raise HTTPException(status_code=404, detail="Rule not found")
    rule.is_enabled = not rule.is_enabled
    log_blocking_event(
        db,
        action="rule.toggle",
        target=rule.name,
        decision="enabled" if rule.is_enabled else "disabled",
        enforcement_confirmed=True,
        actor_user_id=user.id,
        details={"rule_id": rule.id},
    )
    db.commit()
    return {"id": rule.id, "is_enabled": rule.is_enabled}


@router.delete("/rules/{rule_id}")
def delete_rule(
    rule_id: int,
    user: User = Depends(require_permission("blocking:manage")),
    db: Session = Depends(get_db),
):
    rule = db.query(BlockingRule).filter(BlockingRule.id == rule_id).first()
    if not rule:
        raise HTTPException(status_code=404, detail="Rule not found")
    db.delete(rule)
    db.commit()
    return {"message": "Rule deleted"}


@router.get("/allowlist")
def list_allowlist(
    user: User = Depends(require_permission("scan:read")),
    db: Session = Depends(get_db),
):
    return [
        {
            "id": e.id,
            "pattern": e.pattern,
            "entry_type": e.entry_type,
            "reason": e.reason,
            "is_override": e.is_override,
            "created_at": e.created_at.isoformat() if e.created_at else None,
        }
        for e in db.query(AllowlistEntry).order_by(AllowlistEntry.created_at.desc()).all()
    ]


@router.post("/allowlist", status_code=201)
def add_allowlist(
    payload: ListEntryRequest,
    user: User = Depends(require_permission("blocking:manage")),
    db: Session = Depends(get_db),
):
    pat = payload.pattern.strip().lower()
    if db.query(AllowlistEntry).filter(AllowlistEntry.pattern == pat).first():
        raise HTTPException(status_code=409, detail="Pattern already exists in allowlist")
    entry = AllowlistEntry(
        pattern=pat,
        entry_type=payload.entry_type,
        reason=payload.reason,
        is_override=payload.is_override,
        created_by=user.id,
    )
    db.add(entry)
    log_blocking_event(
        db,
        action="allowlist.add",
        target=pat,
        decision="allow",
        enforcement_confirmed=True,
        actor_user_id=user.id,
        details={"is_override": payload.is_override, "reason": payload.reason},
    )
    db.commit()
    db.refresh(entry)
    return {"id": entry.id, "pattern": entry.pattern}


@router.delete("/allowlist/{entry_id}")
def delete_allowlist(
    entry_id: int,
    user: User = Depends(require_permission("blocking:manage")),
    db: Session = Depends(get_db),
):
    entry = db.query(AllowlistEntry).filter(AllowlistEntry.id == entry_id).first()
    if not entry:
        raise HTTPException(status_code=404, detail="Allowlist entry not found")
    db.delete(entry)
    db.commit()
    return {"message": "Allowlist entry removed"}


@router.get("/blocklist")
def list_blocklist(
    user: User = Depends(require_permission("scan:read")),
    db: Session = Depends(get_db),
):
    return [
        {
            "id": e.id,
            "pattern": e.pattern,
            "entry_type": e.entry_type,
            "category_tag": e.category_tag,
            "reason": e.reason,
            "enforcement_status": e.enforcement_status,
            "is_active": e.is_active,
            "created_at": e.created_at.isoformat() if e.created_at else None,
        }
        for e in db.query(BlocklistEntry).order_by(BlocklistEntry.created_at.desc()).all()
    ]


@router.post("/blocklist", status_code=201)
def add_blocklist(
    payload: ListEntryRequest,
    user: User = Depends(require_permission("blocking:manage")),
    db: Session = Depends(get_db),
):
    pat = payload.pattern.strip().lower()
    if db.query(BlocklistEntry).filter(BlocklistEntry.pattern == pat).first():
        raise HTTPException(status_code=409, detail="Pattern already exists in blocklist")
    entry = BlocklistEntry(
        pattern=pat,
        entry_type=payload.entry_type,
        category_tag=payload.category_tag,
        reason=payload.reason,
        enforcement_status="applied_local",
        is_active=True,
        created_by=user.id,
    )
    db.add(entry)
    log_blocking_event(
        db,
        action="blocklist.add",
        target=pat,
        decision="block",
        enforcement_confirmed=True,
        actor_user_id=user.id,
        details={"category_tag": payload.category_tag, "reason": payload.reason},
    )
    db.commit()
    db.refresh(entry)
    return {"id": entry.id, "pattern": entry.pattern}


@router.delete("/blocklist/{entry_id}")
def delete_blocklist(
    entry_id: int,
    user: User = Depends(require_permission("blocking:manage")),
    db: Session = Depends(get_db),
):
    entry = db.query(BlocklistEntry).filter(BlocklistEntry.id == entry_id).first()
    if not entry:
        raise HTTPException(status_code=404, detail="Blocklist entry not found")
    db.delete(entry)
    db.commit()
    return {"message": "Blocklist entry removed"}


@router.post("/evaluate")
def evaluate_url_policy(
    payload: EvaluateRequest,
    user: User = Depends(require_permission("scan:read")),
    db: Session = Depends(get_db),
):
    try:
        info = validate_and_normalize_url(payload.url)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc

    latest_scan = (
        db.query(URLScan)
        .filter(URLScan.url_hash == info.url_hash)
        .order_by(URLScan.created_at.desc())
        .first()
    )
    verdict = latest_scan.verdict_status if latest_scan else "unknown"
    cat_id = latest_scan.primary_category_id if latest_scan else None
    cat_obj = db.query(CategoryDefinition).filter(CategoryDefinition.id == cat_id).first() if cat_id else None
    result = evaluate_blocking_policy(
        db,
        url=info.normalized_url,
        domain=info.domain_name,
        resolved_ip=latest_scan.resolved_ip if latest_scan else None,
        verdict_status=verdict,
        primary_category_id=cat_id,
        primary_group_code=cat_obj.group_code if cat_obj else None,
        is_restricted_category=cat_obj.is_restricted if cat_obj else False,
        actor_user_id=user.id,
    )
    return {"url": info.normalized_url, "domain": info.domain_name, **result}


@router.get("/extension/check")
def browser_extension_check(
    url: str = Query(..., min_length=3),
    db: Session = Depends(get_db),
):
    """Lightweight policy-evaluation endpoint for browser extension integrations."""
    try:
        info = validate_and_normalize_url(url)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc

    latest_scan = (
        db.query(URLScan)
        .filter(URLScan.url_hash == info.url_hash)
        .order_by(URLScan.created_at.desc())
        .first()
    )
    cat_id = latest_scan.primary_category_id if latest_scan else None
    cat_obj = db.query(CategoryDefinition).filter(CategoryDefinition.id == cat_id).first() if cat_id else None
    ev = evaluate_blocking_policy(
        db,
        url=info.normalized_url,
        domain=info.domain_name,
        resolved_ip=latest_scan.resolved_ip if latest_scan else None,
        verdict_status=latest_scan.verdict_status if latest_scan else "unknown",
        primary_category_id=cat_id,
        primary_group_code=cat_obj.group_code if cat_obj else None,
        is_restricted_category=cat_obj.is_restricted if cat_obj else False,
    )
    return {
        "normalized_url": info.normalized_url,
        "domain": info.domain_name,
        "action": ev["action"],
        "is_blocked": ev["is_blocked"],
        "reason": ev["reason"],
        "verdict_status": latest_scan.verdict_status if latest_scan else "unknown",
        "risk_score": latest_scan.risk_score if latest_scan else None,
    }


@router.get("/export/rules-json")
def export_blocking_policy_json(
    user: User = Depends(require_permission("scan:read")),
    db: Session = Depends(get_db),
):
    rules = db.query(BlockingRule).order_by(BlockingRule.priority.asc()).all()
    allow = db.query(AllowlistEntry).all()
    block = db.query(BlocklistEntry).all()
    return {
        "rules": [
            {
                "name": r.name,
                "rule_type": r.rule_type,
                "match_pattern": r.match_pattern,
                "action": r.action,
                "priority": r.priority,
                "is_enabled": r.is_enabled,
            }
            for r in rules
        ],
        "allowlist": [{"pattern": a.pattern, "entry_type": a.entry_type, "reason": a.reason} for a in allow],
        "blocklist": [{"pattern": b.pattern, "entry_type": b.entry_type, "category_tag": b.category_tag, "reason": b.reason} for b in block],
    }


@router.get("/export/dns-blocklist", response_class=PlainTextResponse)
def export_dns_blocklist(
    format: str = Query("hosts", pattern=r"^(hosts|rpz|csv)$"),
    user: User = Depends(require_permission("scan:read")),
    db: Session = Depends(get_db),
):
    entries = db.query(BlocklistEntry).filter(BlocklistEntry.is_active.is_(True)).all()
    blocked_scans = db.query(URLScan).filter(URLScan.is_blocked.is_(True)).limit(500).all()
    domains = sorted({e.pattern for e in entries if e.entry_type == "domain"} | {s.domain_name for s in blocked_scans})

    if format == "csv":
        buf = io.StringIO()
        w = csv.writer(buf)
        w.writerow(["domain", "policy"])
        for d in domains:
            w.writerow([d, "block"])
        return buf.getvalue()
    if format == "rpz":
        lines = ["; THREATCHECK Response Policy Zone (RPZ) Export", "$TTL 60"]
        for d in domains:
            lines.append(f"{d}. CNAME .")
        return "\n".join(lines)
    lines = ["# THREATCHECK DNS Blocking Profile (Hosts / Mobile DNS Compatible)"]
    for d in domains:
        lines.append(f"0.0.0.0 {d}")
    return "\n".join(lines)


@router.get("/false-positives")
def list_false_positives(
    user: User = Depends(require_permission("scan:read")),
    db: Session = Depends(get_db),
):
    rows = db.query(FalsePositiveReport).order_by(FalsePositiveReport.created_at.desc()).limit(100).all()
    return [
        {
            "id": r.id,
            "url": r.url,
            "scan_id": r.scan_id,
            "reason": r.reason,
            "status": r.status,
            "resolution_notes": r.resolution_notes,
            "created_at": r.created_at.isoformat() if r.created_at else None,
            "reviewed_at": r.reviewed_at.isoformat() if r.reviewed_at else None,
        }
        for r in rows
    ]


@router.post("/false-positives", status_code=201)
def submit_false_positive(
    payload: FalsePositiveCreate,
    user: User = Depends(require_permission("scan:create")),
    db: Session = Depends(get_db),
):
    fp = FalsePositiveReport(
        url=payload.url,
        scan_id=payload.scan_id,
        reported_by=user.id,
        reason=payload.reason,
        status="pending",
    )
    db.add(fp)
    db.commit()
    db.refresh(fp)
    return {"id": fp.id, "status": fp.status}


@router.post("/false-positives/{fp_id}/resolve")
def resolve_false_positive(
    fp_id: int,
    payload: FalsePositiveResolve,
    user: User = Depends(require_permission("blocking:manage")),
    db: Session = Depends(get_db),
):
    fp = db.query(FalsePositiveReport).filter(FalsePositiveReport.id == fp_id).first()
    if not fp:
        raise HTTPException(status_code=404, detail="False positive report not found")

    fp.status = payload.status
    fp.resolution_notes = payload.resolution_notes
    fp.reviewed_by = user.id
    fp.reviewed_at = datetime.now(timezone.utc)

    if payload.status == "approved_override":
        try:
            info = validate_and_normalize_url(fp.url)
            pat = info.domain_name
        except ValueError:
            pat = fp.url.strip().lower()
        if not db.query(AllowlistEntry).filter(AllowlistEntry.pattern == pat).first():
            db.add(
                AllowlistEntry(
                    pattern=pat,
                    entry_type="domain",
                    reason=f"Authorized FP override #{fp.id}: {payload.resolution_notes or fp.reason}",
                    is_override=True,
                    created_by=user.id,
                )
            )
        log_blocking_event(
            db,
            action="override.approved",
            target=pat,
            decision="allow",
            enforcement_confirmed=True,
            actor_user_id=user.id,
            details={"fp_id": fp.id},
        )

    db.commit()
    return {"id": fp.id, "status": fp.status}


@router.get("/audit-logs")
def blocking_audit_logs(
    user: User = Depends(require_permission("scan:read")),
    db: Session = Depends(get_db),
):
    logs = db.query(BlockingAuditLog).order_by(BlockingAuditLog.created_at.desc()).limit(100).all()
    return [
        {
            "id": l.id,
            "action": l.action,
            "target": l.target,
            "decision": l.decision,
            "enforcement_confirmed": l.enforcement_confirmed,
            "details": l.details,
            "created_at": l.created_at.isoformat() if l.created_at else None,
        }
        for l in logs
    ]
