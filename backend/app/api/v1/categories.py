import re
from typing import Optional
from fastapi import APIRouter, Depends, HTTPException, Query
from pydantic import BaseModel, Field
from sqlalchemy import func
from sqlalchemy.orm import Session

from app.api.deps import require_permission
from app.core.database import get_db
from app.models.auth import User
from app.models.classification import CategoryDefinition, CategoryRule
from app.models.scan import URLScan

router = APIRouter(prefix="/categories", tags=["150-Category Classification Engine"])


class CategoryCreateRequest(BaseModel):
    name: str = Field(..., min_length=2, max_length=150)
    group_code: str = Field(default="L", max_length=16)
    group_name: str = Field(default="Additional Categories", max_length=128)
    description: str = Field(..., min_length=5)
    severity: str = Field(default="informational")
    risk_weight: float = Field(default=10.0, ge=0.0, le=100.0)
    is_threat: bool = False
    is_restricted: bool = False
    keywords: list[str] = Field(default_factory=list)


class CategoryRuleRequest(BaseModel):
    category_id: int
    rule_name: str = Field(..., min_length=2, max_length=150)
    match_field: str = Field(..., pattern=r"^(domain|url|keyword|regex|tld|metadata)$")
    pattern: str = Field(..., min_length=1, max_length=512)
    confidence_boost: float = Field(default=35.0, ge=5.0, le=90.0)


@router.get("")
def list_categories(
    q: Optional[str] = None,
    group_code: Optional[str] = None,
    threats_only: bool = False,
    restricted_only: bool = False,
    user: User = Depends(require_permission("scan:read")),
    db: Session = Depends(get_db),
):
    query = db.query(CategoryDefinition)
    if q:
        like_q = f"%{q.strip()}%"
        query = query.filter((CategoryDefinition.name.ilike(like_q)) | (CategoryDefinition.description.ilike(like_q)))
    if group_code:
        query = query.filter(CategoryDefinition.group_code == group_code.upper())
    if threats_only:
        query = query.filter(CategoryDefinition.is_threat.is_(True))
    if restricted_only:
        query = query.filter(CategoryDefinition.is_restricted.is_(True))

    cats = query.order_by(CategoryDefinition.id.asc()).all()
    scan_counts = dict(
        db.query(URLScan.primary_category_id, func.count(URLScan.id))
        .group_by(URLScan.primary_category_id)
        .all()
    )

    return {
        "total": len(cats),
        "categories": [
            {
                "id": c.id,
                "slug": c.slug,
                "name": c.name,
                "group_code": c.group_code,
                "group_name": c.group_name,
                "description": c.description,
                "severity": c.severity,
                "risk_weight": c.risk_weight,
                "is_threat": c.is_threat,
                "is_restricted": c.is_restricted,
                "is_active": c.is_active,
                "keywords": c.keywords,
                "matched_scans": scan_counts.get(c.id, 0),
            }
            for c in cats
        ],
    }


@router.post("", status_code=201)
def add_category(
    payload: CategoryCreateRequest,
    user: User = Depends(require_permission("admin:settings")),
    db: Session = Depends(get_db),
):
    slug = re.sub(r"[^a-z0-9]+", "-", payload.name.lower()).strip("-")
    if db.query(CategoryDefinition).filter((CategoryDefinition.name == payload.name) | (CategoryDefinition.slug == slug)).first():
        raise HTTPException(status_code=409, detail="Category with that name already exists")
    max_id = db.query(func.max(CategoryDefinition.id)).scalar() or 150
    cat = CategoryDefinition(
        id=max_id + 1,
        slug=slug,
        name=payload.name,
        group_code=payload.group_code.upper(),
        group_name=payload.group_name,
        description=payload.description,
        severity=payload.severity,
        risk_weight=payload.risk_weight,
        is_threat=payload.is_threat,
        is_restricted=payload.is_restricted,
        is_active=True,
        keywords=payload.keywords,
    )
    db.add(cat)
    db.commit()
    db.refresh(cat)
    return {"id": cat.id, "name": cat.name, "slug": cat.slug}


@router.get("/rules")
def list_category_rules(
    user: User = Depends(require_permission("scan:read")),
    db: Session = Depends(get_db),
):
    rules = db.query(CategoryRule).order_by(CategoryRule.id.desc()).all()
    cat_map = {c.id: c.name for c in db.query(CategoryDefinition).all()}
    return [
        {
            "id": r.id,
            "category_id": r.category_id,
            "category_name": cat_map.get(r.category_id, "Unknown"),
            "rule_name": r.rule_name,
            "match_field": r.match_field,
            "pattern": r.pattern,
            "confidence_boost": r.confidence_boost,
            "is_active": r.is_active,
        }
        for r in rules
    ]


@router.post("/rules", status_code=201)
def create_category_rule(
    payload: CategoryRuleRequest,
    user: User = Depends(require_permission("blocking:manage")),
    db: Session = Depends(get_db),
):
    cat = db.query(CategoryDefinition).filter(CategoryDefinition.id == payload.category_id).first()
    if not cat:
        raise HTTPException(status_code=404, detail="Target category not found")
    rule = CategoryRule(
        category_id=payload.category_id,
        rule_name=payload.rule_name,
        match_field=payload.match_field,
        pattern=payload.pattern,
        confidence_boost=payload.confidence_boost,
        is_active=True,
    )
    db.add(rule)
    db.commit()
    db.refresh(rule)
    return {"id": rule.id, "rule_name": rule.rule_name, "category_name": cat.name}


@router.delete("/rules/{rule_id}")
def delete_category_rule(
    rule_id: int,
    user: User = Depends(require_permission("blocking:manage")),
    db: Session = Depends(get_db),
):
    rule = db.query(CategoryRule).filter(CategoryRule.id == rule_id).first()
    if not rule:
        raise HTTPException(status_code=404, detail="Rule not found")
    db.delete(rule)
    db.commit()
    return {"message": "Category rule deleted"}
