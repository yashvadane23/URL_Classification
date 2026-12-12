from datetime import datetime, timezone
from sqlalchemy import Boolean, DateTime, Float, ForeignKey, Integer, JSON, String, Text
from sqlalchemy.orm import Mapped, mapped_column, relationship
from app.core.database import Base


def utcnow() -> datetime:
    return datetime.now(timezone.utc)


class CategoryDefinition(Base):
    __tablename__ = "category_definitions"

    id: Mapped[int] = mapped_column(Integer, primary_key=True)  # Explicit 1..150+
    slug: Mapped[str] = mapped_column(String(100), unique=True, nullable=False, index=True)
    name: Mapped[str] = mapped_column(String(150), unique=True, nullable=False, index=True)
    group_code: Mapped[str] = mapped_column(String(16), nullable=False, index=True)
    group_name: Mapped[str] = mapped_column(String(128), nullable=False)
    description: Mapped[str] = mapped_column(Text, nullable=False)
    severity: Mapped[str] = mapped_column(String(32), default="informational", nullable=False)  # critical | high | medium | low | informational
    risk_weight: Mapped[float] = mapped_column(Float, default=0.0, nullable=False)
    is_threat: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
    is_restricted: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
    is_active: Mapped[bool] = mapped_column(Boolean, default=True, nullable=False)
    keywords: Mapped[list] = mapped_column(JSON, default=list, nullable=False)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, nullable=False)

    rules = relationship("CategoryRule", back_populates="category", cascade="all, delete-orphan")


class CategoryRule(Base):
    __tablename__ = "category_rules"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    category_id: Mapped[int] = mapped_column(ForeignKey("category_definitions.id", ondelete="CASCADE"), nullable=False, index=True)
    rule_name: Mapped[str] = mapped_column(String(150), nullable=False)
    match_field: Mapped[str] = mapped_column(String(64), nullable=False)  # domain | url | keyword | regex | tld | metadata
    pattern: Mapped[str] = mapped_column(String(512), nullable=False)
    confidence_boost: Mapped[float] = mapped_column(Float, default=35.0, nullable=False)
    is_active: Mapped[bool] = mapped_column(Boolean, default=True, nullable=False)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, nullable=False)

    category = relationship("CategoryDefinition", back_populates="rules")


class URLClassification(Base):
    __tablename__ = "url_classifications"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    scan_id: Mapped[int] = mapped_column(ForeignKey("url_scans.id", ondelete="CASCADE"), nullable=False, index=True)
    category_id: Mapped[int] = mapped_column(ForeignKey("category_definitions.id", ondelete="CASCADE"), nullable=False, index=True)
    is_primary: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
    confidence: Mapped[float] = mapped_column(Float, default=0.0, nullable=False)
    detection_source: Mapped[str] = mapped_column(String(128), nullable=False)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, nullable=False)

    scan = relationship("URLScan", back_populates="classifications")
    category = relationship("CategoryDefinition")
    evidence_items = relationship("ClassificationEvidence", back_populates="classification", cascade="all, delete-orphan")


class ClassificationEvidence(Base):
    __tablename__ = "classification_evidence"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    classification_id: Mapped[int] = mapped_column(ForeignKey("url_classifications.id", ondelete="CASCADE"), nullable=False, index=True)
    evidence_type: Mapped[str] = mapped_column(String(64), nullable=False)  # url_structure | domain_reputation | threat_feed | dns | ssl | metadata | redirect | vendor
    source: Mapped[str] = mapped_column(String(128), nullable=False)
    signal: Mapped[str] = mapped_column(Text, nullable=False)
    weight: Mapped[float] = mapped_column(Float, default=10.0, nullable=False)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, nullable=False)

    classification = relationship("URLClassification", back_populates="evidence_items")
