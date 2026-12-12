from datetime import datetime, timezone
from sqlalchemy import Boolean, DateTime, Float, ForeignKey, Index, Integer, JSON, String, Text
from sqlalchemy.orm import Mapped, mapped_column, relationship
from app.core.database import Base


def utcnow() -> datetime:
    return datetime.now(timezone.utc)


class Domain(Base):
    __tablename__ = "domains"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    domain_name: Mapped[str] = mapped_column(String(255), unique=True, nullable=False, index=True)
    tld: Mapped[str] = mapped_column(String(64), default="", nullable=False, index=True)
    registrar: Mapped[str | None] = mapped_column(String(255), nullable=True)
    registration_date: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    domain_age_days: Mapped[int | None] = mapped_column(Integer, nullable=True)
    nameservers: Mapped[list] = mapped_column(JSON, default=list, nullable=False)
    is_homograph: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
    typosquat_target: Mapped[str | None] = mapped_column(String(255), nullable=True)
    tld_reputation: Mapped[str] = mapped_column(String(32), default="neutral", nullable=False)
    reputation_score: Mapped[float] = mapped_column(Float, default=50.0, nullable=False)
    whois_raw: Mapped[dict] = mapped_column(JSON, default=dict, nullable=False)
    last_analyzed_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, nullable=False)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, nullable=False)

    dns_records = relationship("DNSRecord", back_populates="domain", cascade="all, delete-orphan")
    ssl_infos = relationship("SSLInfo", back_populates="domain", cascade="all, delete-orphan")


class IPIntelligence(Base):
    __tablename__ = "ip_intelligence"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    ip_address: Mapped[str] = mapped_column(String(64), unique=True, nullable=False, index=True)
    ip_version: Mapped[int] = mapped_column(Integer, default=4, nullable=False)
    asn: Mapped[str | None] = mapped_column(String(64), nullable=True)
    as_org: Mapped[str | None] = mapped_column(String(255), nullable=True)
    isp: Mapped[str | None] = mapped_column(String(255), nullable=True)
    country_code: Mapped[str | None] = mapped_column(String(16), nullable=True)
    country_name: Mapped[str | None] = mapped_column(String(128), nullable=True)
    city: Mapped[str | None] = mapped_column(String(128), nullable=True)
    is_private: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
    is_proxy_or_vpn: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
    abuse_score: Mapped[float | None] = mapped_column(Float, nullable=True)
    reputation_status: Mapped[str] = mapped_column(String(32), default="unknown", nullable=False)
    raw_intel: Mapped[dict] = mapped_column(JSON, default=dict, nullable=False)
    last_checked_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, nullable=False)


class DNSRecord(Base):
    __tablename__ = "dns_records"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    domain_id: Mapped[int] = mapped_column(ForeignKey("domains.id", ondelete="CASCADE"), nullable=False, index=True)
    record_type: Mapped[str] = mapped_column(String(16), nullable=False, index=True)
    value: Mapped[str] = mapped_column(Text, nullable=False)
    ttl: Mapped[int | None] = mapped_column(Integer, nullable=True)
    observed_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, nullable=False)

    domain = relationship("Domain", back_populates="dns_records")


class SSLInfo(Base):
    __tablename__ = "ssl_info"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    domain_id: Mapped[int] = mapped_column(ForeignKey("domains.id", ondelete="CASCADE"), nullable=False, index=True)
    hostname: Mapped[str] = mapped_column(String(255), nullable=False, index=True)
    has_https: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
    is_valid: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
    issuer: Mapped[str | None] = mapped_column(String(255), nullable=True)
    subject: Mapped[str | None] = mapped_column(String(255), nullable=True)
    serial_number: Mapped[str | None] = mapped_column(String(128), nullable=True)
    tls_version: Mapped[str | None] = mapped_column(String(32), nullable=True)
    valid_from: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    valid_until: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    days_remaining: Mapped[int | None] = mapped_column(Integer, nullable=True)
    san_domains: Mapped[list] = mapped_column(JSON, default=list, nullable=False)
    error_message: Mapped[str | None] = mapped_column(String(512), nullable=True)
    checked_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, nullable=False)

    domain = relationship("Domain", back_populates="ssl_infos")


class URLScan(Base):
    __tablename__ = "url_scans"
    __table_args__ = (
        Index("ix_url_scans_normalized_hash", "url_hash"),
        Index("ix_url_scans_status_created", "verdict_status", "created_at"),
    )

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    submitted_url: Mapped[str] = mapped_column(Text, nullable=False)
    normalized_url: Mapped[str] = mapped_column(Text, nullable=False)
    url_hash: Mapped[str] = mapped_column(String(64), nullable=False, index=True)
    scheme: Mapped[str] = mapped_column(String(16), nullable=False)
    hostname: Mapped[str] = mapped_column(String(255), nullable=False, index=True)
    domain_name: Mapped[str] = mapped_column(String(255), nullable=False, index=True)
    resolved_ip: Mapped[str | None] = mapped_column(String(64), nullable=True, index=True)
    domain_id: Mapped[int | None] = mapped_column(ForeignKey("domains.id", ondelete="SET NULL"), nullable=True)
    ip_intel_id: Mapped[int | None] = mapped_column(ForeignKey("ip_intelligence.id", ondelete="SET NULL"), nullable=True)
    user_id: Mapped[int | None] = mapped_column(ForeignKey("users.id", ondelete="SET NULL"), nullable=True, index=True)
    bulk_job_id: Mapped[int | None] = mapped_column(ForeignKey("background_jobs.id", ondelete="SET NULL"), nullable=True, index=True)

    verdict_status: Mapped[str] = mapped_column(String(32), default="unknown", nullable=False)  # safe | suspicious | malicious | unknown
    risk_score: Mapped[float] = mapped_column(Float, default=0.0, nullable=False, index=True)
    risk_level: Mapped[str] = mapped_column(String(32), default="Low Risk", nullable=False)
    confidence_score: Mapped[float] = mapped_column(Float, default=0.0, nullable=False)
    analysis_completeness: Mapped[float] = mapped_column(Float, default=0.0, nullable=False)
    primary_category_id: Mapped[int | None] = mapped_column(ForeignKey("category_definitions.id", ondelete="SET NULL"), nullable=True)
    is_blocked: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
    block_reason: Mapped[str | None] = mapped_column(String(512), nullable=True)
    cache_hit: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
    scan_duration_ms: Mapped[float] = mapped_column(Float, default=0.0, nullable=False)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, nullable=False, index=True)

    result = relationship("ScanResult", back_populates="scan", uselist=False, cascade="all, delete-orphan")
    classifications = relationship("URLClassification", back_populates="scan", cascade="all, delete-orphan")
    vendor_responses = relationship("VendorResponse", back_populates="scan", cascade="all, delete-orphan")


class ScanResult(Base):
    __tablename__ = "scan_results"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    scan_id: Mapped[int] = mapped_column(ForeignKey("url_scans.id", ondelete="CASCADE"), unique=True, nullable=False)
    final_url: Mapped[str | None] = mapped_column(Text, nullable=True)
    redirect_chain: Mapped[list] = mapped_column(JSON, default=list, nullable=False)
    http_status: Mapped[int | None] = mapped_column(Integer, nullable=True)
    page_title: Mapped[str | None] = mapped_column(String(512), nullable=True)
    page_description: Mapped[str | None] = mapped_column(Text, nullable=True)
    content_type: Mapped[str | None] = mapped_column(String(128), nullable=True)
    is_shortened_url: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
    suspicious_params: Mapped[list] = mapped_column(JSON, default=list, nullable=False)
    subdomain_depth: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    phishing_indicators: Mapped[list] = mapped_column(JSON, default=list, nullable=False)
    malware_indicators: Mapped[list] = mapped_column(JSON, default=list, nullable=False)
    adult_indicators: Mapped[list] = mapped_column(JSON, default=list, nullable=False)
    risk_reasons: Mapped[list] = mapped_column(JSON, default=list, nullable=False)
    vendor_summary: Mapped[dict] = mapped_column(JSON, default=dict, nullable=False)
    network_details: Mapped[dict] = mapped_column(JSON, default=dict, nullable=False)
    ssrf_blocked: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
    fetch_error: Mapped[str | None] = mapped_column(String(512), nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, nullable=False)

    scan = relationship("URLScan", back_populates="result")


class CachedReputation(Base):
    __tablename__ = "cached_reputation"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    url_hash: Mapped[str] = mapped_column(String(64), unique=True, nullable=False, index=True)
    normalized_url: Mapped[str] = mapped_column(Text, nullable=False)
    domain_name: Mapped[str] = mapped_column(String(255), nullable=False, index=True)
    last_scan_id: Mapped[int] = mapped_column(ForeignKey("url_scans.id", ondelete="CASCADE"), nullable=False)
    verdict_status: Mapped[str] = mapped_column(String(32), nullable=False)
    risk_score: Mapped[float] = mapped_column(Float, nullable=False)
    primary_category_name: Mapped[str] = mapped_column(String(150), default="Unknown or Unclassified", nullable=False)
    payload: Mapped[dict] = mapped_column(JSON, default=dict, nullable=False)
    expires_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False, index=True)
    updated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, onupdate=utcnow, nullable=False)
