from datetime import datetime, timezone
from sqlalchemy import Boolean, DateTime, Float, ForeignKey, Integer, JSON, String, Text
from sqlalchemy.orm import Mapped, mapped_column, relationship
from app.core.database import Base


def utcnow() -> datetime:
    return datetime.now(timezone.utc)


class Vendor(Base):
    __tablename__ = "vendors"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    slug: Mapped[str] = mapped_column(String(100), unique=True, nullable=False, index=True)
    name: Mapped[str] = mapped_column(String(150), nullable=False, index=True)
    vendor_group: Mapped[str] = mapped_column(String(64), nullable=False, index=True)  # A..K
    vendor_category: Mapped[str] = mapped_column(String(128), nullable=False)
    supports_url_reputation: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
    integration_availability: Mapped[str] = mapped_column(String(64), nullable=False)  # public_free | freemium_api | enterprise_api | feed_only | telemetry_only | unsupported_url_api
    official_api_available: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
    requires_subscription: Mapped[bool] = mapped_column(Boolean, default=True, nullable=False)
    auth_requirements: Mapped[str] = mapped_column(String(128), default="API Key", nullable=False)
    supported_capabilities: Mapped[list] = mapped_column(JSON, default=list, nullable=False)
    api_base_url: Mapped[str | None] = mapped_column(String(512), nullable=True)
    docs_url: Mapped[str | None] = mapped_column(String(512), nullable=True)
    reliability_weight: Mapped[float] = mapped_column(Float, default=1.0, nullable=False)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, nullable=False)

    integration = relationship("VendorIntegration", back_populates="vendor", uselist=False, cascade="all, delete-orphan")


class VendorIntegration(Base):
    __tablename__ = "vendor_integrations"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    vendor_id: Mapped[int] = mapped_column(ForeignKey("vendors.id", ondelete="CASCADE"), unique=True, nullable=False)
    is_enabled: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
    is_configured: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
    encrypted_api_key: Mapped[str] = mapped_column(Text, default="", nullable=False)
    encrypted_api_secret: Mapped[str] = mapped_column(Text, default="", nullable=False)
    extra_config: Mapped[dict] = mapped_column(JSON, default=dict, nullable=False)
    timeout_seconds: Mapped[float] = mapped_column(Float, default=5.0, nullable=False)
    rate_limit_per_min: Mapped[int] = mapped_column(Integer, default=60, nullable=False)
    connection_health: Mapped[str] = mapped_column(String(32), default="unconfigured", nullable=False)  # healthy | degraded | error | unconfigured | not_supported
    last_successful_check: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    last_error: Mapped[str | None] = mapped_column(String(512), nullable=True)
    avg_response_time_ms: Mapped[float] = mapped_column(Float, default=0.0, nullable=False)
    total_requests: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    successful_requests: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    failed_requests: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    updated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, onupdate=utcnow, nullable=False)

    vendor = relationship("Vendor", back_populates="integration")


class VendorResponse(Base):
    __tablename__ = "vendor_responses"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    scan_id: Mapped[int] = mapped_column(ForeignKey("url_scans.id", ondelete="CASCADE"), nullable=False, index=True)
    vendor_id: Mapped[int] = mapped_column(ForeignKey("vendors.id", ondelete="CASCADE"), nullable=False, index=True)
    verdict: Mapped[str] = mapped_column(String(32), nullable=False)  # Clean | Malicious | Suspicious | Phishing | Malware | Spam | Unknown | Not Supported | Not Configured | API Error | Rate Limited
    confidence: Mapped[float] = mapped_column(Float, default=0.0, nullable=False)
    detection_details: Mapped[str] = mapped_column(Text, default="", nullable=False)
    response_time_ms: Mapped[float] = mapped_column(Float, default=0.0, nullable=False)
    integration_status: Mapped[str] = mapped_column(String(32), nullable=False)
    raw_excerpt: Mapped[dict] = mapped_column(JSON, default=dict, nullable=False)
    checked_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, nullable=False)

    scan = relationship("URLScan", back_populates="vendor_responses")
    vendor = relationship("Vendor")


class VendorRequestLog(Base):
    __tablename__ = "vendor_request_logs"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    vendor_id: Mapped[int] = mapped_column(ForeignKey("vendors.id", ondelete="CASCADE"), nullable=False, index=True)
    target: Mapped[str] = mapped_column(String(512), nullable=False)
    status_code: Mapped[int | None] = mapped_column(Integer, nullable=True)
    verdict: Mapped[str] = mapped_column(String(32), nullable=False)
    response_time_ms: Mapped[float] = mapped_column(Float, default=0.0, nullable=False)
    error_message: Mapped[str | None] = mapped_column(String(512), nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, nullable=False, index=True)

    vendor = relationship("Vendor")
