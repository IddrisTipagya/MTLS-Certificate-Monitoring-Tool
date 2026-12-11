"""Database tables (SQLAlchemy ORM). Works on SQLite and MySQL."""
from datetime import datetime, timezone
from sqlalchemy import Boolean, DateTime, Integer, String, Text, ForeignKey, JSON
from sqlalchemy.orm import DeclarativeBase, Mapped, mapped_column, relationship


def utcnow():
    return datetime.now(timezone.utc)


class Base(DeclarativeBase):
    pass


class MonitoredTarget(Base):
    """One thing we monitor: an endpoint (host:port) or a certificate file."""
    __tablename__ = "monitored_targets"

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    name: Mapped[str] = mapped_column(String(255), nullable=False)
    host: Mapped[str] = mapped_column(String(255), nullable=False, index=True)
    port: Mapped[int] = mapped_column(Integer, default=443, nullable=False)
    enabled: Mapped[bool] = mapped_column(Boolean, default=True, nullable=False)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, nullable=False)

    scans: Mapped[list["ScanResult"]] = relationship(back_populates="target")


class ScanResult(Base):
    """One scan of one target. A new row is added on every scan (history)."""
    __tablename__ = "scan_results"

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    target_id: Mapped[int | None] = mapped_column(ForeignKey("monitored_targets.id"), nullable=True, index=True)
    host: Mapped[str] = mapped_column(String(255), nullable=False, index=True)
    port: Mapped[int] = mapped_column(Integer, nullable=False)  # 0 for files
    # "endpoint" (live TLS server) or "file" (certificate file; host = file path)
    source: Mapped[str] = mapped_column(String(20), default="endpoint", nullable=False)
    status: Mapped[str] = mapped_column(String(30), nullable=False, index=True)

    not_before: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    not_after: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    days_remaining: Mapped[int | None] = mapped_column(Integer)

    issuer: Mapped[str | None] = mapped_column(Text)
    subject: Mapped[str | None] = mapped_column(Text)
    serial_number: Mapped[str | None] = mapped_column(String(512))
    fingerprint_sha256: Mapped[str | None] = mapped_column(String(128))
    san_names: Mapped[list | None] = mapped_column(JSON)

    supported_tls_versions: Mapped[list | None] = mapped_column(JSON)
    security_findings: Mapped[list | None] = mapped_column(JSON)
    raw_result: Mapped[dict | None] = mapped_column(JSON)

    error_message: Mapped[str | None] = mapped_column(Text)
    scanned_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, nullable=False, index=True)

    target: Mapped[MonitoredTarget | None] = relationship(back_populates="scans")


class AlertHistory(Base):
    """Log of alerts sent (reserved for future use)."""
    __tablename__ = "alert_history"

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    scan_id: Mapped[int | None] = mapped_column(ForeignKey("scan_results.id"), nullable=True)
    channel: Mapped[str] = mapped_column(String(30), nullable=False)
    alert_type: Mapped[str] = mapped_column(String(50), nullable=False)
    message: Mapped[str] = mapped_column(Text, nullable=False)
    status: Mapped[str] = mapped_column(String(30), nullable=False)
    sent_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, nullable=False)
