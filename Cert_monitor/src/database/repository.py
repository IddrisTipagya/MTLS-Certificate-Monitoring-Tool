"""Read/write helpers for scan results."""
from datetime import datetime, timezone
from sqlalchemy import select
from sqlalchemy.orm import Session
from src.database.models import MonitoredTarget, ScanResult


def get_or_create_target(db: Session, name: str, host: str, port: int) -> MonitoredTarget:
    target = db.scalar(
        select(MonitoredTarget).where(
            MonitoredTarget.host == host,
            MonitoredTarget.port == port,
        )
    )
    if target:
        if name and target.name != name:
            target.name = name
        return target

    target = MonitoredTarget(name=name or host, host=host, port=port, enabled=True)
    db.add(target)
    db.flush()
    return target


def save_scan(db: Session, data: dict) -> ScanResult:
    """Store one common-format result dict as a new ScanResult row."""
    target = get_or_create_target(db, data["name"], data["host"], data["port"])

    scan = ScanResult(
        target_id=target.id,
        host=data["host"],
        port=data["port"],
        source=data.get("source", "endpoint"),
        status=data["status"],
        not_before=data.get("not_before"),
        not_after=data.get("not_after"),
        days_remaining=data.get("days_remaining"),
        issuer=data.get("issuer"),
        subject=data.get("subject"),
        serial_number=data.get("serial_number"),
        fingerprint_sha256=data.get("fingerprint_sha256"),
        san_names=data.get("san_names"),
        supported_tls_versions=data.get("supported_tls_versions"),
        security_findings=data.get("security_findings"),
        raw_result=data.get("raw_result"),
        error_message=data.get("error_message"),
        scanned_at=datetime.now(timezone.utc),
    )
    db.add(scan)
    db.commit()
    db.refresh(scan)
    return scan


def latest_scans(db: Session, limit: int = 50) -> list[ScanResult]:
    return list(
        db.scalars(
            select(ScanResult)
            .order_by(ScanResult.scanned_at.desc())
            .limit(limit)
        )
    )


def expiring_scans(db: Session, days: int = 30) -> list[ScanResult]:
    return list(
        db.scalars(
            select(ScanResult)
            .where(
                ScanResult.days_remaining.is_not(None),
                ScanResult.days_remaining <= days,
            )
            .order_by(ScanResult.days_remaining.asc())
        )
    )
