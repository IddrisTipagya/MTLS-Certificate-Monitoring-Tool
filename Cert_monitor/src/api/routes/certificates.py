from fastapi import APIRouter, Depends, Query
from sqlalchemy.orm import Session
from src.database.connection import get_db
from src.config.settings import get_settings
from src.database.repository import current_scans, expiring_scans, latest_scans
from src.api.schemas import ScanResponse

router = APIRouter(prefix="/certificates", tags=["certificates"])


def to_response(scan):
    return {
        "id": scan.id,
        "host": scan.host,
        "port": scan.port,
        "source": scan.source,
        "status": scan.status,
        "days_remaining": scan.days_remaining,
        "not_after": scan.not_after,
        "issuer": scan.issuer,
        "subject": scan.subject,
        "san_names": scan.san_names,
        "supported_tls_versions": scan.supported_tls_versions,
        "security_findings": scan.security_findings,
        "error_message": scan.error_message,
        "scanned_at": scan.scanned_at,
    }


@router.get("/latest", response_model=list[ScanResponse])
def get_latest(limit: int = Query(default=50, ge=1, le=500), db: Session = Depends(get_db)):
    return [to_response(x) for x in latest_scans(db, limit)]


@router.get("/expiring", response_model=list[ScanResponse])
def get_expiring(days: int = Query(default=30, ge=0, le=3650), db: Session = Depends(get_db)):
    return [to_response(x) for x in expiring_scans(db, days)]


# The five statuses a result can have. The summary always reports all of them.
STATUSES = ("healthy", "warning", "critical", "expired", "error")


@router.get("/current", response_model=list[ScanResponse])
def get_current(db: Session = Depends(get_db)):
    """Newest result for each certificate, most urgent first (used by the dashboard)."""
    return [to_response(x) for x in current_scans(db)]


@router.get("/summary")
def get_summary(db: Session = Depends(get_db)):
    """Counts per status for the dashboard cards, plus the thresholds."""
    settings = get_settings()
    scans = current_scans(db)  # one row per certificate, not the whole history
    by_status = {status: 0 for status in STATUSES}  # start every status at 0
    for scan in scans:
        # Unknown status values are counted as "error" so nothing is lost.
        key = scan.status if scan.status in by_status else "error"
        by_status[key] += 1
    return {
        "total": len(scans),
        "by_status": by_status,
        "warning_days": settings.warning_days,
        "critical_days": settings.critical_days,
        # Time of the most recent scan, or None if nothing was scanned yet.
        "last_scan": max((s.scanned_at for s in scans), default=None),
    }
