from fastapi import APIRouter, Depends, Query
from sqlalchemy.orm import Session
from src.database.connection import get_db
from src.database.repository import latest_scans, expiring_scans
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
