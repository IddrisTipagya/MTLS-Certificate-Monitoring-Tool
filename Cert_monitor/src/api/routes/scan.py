"""Scan endpoints: scan one host, or run the full scan (targets + cert folder)."""
from fastapi import APIRouter, Depends, HTTPException
from sqlalchemy.orm import Session

from src.api.schemas import ScanRequest, ScanResponse
from src.database.connection import get_db
from src.services.scan_service import run_full_scan, scan_one_endpoint

router = APIRouter(prefix="/scans", tags=["scans"])


@router.post("", response_model=ScanResponse)
def create_scan(request: ScanRequest, db: Session = Depends(get_db)):
    """Scan one live endpoint now."""
    try:
        return scan_one_endpoint(db, request.name or request.host, request.host, request.port)
    except Exception as exc:  # unexpected scanner crash -> HTTP 500 with reason
        raise HTTPException(status_code=500, detail=str(exc)) from exc


@router.post("/run")
def run_scan(endpoints: bool = True, files: bool = True, db: Session = Depends(get_db)):
    """Scan all enabled YAML targets and all files in CERT_FOLDER.

    Used by the dashboard "Scan now" button. ?endpoints=false skips live scans.
    """
    summary = run_full_scan(db, include_endpoints=endpoints, include_files=files)
    return {"count": summary["count"], "results": [ScanResponse.model_validate(r) for r in summary["results"]]}


@router.post("/configured")
def scan_configured_targets(db: Session = Depends(get_db)):
    """Older name kept for compatibility: scan the YAML endpoints only."""
    return run_scan(endpoints=True, files=False, db=db)
