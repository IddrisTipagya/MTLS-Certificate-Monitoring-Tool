from fastapi import APIRouter, Depends, HTTPException
from sqlalchemy.orm import Session
from src.api.schemas import ScanRequest, ScanResponse
from src.database.connection import get_db
from src.database.repository import save_scan
from src.scanner.sslyze_scanner import scan_endpoint
from src.reporting.json_export import write_scan_json
from src.alerts.teams_alert import send_teams_alert
from src.config.settings import get_settings

router = APIRouter(prefix="/scans", tags=["scans"])
settings = get_settings()


@router.post("", response_model=ScanResponse)
def create_scan(request: ScanRequest, db: Session = Depends(get_db)):
    try:
        result = scan_endpoint(
            name=request.name or request.host,
            host=request.host,
            port=request.port,
        )
    except Exception as exc:
        raise HTTPException(status_code=500, detail=str(exc)) from exc

    scan = save_scan(db, result)
    result["id"] = scan.id
    result["scanned_at"] = scan.scanned_at

    write_scan_json(result)

    if result["status"] in {"warning", "critical", "expired"}:
        message = (
            f"Certificate alert: {result['host']}:{result['port']} | "
            f"status={result['status']} | days_remaining={result['days_remaining']} | "
            f"expiry={result['not_after']}"
        )
        send_teams_alert("SSL Certificate Expiry Alert", message)

    return scan


@router.post("/configured")
def scan_configured_targets(db: Session = Depends(get_db)):
    from pathlib import Path
    import yaml

    path = Path(settings.targets_file)
    if not path.exists():
        raise HTTPException(status_code=404, detail=f"Targets file not found: {path}")

    config = yaml.safe_load(path.read_text(encoding="utf-8")) or {}
    targets = [t for t in config.get("targets", []) if t.get("enabled", True)]

    results = []
    for target in targets:
        result = scan_endpoint(
            name=target.get("name", target["host"]),
            host=target["host"],
            port=int(target.get("port", 443)),
        )
        scan = save_scan(db, result)
        result["id"] = scan.id
        result["scanned_at"] = scan.scanned_at
        write_scan_json(result)
        results.append(result)

    from src.reporting.json_export import write_latest_json
    write_latest_json(results)

    return {"count": len(results), "results": results}
