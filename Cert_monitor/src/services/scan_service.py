"""One place that runs scans and handles their results.

Flow for every result:
    scanner -> save to database -> write JSON -> send alerts (if needed)

Used by the API (POST /scans, POST /scans/run, the dashboard "Scan now"
button) and can be used by a scheduler later.
"""
from typing import Any

from sqlalchemy.orm import Session

from src.alerts.notifier import send_alerts
from src.config.settings import get_settings, resolve_path
from src.database.repository import save_scan
from src.reporting.json_export import write_latest_json, write_scan_json
from src.scanner.endpoint_discovery import load_targets
from src.scanner.filescanner import scan_certificate_folder
from src.scanner.sslyze_scanner import scan_endpoint


def _store(db: Session, result: dict[str, Any]) -> dict[str, Any]:
    """Save one result to the database and JSON. Return it with its new id."""
    scan = save_scan(db, result)
    result["id"] = scan.id
    result["scanned_at"] = scan.scanned_at
    write_scan_json(result)
    return result


def scan_one_endpoint(db: Session, name: str, host: str, port: int = 443) -> dict[str, Any]:
    """Scan a single host:port, store it and alert if needed."""
    result = _store(db, scan_endpoint(name=name, host=host, port=port))
    send_alerts([result])
    return result


def run_full_scan(db: Session, include_endpoints: bool = True, include_files: bool = True) -> dict[str, Any]:
    """Scan every enabled target in TARGETS_FILE and every cert in CERT_FOLDER.

    Returns {"count": n, "results": [...]}. Alerts go out once, for the batch.
    """
    settings = get_settings()
    results: list[dict[str, Any]] = []

    if include_endpoints:
        for target in load_targets(resolve_path(settings.targets_file)):
            results.append(scan_endpoint(target["name"], target["host"], target["port"]))

    if include_files:
        results.extend(scan_certificate_folder(resolve_path(settings.cert_folder)))

    results = [_store(db, r) for r in results]
    write_latest_json(results)  # one combined file: reports/json/latest_scans.json
    send_alerts(results)  # only warning/critical/expired results trigger alerts
    return {"count": len(results), "results": results}
