"""One place that runs scans and handles their results.

Flow for every result:
    scanner -> save to database -> write JSON -> send alerts (if needed)

Used by the API (POST /scans, POST /scans/run, the dashboard "Scan now"
button) and can be used by a scheduler later.
"""
import logging
from concurrent.futures import ThreadPoolExecutor
from typing import Any

from sqlalchemy.orm import Session

from src.alerts.notifier import send_alerts
from src.config.settings import get_settings, resolve_path
from src.database.repository import save_scan
from src.reporting.json_export import write_latest_json, write_scan_json
from src.scanner.endpoint_discovery import load_targets
from src.scanner.filescanner import scan_certificate_folder
from src.scanner.result import SOURCE_ENDPOINT, empty_result
from src.scanner.sslyze_scanner import scan_endpoint

logger = logging.getLogger(__name__)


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


def _scan_target_safely(target: dict) -> dict[str, Any]:
    """Scan one target. If the scanner crashes, return an "error" result instead.

    This way one broken target can never stop the other scans.
    """
    try:
        return scan_endpoint(target["name"], target["host"], target["port"])
    except Exception as exc:  # unexpected scanner crash
        logger.exception("Scan of %s:%s crashed.", target["host"], target["port"])
        result = empty_result(target["name"], target["host"], target["port"], SOURCE_ENDPOINT)
        result["error_message"] = f"Scanner crashed: {type(exc).__name__}: {exc}"
        return result


def scan_endpoints_parallel(targets: list[dict], max_workers: int) -> list[dict[str, Any]]:
    """Scan all endpoints at the same time instead of one after another.

    Most of a scan is waiting for the network, so threads work well here.
    Total time = about the slowest target, not the sum of all targets.
    Results come back in the same order as `targets`.
    """
    if not targets:
        return []
    workers = max(1, min(max_workers, len(targets)))  # never more threads than targets
    with ThreadPoolExecutor(max_workers=workers, thread_name_prefix="scan") as pool:
        return list(pool.map(_scan_target_safely, targets))  # map keeps the order


def run_full_scan(db: Session, include_endpoints: bool = True, include_files: bool = True) -> dict[str, Any]:
    """Scan every enabled target in TARGETS_FILE and every cert in CERT_FOLDER.

    Returns {"count": n, "results": [...]}. Alerts go out once, for the batch.
    """
    settings = get_settings()
    results: list[dict[str, Any]] = []

    if include_endpoints:
        targets = load_targets(resolve_path(settings.targets_file))
        # Network scans run in parallel (SCAN_WORKERS at a time).
        results.extend(scan_endpoints_parallel(targets, settings.scan_workers))

    if include_files:
        results.extend(scan_certificate_folder(resolve_path(settings.cert_folder)))

    # Database writes stay in this one thread: a DB session is not thread-safe.
    results = [_store(db, r) for r in results]
    write_latest_json(results)  # one combined file: reports/json/latest_scans.json
    send_alerts(results)  # only warning/critical/expired results trigger alerts
    return {"count": len(results), "results": results}
