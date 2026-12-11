"""Write scan results as JSON files in JSON_OUTPUT_DIR."""
import json
import re
from datetime import date, datetime
from pathlib import Path
from typing import Any

from src.config.settings import get_settings, resolve_path


def _json_default(value: Any):
    """Teach json.dumps how to write dates (ISO 8601 text)."""
    if isinstance(value, (datetime, date)):
        return value.isoformat()
    return str(value)


def _output_dir() -> Path:
    # Read settings at call time, so tests can point it at a temp folder.
    directory = resolve_path(get_settings().json_output_dir)
    directory.mkdir(parents=True, exist_ok=True)
    return directory


def _safe_name(text: str) -> str:
    """Turn a host or file path into a safe file name (no / : etc.)."""
    return re.sub(r"[^A-Za-z0-9._-]+", "_", text).strip("_")


def write_scan_json(scan: dict, filename: str | None = None) -> Path:
    """One file per target, e.g. example.com_443.json (overwritten each scan)."""
    if filename is None:
        prefix = "file_" if scan.get("source") == "file" else ""
        filename = f"{prefix}{_safe_name(str(scan['host']))}_{scan['port']}.json"
    path = _output_dir() / filename
    path.write_text(json.dumps(scan, indent=2, default=_json_default), encoding="utf-8")
    return path


def write_latest_json(scans: list[dict]) -> Path:
    """All results of the last full scan in one file: latest_scans.json."""
    path = _output_dir() / "latest_scans.json"
    path.write_text(json.dumps(scans, indent=2, default=_json_default), encoding="utf-8")
    return path
