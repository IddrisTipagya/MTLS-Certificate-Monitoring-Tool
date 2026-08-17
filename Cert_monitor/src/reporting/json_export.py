import json
from datetime import datetime, date
from pathlib import Path
from typing import Any
from src.config.settings import get_settings

settings = get_settings()


def _json_default(value: Any):
    if isinstance(value, (datetime, date)):
        return value.isoformat()
    return str(value)


def write_scan_json(scan: dict, filename: str | None = None) -> Path:
    directory = Path(settings.json_output_dir)
    directory.mkdir(parents=True, exist_ok=True)

    filename = filename or f"{scan['host'].replace(':', '_')}_{scan['port']}.json"
    path = directory / filename
    path.write_text(
        json.dumps(scan, indent=2, default=_json_default),
        encoding="utf-8",
    )
    return path


def write_latest_json(scans: list[dict]) -> Path:
    directory = Path(settings.json_output_dir)
    directory.mkdir(parents=True, exist_ok=True)
    path = directory / "latest_scans.json"
    path.write_text(
        json.dumps(scans, indent=2, default=_json_default),
        encoding="utf-8",
    )
    return path
