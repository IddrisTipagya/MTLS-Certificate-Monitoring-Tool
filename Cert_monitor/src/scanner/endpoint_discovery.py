"""Load the list of endpoints (host:port) to scan from a YAML file.

Expected format (see config/targets.yaml):

    targets:
      - name: Example
        host: example.com
        port: 443
        enabled: true
"""
import logging
from pathlib import Path
from typing import Any

import yaml

logger = logging.getLogger(__name__)

DEFAULT_PORT = 443  # standard HTTPS port


def load_targets(path: Path) -> list[dict[str, Any]]:
    """Return enabled targets as [{"name", "host", "port"}]."""
    path = Path(path)
    if not path.is_file():
        logger.warning("Targets file not found: %s", path)
        return []

    # safe_load only builds plain data (dicts, lists, strings); it never runs code.
    data = yaml.safe_load(path.read_text(encoding="utf-8")) or {}
    entries = data.get("targets") if isinstance(data, dict) else None
    if not entries:  # empty file or no "targets:" list
        logger.warning("No targets defined in %s", path)
        return []

    targets = []
    for entry in entries:
        if not isinstance(entry, dict):  # ignore malformed lines
            logger.warning("Skipping invalid target entry: %r", entry)
            continue
        if not entry.get("enabled", True):  # enabled defaults to true
            continue
        host = str(entry.get("host") or "").strip()
        if not host:
            logger.warning("Skipping target without a host: %r", entry)
            continue
        targets.append({
            "name": entry.get("name") or host,  # name defaults to the host
            "host": host,
            "port": int(entry.get("port") or DEFAULT_PORT),  # port defaults to 443
        })
    return targets
