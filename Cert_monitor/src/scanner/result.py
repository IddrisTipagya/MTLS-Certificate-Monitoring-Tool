"""The common result format shared by every scanner.

Both the endpoint scanner and the file scanner return a dict with exactly
these keys. Everything after the scan uses it: the database, the JSON export,
the API, the dashboard and the alerts.
"""
from datetime import datetime, timezone
from typing import Any

SOURCE_ENDPOINT = "endpoint"  # live TLS server (host:port)
SOURCE_FILE = "file"  # certificate file on disk


def empty_result(name: str, host: str, port: int, source: str) -> dict[str, Any]:
    """Start a result with status "error". The scanner fills in the rest.

    For files: host = file path, port = 0.
    """
    return {
        "name": name or host,  # display name
        "source": source,  # "endpoint" or "file"
        "host": host,  # hostname, or file path for files
        "port": port,  # TCP port, 0 for files
        "scanned_at": datetime.now(timezone.utc),
        "status": "error",  # healthy | warning | critical | expired | error
        "not_before": None,
        "not_after": None,
        "days_remaining": None,
        "issuer": None,
        "subject": None,
        "serial_number": None,
        "fingerprint_sha256": None,
        "san_names": [],
        "supported_tls_versions": [],  # endpoints only
        "security_findings": [],  # endpoints only
        "error_message": None,
        "raw_result": None,
    }
