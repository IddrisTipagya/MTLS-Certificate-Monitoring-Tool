"""Scan certificate files on disk (PEM, CRT, CER, DER).

Each certificate becomes one result in the common format (see result.py),
so file results look exactly like endpoint results to the rest of the app.
"""
import logging
from pathlib import Path
from typing import Any

from cryptography import x509

from src.config.settings import BASE_DIR, get_settings
from src.scanner.certificate_parser import parse_x509
from src.scanner.result import SOURCE_FILE, empty_result

logger = logging.getLogger(__name__)

# File extensions we treat as certificate files (compared in lower case).
CERT_EXTENSIONS = {".pem", ".crt", ".cer", ".der"}

# Marker found in every PEM certificate. Used to detect PEM vs DER by content.
PEM_MARKER = b"-----BEGIN CERTIFICATE-----"


def _display_path(path: Path) -> str:
    """Path relative to the project root if possible, else the absolute path."""
    absolute = path.resolve()
    try:
        return str(absolute.relative_to(BASE_DIR))
    except ValueError:  # file is outside the project folder
        return str(absolute)


def _load_certificates(data: bytes) -> tuple[str, list[x509.Certificate]]:
    """Decide the format from the file content and load all certificates.

    Returns ("PEM" or "DER", [certificates]). Raises ValueError if invalid.
    """
    if PEM_MARKER in data:
        # PEM text; may hold several certificates (a bundle or chain).
        return "PEM", x509.load_pem_x509_certificates(data)
    # No PEM marker: try binary DER (always exactly one certificate).
    return "DER", [x509.load_der_x509_certificate(data)]


def scan_certificate_file(path: Path) -> list[dict[str, Any]]:
    """Return one result per certificate in the file.

    A file that cannot be read or parsed gives ONE result with status "error".
    This function never raises.
    """
    path = Path(path)
    settings = get_settings()  # read thresholds now, so changes apply without restart
    host = _display_path(path)  # for files, "host" holds the file path

    error = None
    try:
        data = path.read_bytes()
    except OSError as exc:  # missing file, no permission, ...
        error = f"Could not read file {path.name}: {exc}"
    else:
        try:
            file_format, certs = _load_certificates(data)
        except Exception as exc:  # bad PEM or bad DER content
            error = f"{path.name} is not a valid PEM or DER certificate ({exc})"

    if error:
        result = empty_result(path.name, host, port=0, source=SOURCE_FILE)  # status stays "error"
        result["error_message"] = error
        result["raw_result"] = {"file": host, "format": None, "index": None}
        logger.warning("Certificate file error: %s", result["error_message"])
        return [result]

    results = []
    for index, cert in enumerate(certs, start=1):
        # Bundles get "#1", "#2", ... so each certificate has its own name.
        name = f"{path.name}#{index}" if len(certs) > 1 else path.name
        # The dashboard groups results by host, so each cert in a bundle needs
        # its own host too. Otherwise one cert would hide the others.
        cert_host = f"{host}#{index}" if len(certs) > 1 else host
        result = empty_result(name, cert_host, port=0, source=SOURCE_FILE)
        try:
            # Fill in expiry, subject, issuer, fingerprint, SANs and status.
            result.update(parse_x509(cert, settings.warning_days, settings.critical_days))
        except Exception as exc:  # very unusual certificate the parser cannot handle
            result["status"] = "error"
            result["error_message"] = f"Could not parse certificate {name}: {exc}"
        result["raw_result"] = {"file": host, "format": file_format, "index": index}
        results.append(result)
    return results


def scan_certificate_folder(folder: Path) -> list[dict[str, Any]]:
    """Return one common-format result per certificate found in folder (recursive)."""
    folder = Path(folder)
    if not folder.is_dir():
        logger.warning("Certificate folder not found: %s", folder)
        return []

    # All files in the folder and sub-folders with a certificate extension,
    # sorted so the order is the same on every run.
    files = sorted(
        p for p in folder.rglob("*")
        if p.is_file() and p.suffix.lower() in CERT_EXTENSIONS
    )

    results: list[dict[str, Any]] = []
    for path in files:
        results.extend(scan_certificate_file(path))  # one file can hold several certs
    return results
