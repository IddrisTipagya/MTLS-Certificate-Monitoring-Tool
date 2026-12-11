"""Turn an X.509 certificate into the common result fields.

Used by both scanners:
  - sslyze_scanner (live endpoints) -> parse_certificate(deployment, ...)
  - filescanner   (cert files)      -> parse_x509(cert, ...)
"""
from datetime import datetime, timezone

from cryptography import x509
from cryptography.hazmat.primitives import hashes

# All possible certificate states. "error" means the scan itself failed.
STATUSES = ("healthy", "warning", "critical", "expired", "error")


def _days_remaining(not_after: datetime) -> int:
    """Whole days from now until not_after (negative once expired)."""
    if not_after.tzinfo is None:
        # Naive datetime: X.509 times are UTC, so mark it as UTC.
        not_after = not_after.replace(tzinfo=timezone.utc)
    # // rounds down, so a cert that expired 1 hour ago gives -1 (expired).
    return int((not_after - datetime.now(timezone.utc)).total_seconds() // 86400)


def classify(days: int, warning_days: int, critical_days: int) -> str:
    """Map days remaining to a status, using the configured thresholds."""
    if days < 0:
        return "expired"
    if days <= critical_days:
        return "critical"
    if days <= warning_days:
        return "warning"
    return "healthy"


def _validity(cert: x509.Certificate) -> tuple[datetime, datetime]:
    """Return (not_before, not_after) as timezone-aware UTC datetimes."""
    if hasattr(cert, "not_valid_after_utc"):  # cryptography >= 42
        return cert.not_valid_before_utc, cert.not_valid_after_utc
    # Older cryptography returns naive datetimes. Mark them as UTC.
    return (
        cert.not_valid_before.replace(tzinfo=timezone.utc),
        cert.not_valid_after.replace(tzinfo=timezone.utc),
    )


def _san_names(cert: x509.Certificate) -> list[str]:
    """DNS names from the Subject Alternative Name extension ([] if none)."""
    try:
        san = cert.extensions.get_extension_for_class(x509.SubjectAlternativeName).value
    except x509.ExtensionNotFound:
        return []
    return san.get_values_for_type(x509.DNSName)


def parse_x509(cert: x509.Certificate, warning_days: int, critical_days: int) -> dict:
    """Extract expiry, identity and status fields from one certificate."""
    not_before, not_after = _validity(cert)
    days = _days_remaining(not_after)

    return {
        "not_before": not_before,
        "not_after": not_after,
        "days_remaining": days,
        "issuer": cert.issuer.rfc4514_string(),
        "subject": cert.subject.rfc4514_string(),
        "serial_number": str(cert.serial_number),
        # SHA-256 of the DER bytes. This is the standard certificate fingerprint.
        "fingerprint_sha256": cert.fingerprint(hashes.SHA256()).hex(),
        "san_names": _san_names(cert),
        "status": classify(days, warning_days, critical_days),
    }


def parse_certificate(deployment, warning_days: int, critical_days: int) -> dict:
    """SSLyze helper: parse the leaf (first) cert the server sent."""
    return parse_x509(deployment.received_certificate_chain[0], warning_days, critical_days)
