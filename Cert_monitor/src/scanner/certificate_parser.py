from datetime import datetime, timezone
import hashlib


def _days_remaining(not_after: datetime) -> int:
    if not_after.tzinfo:
        not_after = not_after.replace(tzinfo=timezone.utc)
    return int((not_after - datetime.now(timezone.utc)).total_seconds() // 86400)


def parse_certificate(deployment, warning_days: int, critical_days: int) -> dict:
    cert = deployment.received_certificate_chain[0]

    not_before = getattr(cert, "not_valid_before_utc", cert.not_valid_before.replace(tzinfo=timezone.utc))
    not_after = getattr(cert, "not_valid_after_utc", cert.not_valid_after.replace(tzinfo=timezone.utc))

    try:
        san = cert.extensions.get_extension_for_class(
            __import__("cryptography.x509", fromlist=["SubjectAlternativeName"]).SubjectAlternativeName
        ).value
        san_names = san.get_values_for_type(
            __import__("cryptography.x509", fromlist=["DNSName"]).DNSName
        )
    except Exception:
        san_names = []

    days = _days_remaining(not_after)

    if days < 0:
        status = "expired"
    elif days <= critical_days:
        status = "critical"
    elif days <= warning_days:
        status = "warning"
    else:
        status = "healthy"

    return {
        "not_before": not_before,
        "not_after": not_after,
        "days_remaining": days,
        "issuer": cert.issuer.rfc4514_string(),
        "subject": cert.subject.rfc4514_string(),
        "serial_number": str(cert.serial_number),
        "fingerprint_sha256": cert.fingerprint(hashlib.sha256()).hex(),
        "san_names": san_names,
        "status": status,
    }
