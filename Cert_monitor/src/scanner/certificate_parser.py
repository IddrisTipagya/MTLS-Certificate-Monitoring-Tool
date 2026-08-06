from datetime import datetime, timezone

def parse_certificate_info(scan_result):
    """Extract certificate details from a SSLyze ServerScanResult."""
    cert_info = scan_result.certificate_info
    result = {}
    if cert_info.status == ScanCommandResultStatus.COMPLETED:
        deployments = cert_info.result.certificate_deployments
        if deployments:
            # Assume leaf certificate is first in the chain
            leaf_cert = deployments[0].received_certificate_chain[0]
            result["subject"] = leaf_cert.subject.rfc4514_string()
            result["issuer"] = leaf_cert.issuer.rfc4514_string()
            result["serial"] = hex(leaf_cert.serial_number)
            exp = leaf_cert.not_valid_after_utc   # datetime with UTC tz
            result["expires_at"] = exp
            # Compute days remaining
            result["days_remaining"] = (exp - datetime.now(timezone.utc)).days
    return result
