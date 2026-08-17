from datetime import datetime, timezone
from typing import Any

from sslyze import (
    Scanner,
    ServerScanRequest,
    ServerNetworkLocation,
    ScanCommand,
    ScanCommandAttemptStatusEnum,
    ServerScanStatusEnum,
)

from src.config.settings import get_settings
from src.scanner.certificate_parser import parse_certificate


settings = get_settings()

SCAN_COMMANDS = {
    ScanCommand.CERTIFICATE_INFO,
    ScanCommand.TLS_1_0_CIPHER_SUITES,
    ScanCommand.TLS_1_1_CIPHER_SUITES,
    ScanCommand.TLS_1_2_CIPHER_SUITES,
    ScanCommand.TLS_1_3_CIPHER_SUITES,
    ScanCommand.TLS_COMPRESSION,
    ScanCommand.TLS_FALLBACK_SCSV,
    ScanCommand.HEARTBLEED,
    ScanCommand.ROBOT,
    ScanCommand.OPENSSL_CCS_INJECTION,
    ScanCommand.SESSION_RENEGOTIATION,
}


def _attempt_completed(attempt) -> bool:
    return attempt is not None and attempt.status == ScanCommandAttemptStatusEnum.COMPLETED and attempt.result is not None


def _tls_support(scan_result) -> list[str]:
    checks = [
        ("TLSv1.0", scan_result.tls_1_0_cipher_suites),
        ("TLSv1.1", scan_result.tls_1_1_cipher_suites),
        ("TLSv1.2", scan_result.tls_1_2_cipher_suites),
        ("TLSv1.3", scan_result.tls_1_3_cipher_suites),
    ]
    supported = []
    for name, attempt in checks:
        if _attempt_completed(attempt) and len(attempt.result.accepted_cipher_suites) > 0:
            supported.append(name)
    return supported


def _security_findings(scan_result) -> list[str]:
    findings = []

    if _attempt_completed(scan_result.tls_compression) and scan_result.tls_compression.result.supports_compression:
        findings.append("TLS compression is enabled")

    if _attempt_completed(scan_result.heartbleed) and scan_result.heartbleed.result.is_vulnerable_to_heartbleed:
        findings.append("Heartbleed vulnerability detected")

    if _attempt_completed(scan_result.robot):
        robot = str(scan_result.robot.result.robot_result)
        if "VULNERABLE" in robot:
            findings.append(f"ROBOT issue: {robot}")

    if _attempt_completed(scan_result.openssl_ccs_injection) and scan_result.openssl_ccs_injection.result.is_vulnerable_to_ccs_injection:
        findings.append("OpenSSL CCS injection vulnerability detected")

    if _attempt_completed(scan_result.session_renegotiation):
        if not scan_result.session_renegotiation.result.supports_secure_renegotiation:
            findings.append("Secure renegotiation is not supported")
        if scan_result.session_renegotiation.result.is_vulnerable_to_client_renegotiation_dos:
            findings.append("Client renegotiation DoS condition detected")

    if _attempt_completed(scan_result.tls_fallback_scsv):
        if not scan_result.tls_fallback_scsv.result.supports_fallback_scsv:
            findings.append("TLS_FALLBACK_SCSV is not supported")

    return findings


def scan_endpoint(name: str, host: str, port: int = 443) -> dict[str, Any]:
    request = ServerScanRequest(
        server_location=ServerNetworkLocation(hostname=host, port=port),
        scan_commands=SCAN_COMMANDS,
    )

    scanner = Scanner(
        per_server_concurrent_connections_limit=5,
        concurrent_server_scans_limit=10,
    )
    scanner.queue_scans([request])

    result = next(scanner.get_results())
    now = datetime.now(timezone.utc)

    output = {
        "name": name or host,
        "host": host,
        "port": port,
        "scanned_at": now,
        "status": "error",
        "not_before": None,
        "not_after": None,
        "days_remaining": None,
        "issuer": None,
        "subject": None,
        "serial_number": None,
        "fingerprint_sha256": None,
        "san_names": [],
        "supported_tls_versions": [],
        "security_findings": [],
        "error_message": None,
        "raw_result": None,
    }

    if result.scan_status == ServerScanStatusEnum.ERROR_NO_CONNECTIVITY:
        output["error_message"] = str(result.connectivity_error_trace)
        return output

    if not result.scan_result:
        output["error_message"] = "SSLyze returned no scan result."
        return output

    scan_result = result.scan_result
    cert_attempt = scan_result.certificate_info

    if _attempt_completed(cert_attempt):
        cert = parse_certificate(
            cert_attempt.result.certificate_deployments[0],
            settings.warning_days,
            settings.critical_days,
        )
        output.update(cert)

    output["supported_tls_versions"] = _tls_support(scan_result)
    output["security_findings"] = _security_findings(scan_result)

    if output["status"] == "error" and output["not_after"] is not None:
        output["status"] = "healthy"

    # Keep the normalized JSON small and dashboard-friendly.
    # The full SSLyze object can be exported separately later if required.
    output["raw_result"] = {
        "server": host,
        "port": port,
        "scan_status": str(result.scan_status),
        "connectivity_status": str(result.connectivity_status),
    }

    return output
