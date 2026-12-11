"""Live internet scans. Skipped unless RUN_INTEGRATION_TESTS=1.

scan_endpoint() returns a FLAT dict (see src/scanner/result.py):
result["host"], result["status"], result["not_after"], ... It has no
"hostname" key and no nested "certificate" key.
"""
import os

import pytest

from src.scanner.sslyze_scanner import scan_endpoint

pytestmark = [
    pytest.mark.integration,
    pytest.mark.skipif(
        os.getenv("RUN_INTEGRATION_TESTS") != "1",
        reason="Set RUN_INTEGRATION_TESTS=1 to run live internet scans.",
    ),
]


@pytest.mark.parametrize(
    "name,host,port",
    [
        ("Google", "google.com", 443),
        ("GitHub", "github.com", 443),
        ("Cloudflare", "cloudflare.com", 443),
        ("Microsoft", "microsoft.com", 443),
    ],
)
def test_public_endpoints(name, host, port):
    result = scan_endpoint(name, host, port)

    assert result["source"] == "endpoint"
    assert result["host"] == host
    assert result["port"] == port
    # Show the scanner error in the test output if the scan failed.
    assert result["status"] in {"healthy", "warning", "critical", "expired"}, result["error_message"]
    assert result["subject"]
    assert result["issuer"]
    assert result["not_before"] and result["not_after"]
    assert result["days_remaining"] is not None
    assert len(result["fingerprint_sha256"]) == 64  # SHA-256 = 32 bytes = 64 hex chars
    assert result["supported_tls_versions"]


def test_unreachable_host_returns_error():
    """A bad host gives status "error", not an exception."""
    result = scan_endpoint("Bad", "does-not-exist.invalid", 443)
    assert result["status"] == "error"
    assert result["error_message"]
