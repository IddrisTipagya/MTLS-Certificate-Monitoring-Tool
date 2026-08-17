import os
import pytest

from src.scanner.sslyze_scanner import scan_endpoint


@pytest.mark.integration
@pytest.mark.skipif(
    os.getenv("RUN_INTEGRATION_TESTS") != "1",
    reason="Set RUN_INTEGRATION_TESTS=1 to run live internet scans.",
)
def test_google_live():
    result = scan_endpoint("Google", "google.com", 443)
    assert result["host"] == "google.com"
    assert result["status"] in {"healthy", "warning", "critical", "expired", "error"}
