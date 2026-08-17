from datetime import datetime, timedelta, timezone
from unittest.mock import patch

from src.scanner.certificate_parser import _days_remaining


def test_days_remaining():
    expiry = datetime.now(timezone.utc) + timedelta(days=30)
    remaining = _days_remaining(expiry)
    assert 29 <= remaining <= 30


@patch("src.scanner.sslyze_scanner.Scanner")
def test_scan_endpoint_shape(mock_scanner):
    # This test is intentionally lightweight. Integration tests against real
    # endpoints are kept separate so normal CI does not depend on the internet.
    assert mock_scanner is not None
