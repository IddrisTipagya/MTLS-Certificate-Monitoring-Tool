from unittest.mock import patch


def test_health(client):
    response = client.get("/api/v1/health")
    assert response.status_code in (200, 503)
    assert "status" in response.json()


@patch("src.api.routes.scan.scan_endpoint")
def test_scan_endpoint(mock_scan, client):
    mock_scan.return_value = {
        "name": "Test",
        "host": "example.com",
        "port": 443,
        "status": "healthy",
        "not_before": None,
        "not_after": None,
        "days_remaining": 100,
        "issuer": "Test CA",
        "subject": "CN=example.com",
        "serial_number": "123",
        "fingerprint_sha256": "abc",
        "san_names": ["example.com"],
        "supported_tls_versions": ["TLSv1.2", "TLSv1.3"],
        "security_findings": [],
        "error_message": None,
        "raw_result": {},
        "scanned_at": None,
    }

    response = client.post(
        "/api/v1/scans",
        json={"name": "Test", "host": "example.com", "port": 443},
    )

    assert response.status_code == 200
    assert response.json()["host"] == "example.com"


def test_latest_empty(client):
    response = client.get("/api/v1/certificates/latest")
    assert response.status_code == 200
    assert response.json() == []
