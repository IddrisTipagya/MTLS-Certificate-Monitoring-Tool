"""Dashboard page, /certificates/current and /certificates/summary. No network."""
from unittest.mock import patch

from src.database.repository import current_scans, save_scan

PREFIX = "/api/v1"
STATUSES = {"healthy", "warning", "critical", "expired", "error"}


def fake_result(host, status, days, port=443, source="endpoint", name=None):
    """A minimal common-format result dict with fake data."""
    return {
        "name": name or host,
        "source": source,
        "host": host,
        "port": port,
        "status": status,
        "days_remaining": days,
        "not_after": None,
        "issuer": "CN=Fake Test CA,O=Example",
        "subject": f"CN={host}",
        "san_names": [host],
        "supported_tls_versions": [],
        "security_findings": [],
        "error_message": "connection refused" if status == "error" else None,
        "raw_result": {},
    }


def seed(db):
    """Store a small, known set of fake results."""
    save_scan(db, fake_result("old.example.test", "healthy", 200))  # first scan ...
    save_scan(db, fake_result("old.example.test", "critical", 5))  # ... latest scan wins
    save_scan(db, fake_result("ok.example.test", "healthy", 90))
    save_scan(db, fake_result("warn.example.test", "warning", 20))
    save_scan(db, fake_result("/certs/fake.pem", "expired", -3, port=0, source="file", name="fake.pem"))
    save_scan(db, fake_result("down.example.test", "error", None))


def test_dashboard_page(client):
    response = client.get("/")
    assert response.status_code == 200
    assert response.headers["content-type"].startswith("text/html")
    assert "Scan now" in response.text
    assert "__API_PREFIX__" not in response.text  # placeholder was replaced
    assert "__APP_NAME__" not in response.text
    assert f'"{PREFIX}"' in response.text  # the real prefix is in the JS
    assert 'href="/assets/app.css"' in response.text  # Tailwind stylesheet linked
    assert "autoScanDone" in response.text  # scan starts by itself when the page opens


def test_stylesheet_and_fonts_are_served_without_login(anon_client):
    # The login page needs the CSS before anyone is logged in.
    css = anon_client.get("/assets/app.css")
    assert css.status_code == 200
    assert css.headers["content-type"].startswith("text/css")
    assert "fonts/ibm-plex-sans-latin-400-normal.woff2" in css.text  # local font, no CDN
    font = anon_client.get("/assets/fonts/ibm-plex-sans-latin-400-normal.woff2")
    assert font.status_code == 200


def test_html_templates_are_not_served_as_static_files(anon_client):
    # Only the assets folder is public; the raw page templates are not.
    assert anon_client.get("/assets/dashboard.html").status_code == 404
    assert anon_client.get("/assets/../dashboard.html").status_code == 404


def test_summary_empty(client):
    body = client.get(f"{PREFIX}/certificates/summary").json()
    assert body["total"] == 0
    assert body["by_status"] == {s: 0 for s in STATUSES}
    assert body["last_scan"] is None
    assert body["warning_days"] == 30
    assert body["critical_days"] == 15


def test_current_empty(client):
    response = client.get(f"{PREFIX}/certificates/current")
    assert response.status_code == 200
    assert response.json() == []


def test_current_order_and_dedup(client, db):
    seed(db)
    rows = client.get(f"{PREFIX}/certificates/current").json()

    # 6 rows saved, but old.example.test was scanned twice -> 5 current rows.
    assert len(rows) == 5
    assert [r["host"] for r in rows] == [
        "/certs/fake.pem",  # -3 days
        "old.example.test",  # 5 days (latest scan, not the old 200)
        "warn.example.test",  # 20 days
        "ok.example.test",  # 90 days
        "down.example.test",  # None -> last
    ]
    assert rows[1]["status"] == "critical"
    assert rows[0]["source"] == "file" and rows[0]["port"] == 0
    assert rows[-1]["days_remaining"] is None


def test_current_scans_repository(db):
    seed(db)
    hosts = [s.host for s in current_scans(db)]
    assert hosts.count("old.example.test") == 1


def test_summary_counts(client, db):
    seed(db)
    body = client.get(f"{PREFIX}/certificates/summary").json()
    assert body["total"] == 5
    assert body["by_status"] == {
        "healthy": 1,  # only ok.example.test; old.example.test is now critical
        "warning": 1,
        "critical": 1,
        "expired": 1,
        "error": 1,
    }
    assert body["last_scan"] is not None


@patch("src.services.scan_service.scan_certificate_folder")
def test_scan_now_without_endpoints(mock_folder, client):
    """What the "Scan now" button does (checkbox unchecked): files only."""
    mock_folder.return_value = [
        fake_result("/certs/demo.pem", "warning", 25, port=0, source="file", name="demo.pem")
    ]
    response = client.post(f"{PREFIX}/scans/run", params={"endpoints": "false"})
    assert response.status_code == 200
    assert response.json()["count"] == 1

    # The new result shows up in the dashboard data.
    summary = client.get(f"{PREFIX}/certificates/summary").json()
    assert summary["by_status"]["warning"] == 1


def test_bundle_certs_are_all_shown(client, tmp_path):
    """Regression: both certs of a 2-cert PEM bundle must appear on the dashboard."""
    from unittest.mock import patch

    from scripts.generate_sample_certs import generate_sample_certs

    generate_sample_certs(tmp_path)  # fresh fake certs, including bundle.pem
    with patch("src.services.scan_service.get_settings") as fake_settings:
        fake_settings.return_value.cert_folder = str(tmp_path)
        fake_settings.return_value.targets_file = str(tmp_path / "none.yaml")
        scan = client.post("/api/v1/scans/run", params={"endpoints": "false"}).json()

    summary = client.get("/api/v1/certificates/summary").json()
    assert summary["total"] == scan["count"]  # nothing hidden by de-duplication
    hosts = [r["host"] for r in client.get("/api/v1/certificates/current").json()]
    assert sum(h.endswith(("bundle.pem#1", "bundle.pem#2")) for h in hosts) == 2
