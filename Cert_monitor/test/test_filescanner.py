"""Tests for the certificate file scanner, using freshly generated FAKE certs."""
import importlib.util
from pathlib import Path

import pytest

from src.scanner.filescanner import scan_certificate_file, scan_certificate_folder
from src.scanner.result import SOURCE_FILE, empty_result

# Load scripts/generate_sample_certs.py (scripts/ is not a package).
_SCRIPT = Path(__file__).resolve().parents[1] / "scripts" / "generate_sample_certs.py"
_spec = importlib.util.spec_from_file_location("generate_sample_certs", _SCRIPT)
_module = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(_module)
generate_sample_certs = _module.generate_sample_certs


@pytest.fixture()
def cert_dir(tmp_path):
    """New demo certs in a temp folder, so statuses are always up to date."""
    generate_sample_certs(tmp_path)
    return tmp_path


@pytest.fixture()
def by_name(cert_dir):
    """Scan results keyed by result name."""
    return {r["name"]: r for r in scan_certificate_folder(cert_dir)}


@pytest.mark.parametrize(
    "name, status",
    [
        ("healthy.pem", "healthy"),
        ("warning.crt", "warning"),
        ("critical.cer", "critical"),
        ("expired.der", "expired"),
        ("san-multi.pem", "healthy"),
    ],
)
def test_status_detected(by_name, name, status):
    assert by_name[name]["status"] == status


def test_all_formats_parse(by_name):
    # PEM in .pem/.crt, DER in .cer/.der: format is detected by content.
    assert by_name["healthy.pem"]["raw_result"]["format"] == "PEM"
    assert by_name["warning.crt"]["raw_result"]["format"] == "PEM"
    assert by_name["critical.cer"]["raw_result"]["format"] == "DER"
    assert by_name["expired.der"]["raw_result"]["format"] == "DER"
    for name in ("healthy.pem", "warning.crt", "critical.cer", "expired.der"):
        assert by_name[name]["error_message"] is None
        assert by_name[name]["not_after"] is not None


def test_days_remaining_roughly_right(by_name):
    assert by_name["warning.crt"]["days_remaining"] == 25
    assert by_name["critical.cer"]["days_remaining"] == 7
    assert by_name["expired.der"]["days_remaining"] == -10


def test_san_names_extracted(by_name):
    assert set(by_name["san-multi.pem"]["san_names"]) == {
        "demo.example.test", "www.example.test", "api.example.test", "*.example.test",
    }


def test_bundle_gives_one_result_per_cert(cert_dir):
    results = scan_certificate_file(cert_dir / "bundle.pem")
    assert [r["name"] for r in results] == ["bundle.pem#1", "bundle.pem#2"]
    assert [r["raw_result"]["index"] for r in results] == [1, 2]
    assert "Demo Root CA" in results[1]["subject"]


def test_not_a_cert_gives_error(cert_dir):
    results = scan_certificate_file(cert_dir / "not_a_cert.pem")  # must not raise
    assert len(results) == 1
    assert results[0]["status"] == "error"
    assert "not_a_cert.pem" in results[0]["error_message"]


def test_missing_file_gives_error(tmp_path):
    results = scan_certificate_file(tmp_path / "nope.pem")
    assert len(results) == 1 and results[0]["status"] == "error"


def test_other_extensions_ignored(cert_dir):
    (cert_dir / "notes.txt").write_text("not scanned")
    names = {r["name"] for r in scan_certificate_folder(cert_dir)}
    assert "notes.txt" not in names
    # 6 cert files + 1 extra cert in the bundle = 8 results (incl. the error one)
    assert len(names) == 8


def test_subfolders_and_uppercase_extensions(cert_dir):
    sub = cert_dir / "sub"
    sub.mkdir()
    (sub / "COPY.PEM").write_bytes((cert_dir / "healthy.pem").read_bytes())
    names = [r["name"] for r in scan_certificate_folder(cert_dir)]
    assert "COPY.PEM" in names


def test_missing_folder_returns_empty(tmp_path):
    assert scan_certificate_folder(tmp_path / "does_not_exist") == []


def test_common_result_format(cert_dir):
    expected_keys = set(empty_result("x", "x", 0, SOURCE_FILE))
    for r in scan_certificate_folder(cert_dir):
        assert set(r) == expected_keys
        assert r["source"] == "file"
        assert r["port"] == 0
        if r["status"] != "error":
            fp = r["fingerprint_sha256"]
            assert len(fp) == 64 and all(c in "0123456789abcdef" for c in fp)


def test_generator_writes_no_private_keys(cert_dir):
    for path in cert_dir.iterdir():
        assert b"PRIVATE KEY" not in path.read_bytes()
        assert path.suffix != ".key"
