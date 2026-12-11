"""Tests for loading endpoint targets from YAML (no network)."""
from src.scanner.endpoint_discovery import load_targets


def _write(tmp_path, text):
    path = tmp_path / "targets.yaml"
    path.write_text(text)
    return path


def test_enabled_and_disabled(tmp_path):
    path = _write(tmp_path, """
targets:
  - {name: A, host: a.example.test, port: 8443, enabled: true}
  - {name: B, host: b.example.test, port: 443, enabled: false}
""")
    assert load_targets(path) == [{"name": "A", "host": "a.example.test", "port": 8443}]


def test_defaults_port_name_enabled(tmp_path):
    path = _write(tmp_path, """
targets:
  - host: demo.example.test
""")
    assert load_targets(path) == [{"name": "demo.example.test", "host": "demo.example.test", "port": 443}]


def test_port_is_int(tmp_path):
    path = _write(tmp_path, 'targets:\n  - {host: x.example.test, port: "9443"}\n')
    assert load_targets(path)[0]["port"] == 9443


def test_missing_host_skipped(tmp_path):
    path = _write(tmp_path, """
targets:
  - {name: NoHost, port: 443}
  - {name: Ok, host: ok.example.test}
""")
    assert [t["name"] for t in load_targets(path)] == ["Ok"]


def test_missing_file(tmp_path):
    assert load_targets(tmp_path / "missing.yaml") == []


def test_empty_file(tmp_path):
    assert load_targets(_write(tmp_path, "")) == []


def test_empty_targets_list(tmp_path):
    assert load_targets(_write(tmp_path, "targets:\n")) == []
