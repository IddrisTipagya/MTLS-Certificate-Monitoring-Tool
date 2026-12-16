"""Parallel endpoint scanning in scan_service. The scanner is mocked: no network."""
import threading
import time
from unittest.mock import patch

from src.scanner.result import empty_result
from src.services import scan_service

TARGETS = [{"name": f"t{i}", "host": f"t{i}.example.test", "port": 443 + i} for i in range(5)]


def slow_fake_scan(name, host, port):
    """Pretend each scan takes 0.3 s of network waiting."""
    time.sleep(0.3)
    result = empty_result(name, host, port, "endpoint")
    result["status"] = "healthy"
    return result


def test_endpoints_are_scanned_in_parallel():
    with patch.object(scan_service, "scan_endpoint", side_effect=slow_fake_scan):
        start = time.perf_counter()
        results = scan_service.scan_endpoints_parallel(TARGETS, max_workers=8)
        elapsed = time.perf_counter() - start
    # One after another would take 5 x 0.3 = 1.5 s. In parallel: about 0.3 s.
    assert elapsed < 1.0
    assert [r["name"] for r in results] == ["t0", "t1", "t2", "t3", "t4"]  # order kept


def test_max_workers_limits_threads():
    running = 0
    peak = 0
    lock = threading.Lock()

    def counting_scan(name, host, port):
        nonlocal running, peak
        with lock:
            running += 1
            peak = max(peak, running)
        time.sleep(0.1)
        with lock:
            running -= 1
        return empty_result(name, host, port, "endpoint")

    with patch.object(scan_service, "scan_endpoint", side_effect=counting_scan):
        scan_service.scan_endpoints_parallel(TARGETS, max_workers=2)
    assert peak <= 2


def test_one_crashing_target_does_not_stop_the_others():
    def flaky_scan(name, host, port):
        if name == "t2":
            raise RuntimeError("boom")
        return slow_fake_scan(name, host, port)

    with patch.object(scan_service, "scan_endpoint", side_effect=flaky_scan):
        results = scan_service.scan_endpoints_parallel(TARGETS, max_workers=8)
    assert len(results) == 5
    assert results[2]["status"] == "error"
    assert "boom" in results[2]["error_message"]
    assert all(r["status"] == "healthy" for i, r in enumerate(results) if i != 2)


def test_no_targets_returns_empty_list():
    assert scan_service.scan_endpoints_parallel([], max_workers=8) == []
