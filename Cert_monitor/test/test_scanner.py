"""Unit tests for the certificate parser (no network)."""
from datetime import datetime, timedelta, timezone

import pytest

from src.scanner.certificate_parser import _days_remaining, classify


def test_days_remaining_aware():
    expiry = datetime.now(timezone.utc) + timedelta(days=30, hours=1)
    assert _days_remaining(expiry) == 30


def test_days_remaining_naive_is_treated_as_utc():
    """Bug fix: a naive datetime used to crash (aware - naive)."""
    expiry = datetime.now(timezone.utc).replace(tzinfo=None) + timedelta(days=10, hours=1)
    assert _days_remaining(expiry) == 10


def test_days_remaining_other_timezone_not_overwritten():
    """Bug fix: an aware non-UTC time must keep its offset, not be relabelled as UTC."""
    plus5 = timezone(timedelta(hours=5))
    expiry = datetime.now(plus5) + timedelta(days=20, hours=1)
    assert _days_remaining(expiry) == 20


def test_days_remaining_expired_is_negative():
    expiry = datetime.now(timezone.utc) - timedelta(hours=1)
    assert _days_remaining(expiry) == -1


@pytest.mark.parametrize(
    "days,expected",
    [(100, "healthy"), (31, "healthy"), (30, "warning"), (16, "warning"),
     (15, "critical"), (0, "critical"), (-1, "expired")],
)
def test_classify_thresholds(days, expected):
    assert classify(days, warning_days=30, critical_days=15) == expected


def test_relative_sqlite_path_is_inside_project():
    """./data/x.db must resolve to the project folder, not the current folder."""
    from src.config.settings import BASE_DIR
    from src.database.connection import _make_engine

    engine = _make_engine("sqlite:///./data/test_resolve.db")
    assert engine.url.database == str(BASE_DIR / "data" / "test_resolve.db")
