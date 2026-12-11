"""Decide which results need an alert and send them to every channel.

Called once per scan batch by src/services/scan_service.py. One Teams message
and one email are sent for the whole batch, not one per certificate.
"""
import logging
from typing import Any, Callable

from src.alerts.email_alert import send_email_alert
from src.alerts.teams_alert import send_teams_alert
from src.config.settings import get_settings

logger = logging.getLogger(__name__)

# Statuses that CAN cause an alert. Which ones actually do is set by
# ALERT_STATUSES in .env (default: critical,expired).
ALERT_STATUSES = {"warning", "critical", "expired"}

# Order used for the scan summary in the email report.
SUMMARY_ORDER = ("expired", "critical", "warning", "healthy", "error")

# Lower number = worse. Used to put the worst certificates first.
_SEVERITY_ORDER = {"expired": 0, "critical": 1, "warning": 2}


def _sort_key(result: dict) -> tuple[int, int]:
    """Sort by severity first, then by fewest days remaining."""
    days = result.get("days_remaining")
    return (
        _SEVERITY_ORDER[result["status"]],
        days if days is not None else 10**9,  # unknown days go last
    )


def _build_title(results: list[dict]) -> str:
    """Title like "Certificate expiry alert: 1 expired, 2 critical, 1 warning"."""
    parts = []
    for status in ("expired", "critical", "warning"):
        count = sum(1 for r in results if r["status"] == status)
        if count:
            parts.append(f"{count} {status}")
    return "Certificate expiry alert: " + ", ".join(parts)


def scan_summary(results: list[dict]) -> dict[str, int]:
    """Count every status in the whole scan, e.g. {"expired": 1, ..., "error": 0}."""
    counts = {status: 0 for status in SUMMARY_ORDER}
    for result in results:
        status = result.get("status", "error")
        counts[status if status in counts else "error"] += 1
    return counts


def _safe_send(channel: str, send: Callable[[], str]) -> dict[str, Any]:
    """Run one channel. If it crashes, log it and mark it "failed" so the other channel still runs."""
    try:
        status = send()
    except Exception:  # noqa: BLE001 - one channel must never break the other
        logger.exception("Unexpected error in %s alert channel.", channel)
        status = "failed"
    return {"channel": channel, "status": status}


def send_alerts(results: list[dict]) -> list[dict]:
    """Send one alert/report per channel for the results that need attention.

    "Need attention" = status listed in ALERT_STATUSES (default critical, expired).
    Returns one entry per channel, e.g. [{"channel": "teams", "status": "sent"}, ...].
    Returns [] when nothing needs an alert.
    """
    # Only statuses that are both allowed and switched on in the settings.
    wanted = ALERT_STATUSES & get_settings().alert_status_set
    to_alert = [r for r in results if r.get("status") in wanted]
    if not to_alert:
        return []  # nothing to send

    to_alert.sort(key=_sort_key)  # worst first
    title = _build_title(to_alert)

    # Send to both channels, each one protected from the other's errors.
    outcome = [
        _safe_send("teams", lambda: send_teams_alert(title, to_alert)),
        # The email is a report: whole-scan summary + details of urgent certs.
        _safe_send("email", lambda: send_email_alert(title, to_alert, summary=scan_summary(results))),
    ]

    if any(item["status"] == "dry-run" for item in outcome):
        # Make it obvious during a demo that nothing really went out.
        banner = "[DRY-RUN] alerts were not sent (ALERT_DRY_RUN=true)"
        print("=" * len(banner))
        print(banner)
        print("=" * len(banner))
        logger.info(banner)

    return outcome
