"""Send certificate alerts to Microsoft Teams through a Power Automate Workflows webhook.

Microsoft retired the old Office 365 connector webhooks. The new way is a
Power Automate "Workflows" flow ("Post to a channel when a webhook request is
received"). That flow expects an Adaptive Card wrapped in a "message" body,
so we build that JSON ourselves and send it with a plain HTTP POST.
"""
import json
import logging
from datetime import date, datetime
from typing import Any
from urllib.parse import urlsplit

import requests

from src.config.settings import get_settings

logger = logging.getLogger(__name__)

# Workflows answers 202 Accepted when it takes the message. 200 is also fine.
OK_STATUS_CODES = {200, 202}
REQUEST_TIMEOUT_SECONDS = 15  # never wait forever for Teams


def _safe_host(url: str) -> str:
    """Return only the host of the webhook URL, for logs.

    The full URL contains a secret signature (sig=...), so we never log it.
    """
    return urlsplit(url).hostname or "<invalid url>"


def _format_date(value: Any) -> str:
    """Turn the expiry date into YYYY-MM-DD text (or "unknown")."""
    if isinstance(value, (datetime, date)):
        return value.strftime("%Y-%m-%d")  # datetime/date objects
    if isinstance(value, str) and value:
        return value[:10]  # ISO text like "2026-12-31T00:00:00" -> "2026-12-31"
    return "unknown"


def _location(result: dict) -> str:
    """Where the certificate lives: host:port for servers, the path for files."""
    if result.get("source") == "file":
        return str(result.get("host"))  # for files, "host" holds the file path
    return f"{result.get('host')}:{result.get('port')}"


def _days_text(result: dict) -> str:
    """Days remaining as readable text."""
    days = result.get("days_remaining")
    return "unknown" if days is None else str(days)


def build_adaptive_card(title: str, results: list[dict]) -> dict:
    """Build the full JSON body that the Workflows webhook expects."""
    count = len(results)
    noun = "certificate needs" if count == 1 else "certificates need"

    # Card body: a big red title, a summary line, then one block per certificate.
    body: list[dict] = [
        {
            "type": "TextBlock",
            "text": title,
            "weight": "Bolder",  # bold
            "size": "Large",  # large text
            "color": "Attention",  # red in Teams
            "wrap": True,
        },
        {
            "type": "TextBlock",
            "text": f"{count} {noun} attention",
            "wrap": True,
            "spacing": "Small",
        },
    ]

    for result in results:
        # The certificate name as a small bold heading with a separator line above it.
        body.append(
            {
                "type": "TextBlock",
                "text": str(result.get("name")),
                "weight": "Bolder",
                "wrap": True,
                "separator": True,
            }
        )
        # The details as label/value pairs (a FactSet).
        body.append(
            {
                "type": "FactSet",
                "facts": [
                    {"title": "Location", "value": _location(result)},
                    {"title": "Status", "value": str(result.get("status", "")).upper()},
                    {"title": "Days remaining", "value": _days_text(result)},
                    {"title": "Expires", "value": _format_date(result.get("not_after"))},
                ],
            }
        )

    # Wrap the card the way the Workflows template wants it.
    return {
        "type": "message",
        "attachments": [
            {
                "contentType": "application/vnd.microsoft.card.adaptive",
                "contentUrl": None,
                "content": {
                    "$schema": "http://adaptivecards.io/schemas/adaptive-card.json",
                    "type": "AdaptiveCard",
                    "version": "1.4",
                    "body": body,
                },
            }
        ],
    }


def send_teams_alert(
    title: str,
    results: list[dict],
    webhook_url: str | None = None,
    dry_run: bool | None = None,
) -> str:
    """Send one Teams message for a batch of results.

    Returns "dry-run", "sent", "skipped" (no webhook URL) or "failed".
    Missing arguments are read from the settings when the function runs.
    """
    settings = get_settings()
    if webhook_url is None:
        webhook_url = settings.teams_webhook_url  # use the configured URL
    if dry_run is None:
        dry_run = settings.alert_dry_run  # use the configured mode

    payload = build_adaptive_card(title, results)

    if dry_run:
        # Demo / safe mode: show what would be sent, send nothing.
        text = json.dumps(payload, indent=2)
        print(f"[DRY-RUN] Teams payload:\n{text}")
        logger.info("[DRY-RUN] Teams alert not sent:\n%s", text)
        return "dry-run"

    if not webhook_url:
        logger.warning("Teams alert skipped: TEAMS_WEBHOOK_URL is not set.")
        return "skipped"

    host = _safe_host(webhook_url)  # only this part is ever logged
    try:
        response = requests.post(webhook_url, json=payload, timeout=REQUEST_TIMEOUT_SECONDS)
    except requests.RequestException as exc:
        # Network problem, timeout, bad URL... Log the error type, not the URL.
        logger.error("Teams alert to %s failed: %s", host, type(exc).__name__)
        return "failed"

    if response.status_code in OK_STATUS_CODES:
        logger.info("Teams alert sent to %s (HTTP %s).", host, response.status_code)
        return "sent"

    logger.error("Teams alert to %s failed: HTTP %s.", host, response.status_code)
    return "failed"
