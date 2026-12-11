"""Send certificate alerts by email (SMTP with STARTTLS)."""
import logging
import smtplib
from email.message import EmailMessage

from src.alerts.teams_alert import _days_text, _format_date, _location
from src.config.settings import get_settings

logger = logging.getLogger(__name__)

SMTP_TIMEOUT_SECONDS = 20  # never wait forever for the mail server


def _recipients(smtp_to: str) -> list[str]:
    """Split the comma-separated SMTP_TO value into a clean list."""
    return [address.strip() for address in smtp_to.split(",") if address.strip()]


def build_email(subject: str, results: list[dict]) -> EmailMessage:
    """Build a plain-text email that lists each certificate (same data as the Teams card)."""
    settings = get_settings()
    count = len(results)
    noun = "certificate needs" if count == 1 else "certificates need"

    lines = [subject, "", f"{count} {noun} attention:", ""]
    for result in results:
        lines += [
            f"- {result.get('name')}",
            f"    Location:       {_location(result)}",
            f"    Status:         {str(result.get('status', '')).upper()}",
            f"    Days remaining: {_days_text(result)}",
            f"    Expires:        {_format_date(result.get('not_after'))}",
            "",
        ]
    lines.append("Sent by the SSL/TLS Certificate Monitoring Tool.")

    email = EmailMessage()  # modern email API: headers and body in one object
    email["Subject"] = subject
    email["From"] = settings.smtp_from
    email["To"] = ", ".join(_recipients(settings.smtp_to))
    email.set_content("\n".join(lines))  # plain-text body
    return email


def send_email_alert(subject: str, results: list[dict], dry_run: bool | None = None) -> str:
    """Send one email for a batch of results.

    Returns "dry-run", "sent", "skipped" (SMTP not configured) or "failed".
    """
    settings = get_settings()
    if dry_run is None:
        dry_run = settings.alert_dry_run  # use the configured mode

    email = build_email(subject, results)

    if dry_run:
        # Demo / safe mode: print the email (headers + body), send nothing.
        print(f"[DRY-RUN] Email:\n{email.as_string()}")
        logger.info("[DRY-RUN] Email alert not sent: %s", subject)
        return "dry-run"

    # We need a server, a sender and at least one recipient.
    if not (settings.smtp_host and settings.smtp_from and _recipients(settings.smtp_to)):
        logger.warning("Email alert skipped: SMTP_HOST, SMTP_FROM or SMTP_TO is not set.")
        return "skipped"

    try:
        with smtplib.SMTP(settings.smtp_host, settings.smtp_port, timeout=SMTP_TIMEOUT_SECONDS) as server:
            server.ehlo()
            server.starttls()  # encrypt the connection before sending anything
            server.ehlo()
            if settings.smtp_username and settings.smtp_password:
                # Log in only when credentials are set. The password is never logged.
                server.login(settings.smtp_username, settings.smtp_password)
            server.send_message(email)
    except (smtplib.SMTPException, OSError) as exc:
        # Log only the error type: some SMTP errors echo back what we sent.
        logger.error("Email alert via %s failed: %s", settings.smtp_host, type(exc).__name__)
        return "failed"

    logger.info("Email alert sent via %s.", settings.smtp_host)
    return "sent"
