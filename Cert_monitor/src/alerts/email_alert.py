"""Send certificate alerts by email (SMTP with STARTTLS)."""
import html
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


# Colors per status in the HTML report (same as the dashboard).
STATUS_COLORS = {
    "expired": "#9b1c1c",
    "critical": "#d9480f",
    "warning": "#c77700",
    "healthy": "#1e8e3e",
    "error": "#6b7280",
}


def _summary_line(summary: dict[str, int] | None) -> str:
    """One line like "8 scanned: 1 expired, 1 critical, 1 warning, 4 healthy, 1 error"."""
    if not summary:
        return ""
    parts = ", ".join(f"{count} {status}" for status, count in summary.items())
    return f"{sum(summary.values())} scanned: {parts}"


def _html_body(subject: str, results: list[dict], summary: dict[str, int] | None) -> str:
    """HTML version of the report: summary line + one table row per certificate.

    Every value goes through html.escape, so data from a certificate
    (e.g. a strange subject name) cannot inject HTML into the email.
    """
    esc = html.escape
    rows = []
    for r in results:
        status = str(r.get("status", ""))
        color = STATUS_COLORS.get(status, "#6b7280")
        rows.append(
            "<tr>"
            f'<td style="padding:6px 10px;color:#fff;background:{color};font-weight:bold">{esc(status.upper())}</td>'
            f'<td style="padding:6px 10px">{esc(str(r.get("name", "")))}</td>'
            f'<td style="padding:6px 10px">{esc(_location(r))}</td>'
            f'<td style="padding:6px 10px;text-align:right">{esc(_days_text(r))}</td>'
            f'<td style="padding:6px 10px">{esc(_format_date(r.get("not_after")))}</td>'
            "</tr>"
        )
    header = "".join(
        f'<th style="padding:6px 10px;text-align:left;border-bottom:2px solid #ccc">{h}</th>'
        for h in ("Status", "Name", "Location", "Days left", "Expires")
    )
    summary_html = f"<p>{esc(_summary_line(summary))}</p>" if summary else ""
    return (
        '<div style="font-family:Arial,sans-serif;font-size:14px;color:#18202b">'
        f'<h2 style="color:#1d3557">{esc(subject)}</h2>'
        f"{summary_html}"
        f"<p><b>{len(results)}</b> certificate(s) need attention:</p>"
        f'<table style="border-collapse:collapse"><tr>{header}</tr>{"".join(rows)}</table>'
        '<p style="color:#5a6575;font-size:12px">Sent by the SSL/TLS Certificate Monitoring Tool.</p>'
        "</div>"
    )


def build_email(subject: str, results: list[dict], summary: dict[str, int] | None = None) -> EmailMessage:
    """Build the report email: plain text, plus an HTML version for mail apps like Gmail.

    summary = status counts for the WHOLE scan (optional), shown at the top.
    """
    settings = get_settings()
    count = len(results)
    noun = "certificate needs" if count == 1 else "certificates need"

    lines = [subject, ""]
    if summary:
        lines += [_summary_line(summary), ""]
    lines += [f"{count} {noun} attention:", ""]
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
    email.set_content("\n".join(lines))  # plain-text body (always readable)
    email.add_alternative(_html_body(subject, results, summary), subtype="html")  # nicer view
    return email


def send_email_alert(
    subject: str,
    results: list[dict],
    dry_run: bool | None = None,
    summary: dict[str, int] | None = None,
) -> str:
    """Send one report email for a batch of results.

    Returns "dry-run", "sent", "skipped" (SMTP not configured) or "failed".
    """
    settings = get_settings()
    if dry_run is None:
        dry_run = settings.alert_dry_run  # use the configured mode

    email = build_email(subject, results, summary)

    if dry_run:
        # Demo / safe mode: print the email (headers + plain-text body), send nothing.
        plain = email.get_body(preferencelist=("plain",)).get_content()
        print(f"[DRY-RUN] Email\nFrom: {email['From']}\nTo: {email['To']}\nSubject: {email['Subject']}\n\n{plain}")
        logger.info("[DRY-RUN] Email alert not sent: %s", subject)
        return "dry-run"

    # We need a server, a sender and at least one recipient.
    if not (settings.smtp_host and settings.smtp_from and _recipients(settings.smtp_to)):
        logger.warning("Email alert skipped: SMTP_HOST, SMTP_FROM or SMTP_TO is not set.")
        return "skipped"

    if settings.smtp_username and not settings.smtp_password:
        # Gmail and most providers refuse to send without a login.
        logger.warning("SMTP_USERNAME is set but SMTP_PASSWORD is empty; the server will probably refuse.")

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
