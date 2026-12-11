
import logging
import smtplib
from email.message import EmailMessage

from src.config.settings import get_settings

logger = logging.getLogger(__name__)


def send_email_alert(subject: str, message: str) -> bool:
    settings = get_settings()

    if not all([
        settings.smtp_host,
        settings.smtp_from,
        settings.smtp_to,
    ]):
        logger.warning("Email configuration is incomplete.")
        return False

    recipients = [
        address.strip()
        for address in settings.smtp_to.split(",")
        if address.strip()
    ]

    if not recipients:
        logger.warning("No email recipients configured.")
        return False

    email = EmailMessage()
    email["Subject"] = subject
    email["From"] = settings.smtp_from
    email["To"] = ", ".join(recipients)
    email.set_content(message)

    try:
        with smtplib.SMTP(
            settings.smtp_host,
            settings.smtp_port,
            timeout=20,
        ) as server:

            server.ehlo()
            server.starttls()
            server.ehlo()

            if settings.smtp_username and settings.smtp_password:
                server.login(
                    settings.smtp_username,
                    settings.smtp_password,
                )

            server.send_message(email)

        logger.info("Email alert sent successfully.")
        return True

    except (smtplib.SMTPException, OSError):
        logger.exception("Failed to send email alert.")
        return False
