import smtplib
from email.message import EmailMessage

from src.config.settings import get_settings

settings = get_settings()


def send_email_alert(subject: str, message: str) -> bool:
    if not all([settings.smtp_host, settings.smtp_from, settings.smtp_to]):
        return False

    msg = MIMEText(message)
    msg["Subject"] = subject
    msg["From"] = settings.smtp_from
    msg["To"] = settings.smtp_to

    try:
        with smtplib.SMTP(settings.smtp_host, settings.smtp_port, timeout=20) as server:
            server.starttls()
            if settings.smtp_username and settings.smtp_password:
                server.login(settings.smtp_username, settings.smtp_password)
            server.sendmail(settings.smtp_from, [settings.smtp_to], msg.as_string())
        return True
    except Exception:
        return False