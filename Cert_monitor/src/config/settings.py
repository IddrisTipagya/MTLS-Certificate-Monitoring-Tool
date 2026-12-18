"""App settings, read from environment variables or the .env file.

Each field name maps to an UPPER_CASE variable, for example
`database_url` <- DATABASE_URL. Real environment variables win over .env.
"""
from functools import lru_cache
from pathlib import Path

from pydantic_settings import BaseSettings, SettingsConfigDict

# Project root (the Cert_monitor folder). Relative paths are resolved from here.
BASE_DIR = Path(__file__).resolve().parents[2]


class Settings(BaseSettings):
    model_config = SettingsConfigDict(
        env_file=BASE_DIR / ".env",
        env_file_encoding="utf-8",
        extra="ignore",  # ignore unknown variables in .env
    )

    app_env: str = "development"
    app_name: str = "Certificate Monitoring"

    # SQLite by default, so a demo needs no database server.
    # For MySQL set DATABASE_URL=mysql+pymysql://user:pass@host:3306/db
    database_url: str = f"sqlite:///{BASE_DIR / 'data' / 'cert_monitor.db'}"

    api_prefix: str = "/api/v1"
    frontend_origins: str = "http://localhost:8000"

    # Status thresholds: <= critical_days -> critical, <= warning_days -> warning
    warning_days: int = 30
    critical_days: int = 15

    # How many endpoints are scanned at the same time.
    scan_workers: int = 8

    targets_file: str = str(BASE_DIR / "config" / "targets.yaml")  # live endpoints
    cert_folder: str = str(BASE_DIR / "sample_certs")  # certificate files
    json_output_dir: str = str(BASE_DIR / "reports" / "json")

    # Dashboard login. Change these in .env for anything beyond a demo.
    dashboard_username: str = "admin"
    dashboard_password: str = "admin123"
    # Key that signs the login cookie. Empty = random key at each start
    # (everyone must log in again after a restart).
    session_secret: str = ""
    session_hours: int = 8  # how long a login lasts
    # true = the browser sends the login cookie only over HTTPS.
    # Turn on when the app is hosted behind HTTPS (e.g. on Render).
    cookie_secure: bool = False

    # Alerts. Dry-run is ON by default: alerts are printed, not sent.
    alert_dry_run: bool = True
    # Which statuses trigger an alert/report (comma-separated).
    # Default: only the urgent ones. Add "warning" to be told earlier.
    alert_statuses: str = "critical,expired"
    teams_webhook_url: str = ""  # Power Automate Workflows webhook URL

    smtp_host: str = ""
    smtp_port: int = 587
    smtp_username: str = ""
    smtp_password: str = ""
    smtp_from: str = ""
    smtp_to: str = ""  # comma-separated list

    @property
    def alert_status_set(self) -> set[str]:
        """ALERT_STATUSES as a set, e.g. {"critical", "expired"}."""
        return {x.strip().lower() for x in self.alert_statuses.split(",") if x.strip()}

    @property
    def cors_origins(self) -> list[str]:
        """FRONTEND_ORIGINS as a list."""
        return [x.strip() for x in self.frontend_origins.split(",") if x.strip()]


def resolve_path(value: str) -> Path:
    """Make a relative path (e.g. ./sample_certs) relative to the project root."""
    path = Path(value)
    return path if path.is_absolute() else BASE_DIR / path


@lru_cache  # build Settings once, then reuse it
def get_settings() -> Settings:
    return Settings()
