from functools import lru_cache
from pathlib import Path
from pydantic_settings import BaseSettings, SettingsConfigDict


BASE_DIR = Path(__file__).resolve().parents[2]


class Settings(BaseSettings):
    model_config = SettingsConfigDict(
        env_file=BASE_DIR / ".env",
        env_file_encoding="utf-8",
        extra="ignore",
    )

    app_env: str = "development"
    app_name: str = "Cert_monitor"

    database_url: str = "mysql+pymysql://ssl_monitor:change_me@localhost:3306/ssl_monitor"

    api_prefix: str = "/api/v1"
    frontend_origins: str = "http://localhost:3000,http://localhost:5173"

    warning_days: int = 30
    critical_days: int = 15

    targets_file: str = str(BASE_DIR / "config" / "targets.yaml")
    json_output_dir: str = str(BASE_DIR / "reports" / "json")

    teams_webhook_url: str = ""

    smtp_host: str = ""
    smtp_port: int = 587
    smtp_username: str = ""
    smtp_password: str = ""
    smtp_from: str = ""
    smtp_to: str = ""

    @property
    def cors_origins(self) -> list[str]:
        return [x.strip() for x in self.frontend_origins.split(",") if x.strip()]


@lru_cache
def get_settings() -> Settings:
    return Settings()
