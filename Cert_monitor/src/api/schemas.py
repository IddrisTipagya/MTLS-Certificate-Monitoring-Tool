"""Request/response models for the API (validated by Pydantic)."""
from datetime import datetime

from pydantic import BaseModel, ConfigDict, Field


class ScanRequest(BaseModel):
    name: str | None = None
    host: str = Field(min_length=1, max_length=255)
    port: int = Field(default=443, ge=1, le=65535)


class ScanResponse(BaseModel):
    """One scan result. Built from a result dict or a ScanResult DB row."""

    model_config = ConfigDict(from_attributes=True)  # allow ORM objects

    id: int
    source: str = "endpoint"  # "endpoint" or "file"
    host: str  # hostname, or file path for files
    port: int  # 0 for files
    status: str
    days_remaining: int | None
    not_after: datetime | None
    issuer: str | None
    subject: str | None
    san_names: list | None
    supported_tls_versions: list | None
    security_findings: list | None
    error_message: str | None
    scanned_at: datetime
