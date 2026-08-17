from datetime import datetime
from pydantic import BaseModel, Field


class ScanRequest(BaseModel):
    name: str | None = None
    host: str = Field(min_length=1, max_length=255)
    port: int = Field(default=443, ge=1, le=65535)


class ScanResponse(BaseModel):
    id: int
    host: str
    port: int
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
