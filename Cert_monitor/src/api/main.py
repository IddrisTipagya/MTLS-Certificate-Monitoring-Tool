from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware

from src.config.settings import get_settings
from src.database.connection import init_db
from src.api.routes.health import router as health_router
from src.api.routes.scan import router as scan_router
from src.api.routes.certificates import router as certificates_router

settings = get_settings()

app = FastAPI(
    title=settings.app_name,
    version="1.0.0",
)

app.add_middleware(
    CORSMiddleware,
    allow_origins=settings.cors_origins,
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

app.include_router(health_router, prefix=settings.api_prefix)
app.include_router(scan_router, prefix=settings.api_prefix)
app.include_router(certificates_router, prefix=settings.api_prefix)


@app.on_event("startup")
def startup():
    # Safe/idempotent: creates missing tables but does not delete existing data.
    init_db()
