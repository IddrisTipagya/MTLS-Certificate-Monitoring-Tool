"""FastAPI application: API routes plus the dashboard page."""
from contextlib import asynccontextmanager
from pathlib import Path

from fastapi import Depends, FastAPI
from fastapi.middleware.cors import CORSMiddleware
from fastapi.staticfiles import StaticFiles

from src.api.auth import require_login, warn_if_default_password
from src.api.routes.auth import router as auth_router
from src.api.routes.certificates import router as certificates_router
from src.api.routes.dashboard import router as dashboard_router
from src.api.routes.health import router as health_router
from src.api.routes.scan import router as scan_router
from src.config.settings import get_settings
from src.database import connection

settings = get_settings()
ASSETS_DIR = Path(__file__).resolve().parent / "static" / "assets"  # app.css + fonts


@asynccontextmanager
async def lifespan(app: FastAPI):
    """Runs once at startup (before `yield`) and once at shutdown (after).

    This replaces the deprecated @app.on_event("startup").
    """
    connection.init_db()  # create tables if missing (never deletes data)
    warn_if_default_password()  # remind to change admin123 outside demos
    yield


app = FastAPI(title=settings.app_name, version="1.0.0", lifespan=lifespan)

app.add_middleware(
    CORSMiddleware,
    allow_origins=settings.cors_origins,
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

# Open routes: health check (for Docker/monitoring) and the login page.
app.include_router(health_router, prefix=settings.api_prefix)
app.include_router(auth_router)  # /login, /logout

# Protected routes: every request needs a login (cookie or HTTP Basic auth).
login_required = [Depends(require_login)]
app.include_router(scan_router, prefix=settings.api_prefix, dependencies=login_required)
app.include_router(certificates_router, prefix=settings.api_prefix, dependencies=login_required)
app.include_router(dashboard_router)  # dashboard page at "/"; redirects to /login itself

# Public files for the pages: the Tailwind CSS and the fonts. Only the assets
# folder is served, so the HTML templates are never shown raw.
app.mount("/assets", StaticFiles(directory=ASSETS_DIR), name="assets")
