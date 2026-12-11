"""Dashboard page: one HTML file served at "/" (works offline, no CDN)."""
import html as html_lib
import json
from pathlib import Path

from fastapi import APIRouter, Request
from fastapi.responses import HTMLResponse, RedirectResponse

from src.api.auth import current_user

from src.config.settings import get_settings

router = APIRouter(tags=["dashboard"])

# The HTML file lives in src/api/static/, next to the routes folder.
DASHBOARD_FILE = Path(__file__).resolve().parent.parent / "static" / "dashboard.html"


@router.get("/", response_class=HTMLResponse, include_in_schema=False)
def dashboard(request: Request):
    """Return the dashboard page with the API prefix filled in."""
    if current_user(request) is None:
        # Not logged in: send the browser to the login page instead.
        return RedirectResponse("/login", status_code=303)
    settings = get_settings()
    html = DASHBOARD_FILE.read_text(encoding="utf-8")  # read the page template
    # json.dumps gives a safe, quoted JavaScript string, e.g. "/api/v1".
    html = html.replace('"__API_PREFIX__"', json.dumps(settings.api_prefix))
    # Escape the app name so special characters cannot break the HTML.
    html = html.replace("__APP_NAME__", html_lib.escape(settings.app_name))
    return HTMLResponse(html)
