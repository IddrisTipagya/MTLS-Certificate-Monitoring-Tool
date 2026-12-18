"""Login page, login and logout endpoints (not protected, by design)."""
import html as html_lib
from pathlib import Path

from fastapi import APIRouter, HTTPException, Request, status
from fastapi.responses import HTMLResponse, JSONResponse, RedirectResponse
from pydantic import BaseModel

from src.api.auth import COOKIE_NAME, check_credentials, current_user, make_session_token
from src.config.settings import get_settings

router = APIRouter(tags=["auth"])

LOGIN_FILE = Path(__file__).resolve().parent.parent / "static" / "login.html"


class LoginRequest(BaseModel):
    username: str
    password: str


@router.get("/login", response_class=HTMLResponse, include_in_schema=False)
def login_page(request: Request):
    """Show the login form. Already logged in -> go straight to the dashboard."""
    if current_user(request):
        return RedirectResponse("/", status_code=status.HTTP_303_SEE_OTHER)
    page = LOGIN_FILE.read_text(encoding="utf-8")
    return HTMLResponse(page.replace("__APP_NAME__", html_lib.escape(get_settings().app_name)))


@router.post("/login")
def login(body: LoginRequest):
    """Check the credentials and set the signed session cookie."""
    if not check_credentials(body.username, body.password):
        # Same message for wrong user and wrong password: do not leak which one.
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Wrong username or password")

    response = JSONResponse({"ok": True})
    response.set_cookie(
        COOKIE_NAME,
        make_session_token(body.username),
        max_age=get_settings().session_hours * 3600,
        httponly=True,  # JavaScript cannot read the cookie
        samesite="lax",  # other websites cannot send it with POST requests
        secure=get_settings().cookie_secure,  # HTTPS only when COOKIE_SECURE=true
    )
    return response


@router.post("/logout")
def logout():
    """Delete the session cookie."""
    response = JSONResponse({"ok": True})
    response.delete_cookie(COOKIE_NAME)
    return response
