"""Simple login for the dashboard and API.

How it works:
  1. The user sends username + password to POST /login.
  2. If they match the settings, the server sets a "session" cookie:
         username|expiry_time|signature
     The signature is an HMAC-SHA256 of "username|expiry_time" made with a
     secret key, so the browser cannot change or fake the cookie.
  3. Every protected request checks the cookie (or HTTP Basic auth, for curl).

Standard library only (hmac, secrets). No extra packages.
"""
import base64
import binascii
import hashlib
import hmac
import logging
import secrets
import time

from fastapi import HTTPException, Request, status

from src.config.settings import get_settings

logger = logging.getLogger(__name__)

COOKIE_NAME = "session"

# Used when SESSION_SECRET is empty: a new random key on every start.
_RANDOM_SECRET = secrets.token_bytes(32)


def _secret() -> bytes:
    configured = get_settings().session_secret
    return configured.encode() if configured else _RANDOM_SECRET


def _sign(payload: str) -> str:
    """HMAC-SHA256 signature of payload, as hex text."""
    return hmac.new(_secret(), payload.encode(), hashlib.sha256).hexdigest()


def check_credentials(username: str, password: str) -> bool:
    """True if username and password match the settings.

    compare_digest takes the same time whether the text matches or not,
    so an attacker cannot guess the password from response times.
    """
    settings = get_settings()
    user_ok = secrets.compare_digest(username.encode(), settings.dashboard_username.encode())
    pass_ok = secrets.compare_digest(password.encode(), settings.dashboard_password.encode())
    return user_ok and pass_ok


def make_session_token(username: str) -> str:
    """Build the signed cookie value: username|expiry|signature."""
    expires = int(time.time()) + get_settings().session_hours * 3600
    payload = f"{username}|{expires}"
    return f"{payload}|{_sign(payload)}"


def read_session_token(token: str | None) -> str | None:
    """Return the username if the token is valid and not expired, else None."""
    if not token:
        return None
    try:
        username, expires, signature = token.rsplit("|", 2)
        expires_at = int(expires)
    except ValueError:  # wrong shape -> not a valid cookie
        return None
    if not hmac.compare_digest(signature, _sign(f"{username}|{expires}")):
        return None  # cookie was changed or signed with another key
    if expires_at < time.time():
        return None  # login has expired
    return username


def _basic_auth_user(request: Request) -> str | None:
    """Support `curl -u admin:password ...` for scripts and testing."""
    header = request.headers.get("authorization", "")
    if not header.lower().startswith("basic "):
        return None
    try:
        decoded = base64.b64decode(header[6:]).decode()
        username, password = decoded.split(":", 1)
    except (binascii.Error, UnicodeDecodeError, ValueError):
        return None
    return username if check_credentials(username, password) else None


def current_user(request: Request) -> str | None:
    """Logged-in username from the cookie or Basic auth, or None."""
    return read_session_token(request.cookies.get(COOKIE_NAME)) or _basic_auth_user(request)


def require_login(request: Request) -> str:
    """FastAPI dependency for protected API routes: 401 if not logged in."""
    user = current_user(request)
    if user is None:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Login required",
        )
    return user


def warn_if_default_password() -> None:
    """Log a warning at startup while the demo password is still in use."""
    if get_settings().dashboard_password == "admin123":
        logger.warning(
            "Dashboard uses the default demo password. "
            "Set DASHBOARD_PASSWORD in .env before using this beyond a demo."
        )
