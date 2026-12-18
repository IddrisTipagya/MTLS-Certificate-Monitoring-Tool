"""Dashboard/API login tests. No network."""
import time

import pytest

from src.api import auth

PREFIX = "/api/v1"


def test_dashboard_redirects_to_login_when_logged_out(anon_client):
    response = anon_client.get("/", follow_redirects=False)
    assert response.status_code == 303
    assert response.headers["location"] == "/login"


def test_login_page_is_public(anon_client):
    response = anon_client.get("/login")
    assert response.status_code == 200
    assert "Log in" in response.text


@pytest.mark.parametrize(
    "path,method",
    [("/certificates/current", "get"), ("/certificates/summary", "get"),
     ("/certificates/latest", "get"), ("/scans/run", "post")],
)
def test_api_needs_login(anon_client, path, method):
    response = getattr(anon_client, method)(PREFIX + path)
    assert response.status_code == 401


def test_health_stays_public(anon_client):
    assert anon_client.get(PREFIX + "/health").status_code == 200


@pytest.mark.parametrize(
    "username,password",
    [("admin", "wrong"), ("root", "admin123"), ("", ""), ("ADMIN", "admin123")],
)
def test_wrong_credentials_rejected(anon_client, username, password):
    response = anon_client.post("/login", json={"username": username, "password": password})
    assert response.status_code == 401
    assert "session" not in response.cookies


def test_login_sets_httponly_cookie_and_opens_dashboard(anon_client):
    response = anon_client.post("/login", json={"username": "admin", "password": "admin123"})
    assert response.status_code == 200
    cookie_header = response.headers["set-cookie"].lower()
    assert "httponly" in cookie_header and "samesite=lax" in cookie_header

    page = anon_client.get("/", follow_redirects=False)
    assert page.status_code == 200 and "Log out" in page.text
    assert anon_client.get(PREFIX + "/certificates/summary").status_code == 200


def test_cookie_is_https_only_when_cookie_secure_is_on(anon_client, monkeypatch):
    # Off by default (local demo over http); on when hosted behind HTTPS.
    from src.config.settings import get_settings

    login = {"username": "admin", "password": "admin123"}
    plain = anon_client.post("/login", json=login).headers["set-cookie"].lower()
    assert "secure" not in plain

    monkeypatch.setattr(get_settings(), "cookie_secure", True)
    secure = anon_client.post("/login", json=login).headers["set-cookie"].lower()
    assert "; secure" in secure


def test_logout_removes_access(client):
    assert client.get(PREFIX + "/certificates/summary").status_code == 200
    client.post("/logout")
    assert client.get(PREFIX + "/certificates/summary").status_code == 401


def test_basic_auth_works_for_scripts(anon_client):
    """curl -u admin:admin123 ... should work too."""
    ok = anon_client.get(PREFIX + "/certificates/summary", auth=("admin", "admin123"))
    bad = anon_client.get(PREFIX + "/certificates/summary", auth=("admin", "nope"))
    assert ok.status_code == 200
    assert bad.status_code == 401


def test_tampered_cookie_is_rejected():
    token = auth.make_session_token("admin")
    username, expires, signature = token.rsplit("|", 2)
    assert auth.read_session_token(token) == "admin"
    # Changing the username or expiry breaks the signature.
    assert auth.read_session_token(f"root|{expires}|{signature}") is None
    assert auth.read_session_token(f"admin|{int(expires) + 99999}|{signature}") is None
    assert auth.read_session_token("garbage") is None
    assert auth.read_session_token(None) is None


def test_expired_cookie_is_rejected(monkeypatch):
    token = auth.make_session_token("admin")
    # Pretend 9 hours have passed (login lasts 8 hours by default).
    later = time.time() + 9 * 3600  # compute first, before patching time.time
    monkeypatch.setattr(auth.time, "time", lambda: later)
    assert auth.read_session_token(token) is None
