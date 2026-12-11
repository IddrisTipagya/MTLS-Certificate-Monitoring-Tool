"""Tests for the alert channels (Teams, email) and the notifier.

No network: requests.post and smtplib.SMTP are always mocked, and all
addresses/URLs below are fake.
"""
import logging
import smtplib
from datetime import datetime, timezone
from unittest.mock import MagicMock

import pytest
import requests

from src.alerts import email_alert, notifier, teams_alert
from src.config.settings import Settings

FAKE_SECRET = "SuperSecretSig123"
FAKE_URL = f"https://example.invalid/workflows/abc/triggers/manual/paths/invoke?sig={FAKE_SECRET}"


def make_result(name, status, days, source="endpoint", host="app.example.test", port=443):
    """A small result dict in the common scanner format."""
    return {
        "name": name,
        "source": source,
        "host": host,
        "port": port,
        "status": status,
        "days_remaining": days,
        "not_after": datetime(2027, 1, 15, tzinfo=timezone.utc),
        "subject": f"CN={name}",
        "issuer": "CN=Fake CA",
        "error_message": None,
    }


def fake_settings(**overrides):
    """Settings built only from the given values (never from the real .env)."""
    values = {
        "alert_dry_run": True,
        "teams_webhook_url": "",
        "smtp_host": "",
        "smtp_port": 587,
        "smtp_username": "",
        "smtp_password": "",
        "smtp_from": "",
        "smtp_to": "",
    }
    values.update(overrides)
    return Settings(_env_file=None, **values)


@pytest.fixture()
def use_settings(monkeypatch):
    """Replace get_settings in the alert modules with fake settings."""

    def _apply(**overrides):
        settings = fake_settings(**overrides)
        for module in (teams_alert, email_alert, notifier):
            monkeypatch.setattr(module, "get_settings", lambda: settings)
        return settings

    return _apply


@pytest.fixture()
def no_network(monkeypatch):
    """Fail the test if anything tries a real HTTP request or SMTP connection."""
    post = MagicMock(side_effect=AssertionError("requests.post must not be called"))
    smtp = MagicMock(side_effect=AssertionError("smtplib.SMTP must not be called"))
    monkeypatch.setattr(teams_alert.requests, "post", post)
    monkeypatch.setattr(email_alert.smtplib, "SMTP", smtp)
    return post, smtp


# ---------------------------------------------------------------- Teams card


def test_card_structure_matches_workflows_format():
    results = [make_result("api", "critical", 5), make_result("web", "warning", 20)]
    payload = teams_alert.build_adaptive_card("Alert title", results)

    assert payload["type"] == "message"
    attachment = payload["attachments"][0]
    assert attachment["contentType"] == "application/vnd.microsoft.card.adaptive"
    assert attachment["contentUrl"] is None
    card = attachment["content"]
    assert card["type"] == "AdaptiveCard"
    assert card["version"] == "1.4"
    assert card["$schema"] == "http://adaptivecards.io/schemas/adaptive-card.json"

    title = card["body"][0]
    assert title["text"] == "Alert title"
    assert title["weight"] == "Bolder" and title["size"] == "Large" and title["color"] == "Attention"
    assert card["body"][1]["text"] == "2 certificates need attention"

    text = str(card)
    for name, status in (("api", "CRITICAL"), ("web", "WARNING")):
        assert name in text and status in text
    assert "app.example.test:443" in text
    assert "2027-01-15" in text


def test_card_shows_file_path_for_file_results():
    result = make_result("cert.pem", "expired", -3, source="file", host="/certs/cert.pem", port=0)
    text = str(teams_alert.build_adaptive_card("t", [result]))
    assert "/certs/cert.pem" in text
    assert "/certs/cert.pem:0" not in text


# ---------------------------------------------------------------- Teams send


def test_teams_dry_run_prints_and_sends_nothing(no_network, capsys):
    post, _ = no_network
    status = teams_alert.send_teams_alert("t", [make_result("api", "critical", 5)], webhook_url=FAKE_URL, dry_run=True)
    assert status == "dry-run"
    post.assert_not_called()
    out = capsys.readouterr().out
    assert "[DRY-RUN]" in out and "AdaptiveCard" in out


def test_teams_dry_run_default_comes_from_settings(no_network, use_settings):
    use_settings(alert_dry_run=True, teams_webhook_url=FAKE_URL)
    assert teams_alert.send_teams_alert("t", [make_result("api", "warning", 20)]) == "dry-run"


@pytest.mark.parametrize("code", [200, 202])
def test_teams_real_send_success(monkeypatch, code):
    post = MagicMock(return_value=MagicMock(status_code=code))
    monkeypatch.setattr(teams_alert.requests, "post", post)
    status = teams_alert.send_teams_alert("t", [make_result("api", "critical", 5)], webhook_url=FAKE_URL, dry_run=False)
    assert status == "sent"
    post.assert_called_once()
    args, kwargs = post.call_args
    assert args[0] == FAKE_URL
    assert kwargs["json"]["type"] == "message"
    assert kwargs["timeout"] == 15


def test_teams_real_send_http_error_is_failed(monkeypatch, caplog):
    monkeypatch.setattr(teams_alert.requests, "post", MagicMock(return_value=MagicMock(status_code=400)))
    with caplog.at_level(logging.DEBUG):
        status = teams_alert.send_teams_alert("t", [make_result("api", "critical", 5)], webhook_url=FAKE_URL, dry_run=False)
    assert status == "failed"
    assert "400" in caplog.text
    assert FAKE_SECRET not in caplog.text  # the secret sig= is never logged
    assert "example.invalid" in caplog.text  # only the host is logged


def test_teams_connection_error_is_failed_and_hides_secret(monkeypatch, caplog):
    error = requests.ConnectionError(f"cannot reach {FAKE_URL}")  # error text contains the URL
    monkeypatch.setattr(teams_alert.requests, "post", MagicMock(side_effect=error))
    with caplog.at_level(logging.DEBUG):
        status = teams_alert.send_teams_alert("t", [make_result("api", "critical", 5)], webhook_url=FAKE_URL, dry_run=False)
    assert status == "failed"
    assert FAKE_SECRET not in caplog.text


def test_teams_no_url_is_skipped(no_network, use_settings):
    use_settings(alert_dry_run=False, teams_webhook_url="")
    assert teams_alert.send_teams_alert("t", [make_result("api", "critical", 5)]) == "skipped"


# ---------------------------------------------------------------- Email


SMTP_CONFIG = {
    "smtp_host": "smtp.example.test",
    "smtp_from": "alerts@example.test",
    "smtp_to": "ops@example.test, sec@example.test",
}


def test_build_email_has_headers_and_results(use_settings):
    use_settings(**SMTP_CONFIG)
    results = [make_result("api", "expired", -2), make_result("f", "warning", 10, source="file", host="/c/f.pem", port=0)]
    email = email_alert.build_email("Subject line", results)
    assert email["Subject"] == "Subject line"
    assert email["From"] == "alerts@example.test"
    assert email["To"] == "ops@example.test, sec@example.test"
    body = email.get_body(preferencelist=("plain",)).get_content()  # plain-text part
    assert "api" in body and "EXPIRED" in body and "app.example.test:443" in body
    assert "/c/f.pem" in body and "WARNING" in body and "2027-01-15" in body


def test_email_module_does_not_use_mimetext():
    source = open(email_alert.__file__, encoding="utf-8").read()
    assert "MIMEText" not in source


def test_email_dry_run_prints_and_opens_no_smtp(no_network, use_settings, capsys):
    _, smtp = no_network
    use_settings(alert_dry_run=True, smtp_password="hunter2-fake", smtp_username="user", **SMTP_CONFIG)
    status = email_alert.send_email_alert("Subj", [make_result("api", "critical", 5)])
    assert status == "dry-run"
    smtp.assert_not_called()
    out = capsys.readouterr().out
    assert "[DRY-RUN]" in out and "Subject: Subj" in out and "api" in out
    assert "hunter2-fake" not in out  # the password is never printed


def test_email_real_send_uses_starttls_login_and_send_message(monkeypatch, use_settings, caplog):
    use_settings(alert_dry_run=False, smtp_username="user", smtp_password="hunter2-fake", **SMTP_CONFIG)
    smtp_class = MagicMock()
    server = smtp_class.return_value.__enter__.return_value  # the object used inside "with"
    monkeypatch.setattr(email_alert.smtplib, "SMTP", smtp_class)

    with caplog.at_level(logging.DEBUG):
        status = email_alert.send_email_alert("Subj", [make_result("api", "critical", 5)])

    assert status == "sent"
    smtp_class.assert_called_once_with("smtp.example.test", 587, timeout=20)
    server.starttls.assert_called_once()
    server.login.assert_called_once_with("user", "hunter2-fake")
    server.send_message.assert_called_once()
    assert "hunter2-fake" not in caplog.text


def test_email_real_send_without_credentials_skips_login(monkeypatch, use_settings):
    use_settings(alert_dry_run=False, **SMTP_CONFIG)
    smtp_class = MagicMock()
    server = smtp_class.return_value.__enter__.return_value
    monkeypatch.setattr(email_alert.smtplib, "SMTP", smtp_class)
    assert email_alert.send_email_alert("Subj", [make_result("api", "critical", 5)]) == "sent"
    server.login.assert_not_called()
    server.send_message.assert_called_once()


@pytest.mark.parametrize("error", [smtplib.SMTPAuthenticationError(535, b"bad"), OSError("refused")])
def test_email_smtp_errors_are_failed(monkeypatch, use_settings, error):
    use_settings(alert_dry_run=False, smtp_username="u", smtp_password="p", **SMTP_CONFIG)
    smtp_class = MagicMock()
    smtp_class.return_value.__enter__.return_value.login.side_effect = error
    monkeypatch.setattr(email_alert.smtplib, "SMTP", smtp_class)
    assert email_alert.send_email_alert("Subj", [make_result("api", "critical", 5)]) == "failed"


@pytest.mark.parametrize("missing", ["smtp_host", "smtp_from", "smtp_to"])
def test_email_incomplete_config_is_skipped(no_network, use_settings, missing):
    config = dict(SMTP_CONFIG, **{missing: ""})
    use_settings(alert_dry_run=False, **config)
    assert email_alert.send_email_alert("Subj", [make_result("api", "critical", 5)]) == "skipped"


# ---------------------------------------------------------------- Notifier


@pytest.fixture()
def channels(monkeypatch):
    """Replace both channels in the notifier with mocks that return "sent"."""
    teams = MagicMock(return_value="sent")
    email = MagicMock(return_value="sent")
    monkeypatch.setattr(notifier, "send_teams_alert", teams)
    monkeypatch.setattr(notifier, "send_email_alert", email)
    return teams, email


def test_notifier_ignores_healthy_and_error_results(channels):
    teams, email = channels
    results = [make_result("ok", "healthy", 200), make_result("bad", "error", None)]
    assert notifier.send_alerts(results) == []
    assert notifier.send_alerts([]) == []
    teams.assert_not_called()
    email.assert_not_called()


def test_notifier_sorts_worst_first_and_calls_each_channel_once(channels, use_settings):
    teams, email = channels
    use_settings(alert_statuses="warning,critical,expired")  # include warnings here
    results = [
        make_result("w-late", "warning", 25),
        make_result("healthy", "healthy", 300),
        make_result("crit", "critical", 7),
        make_result("w-soon", "warning", 16),
        make_result("exp", "expired", -1),
        make_result("crit2", "critical", 3),
    ]
    outcome = notifier.send_alerts(results)

    assert outcome == [{"channel": "teams", "status": "sent"}, {"channel": "email", "status": "sent"}]
    teams.assert_called_once()
    email.assert_called_once()
    title, sent = teams.call_args.args
    assert [r["name"] for r in sent] == ["exp", "crit2", "crit", "w-soon", "w-late"]
    assert title == "Certificate expiry alert: 1 expired, 2 critical, 2 warning"
    assert email.call_args.args == (title, sent)
    # The email also gets the whole-scan summary (all 6 results counted).
    assert email.call_args.kwargs["summary"] == {
        "expired": 1, "critical": 2, "warning": 2, "healthy": 1, "error": 0,
    }


def test_notifier_default_reports_only_critical_and_expired(channels, use_settings):
    """Default ALERT_STATUSES=critical,expired: warnings alone send nothing."""
    teams, email = channels
    use_settings()  # defaults
    assert notifier.send_alerts([make_result("w", "warning", 20)]) == []
    email.assert_not_called()

    notifier.send_alerts([make_result("w", "warning", 20), make_result("c", "critical", 5)])
    title, sent = email.call_args.args
    assert [r["name"] for r in sent] == ["c"]  # warning is counted in the summary only
    assert title == "Certificate expiry alert: 1 critical"
    assert email.call_args.kwargs["summary"]["warning"] == 1


def test_report_email_has_summary_and_safe_html(use_settings):
    use_settings(**SMTP_CONFIG)
    evil = make_result("<script>alert(1)</script>", "expired", -2)
    summary = {"expired": 1, "critical": 0, "warning": 0, "healthy": 7, "error": 0}
    email = email_alert.build_email("Report", [evil], summary=summary)

    plain = email.get_body(preferencelist=("plain",)).get_content()
    html_part = email.get_body(preferencelist=("html",)).get_content()
    assert "8 scanned: 1 expired, 0 critical, 0 warning, 7 healthy, 0 error" in plain
    assert "8 scanned" in html_part and "<table" in html_part
    assert "<script>" not in html_part  # certificate data is escaped
    assert "&lt;script&gt;" in html_part


def test_notifier_one_channel_crashing_does_not_stop_the_other(channels):
    teams, email = channels
    teams.side_effect = RuntimeError("boom")
    outcome = notifier.send_alerts([make_result("crit", "critical", 3)])
    assert outcome == [{"channel": "teams", "status": "failed"}, {"channel": "email", "status": "sent"}]
    email.assert_called_once()


def test_notifier_dry_run_prints_banner(no_network, use_settings, capsys):
    use_settings(alert_dry_run=True, teams_webhook_url=FAKE_URL, **SMTP_CONFIG)
    outcome = notifier.send_alerts([make_result("crit", "critical", 3)])
    assert outcome == [{"channel": "teams", "status": "dry-run"}, {"channel": "email", "status": "dry-run"}]
    assert "[DRY-RUN] alerts were not sent" in capsys.readouterr().out
