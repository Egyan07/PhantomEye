import json
import os
import sqlite3
import sys
from unittest.mock import MagicMock, patch

import pytest

sys.path.insert(0, os.path.dirname(os.path.dirname(__file__)))


@pytest.fixture
def env(tmp_path, monkeypatch):
    from phantomeye.core import config, database

    log_dir = tmp_path / "logs"
    log_dir.mkdir()
    db_path = tmp_path / "phantom_eye.db"
    monkeypatch.setattr(config, "LOG_DIR", str(log_dir))
    monkeypatch.setattr(config, "DB_PATH", str(db_path))
    monkeypatch.setattr(config, "EMAIL_ENABLED", False)
    monkeypatch.setattr(config, "WEBHOOK_ENABLED", False)
    database.init_database()
    yield db_path


def _response(status=204, body=b""):
    resp = MagicMock()
    resp.status = status
    resp.read.return_value = body
    resp.__enter__ = lambda s: s
    resp.__exit__ = lambda s, *a: None
    return resp


class TestWebhooks:
    def _send(self, url, monkeypatch):
        from phantomeye.intel import alerts

        monkeypatch.setattr(alerts.settings, "get_bool", lambda key, default: key == "webhook_enabled" or default)
        monkeypatch.setattr(alerts.settings, "get_str", lambda key, default: url if key == "webhook_url" else default)
        monkeypatch.delenv("PHANTOMEYE_WEBHOOK_URL", raising=False)
        with patch("phantomeye.intel.alerts.urllib.request.urlopen", return_value=_response()) as mock_open:
            result = alerts.send_webhook("CRITICAL", "C2 beacon", "1.2.3.4", "ctx", "det", "2026-01-01 00:00:00")
        return result, mock_open

    def test_discord_payload(self, env, monkeypatch):
        result, mock_open = self._send("https://discord.com/api/webhooks/1/abc", monkeypatch)
        assert result is True
        req = mock_open.call_args.args[0]
        assert req.full_url == "https://discord.com/api/webhooks/1/abc"
        payload = json.loads(req.data.decode("utf-8"))
        assert "content" in payload and "1.2.3.4" in payload["content"]

    def test_slack_payload(self, env, monkeypatch):
        _, mock_open = self._send("https://hooks.slack.com/services/T/B/X", monkeypatch)
        payload = json.loads(mock_open.call_args.args[0].data.decode("utf-8"))
        assert "text" in payload and "C2 beacon" in payload["text"]

    def test_teams_payload(self, env, monkeypatch):
        _, mock_open = self._send("https://example.webhook.office.com/webhookb2/abc", monkeypatch)
        payload = json.loads(mock_open.call_args.args[0].data.decode("utf-8"))
        assert payload["@type"] == "MessageCard"
        assert "text" in payload

    def test_generic_payload(self, env, monkeypatch):
        _, mock_open = self._send("https://example.com/hook", monkeypatch)
        payload = json.loads(mock_open.call_args.args[0].data.decode("utf-8"))
        assert "text" in payload and "content" in payload

    def test_disabled_and_invalid_url(self, env, monkeypatch):
        from phantomeye.intel import alerts

        monkeypatch.setattr(alerts.settings, "get_bool", lambda key, default: False)
        assert alerts.send_webhook("CRITICAL", "x", "1.2.3.4", "", "", "") is False
        monkeypatch.setattr(alerts.settings, "get_bool", lambda key, default: True)
        monkeypatch.setattr(alerts.settings, "get_str", lambda key, default: "ftp://bad")
        monkeypatch.delenv("PHANTOMEYE_WEBHOOK_URL", raising=False)
        assert alerts.send_webhook("CRITICAL", "x", "1.2.3.4", "", "", "") is False

    def test_env_override_and_failure(self, env, monkeypatch):
        from phantomeye.intel import alerts

        monkeypatch.setattr(alerts.settings, "get_bool", lambda key, default: True)
        monkeypatch.setenv("PHANTOMEYE_WEBHOOK_URL", "https://hooks.slack.com/services/X")
        with patch("phantomeye.intel.alerts.urllib.request.urlopen", side_effect=OSError("offline")) as mock_open:
            assert alerts.send_webhook("HIGH", "x", "1.2.3.4", "", "", "") is False
        assert mock_open.call_args.args[0].full_url == "https://hooks.slack.com/services/X"

    def test_record_alert_starts_webhook_thread(self, env, monkeypatch):
        from phantomeye.intel import alerts

        monkeypatch.setattr(alerts, "DB_PATH", str(env))
        monkeypatch.setattr(alerts, "_notify_desktop", lambda *a, **k: None)
        monkeypatch.setattr(alerts.settings, "get_bool", lambda key, default: key == "webhook_enabled")
        threads = []

        class FakeThread:
            def __init__(self, target=None, args=(), kwargs=None, daemon=None):
                threads.append((target, args, daemon))

            def start(self):
                pass

        monkeypatch.setattr(alerts.threading, "Thread", FakeThread)
        assert alerts.record_alert("HIGH", "TEST", "9.9.9.9", "ip", "test", "", "") is True
        assert len(threads) == 2
        assert threads[0][0] is alerts._notify_desktop
        assert threads[1][0] is alerts.send_webhook
        assert threads[1][1][:3] == ("HIGH", "TEST", "9.9.9.9")


class TestReportEmail:
    def _send(self, env, monkeypatch, sent=True):
        from phantomeye.core import config
        from phantomeye.intel import alerts, reports

        monkeypatch.setattr(reports, "DB_PATH", str(env))
        conn = sqlite3.connect(str(env))
        try:
            now = __import__("datetime").datetime.now().strftime("%Y-%m-%d %H:%M:%S")
            conn.execute(
                "INSERT INTO alerts (timestamp, severity, alert_type, ioc_value, ioc_type, source_feed, context, details) "
                "VALUES (?, 'CRITICAL', 'C2 beacon', '1.2.3.4', 'ip', 'test', 'ctx', '')",
                (now,),
            )
            conn.commit()
        finally:
            conn.close()
        monkeypatch.setattr(reports.settings, "get_bool", lambda key, default: True)
        monkeypatch.setenv("PHANTOMEYE_EMAIL_PASSWORD", "secret")
        calls = []

        def fake_send(subject, text, html_body=None):
            calls.append((subject, text, html_body))
            return sent

        monkeypatch.setattr(alerts, "send_email_message", fake_send)
        return reports, calls, config

    def test_disabled_returns_reason(self, env, monkeypatch):
        from phantomeye.intel import reports

        monkeypatch.setattr(reports.settings, "get_bool", lambda key, default: False)
        result = reports.send_report_email()
        assert result["sent"] is False
        assert "disabled" in result["reason"].lower()

    def test_missing_password_returns_reason(self, env, monkeypatch):
        from phantomeye.intel import reports

        monkeypatch.setattr(reports.settings, "get_bool", lambda key, default: True)
        monkeypatch.delenv("PHANTOMEYE_EMAIL_PASSWORD", raising=False)
        result = reports.send_report_email()
        assert result["sent"] is False
        assert "PHANTOMEYE_EMAIL_PASSWORD" in result["reason"]

    def test_sends_html_summary(self, env, monkeypatch):
        reports, calls, _ = self._send(env, monkeypatch)
        result = reports.send_report_email(hours=24)
        assert result == {"sent": True, "alerts": 1, "hours": 24}
        assert len(calls) == 1
        subject, text, html_body = calls[0]
        assert "[PhantomEye]" in subject and "1 alert" in subject
        assert "1.2.3.4" in text
        assert "<html" in html_body.lower() and "1.2.3.4" in html_body

    def test_send_failure(self, env, monkeypatch):
        reports, _, _ = self._send(env, monkeypatch, sent=False)
        result = reports.send_report_email()
        assert result["sent"] is False
