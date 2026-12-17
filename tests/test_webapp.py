# =============================================================================
#   tests/test_webapp.py — PhantomEye v2.2
#
#   Tests for the local web UI server: API helpers, token protection,
#   static assets, and background job state.
#   Run with: pytest tests/test_webapp.py -v
# =============================================================================

import http.client
import json
import os
import re
import sqlite3
import sys
import threading
import time
from http.server import ThreadingHTTPServer

import pytest

sys.path.insert(0, os.path.dirname(os.path.dirname(__file__)))


def _reset_webapp_state(webapp):
    if hasattr(webapp, "_reset_rate_limits"):
        webapp._reset_rate_limits()
    with webapp._job_lock:
        webapp._job.update(
            {
                "running": False,
                "kind": None,
                "progress": 0,
                "messages": [],
                "result": None,
                "error": None,
                "started": None,
                "finished": None,
            }
        )


@pytest.fixture
def env(tmp_path, monkeypatch):
    from phantomeye.core import config, custom_feeds, database
    from phantomeye.detection import scanner
    from phantomeye.intel import alerts, feeds, lookup
    from phantomeye.server import webapp

    log_dir = tmp_path / "logs"
    feeds_dir = tmp_path / "feeds"
    log_dir.mkdir()
    feeds_dir.mkdir()
    db_path = tmp_path / "phantom_eye.db"

    monkeypatch.setattr(config, "LOG_DIR", str(log_dir))
    monkeypatch.setattr(config, "FEEDS_DIR", str(feeds_dir))
    monkeypatch.setattr(config, "LOG_FILE", str(log_dir / "phantom_eye.log"))
    monkeypatch.setattr(config, "DB_PATH", str(db_path))
    for module in (database, feeds, lookup, alerts, scanner, webapp):
        if hasattr(module, "DB_PATH"):
            monkeypatch.setattr(module, "DB_PATH", str(db_path))
    monkeypatch.setattr(custom_feeds, "_CUSTOM_FEEDS_FILE", str(log_dir / "custom_feeds.json"))
    monkeypatch.setattr(config, "WHITELIST_IPS", [])
    monkeypatch.setattr(config, "WHITELIST_DOMAINS", [])

    database.init_database()
    conn = sqlite3.connect(str(db_path))
    try:
        conn.execute(
            "INSERT INTO iocs (type, value, threat_type, source, first_added, last_updated) "
            "VALUES ('ip', '1.2.3.4', 'c2', 'feodo_ips', '2026-01-01 00:00:00', '2026-01-01 00:00:00')"
        )
        conn.execute("INSERT INTO ioc_sources (type, value, source) VALUES ('ip', '1.2.3.4', 'feodo_ips')")
        conn.execute(
            "INSERT INTO feed_status (feed_name, label, last_updated, ioc_count, status) "
            "VALUES ('feodo_ips', 'Feodo Tracker (Botnet C2 IPs)', '2026-01-01 00:00:00', 1, 'OK')"
        )
        conn.execute(
            "INSERT INTO alerts (timestamp, severity, alert_type, ioc_value, ioc_type, source_feed, context, details) "
            "VALUES ('2026-01-02 03:04:05', 'CRITICAL', 'C2 beacon', '1.2.3.4', 'ip', 'feodo_ips', '192.168.1.5:5000 -> 1.2.3.4:443', '')"
        )
        conn.commit()
    finally:
        conn.close()

    feeds.load_ioc_cache()
    _reset_webapp_state(webapp)
    yield db_path
    _reset_webapp_state(webapp)


@pytest.fixture
def server(env):
    from phantomeye.server import webapp

    httpd = ThreadingHTTPServer(("127.0.0.1", 0), webapp.PhantomHandler)
    httpd.daemon_threads = True
    thread = threading.Thread(target=httpd.serve_forever, daemon=True)
    thread.start()
    try:
        yield httpd
    finally:
        httpd.shutdown()
        httpd.server_close()
        thread.join(timeout=2)


def _request(httpd, method, path, body=None, token=None, headers=None, raw_body=None):
    hdrs = dict(headers or {})
    data = None
    if body is not None:
        data = json.dumps(body).encode("utf-8")
        hdrs["Content-Type"] = "application/json"
    elif raw_body is not None:
        data = raw_body
        hdrs.setdefault("Content-Type", "application/json")
    if token is not None:
        hdrs["X-Phantom-Token"] = token

    last_error = None
    for attempt in range(2):
        conn = http.client.HTTPConnection("127.0.0.1", httpd.server_address[1], timeout=5)
        try:
            conn.request(method, path, body=data, headers=hdrs)
            resp = conn.getresponse()
            raw = resp.read()
            out_headers = dict(resp.getheaders())
            status = resp.status
            return status, out_headers, raw
        except (ConnectionError, OSError) as e:
            last_error = e
            if attempt == 0:
                time.sleep(0.05)
        finally:
            conn.close()
    raise last_error


# ---------------------------------------------------------------------------
#   Payload / helper tests
# ---------------------------------------------------------------------------


class TestPayloadHelpers:
    def test_overview_payload_shape(self, env):
        from phantomeye.server import webapp

        data = webapp._overview_payload()
        for key in (
            "feeds",
            "feeds_healthy",
            "feeds_total",
            "total_iocs",
            "alerts",
            "alert_count",
            "open_alerts",
            "critical_24h",
            "pulse",
            "activity",
            "scans",
            "last_scan",
            "connections",
            "checklist",
            "job",
            "version",
        ):
            assert key in data
        assert data["alert_count"] == 1
        assert data["open_alerts"] == 1
        assert data["scans"] == []
        assert data["last_scan"] is None
        assert data["connections"] is None
        assert len(data["alerts"]) == 1
        assert data["alerts"][0]["status"] == "new"
        assert data["alerts"][0]["source_label"] == "Feodo Tracker (Botnet C2 IPs)"
        assert len(data["pulse"]) == 24
        assert data["feeds_total"] == len(webapp.THREAT_FEEDS)

    def test_feeds_payload_marks_stale_feeds(self, env):
        from phantomeye.server import webapp

        payload = webapp._feeds_payload()
        by_key = {f["key"]: f for f in payload["feeds"]}
        assert by_key["feodo_ips"]["state"] == "stale"
        assert by_key["feodo_ips"]["ioc_count"] == 1
        assert by_key["openphish"]["state"] in ("pending", "stale")

    def test_feeds_payload_healthy_when_fresh(self, env, monkeypatch):
        from phantomeye.server import webapp

        monkeypatch.setattr(webapp, "check_stale_feeds", lambda: [])
        payload = webapp._feeds_payload()
        by_key = {f["key"]: f for f in payload["feeds"]}
        assert by_key["feodo_ips"]["state"] == "healthy"
        assert payload["healthy"] == 1

    def test_api_lookup_adds_source_label(self, env, monkeypatch):
        from phantomeye.server import webapp

        monkeypatch.setattr(
            webapp,
            "lookup_ioc",
            lambda value: {
                "found": True,
                "value": value,
                "type": "ip",
                "matches": [{"source": "feodo_ips", "threat_type": "c2"}],
                "total_iocs": 1,
                "feeds_last_updated": "2026-01-01 00:00:00",
                "zero_feeds_warning": False,
                "error": None,
            },
        )
        status, payload = webapp.api_lookup({"value": ["1.2.3.4"]})
        assert status == 200
        assert payload["matches"][0]["source_label"] == "Feodo Tracker (Botnet C2 IPs)"

    def test_api_lookup_bulk_uses_labels_and_rejects_non_list(self, env, monkeypatch):
        from phantomeye.server import webapp

        monkeypatch.setattr(
            webapp,
            "lookup_ioc",
            lambda value: {
                "found": value == "1.2.3.4",
                "value": value,
                "type": "ip",
                "matches": [{"source": "feodo_ips"}] if value == "1.2.3.4" else [],
                "error": None,
            },
        )
        status, payload = webapp.api_lookup_bulk({"values": ["1.2.3.4", "9.9.9.9"]})
        assert status == 200
        assert payload["results"][0]["sources"] == ["Feodo Tracker (Botnet C2 IPs)"]
        assert payload["results"][1]["found"] is False

        status, payload = webapp.api_lookup_bulk({"values": "not-a-list"})
        assert status == 400

    def test_api_email_validates_empty_headers(self, env):
        from phantomeye.server import webapp

        status, payload = webapp.api_email({"headers": "   "})
        assert status == 400
        assert "error" in payload

    def test_api_scan_unknown_kind(self, env):
        from phantomeye.server import webapp

        status, payload = webapp.api_scan("bogus")
        assert status == 400

    def test_alert_status_and_allowlist(self, env):
        from phantomeye.core import database
        from phantomeye.server import webapp

        status, payload = webapp.api_alert_status({"id": 1, "status": "resolved"})
        assert status == 200
        assert payload["status"] == "resolved"
        data = webapp._overview_payload()
        assert data["open_alerts"] == 0
        assert data["critical_24h"] == 0
        assert data["alerts"][0]["status"] == "resolved"
        assert webapp.api_alert_status({"id": 1, "status": "bogus"})[0] == 400
        assert webapp.api_alert_status({"id": 999, "status": "new"})[0] == 404

        status, payload = webapp.api_allowlist_add({"value": "1.2.3.4", "type": "ip"})
        assert status == 200
        assert database.is_allowlisted("1.2.3.4", "ip") is True
        assert webapp._fetch_alerts()[0]["status"] == "ignored"
        assert webapp.api_allowlist_add({"value": "not-an-ip", "type": "ip"})[0] == 400
        assert webapp.api_allowlist_add({"value": "1.2.3.4", "type": "url"})[0] == 400

        status, payload = webapp.api_allowlist_remove("1.2.3.4", "ip")
        assert status == 200
        assert payload["removed"] is True
        assert database.is_allowlisted("1.2.3.4", "ip") is False

    def test_scan_history_and_activity_persist(self, env):
        from phantomeye.server import webapp

        webapp._record_scan("firewall", 2)
        webapp._record_scan("connections", 1, 5)
        webapp._activity_add("Test activity", "ok")
        data = webapp._overview_payload()
        assert [s["kind"] for s in data["scans"]] == ["connections", "firewall"]
        assert data["last_scan"] is not None
        assert data["connections"] == {
            "count": 5,
            "threats": 1,
            "scanned_at": data["scans"][0]["timestamp"],
            "running": False,
        }
        assert any(a["message"] == "Test activity" for a in data["activity"])

    def test_overview_reads_monitor_heartbeat(self, env):
        from phantomeye.server import webapp

        now = time.strftime("%Y-%m-%d %H:%M:%S")
        conn = sqlite3.connect(str(env))
        try:
            conn.execute(
                "INSERT OR REPLACE INTO monitor_status "
                "(id, timestamp, connections, threats, pid, interval_seconds) VALUES (1, ?, 4, 1, 99999, 10)",
                (now,),
            )
            conn.commit()
        finally:
            conn.close()
        data = webapp._overview_payload()
        assert data["connections"] == {
            "count": 4,
            "threats": 1,
            "scanned_at": now,
            "running": True,
        }

    def test_settings_payload_update_and_validation(self, env, monkeypatch):
        from phantomeye.core import config
        from phantomeye.server import webapp

        webapp.api_allowlist_add({"value": "1.2.3.4", "type": "ip"})
        data = webapp._settings_payload()
        assert data["settings"]["web_port"] == config.WEB_PORT
        assert "email_password" not in data["settings"]
        assert data["allowlist"][0]["value"] == "1.2.3.4"
        assert data["health"]["database"]["ok"] is True
        assert "complete" in data["checklist"]

        status, payload = webapp.api_settings_update(
            {
                "admin_pc": "LAB-PC",
                "web_port": 9000,
                "connection_monitor_enabled": True,
                "connection_monitor_seconds": 5,
                "firewall_log": r"C:\Logs\pfirewall.log",
                "firewall_log_days": 3,
            }
        )
        assert status == 200
        assert payload["settings"]["admin_pc"] == "LAB-PC"
        assert payload["settings"]["web_port"] == 9000
        assert payload["settings"]["connection_monitor_seconds"] == 5
        assert payload["settings"]["firewall_log"] == r"C:\Logs\pfirewall.log"

        for bad in (
            {"admin_pc": "bad pc"},
            {"web_port": 80},
            {"web_port": 70000},
            {"connection_monitor_seconds": 1},
            {"firewall_log": " "},
            {"email_from": "not-an-email"},
        ):
            assert webapp.api_settings_update(bad)[0] == 400

        monkeypatch.delenv("PHANTOMEYE_EMAIL_PASSWORD", raising=False)
        status, payload = webapp.api_settings_update({"email_enabled": True})
        assert status == 400
        assert "PHANTOMEYE_EMAIL_PASSWORD" in payload["error"]

        monkeypatch.setenv("PHANTOMEYE_EMAIL_PASSWORD", "test")
        status, payload = webapp.api_settings_update(
            {
                "email_enabled": True,
                "email_from": "alerts@example.com",
                "email_to": "admin@example.com",
                "email_smtp_server": "smtp.example.com",
                "email_smtp_port": 587,
            }
        )
        assert status == 200
        assert payload["settings"]["email_enabled"] is True
        assert payload["health"]["email_password_set"] is True

    def test_settings_require_token_over_http(self, server):
        status, _, _ = _request(server, "POST", "/api/settings", body={"admin_pc": "X"})
        assert status == 403
        status, _, raw = _request(server, "GET", "/api/settings")
        assert status == 200
        assert "settings" in json.loads(raw)

    def test_custom_feed_validation_and_lifecycle(self, env):
        from phantomeye.server import webapp

        status, _ = webapp.api_add_custom_feed({"label": "Bad", "url": "ftp://x", "type": "ip", "format": "plain_ip"})
        assert status == 400
        status, _ = webapp.api_add_custom_feed(
            {"label": "Bad", "url": "https://x.test/f", "type": "nope", "format": "plain_ip"}
        )
        assert status == 400
        status, _ = webapp.api_add_custom_feed(
            {"label": "Bad", "url": "https://x.test/f", "type": "ip", "format": "nope"}
        )
        assert status == 400
        status, _ = webapp.api_add_custom_feed(
            {"label": "", "url": "https://x.test/f", "type": "ip", "format": "plain_ip"}
        )
        assert status == 400

        body = {"label": "My List", "url": "https://x.test/f", "type": "ip", "format": "plain_ip"}
        status, payload = webapp.api_add_custom_feed(body)
        assert status == 200
        keys = [f["key"] for f in payload["feeds"]["feeds"]]
        assert "custom_my_list" in keys

        # Duplicate name is rejected
        status, _ = webapp.api_add_custom_feed(body)
        assert status == 409

        status, payload = webapp.api_remove_custom_feed("custom_my_list")
        assert status == 200
        assert "custom_my_list" not in [f["key"] for f in payload["feeds"]["feeds"]]
        status, _ = webapp.api_remove_custom_feed("custom_my_list")
        assert status == 404


# ---------------------------------------------------------------------------
#   Background job
# ---------------------------------------------------------------------------


class TestJobRunner:
    def test_job_runs_once_and_records_result(self, env):
        from phantomeye.server import webapp

        gate = threading.Event()

        def work(emit, set_progress):
            emit("step one", "dim")
            set_progress(40)
            gate.wait(2)
            return {"hits": 3}

        assert webapp._start_job("scan_firewall", work) is True
        assert webapp._start_job("scan_firewall", work) is False

        snap = webapp._job_snapshot()
        assert snap["running"] is True
        assert snap["kind"] == "scan_firewall"

        gate.set()
        deadline = time.time() + 3
        while time.time() < deadline and webapp._job_snapshot()["running"]:
            time.sleep(0.01)
        snap = webapp._job_snapshot()
        assert snap["running"] is False
        assert snap["result"] == {"hits": 3}
        assert snap["progress"] == 100
        assert snap["error"] is None
        assert any(m["message"] == "step one" for m in snap["messages"])

    def test_failed_job_records_error(self, env):
        from phantomeye.server import webapp

        def work(emit, set_progress):
            raise RuntimeError("boom")

        assert webapp._start_job("scan_dns", work) is True
        deadline = time.time() + 3
        while time.time() < deadline and webapp._job_snapshot()["running"]:
            time.sleep(0.01)
        snap = webapp._job_snapshot()
        assert snap["running"] is False
        assert "boom" in snap["error"]


# ---------------------------------------------------------------------------
#   HTTP layer
# ---------------------------------------------------------------------------


class TestHttpServer:
    def _index_token(self, httpd):
        status, _, raw = _request(httpd, "GET", "/")
        assert status == 200
        html = raw.decode("utf-8")
        match = re.search(r'name="phantom-token" content="([^"]+)"', html)
        assert match, "token meta tag missing from index.html"
        return match.group(1), html

    def test_index_injects_token_and_assets(self, server):
        token, html = self._index_token(server)
        assert "__PHANTOM_TOKEN__" not in html
        assert token
        assert 'href="/assets/favicon.svg"' in html
        assert 'href="/assets/favicon.ico"' in html
        assert 'src="/assets/app.js"' in html
        assert "PhantomEye" in html

    def test_static_assets_served(self, server):
        status, headers, raw = _request(server, "GET", "/assets/favicon.svg")
        assert status == 200
        assert headers["Content-Type"] == "image/svg+xml"
        assert b"<svg" in raw

        status, headers, raw = _request(server, "GET", "/assets/favicon.ico")
        assert status == 200
        assert headers["Content-Type"] == "image/x-icon"
        assert raw[:4] == b"\x00\x00\x01\x00"

        status, headers, _ = _request(server, "GET", "/assets/app.js")
        assert status == 200
        assert "javascript" in headers["Content-Type"]

        status, _, _ = _request(server, "GET", "/assets/app.css")
        assert status == 200

    def test_path_traversal_blocked(self, server):
        status, _, _ = _request(server, "GET", "/%2e%2e/config.py")
        assert status in (403, 404)
        status, _, _ = _request(server, "GET", "/assets/nope.js")
        assert status == 404

    def test_existing_instance_detected(self, server):
        from phantomeye.server import webapp

        url = webapp._existing_instance("127.0.0.1", server.server_address[1])
        assert url == f"http://127.0.0.1:{server.server_address[1]}/"

    def test_read_endpoints(self, server):
        status, _, raw = _request(server, "GET", "/api/version")
        assert status == 200
        data = json.loads(raw)
        assert data["version"]
        assert data["author"] == "Egyan07"
        assert data["license"] == "MIT"
        assert data["project"].startswith("https://")
        assert data["paths"]["db_path"]

        status, _, raw = _request(server, "GET", "/api/overview")
        assert status == 200
        data = json.loads(raw)
        assert data["alert_count"] == 1

        status, _, raw = _request(server, "GET", "/api/alerts?limit=10")
        assert status == 200
        data = json.loads(raw)
        assert len(data["alerts"]) == 1
        assert data["alerts"][0]["ioc_value"] == "1.2.3.4"

        status, _, raw = _request(server, "GET", "/api/feeds")
        assert status == 200
        assert json.loads(raw)["total"] == 8

        status, _, _ = _request(server, "GET", "/api/does-not-exist")
        assert status == 404

    def test_exports(self, server):
        status, headers, raw = _request(server, "GET", "/api/alerts/export?format=csv")
        assert status == 200
        assert "attachment" in headers.get("Content-Disposition", "")
        assert b"1.2.3.4" in raw
        assert b"Status" in raw

        status, headers, raw = _request(server, "GET", "/api/alerts/export?format=html")
        assert status == 200
        assert "attachment" in headers.get("Content-Disposition", "")

        status, headers, raw = _request(server, "GET", "/api/feeds/blocklist")
        assert status == 200
        assert b"1.2.3.4" in raw

        status, _, _ = _request(server, "GET", "/api/alerts/export?format=xml")
        assert status == 400

    def test_mutations_require_token(self, server):
        status, _, _ = _request(server, "DELETE", "/api/alerts")
        assert status == 403
        status, _, _ = _request(server, "POST", "/api/scan", body={"kind": "dns"})
        assert status == 403
        status, _, _ = _request(server, "POST", "/api/feeds/custom", body={"label": "x"})
        assert status == 403

    def test_clear_alerts_with_token(self, server):
        token, _ = self._index_token(server)
        status, _, raw = _request(server, "DELETE", "/api/alerts", token=token)
        assert status == 200
        assert json.loads(raw)["deleted"] == 1

        status, _, raw = _request(server, "GET", "/api/alerts")
        assert json.loads(raw)["alerts"] == []

    def test_alert_status_and_allowlist_over_http(self, server):
        token, _ = self._index_token(server)
        status, _, raw = _request(
            server, "POST", "/api/alerts/status", body={"id": 1, "status": "resolved"}, token=token
        )
        assert status == 200
        assert json.loads(raw)["status"] == "resolved"

        status, _, raw = _request(
            server, "POST", "/api/allowlist", body={"value": "1.2.3.4", "type": "ip"}, token=token
        )
        assert status == 200
        status, _, raw = _request(server, "GET", "/api/alerts")
        assert json.loads(raw)["alerts"][0]["status"] == "ignored"

        status, _, raw = _request(server, "DELETE", "/api/allowlist?value=1.2.3.4&type=ip", token=token)
        assert status == 200
        assert json.loads(raw)["removed"] is True

        status, _, _ = _request(server, "POST", "/api/alerts/status", body={"id": 1, "status": "new"})
        assert status == 403

    def test_invalid_json_body_rejected(self, server):
        token, _ = self._index_token(server)
        status, _, raw = _request(
            server,
            "POST",
            "/api/lookup/bulk",
            token=token,
            raw_body=b"{not valid json",
        )
        assert status == 400
        assert "Invalid JSON" in json.loads(raw)["error"]

    def test_non_object_json_body_rejected(self, server):
        token, _ = self._index_token(server)
        status, _, _ = _request(server, "POST", "/api/scan", token=token, raw_body=b"[1, 2, 3]")
        assert status == 400

    def test_custom_feed_over_http(self, server):
        token, _ = self._index_token(server)
        body = {"label": "HTTP Feed", "url": "https://x.test/list.txt", "type": "ip", "format": "plain_ip"}
        status, _, raw = _request(server, "POST", "/api/feeds/custom", body=body, token=token)
        assert status == 200
        assert json.loads(raw)["ok"] is True

        status, _, raw = _request(server, "DELETE", "/api/feeds/custom?key=custom_http_feed", token=token)
        assert status == 200
        assert json.loads(raw)["ok"] is True


class TestHttpHardening:
    def _index_token(self, httpd):
        status, _, raw = _request(httpd, "GET", "/")
        assert status == 200
        html = raw.decode("utf-8")
        match = re.search(r'name="phantom-token" content="([^"]+)"', html)
        assert match, "token meta tag missing from index.html"
        return match.group(1), html

    def test_host_header_validation(self, server):
        from phantomeye.server import webapp

        assert webapp._is_allowed_host("127.0.0.1:8080")
        assert webapp._is_allowed_host("localhost")
        assert webapp._is_allowed_host("[::1]:9000")
        for bad in (
            None,
            "",
            "evil.example",
            "127.0.0.1.evil.example",
            "127.0.0.1@evil.example",
            "127.0.0.1:bad",
            "127.0.0.1/path",
        ):
            assert not webapp._is_allowed_host(bad)

        status, _, _ = _request(server, "GET", "/api/version", headers={"Host": "evil.example"})
        assert status == 403
        status, _, _ = _request(
            server, "GET", "/api/version", headers={"Host": f"localhost:{server.server_address[1]}"}
        )
        assert status == 200
        status, _, _ = _request(server, "POST", "/api/scan", body={"kind": "dns"}, headers={"Host": "evil.example"})
        assert status == 403

    def test_oversized_body_returns_413(self, server):
        from phantomeye.server import webapp

        token, _ = self._index_token(server)
        conn = http.client.HTTPConnection("127.0.0.1", server.server_address[1], timeout=5)
        try:
            conn.putrequest("POST", "/api/settings")
            conn.putheader("Host", f"127.0.0.1:{server.server_address[1]}")
            conn.putheader("X-Phantom-Token", token)
            conn.putheader("Content-Type", "application/json")
            conn.putheader("Content-Length", str(webapp.MAX_BODY_BYTES + 1))
            conn.endheaders()
            resp = conn.getresponse()
            raw = resp.read()
            headers = dict(resp.getheaders())
            assert resp.status == 413
            assert headers.get("Connection") == "close"
            assert "too large" in json.loads(raw)["error"].lower()
        finally:
            conn.close()

    def test_invalid_content_length_rejected(self, server):
        token, _ = self._index_token(server)
        status, _, raw = _request(
            server,
            "POST",
            "/api/settings",
            token=token,
            headers={"Content-Length": "not-a-number"},
        )
        assert status == 400
        assert "Content-Length" in json.loads(raw)["error"]

    def test_mutation_rate_limit_returns_429(self, server, monkeypatch):
        from phantomeye.server import webapp

        monkeypatch.setattr(webapp, "RATE_LIMIT_MAX", 3)
        token, _ = self._index_token(server)
        for _ in range(3):
            status, _, _ = _request(server, "POST", "/api/settings", body={}, token=token)
            assert status == 200
        status, headers, raw = _request(server, "POST", "/api/settings", body={}, token=token)
        assert status == 429
        assert int(headers.get("Retry-After", "0")) >= 1
        assert "too many" in json.loads(raw)["error"].lower()
        # Reads are not throttled by the mutation limiter.
        status, _, _ = _request(server, "GET", "/api/version")
        assert status == 200

    def test_security_headers_and_null_byte_path(self, server):
        status, headers, _ = _request(server, "GET", "/")
        assert status == 200
        assert headers.get("Content-Security-Policy")
        assert headers.get("X-Frame-Options") == "DENY"
        assert headers.get("X-Content-Type-Options") == "nosniff"
        assert headers.get("Referrer-Policy") == "no-referrer"
        assert headers.get("Cache-Control") == "no-store"

        status, _, _ = _request(server, "GET", "/assets/%00.js")
        assert status in (400, 403, 404)


class TestEventsApi:
    def _token(self, httpd):
        status, _, raw = _request(httpd, "GET", "/")
        assert status == 200
        match = re.search(r'name="phantom-token" content="([^"]+)"', raw.decode("utf-8"))
        assert match
        return match.group(1)

    def test_events_list_and_alert_correlate(self, env, server):
        conn = sqlite3.connect(str(env))
        try:
            conn.execute(
                "INSERT INTO events (timestamp, log, record_id, event_id, provider, level, computer, message) "
                "VALUES ('2026-01-02 03:05:00', 'Security', 7, 4688, 'p', 'Information', 'PC1', "
                "'Process connected to 1.2.3.4')"
            )
            conn.commit()
        finally:
            conn.close()

        status, _, raw = _request(server, "GET", "/api/events?limit=10")
        assert status == 200
        data = json.loads(raw)
        assert len(data["events"]) == 1
        assert data["stats"]["total"] == 1

        status, _, raw = _request(server, "GET", "/api/events/correlate?alert_id=1")
        assert status == 200
        data = json.loads(raw)
        assert data["alert"]["id"] == 1
        assert len(data["events"]) == 1
        assert data["events"][0]["match"] is True

        status, _, _ = _request(server, "GET", "/api/events/correlate?alert_id=999")
        assert status == 404

    def test_events_collect_requires_token_and_runs_job(self, env, server, monkeypatch):
        from phantomeye.server import webapp

        status, _, _ = _request(server, "POST", "/api/events/collect", body={})
        assert status == 403

        token = self._token(server)
        sample = [
            {
                "timestamp": time.strftime("%Y-%m-%d %H:%M:%S"),
                "log": "System",
                "record_id": 9,
                "event_id": 1,
                "provider": "p",
                "level": "Information",
                "computer": "PC1",
                "message": "sample event",
            }
        ]
        monkeypatch.setattr(webapp.siem, "collect_windows_events", lambda **kwargs: sample)
        status, _, raw = _request(server, "POST", "/api/events/collect", body={}, token=token)
        assert status == 200

        deadline = time.time() + 3
        while time.time() < deadline and webapp._job_snapshot()["running"]:
            time.sleep(0.01)
        snap = webapp._job_snapshot()
        assert snap["kind"] == "collect_events"
        assert snap["error"] is None
        assert snap["result"]["new"] == 1

        status, _, raw = _request(server, "GET", "/api/events")
        assert len(json.loads(raw)["events"]) == 1


class TestFeatureApis:
    def _token(self, httpd):
        status, _, raw = _request(httpd, "GET", "/")
        assert status == 200
        match = re.search(r'name="phantom-token" content="([^"]+)"', raw.decode("utf-8"))
        assert match
        return match.group(1)

    def test_settings_validation_new_options(self, server, monkeypatch):
        token = self._token(server)

        status, _, _ = _request(
            server,
            "POST",
            "/api/settings",
            body={"webhook_enabled": True, "webhook_url": ""},
            token=token,
        )
        assert status == 400

        monkeypatch.delenv("PHANTOMEYE_VT_API_KEY", raising=False)
        status, _, _ = _request(
            server,
            "POST",
            "/api/settings",
            body={"virustotal_enabled": True},
            token=token,
        )
        assert status == 400

        status, _, _ = _request(
            server,
            "POST",
            "/api/settings",
            body={"multi_machine_enabled": True, "shared_alerts_dir": ""},
            token=token,
        )
        assert status == 400

        status, _, _ = _request(
            server,
            "POST",
            "/api/settings",
            body={"report_enabled": True, "email_enabled": False},
            token=token,
        )
        assert status == 400

        status, _, raw = _request(
            server,
            "POST",
            "/api/settings",
            body={"webhook_enabled": True, "webhook_url": "https://hooks.slack.com/services/T/B/X"},
            token=token,
        )
        assert status == 200
        data = json.loads(raw)
        assert data["settings"]["webhook_enabled"] is True
        assert data["settings"]["webhook_url"].startswith("https://hooks.slack.com/")

    def test_events_filters_and_saved_searches(self, env, server):
        conn = sqlite3.connect(str(env))
        try:
            now = time.strftime("%Y-%m-%d %H:%M:%S")
            conn.executemany(
                "INSERT INTO events (timestamp, log, record_id, event_id, provider, level, computer, message) "
                "VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
                [
                    (now, "Security", 1, 4688, "p", "Error", "PC1", "recent security error"),
                    (now, "System", 2, 1, "p", "Information", "PC1", "recent system info"),
                    ("2020-01-01 00:00:00", "Security", 3, 4688, "p", "Error", "PC1", "old security error"),
                ],
            )
            conn.commit()
        finally:
            conn.close()

        status, _, raw = _request(server, "GET", "/api/events?log=Security&level=Error&hours=24&q=recent")
        assert status == 200
        data = json.loads(raw)
        assert len(data["events"]) == 1
        assert data["events"][0]["message"] == "recent security error"
        assert data["searches"] == []

        token = self._token(server)
        payload = {"name": "Security errors", "q": "recent", "log": "Security", "level": "Error", "hours": 24}
        status, _, _ = _request(server, "POST", "/api/events/searches", body=payload)
        assert status == 403
        status, _, raw = _request(server, "POST", "/api/events/searches", body=payload, token=token)
        assert status == 200
        assert json.loads(raw)["saved"]["name"] == "Security errors"

        status, _, raw = _request(server, "GET", "/api/events?log=Security&level=Error&hours=24&q=recent")
        assert [s["name"] for s in json.loads(raw)["searches"]] == ["Security errors"]

        status, _, raw = _request(server, "DELETE", "/api/events/searches?name=Security%20errors", token=token)
        assert status == 200
        assert json.loads(raw)["removed"] is True

    def test_machines_api_sync_and_list(self, env, server, tmp_path):
        status, _, raw = _request(server, "GET", "/api/machines")
        assert status == 200
        assert json.loads(raw)["enabled"] is False

        token = self._token(server)
        status, _, _ = _request(server, "POST", "/api/machines/sync", body={})
        assert status == 403
        shared = tmp_path / "shared_alerts"
        status, _, raw = _request(
            server,
            "POST",
            "/api/settings",
            body={"multi_machine_enabled": True, "shared_alerts_dir": str(shared)},
            token=token,
        )
        assert status == 200

        status, _, raw = _request(server, "POST", "/api/machines/sync", body={}, token=token)
        assert status == 200
        result = json.loads(raw)
        assert result["enabled"] is True
        assert result["synced"] == 1
        assert len(result["machines"]) == 1

        status, _, raw = _request(server, "GET", "/api/machines")
        data = json.loads(raw)
        assert data["enabled"] is True
        assert len(data["alerts"]) == 1
        assert data["alerts"][0]["ioc_value"] == "1.2.3.4"

    def test_lookup_api_uses_virustotal_enrichment(self, server, monkeypatch):
        from phantomeye.core import settings

        settings.set_values({"virustotal_enabled": True})
        monkeypatch.setenv("PHANTOMEYE_VT_API_KEY", "key")
        calls = []

        def fake_enrich(result):
            calls.append(result["value"])
            return {**result, "virustotal": {"found": True, "malicious": 2}}

        monkeypatch.setattr("phantomeye.server.webapp.enrich_with_virustotal", fake_enrich)
        status, _, raw = _request(server, "GET", "/api/lookup?value=1.2.3.4")
        assert status == 200
        data = json.loads(raw)
        assert data["virustotal"]["malicious"] == 2
        assert calls == ["1.2.3.4"]
