# =============================================================================
#   tests/test_behavior.py — PhantomEye v2.2
#
#   Tests for heuristic behavior checks: suspicious ports, firewall bursts,
#   beaconing, DNS anomalies, and the monitor hook.
# =============================================================================

import os
import sqlite3
import sys
from datetime import datetime, timedelta
from unittest.mock import patch

import pytest

sys.path.insert(0, os.path.dirname(os.path.dirname(__file__)))


@pytest.fixture
def env(tmp_path, monkeypatch):
    from phantomeye.core import config, database
    from phantomeye.intel import alerts

    db_path = tmp_path / "phantom_eye.db"
    log_dir = tmp_path / "logs"
    log_dir.mkdir()
    monkeypatch.setattr(config, "LOG_DIR", str(log_dir))
    monkeypatch.setattr(config, "DB_PATH", str(db_path))
    monkeypatch.setattr(alerts, "DB_PATH", str(db_path))
    monkeypatch.setattr(alerts, "ALERT_DEDUPE_HOURS", 24)
    monkeypatch.setattr(alerts, "EMAIL_ENABLED", False)
    monkeypatch.setattr(alerts, "_notify_desktop", lambda *a, **k: None)
    database.init_database()
    from phantomeye.detection import behavior

    behavior.reset_state()
    yield db_path
    behavior.reset_state()


def _alerts(db_path):
    conn = sqlite3.connect(str(db_path))
    try:
        return conn.execute(
            "SELECT alert_type, ioc_value, severity, source_feed, details FROM alerts ORDER BY id"
        ).fetchall()
    finally:
        conn.close()


def _ts(dt):
    return dt.strftime("%Y-%m-%d %H:%M:%S")


class TestBehaviorChecks:
    def test_suspicious_port_alert_and_dedupe(self, env):
        from phantomeye.detection import behavior

        conn = sqlite3.connect(str(env))
        try:
            connections = [
                {
                    "remote_ip": "8.8.4.4",
                    "remote_port": "4444",
                    "remote_addr": "8.8.4.4:4444",
                    "state": "ESTABLISHED",
                }
            ]
            created = behavior.check_suspicious_ports(connections, conn)
            assert len(created) == 1
            assert created[0]["alert_created"] is True
            rows = conn.execute("SELECT alert_type, ioc_value, severity, source_feed, details FROM alerts").fetchall()
            assert rows[0][0] == "SUSPICIOUS — OUTBOUND PORT 4444"
            assert rows[0][1] == "8.8.4.4"
            assert rows[0][2] == "MEDIUM"
            assert rows[0][3] == "behavior"
            assert "Heuristic signal only" in rows[0][4]

            again = behavior.check_suspicious_ports(connections, conn)
            assert again[0]["alert_created"] is False
            count = conn.execute("SELECT COUNT(*) FROM alerts").fetchone()[0]
            assert count == 1
        finally:
            conn.close()

    def test_normal_port_ignored(self, env):
        from phantomeye.detection import behavior

        conn = sqlite3.connect(str(env))
        try:
            created = behavior.check_suspicious_ports(
                [{"remote_ip": "8.8.4.4", "remote_port": "443", "state": "ESTABLISHED"}], conn
            )
            assert created == []
            assert conn.execute("SELECT COUNT(*) FROM alerts").fetchone()[0] == 0
        finally:
            conn.close()

    def test_firewall_burst_and_suspicious_port(self, tmp_path, env):
        from phantomeye.detection import behavior

        now = datetime.now().replace(microsecond=0)
        lines = ["#Fields: date time action protocol src-ip dst-ip src-port dst-port"]
        for i in range(10):
            t = now - timedelta(seconds=30 - i)
            lines.append(f"{t.strftime('%Y-%m-%d')} {t.strftime('%H:%M:%S')} DROP TCP 45.33.32.1 192.168.1.10 12345 80")
        out_t = now - timedelta(seconds=5)
        lines.append(
            f"{out_t.strftime('%Y-%m-%d')} {out_t.strftime('%H:%M:%S')} ALLOW TCP 192.168.1.10 9.9.9.9 54321 4444"
        )
        log_path = tmp_path / "pfirewall.log"
        log_path.write_text("\n".join(lines) + "\n", encoding="utf-8")

        conn = sqlite3.connect(str(env))
        try:
            created = behavior.detect_firewall_behavior(log_path, now - timedelta(days=1), conn)
            rules = {c["rule"] for c in created}
            assert "burst" in rules and "port" in rules
            rows = conn.execute("SELECT alert_type, ioc_value FROM alerts").fetchall()
            types = {r[0] for r in rows}
            iocs = {r[1] for r in rows}
            assert "SUSPICIOUS — CONNECTION BURST" in types
            assert "SUSPICIOUS — OUTBOUND PORT 4444" in types
            assert "45.33.32.1" in iocs
            assert "9.9.9.9" in iocs
        finally:
            conn.close()

    def test_beaconing_detected(self, env):
        from phantomeye.detection import behavior

        now = datetime.now().replace(microsecond=0)
        times = [now - timedelta(minutes=m) for m in (4, 3, 2, 1)]
        conn = sqlite3.connect(str(env))
        try:
            for t in times:
                behavior.reset_state()
                behavior.observe_connections(
                    [
                        {
                            "remote_ip": "8.8.4.4",
                            "remote_port": "443",
                            "remote_addr": "8.8.4.4:443",
                            "state": "ESTABLISHED",
                        }
                    ],
                    _ts(t),
                    conn,
                )
            created = behavior.detect_beaconing(_ts(times[-1]), conn)
            assert len(created) == 1
            assert created[0]["rule"] == "beacon"
            assert created[0]["ioc"] == "8.8.4.4"
            row = conn.execute("SELECT alert_type, severity FROM alerts").fetchone()
            assert row == ("SUSPICIOUS — POSSIBLE BEACONING", "MEDIUM")
        finally:
            conn.close()

    def test_irregular_connections_not_beaconing(self, env):
        from phantomeye.detection import behavior

        now = datetime.now().replace(microsecond=0)
        times = [now - timedelta(seconds=s) for s in (500, 480, 80, 50)]
        conn = sqlite3.connect(str(env))
        try:
            for t in times:
                behavior.reset_state()
                behavior.observe_connections(
                    [{"remote_ip": "8.8.4.4", "remote_port": "443", "remote_addr": "8.8.4.4:443"}],
                    _ts(t),
                    conn,
                )
            assert behavior.detect_beaconing(_ts(times[-1]), conn) == []
        finally:
            conn.close()

    def test_dns_long_label_and_subdomain_flood(self, env):
        from phantomeye.detection import behavior

        long_domain = "a" * 45 + ".example.com"
        flood = [f"s{i}.flood-domain.xyz" for i in range(20)]
        conn = sqlite3.connect(str(env))
        try:
            created = behavior.detect_dns_behavior([long_domain] + flood, conn)
            rules = {c["rule"] for c in created}
            assert "dns_label" in rules and "dns_flood" in rules
            rows = conn.execute("SELECT alert_type, ioc_value FROM alerts").fetchall()
            types = {r[0] for r in rows}
            iocs = {r[1] for r in rows}
            assert "SUSPICIOUS — DNS ANOMALY" in types
            assert "SUSPICIOUS — DNS SUBDOMAIN FLOOD" in types
            assert long_domain in iocs
            assert "flood-domain.xyz" in iocs
        finally:
            conn.close()

    def test_scan_now_records_suspicious_port(self, env):
        from phantomeye.detection import behavior, monitor

        connections = [
            {
                "remote_ip": "8.8.4.4",
                "remote_port": "4444",
                "remote_addr": "8.8.4.4:4444",
                "state": "ESTABLISHED",
            }
        ]
        try:
            with (
                patch.object(monitor, "get_active_connections", return_value=connections),
                patch.object(monitor, "check_connections", return_value=[]),
            ):
                behavior.reset_state()
                result = monitor.scan_now()
            assert result["suspicious_count"] == 1
            assert result["new_alerts"] == 1
            rows = _alerts(env)
            assert any(r[0] == "SUSPICIOUS — OUTBOUND PORT 4444" for r in rows)
        finally:
            monitor._monitor_state.update({"running": False, "timestamp": None, "count": 0, "threats": 0})
