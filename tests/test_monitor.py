# =============================================================================
#   tests/test_monitor.py — PhantomEye v1.3
#
#   Unit tests for monitor.py — netstat parsing, IOC checking,
#   and subprocess error handling.
#   Run with: pytest tests/test_monitor.py -v
# =============================================================================

import os
import sqlite3
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(__file__)))

from unittest.mock import MagicMock, patch

import pytest


@pytest.fixture(autouse=True)
def mock_env(tmp_path):
    with (
        patch("phantomeye.core.config.LOG_DIR", str(tmp_path / "logs")),
        patch("phantomeye.core.config.FEEDS_DIR", str(tmp_path / "feeds")),
        patch("phantomeye.core.config.LOG_FILE", str(tmp_path / "phantom_eye.log")),
        patch("phantomeye.core.config.DB_PATH", str(tmp_path / "phantom_eye.db")),
        patch("phantomeye.core.config.WHITELIST_IPS", ["127.0.0.1"]),
        patch("phantomeye.core.config.WHITELIST_DOMAINS", ["microsoft.com"]),
    ):
        os.makedirs(str(tmp_path / "logs"), exist_ok=True)
        os.makedirs(str(tmp_path / "feeds"), exist_ok=True)
        conn = sqlite3.connect(str(tmp_path / "phantom_eye.db"))
        try:
            conn.execute(
                "CREATE TABLE IF NOT EXISTS monitor_status "
                "(id INTEGER PRIMARY KEY, timestamp TEXT, connections INTEGER, threats INTEGER, "
                "pid INTEGER, interval_seconds INTEGER)"
            )
            conn.commit()
        finally:
            conn.close()
        yield
        monitor._monitor_state.update({"running": False, "timestamp": None, "count": 0, "threats": 0})


from phantomeye.core import config
from phantomeye.detection import monitor
from phantomeye.detection.monitor import _parse_netstat, check_connections, get_active_connections, scan_now

SAMPLE_NETSTAT = """\
Active Connections

  Proto  Local Address          Foreign Address        State
  TCP    192.168.1.10:54321     185.234.1.1:443        ESTABLISHED
  TCP    192.168.1.10:54322     8.8.8.8:443            ESTABLISHED
  TCP    192.168.1.10:54323     5.5.5.5:80             TIME_WAIT
  TCP    192.168.1.10:54324     10.0.0.1:8080          ESTABLISHED
  TCP    127.0.0.1:8080         127.0.0.1:54000        ESTABLISHED
"""


# ---------------------------------------------------------------------------
#   _parse_netstat
# ---------------------------------------------------------------------------


class TestParseNetstat:
    def test_parses_connections(self):
        """Should find exactly 3 public IP connections."""
        result = _parse_netstat(SAMPLE_NETSTAT)
        assert len(result) == 3
        ips = {c["remote_ip"] for c in result}
        assert ips == {"185.234.1.1", "8.8.8.8", "5.5.5.5"}

    def test_excludes_private_ips(self):
        """10.0.0.1 and 127.0.0.1 must be filtered out."""
        result = _parse_netstat(SAMPLE_NETSTAT)
        ips = {c["remote_ip"] for c in result}
        assert "10.0.0.1" not in ips
        assert "127.0.0.1" not in ips

    def test_extracts_fields(self):
        """Port, state, and protocol should be correctly extracted."""
        result = _parse_netstat(SAMPLE_NETSTAT)
        first = next(c for c in result if c["remote_ip"] == "185.234.1.1")
        assert first["remote_port"] == "443"
        assert first["state"] == "ESTABLISHED"
        assert first["protocol"] == "TCP"
        assert first["local_addr"] == "192.168.1.10:54321"
        assert first["remote_addr"] == "185.234.1.1:443"

    def test_empty_output(self):
        """Empty string should return empty list."""
        assert _parse_netstat("") == []

    def test_header_only(self):
        """Netstat output with only headers and no data rows."""
        header_only = """\
Active Connections

  Proto  Local Address          Foreign Address        State
"""
        assert _parse_netstat(header_only) == []

    def test_udp_lines_ignored(self):
        """Lines starting with UDP should not be parsed (TCP regex only)."""
        output = """\
  UDP    192.168.1.10:54321     185.234.1.1:443
  TCP    192.168.1.10:54322     8.8.8.8:443            ESTABLISHED
"""
        result = _parse_netstat(output)
        assert len(result) == 1
        assert result[0]["remote_ip"] == "8.8.8.8"

    def test_ipv6_lines_parsed(self):
        """Public IPv6 connections are parsed; private IPv6 is filtered out."""
        output = """\
  TCP    [::1]:54321            [::1]:443              ESTABLISHED
  TCP    [2001:4860:4860::8888]:54322   [2606:4700:4700::1111]:443   ESTABLISHED
  TCP    192.168.1.10:54322     8.8.8.8:443            ESTABLISHED
"""
        result = _parse_netstat(output)
        assert len(result) == 2
        ips = {c["remote_ip"] for c in result}
        assert ips == {"2606:4700:4700::1111", "8.8.8.8"}
        v6 = next(c for c in result if c["remote_ip"] == "2606:4700:4700::1111")
        assert v6["remote_port"] == "443"
        assert v6["remote_addr"] == "[2606:4700:4700::1111]:443"


# ---------------------------------------------------------------------------
#   check_connections
# ---------------------------------------------------------------------------


class TestCheckConnections:
    def test_flags_malicious_connections(self):
        """Connections to known IOC IPs should be flagged as threats."""
        connections = [
            {"remote_ip": "185.234.1.1", "remote_port": "443", "state": "ESTABLISHED"},
            {"remote_ip": "8.8.8.8", "remote_port": "443", "state": "ESTABLISHED"},
        ]
        with patch("phantomeye.detection.monitor.is_ioc_known", side_effect=lambda ip, _: ip == "185.234.1.1"):
            threats = check_connections(connections)
        assert len(threats) == 1
        assert threats[0]["remote_ip"] == "185.234.1.1"
        assert threats[0]["threat"] is True

    def test_deduplicates_ips(self):
        """Same IP appearing twice should only be checked once."""
        connections = [
            {"remote_ip": "185.234.1.1", "remote_port": "443", "state": "ESTABLISHED"},
            {"remote_ip": "185.234.1.1", "remote_port": "80", "state": "TIME_WAIT"},
        ]
        with patch("phantomeye.detection.monitor.is_ioc_known", return_value=True) as mock_ioc:
            threats = check_connections(connections)
        assert len(threats) == 1
        # is_ioc_known should only be called once for the deduplicated IP
        mock_ioc.assert_called_once_with("185.234.1.1", "ip")

    def test_empty_connections(self):
        """Empty connection list should return empty threats."""
        with patch("phantomeye.detection.monitor.is_ioc_known", return_value=False):
            assert check_connections([]) == []

    def test_no_threats(self):
        """When no IPs match IOCs, threats should be empty."""
        connections = [
            {"remote_ip": "8.8.8.8", "remote_port": "443", "state": "ESTABLISHED"},
            {"remote_ip": "1.1.1.1", "remote_port": "80", "state": "ESTABLISHED"},
        ]
        with patch("phantomeye.detection.monitor.is_ioc_known", return_value=False):
            threats = check_connections(connections)
        assert threats == []

    def test_returns_threat_flag(self):
        """Returned threat dicts should have threat: True."""
        connections = [
            {"remote_ip": "185.234.1.1", "remote_port": "443", "state": "ESTABLISHED"},
        ]
        with patch("phantomeye.detection.monitor.is_ioc_known", return_value=True):
            threats = check_connections(connections)
        assert len(threats) == 1
        assert threats[0]["threat"] is True

    def test_scan_now_updates_live_state(self):
        connections = [
            {"remote_ip": "185.234.1.1", "remote_port": "443", "state": "ESTABLISHED"},
            {"remote_ip": "8.8.8.8", "remote_port": "443", "state": "ESTABLISHED"},
        ]
        threats = [{"remote_ip": "185.234.1.1", "remote_port": "443", "state": "ESTABLISHED", "alert_created": True}]
        try:
            with (
                patch("phantomeye.detection.monitor.get_active_connections", return_value=connections),
                patch("phantomeye.detection.monitor.check_connections", return_value=threats),
            ):
                result = scan_now()
            assert result["threat_count"] == 1
            assert result["new_alerts"] == 1
            assert result["connections"][0]["threat"] is True
            state = monitor.get_monitor_state()
            assert state["count"] == 2
            assert state["threats"] == 1
            assert state["timestamp"]
        finally:
            monitor._monitor_state.update({"running": False, "timestamp": None, "count": 0, "threats": 0})

    def test_scan_now_persists_and_reads_heartbeat(self):
        connections = [{"remote_ip": "8.8.8.8", "remote_port": "443", "state": "ESTABLISHED"}]
        with (
            patch("phantomeye.detection.monitor.get_active_connections", return_value=connections),
            patch("phantomeye.detection.monitor.check_connections", return_value=[]),
        ):
            scan_now(interval=10)
        status = monitor.get_monitor_status()
        assert status["running"] is True
        assert status["count"] == 1
        assert status["threats"] == 0
        assert status["scanned_at"]

    def test_stale_heartbeat_is_not_running(self):
        conn = sqlite3.connect(str(config.DB_PATH))
        try:
            conn.execute("INSERT OR REPLACE INTO monitor_status VALUES (1, '2000-01-01 00:00:00', 2, 0, 99999, 10)")
            conn.commit()
        finally:
            conn.close()
        status = monitor.get_monitor_status()
        assert status["running"] is False
        assert monitor.external_monitor_active() is False

    def test_external_monitor_detected_by_pid(self):
        from datetime import datetime

        now = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
        conn = sqlite3.connect(str(config.DB_PATH))
        try:
            conn.execute(
                "INSERT OR REPLACE INTO monitor_status VALUES (1, ?, 1, 0, ?, 10)",
                (now, os.getpid() + 1),
            )
            conn.commit()
        finally:
            conn.close()
        assert monitor.external_monitor_active() is True

    def test_skips_allowlisted_ip(self):
        connections = [
            {"remote_ip": "185.234.1.1", "remote_port": "443", "state": "ESTABLISHED"},
            {"remote_ip": "5.5.5.5", "remote_port": "80", "state": "ESTABLISHED"},
        ]
        with (
            patch("phantomeye.detection.monitor.is_ioc_known", return_value=True),
            patch("phantomeye.detection.monitor.is_allowlisted", side_effect=lambda ip, _: ip == "185.234.1.1"),
        ):
            threats = check_connections(connections)
        assert [t["remote_ip"] for t in threats] == ["5.5.5.5"]

    def test_preserves_connection_fields(self):
        """Returned threats should still contain all original connection fields."""
        connections = [
            {"remote_ip": "185.234.1.1", "remote_port": "443", "state": "ESTABLISHED"},
        ]
        with patch("phantomeye.detection.monitor.is_ioc_known", return_value=True):
            threats = check_connections(connections)
        assert threats[0]["remote_ip"] == "185.234.1.1"
        assert threats[0]["remote_port"] == "443"
        assert threats[0]["state"] == "ESTABLISHED"


# ---------------------------------------------------------------------------
#   get_active_connections
# ---------------------------------------------------------------------------


class TestGetActiveConnections:
    def test_subprocess_error_returns_empty(self):
        """If netstat fails, return empty list without raising."""
        with patch("phantomeye.detection.monitor.subprocess.run", side_effect=OSError("netstat not found")):
            result = get_active_connections()
        assert result == []

    def test_returns_parsed_connections(self):
        """Successful netstat run should return parsed connection list."""
        mock_result = MagicMock()
        mock_result.stdout = SAMPLE_NETSTAT
        with patch("phantomeye.detection.monitor.subprocess.run", return_value=mock_result):
            result = get_active_connections()
        assert len(result) == 3
        ips = {c["remote_ip"] for c in result}
        assert "185.234.1.1" in ips
