# =============================================================================
#   tests/test_reliability.py — PhantomEye v2.2
#
#   Tests for schema versioning, corrupt database recovery, backup/restore,
#   --check/--doctor diagnostics, Windows flows, and large-input performance.
# =============================================================================

import os
import sqlite3
import subprocess
import sys
import time
from datetime import datetime
from pathlib import Path
from unittest.mock import patch

import pytest

sys.path.insert(0, os.path.dirname(os.path.dirname(__file__)))


@pytest.fixture
def env(tmp_path, monkeypatch):
    from phantomeye.core import config, custom_feeds, database
    from phantomeye.detection import scanner
    from phantomeye.intel import alerts, feeds, lookup

    log_dir = tmp_path / "logs"
    feeds_dir = tmp_path / "feeds"
    log_dir.mkdir()
    feeds_dir.mkdir()
    db_path = tmp_path / "phantom_eye.db"
    firewall_log = tmp_path / "pfirewall.log"

    monkeypatch.setattr(config, "LOG_DIR", str(log_dir))
    monkeypatch.setattr(config, "FEEDS_DIR", str(feeds_dir))
    monkeypatch.setattr(config, "LOG_FILE", str(log_dir / "phantom_eye.log"))
    monkeypatch.setattr(config, "DB_PATH", str(db_path))
    monkeypatch.setattr(config, "FIREWALL_LOG", str(firewall_log))
    monkeypatch.setattr(config, "FIREWALL_LOG_DAYS", 1)
    monkeypatch.setattr(config, "WHITELIST_IPS", [])
    monkeypatch.setattr(config, "WHITELIST_DOMAINS", [])
    monkeypatch.setattr(config, "ADMIN_PC", "TESTPC")
    monkeypatch.setattr(config, "ALERT_DEDUPE_HOURS", 24)
    monkeypatch.setattr(config, "EMAIL_ENABLED", False)
    for module in (alerts, database, feeds, lookup, scanner):
        if hasattr(module, "DB_PATH"):
            monkeypatch.setattr(module, "DB_PATH", str(db_path))
    monkeypatch.setattr(scanner, "FIREWALL_LOG", str(firewall_log))
    monkeypatch.setattr(scanner, "FIREWALL_LOG_DAYS", 1)
    monkeypatch.setattr(scanner, "_rust_scanner_path", lambda: None)
    monkeypatch.setattr(custom_feeds, "_CUSTOM_FEEDS_FILE", str(log_dir / "custom_feeds.json"))
    monkeypatch.setattr(alerts, "_notify_desktop", lambda *a, **k: None)

    database.init_database()
    return {
        "db_path": str(db_path),
        "log_dir": log_dir,
        "feeds_dir": feeds_dir,
        "firewall_log": firewall_log,
    }


def _mark_feeds_healthy(db_path: str) -> None:
    from phantomeye.core.config import THREAT_FEEDS

    now = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    conn = sqlite3.connect(db_path)
    try:
        for name, cfg in THREAT_FEEDS.items():
            conn.execute(
                "INSERT OR REPLACE INTO feed_status (feed_name, label, last_updated, ioc_count, status) "
                "VALUES (?, ?, ?, ?, ?)",
                (name, cfg["label"], now, 0, "OK"),
            )
        conn.commit()
    finally:
        conn.close()


# ---------------------------------------------------------------------------
#   Schema versioning and corrupt database recovery
# ---------------------------------------------------------------------------


class TestSchemaAndRecovery:
    def test_schema_version_is_set(self, env):
        from phantomeye.core import database

        assert database.SCHEMA_VERSION == 2
        assert database.get_schema_version() == database.SCHEMA_VERSION

    def test_newer_schema_is_rejected(self, env):
        from phantomeye.core import database

        conn = sqlite3.connect(env["db_path"])
        conn.execute("PRAGMA user_version = 99")
        conn.commit()
        conn.close()
        with pytest.raises(RuntimeError, match="newer"):
            database.init_database()

    def test_corrupt_database_is_quarantined(self, env):
        from phantomeye.core import database

        db_path = env["db_path"]
        with open(db_path, "wb") as f:
            f.write(b"not a sqlite database" * 100)
        database.init_database()
        backups = list(Path(db_path).parent.glob("phantom_eye.db.corrupt-*"))
        assert len(backups) == 1
        assert backups[0].read_bytes().startswith(b"not a sqlite")
        assert database.database_integrity() == "ok"
        assert database.get_schema_version() == database.SCHEMA_VERSION


# ---------------------------------------------------------------------------
#   Backup and restore
# ---------------------------------------------------------------------------


class TestBackupRestore:
    def test_backup_and_restore_roundtrip(self, env):
        from phantomeye.core import database

        conn = sqlite3.connect(env["db_path"])
        conn.execute(
            "INSERT INTO iocs (type, value, threat_type, source, first_added, last_updated) "
            "VALUES ('ip', '1.2.3.4', 'c2', 'test', '2026-01-01 00:00:00', '2026-01-01 00:00:00')"
        )
        conn.commit()
        conn.close()

        backup = database.backup_database()
        assert os.path.isfile(backup)
        assert Path(backup).parent == env["log_dir"] / "backups"

        conn = sqlite3.connect(env["db_path"])
        conn.execute("DELETE FROM iocs")
        conn.commit()
        conn.close()

        safety = database.restore_database(backup)
        assert safety and os.path.isfile(safety)
        conn = sqlite3.connect(env["db_path"])
        try:
            assert conn.execute("SELECT COUNT(*) FROM iocs").fetchone()[0] == 1
        finally:
            conn.close()

    def test_restore_rejects_invalid_backup(self, env, tmp_path):
        from phantomeye.core import database

        bad = tmp_path / "bad.db"
        bad.write_text("not a database", encoding="utf-8")
        with pytest.raises((sqlite3.DatabaseError, ValueError)):
            database.restore_database(str(bad))

    def test_restore_rejects_missing_file(self, env, tmp_path):
        from phantomeye.core import database

        with pytest.raises(FileNotFoundError):
            database.restore_database(str(tmp_path / "missing.db"))

    def test_cli_backup_and_restore_flow(self, env, monkeypatch, capsys):
        import main

        conn = sqlite3.connect(env["db_path"])
        conn.execute(
            "INSERT INTO iocs (type, value, threat_type, source, first_added, last_updated) "
            "VALUES ('ip', '5.6.7.8', 'c2', 'test', '2026-01-01 00:00:00', '2026-01-01 00:00:00')"
        )
        conn.commit()
        conn.close()

        monkeypatch.setattr(sys, "argv", ["main.py", "--backup"])
        main.main()
        out = capsys.readouterr().out
        backup = next(
            line.split("Backup saved: ", 1)[1].strip() for line in out.splitlines() if "Backup saved:" in line
        )
        assert os.path.isfile(backup)

        conn = sqlite3.connect(env["db_path"])
        conn.execute("DELETE FROM iocs")
        conn.commit()
        conn.close()

        monkeypatch.setattr(sys, "argv", ["main.py", "--restore", backup])
        main.main()
        out = capsys.readouterr().out
        assert "Database restored from:" in out
        conn = sqlite3.connect(env["db_path"])
        try:
            assert conn.execute("SELECT COUNT(*) FROM iocs").fetchone()[0] == 1
        finally:
            conn.close()


# ---------------------------------------------------------------------------
#   CLI flags, --check, and --doctor
# ---------------------------------------------------------------------------


class TestDiagnostics:
    def test_new_cli_flags(self):
        from main import _build_arg_parser

        parser = _build_arg_parser()
        assert parser.parse_args(["--doctor"]).doctor is True
        assert parser.parse_args(["--backup"]).backup is True
        assert parser.parse_args(["--restore", "backup.db"]).restore == "backup.db"
        assert parser.parse_args(["--send-report"]).send_report is True
        assert parser.parse_args(["--sync-peers"]).sync_peers is True

    def test_check_healthy_exits_zero(self, env, capsys):
        import main

        _mark_feeds_healthy(env["db_path"])
        env["firewall_log"].write_text("# empty\n", encoding="utf-8")
        with pytest.raises(SystemExit) as exc:
            main._run_check()
        assert exc.value.code == 0
        out = capsys.readouterr().out
        assert "schema v2" in out
        assert "All checks passed." in out

    def test_doctor_reports_details(self, env, monkeypatch, capsys):
        import main
        from phantomeye.core import utils
        from phantomeye.detection import monitor

        _mark_feeds_healthy(env["db_path"])
        env["firewall_log"].write_text("# empty\n", encoding="utf-8")
        monkeypatch.setattr(utils, "is_admin", lambda: True)
        monkeypatch.setattr(main, "_scheduled_task_exists", lambda name: True)
        monkeypatch.setattr(
            monitor,
            "get_monitor_status",
            lambda: {"running": True, "scanned_at": "2026-01-01 00:00:00", "count": 1, "threats": 0},
        )
        with pytest.raises(SystemExit) as exc:
            main._run_diagnostics(detailed=True)
        assert exc.value.code == 0
        out = capsys.readouterr().out
        assert "PhantomEye Doctor" in out
        assert "Python" in out
        assert "Live monitor: running" in out
        assert "All checks passed." in out

    def test_doctor_reports_sysmon_status(self, env, monkeypatch, capsys):
        import main
        from phantomeye.core import utils
        from phantomeye.detection import monitor

        _mark_feeds_healthy(env["db_path"])
        env["firewall_log"].write_text("# empty\n", encoding="utf-8")
        monkeypatch.setattr(utils, "is_admin", lambda: True)
        monkeypatch.setattr(main, "_scheduled_task_exists", lambda name: True)
        monkeypatch.setattr(main, "_sysmon_status", lambda: (True, True))
        monkeypatch.setattr(
            monitor,
            "get_monitor_status",
            lambda: {"running": True, "scanned_at": "2026-01-01 00:00:00", "count": 1, "threats": 0},
        )
        with pytest.raises(SystemExit) as exc:
            main._run_diagnostics(detailed=True)
        assert exc.value.code == 0
        out = capsys.readouterr().out
        if os.name == "nt":
            assert "Sysmon: installed and running" in out
        else:
            assert "Sysmon: Windows only" in out

    def test_doctor_flags_missing_monitor(self, env, monkeypatch, capsys):
        import main
        from phantomeye.core import utils
        from phantomeye.detection import monitor

        _mark_feeds_healthy(env["db_path"])
        env["firewall_log"].write_text("# empty\n", encoding="utf-8")
        monkeypatch.setattr(utils, "is_admin", lambda: True)
        monkeypatch.setattr(main, "_scheduled_task_exists", lambda name: True)
        monkeypatch.setattr(monitor, "get_monitor_status", lambda: None)
        with pytest.raises(SystemExit) as exc:
            main._run_diagnostics(detailed=True)
        assert exc.value.code == 1
        out = capsys.readouterr().out
        assert "Live monitor: not running" in out


# ---------------------------------------------------------------------------
#   Windows flows
# ---------------------------------------------------------------------------


class TestWindowsFlows:
    def test_is_admin_returns_bool(self):
        from phantomeye.core.utils import is_admin

        assert isinstance(is_admin(), bool)

    @pytest.mark.skipif(os.name != "nt", reason="Windows only")
    def test_windows_cli_version_flow(self):
        result = subprocess.run(
            [sys.executable, "main.py", "--version"],
            capture_output=True,
            text=True,
            timeout=30,
        )
        assert result.returncode == 0
        assert "PhantomEye v" in result.stdout

    @pytest.mark.skipif(os.name != "nt", reason="Windows only")
    def test_windows_scheduled_task_query_missing(self):
        from main import _scheduled_task_exists

        assert _scheduled_task_exists("PhantomEye Missing Task Test") is False


# ---------------------------------------------------------------------------
#   Large-input performance
# ---------------------------------------------------------------------------


class TestPerformance:
    def test_large_firewall_log_scan(self, env):
        from phantomeye.detection.scanner import scan_firewall_logs

        now = datetime.now()
        stamp = now.strftime("%Y-%m-%d %H:%M:%S")
        lines = [f"{stamp} ALLOW TCP 192.168.1.10 8.8.8.8 {50000 + i} 443" for i in range(49999)]
        lines.append(f"{stamp} ALLOW TCP 192.168.1.10 185.234.1.1 50001 443")
        env["firewall_log"].write_text("\n".join(lines) + "\n", encoding="utf-8")

        cache = {"ip": {"185.234.1.1"}, "domain": set()}
        with patch("phantomeye.intel.lookup.get_ioc_cache", return_value=cache):
            start = time.perf_counter()
            hits = scan_firewall_logs()
            elapsed = time.perf_counter() - start
        assert len(hits) == 1
        assert hits[0]["ioc"] == "185.234.1.1"
        assert elapsed < 10

    def test_large_feed_parse(self, env):
        from phantomeye.intel.feeds import parse_feed

        lines = [f"11.{(i >> 16) & 255}.{(i >> 8) & 255}.{i & 255}" for i in range(50000)]
        content = "\n".join(lines)
        feed_config = {"type": "ip", "format": "plain_ip"}
        start = time.perf_counter()
        result = parse_feed(content, "perf_feed", feed_config)
        elapsed = time.perf_counter() - start
        assert len(result) == 50000
        assert elapsed < 10
