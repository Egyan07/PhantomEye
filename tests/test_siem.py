# =============================================================================
#   tests/test_siem.py — PhantomEye v2.2
#
#   Tests for local Windows Event Log collection, storage, retention, and
#   alert timeline correlation.
# =============================================================================

import json
import os
import sqlite3
import sys
from datetime import datetime, timedelta
from unittest.mock import MagicMock, patch

import pytest

sys.path.insert(0, os.path.dirname(os.path.dirname(__file__)))


@pytest.fixture
def env(tmp_path, monkeypatch):
    from phantomeye.core import config, database

    db_path = tmp_path / "phantom_eye.db"
    log_dir = tmp_path / "logs"
    log_dir.mkdir()
    monkeypatch.setattr(config, "LOG_DIR", str(log_dir))
    monkeypatch.setattr(config, "DB_PATH", str(db_path))
    monkeypatch.setattr(config, "EVENT_RETENTION_DAYS", 7)
    monkeypatch.setattr(config, "EVENT_COLLECT_HOURS", 24)
    monkeypatch.setattr(config, "EVENT_MAX_PER_COLLECT", 300)
    database.init_database()
    yield db_path


def _result(stdout):
    return MagicMock(stdout=stdout, stderr="", returncode=0)


def _event(record_id, timestamp, message="Process started 185.234.1.1", log="Security"):
    return {
        "TimeCreated": timestamp,
        "RecordId": record_id,
        "Id": 4688,
        "ProviderName": "Microsoft-Windows-Security-Auditing",
        "LevelDisplayName": "Information",
        "LogName": log,
        "MachineName": "PC1",
        "Message": message,
    }


def _now(minutes_ago=0):
    return (datetime.now() - timedelta(minutes=minutes_ago)).strftime("%Y-%m-%d %H:%M:%S")


class TestCollectAndStore:
    def test_collects_parses_and_dedupes(self, env):
        from phantomeye.detection import siem

        events = [_event(101, _now(5)), _event(102, _now(2), "Firewall event 8.8.4.4", log="System")]
        with patch("phantomeye.detection.siem.subprocess.run", return_value=_result(json.dumps(events))):
            result = siem.collect_and_store()
        assert result == {"collected": 2, "new": 2, "stored": 2}

        with patch("phantomeye.detection.siem.subprocess.run", return_value=_result(json.dumps(events))):
            again = siem.collect_and_store()
        assert again["new"] == 0
        assert again["stored"] == 2

        rows = siem.list_events()
        assert len(rows) == 2
        assert {r["log"] for r in rows} == {"Security", "System"}
        assert rows[0]["message"]
        stats = siem.event_stats()
        assert stats["total"] == 2
        assert stats["last_event"]

    def test_single_json_object_is_accepted(self, env):
        from phantomeye.detection import siem

        with patch("phantomeye.detection.siem.subprocess.run", return_value=_result(json.dumps(_event(201, _now(1))))):
            result = siem.collect_and_store()
        assert result["new"] == 1
        assert siem.event_stats()["total"] == 1

    def test_invalid_json_and_failures_return_empty(self, env):
        from phantomeye.detection import siem

        with patch("phantomeye.detection.siem.subprocess.run", return_value=_result("{not json")):
            assert siem.collect_windows_events() == []
        with patch("phantomeye.detection.siem.subprocess.run", side_effect=OSError("no powershell")):
            assert siem.collect_windows_events() == []
        with patch("phantomeye.detection.siem.subprocess.run", return_value=_result("")):
            assert siem.collect_windows_events() == []
        with patch("phantomeye.detection.siem.subprocess.run", return_value=_result("[]")):
            assert siem.collect_and_store() == {"collected": 0, "new": 0, "stored": 0}

    def test_old_events_are_pruned(self, env):
        from phantomeye.detection import siem

        old = _event(301, (datetime.now() - timedelta(days=30)).strftime("%Y-%m-%d %H:%M:%S"))
        recent = _event(302, _now(1))
        with patch("phantomeye.detection.siem.subprocess.run", return_value=_result(json.dumps([old, recent]))):
            result = siem.collect_and_store()
        assert result["collected"] == 2
        assert result["stored"] == 1
        rows = siem.list_events()
        assert len(rows) == 1
        assert rows[0]["message"] == recent["Message"]

    def test_list_events_query_and_limit(self, env):
        from phantomeye.detection import siem

        events = [_event(401, _now(3), "alpha match"), _event(402, _now(2), "beta other")]
        with patch("phantomeye.detection.siem.subprocess.run", return_value=_result(json.dumps(events))):
            siem.collect_and_store()
        assert len(siem.list_events(query="alpha")) == 1
        assert len(siem.list_events(limit=1)) == 1


class TestTimeline:
    def test_events_around_alert_marks_matches(self, env):
        from phantomeye.detection import siem

        conn = sqlite3.connect(str(env))
        try:
            rows = [
                ("2026-12-18 11:50:00", "System", 1, 1, "p", "Info", "PC1", "too early"),
                ("2026-12-18 11:58:00", "Security", 2, 4688, "p", "Info", "PC1", "process connected to 185.234.1.1"),
                ("2026-12-18 12:02:00", "System", 3, 1, "p", "Info", "PC1", "unrelated event"),
                ("2026-12-18 12:10:00", "System", 4, 1, "p", "Info", "PC1", "too late"),
            ]
            conn.executemany(
                "INSERT INTO events (timestamp, log, record_id, event_id, provider, level, computer, message) "
                "VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
                rows,
            )
            conn.commit()
        finally:
            conn.close()

        alert = {
            "timestamp": "2026-12-18 12:00:00",
            "ioc_value": "185.234.1.1",
        }
        events = siem.events_around_alert(alert)
        assert len(events) == 2
        matched = [e for e in events if e["match"]]
        assert len(matched) == 1
        assert "185.234.1.1" in matched[0]["message"]

    def test_invalid_alert_timestamp_returns_empty(self, env):
        from phantomeye.detection import siem

        assert siem.events_around_alert({"timestamp": "bad", "ioc_value": "1.2.3.4"}) == []


class TestEventFilters:
    def test_log_level_and_hours(self, env):
        from phantomeye.detection import siem

        conn = sqlite3.connect(str(env))
        try:
            now = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
            rows = [
                (now, "Security", 1, 4688, "p", "Error", "PC1", "recent security error"),
                (now, "System", 2, 1, "p", "Information", "PC1", "recent system info"),
                ("2020-01-01 00:00:00", "Security", 3, 4688, "p", "Error", "PC1", "old security error"),
            ]
            conn.executemany(
                "INSERT INTO events (timestamp, log, record_id, event_id, provider, level, computer, message) "
                "VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
                rows,
            )
            conn.commit()
        finally:
            conn.close()
        assert len(siem.list_events(log_name="Security")) == 2
        assert len(siem.list_events(level="Error", hours=24)) == 1
        filtered = siem.list_events(log_name="Security", level="Error", hours=24)
        assert len(filtered) == 1
        assert filtered[0]["message"] == "recent security error"
        assert siem.list_events(query="system")[0]["message"] == "recent system info"
