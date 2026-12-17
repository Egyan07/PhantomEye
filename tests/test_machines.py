import json
import os
import sqlite3
import sys

import pytest

sys.path.insert(0, os.path.dirname(os.path.dirname(__file__)))


@pytest.fixture
def env(tmp_path, monkeypatch):
    from phantomeye.core import config, database

    log_dir = tmp_path / "logs"
    log_dir.mkdir()
    db_path = tmp_path / "phantom_eye.db"
    shared = tmp_path / "shared"
    monkeypatch.setattr(config, "LOG_DIR", str(log_dir))
    monkeypatch.setattr(config, "DB_PATH", str(db_path))
    monkeypatch.setattr(config, "MULTI_MACHINE_ENABLED", False)
    monkeypatch.setattr(config, "SHARED_ALERTS_DIR", "")
    database.init_database()
    yield {"db_path": str(db_path), "shared": shared}


def _insert_alert(db_path, timestamp, ioc, alert_type="C2 beacon"):
    conn = sqlite3.connect(db_path)
    try:
        conn.execute(
            "INSERT INTO alerts (timestamp, severity, alert_type, ioc_value, ioc_type, source_feed, context, details) "
            "VALUES (?, 'CRITICAL', ?, ?, 'ip', 'test', 'ctx', '')",
            (timestamp, alert_type, ioc),
        )
        conn.commit()
    finally:
        conn.close()


class TestMachines:
    def test_disabled_by_default(self, env):
        from phantomeye.intel import machines

        assert machines.list_peer_alerts()["enabled"] is False
        assert machines.sync_peers()["enabled"] is False

    def test_sync_writes_local_file_and_lists(self, env, monkeypatch):
        from phantomeye.core import settings
        from phantomeye.intel import machines

        _insert_alert(env["db_path"], "2026-12-18 10:00:00", "1.2.3.4")
        _insert_alert(env["db_path"], "2026-12-18 09:00:00", "5.6.7.8", "SUSPICIOUS — OUTBOUND PORT 4444")
        monkeypatch.setattr(machines.platform, "node", lambda: "PC-ONE")
        settings.set_values({"multi_machine_enabled": True, "shared_alerts_dir": str(env["shared"])})

        result = machines.sync_peers()
        assert result["enabled"] is True
        assert result["synced"] == 2
        assert [m["machine"] for m in result["machines"]] == ["PC-ONE"]
        assert len(result["alerts"]) == 2
        assert result["alerts"][0]["machine"] == "PC-ONE"
        assert result["alerts"][0]["ioc_value"] == "1.2.3.4"

        written = json.loads((env["shared"] / "PC-ONE.json").read_text(encoding="utf-8"))
        assert written["machine"] == "PC-ONE"
        assert len(written["alerts"]) == 2

    def test_reads_peer_files_and_ignores_bad_files(self, env):
        from phantomeye.core import settings
        from phantomeye.intel import machines

        env["shared"].mkdir()
        peer = {
            "machine": "PC-TWO",
            "updated_at": "2026-12-18 10:05:00",
            "alerts": [
                {
                    "timestamp": "2026-12-18 10:00:00",
                    "severity": "HIGH",
                    "alert_type": "Firewall hit",
                    "ioc_value": "9.9.9.9",
                    "ioc_type": "ip",
                    "source_feed": "test",
                    "context": "ctx",
                    "details": "",
                    "status": "new",
                }
            ],
        }
        (env["shared"] / "PC-TWO.json").write_text(json.dumps(peer), encoding="utf-8")
        (env["shared"] / "broken.json").write_text("{not json", encoding="utf-8")
        (env["shared"] / "not-json.txt").write_text("ignore", encoding="utf-8")
        settings.set_values({"multi_machine_enabled": True, "shared_alerts_dir": str(env["shared"])})

        view = machines.list_peer_alerts()
        assert view["enabled"] is True
        assert [m["machine"] for m in view["machines"]] == ["PC-TWO"]
        assert view["machines"][0]["alert_count"] == 1
        assert view["alerts"][0]["ioc_value"] == "9.9.9.9"
        assert view["alerts"][0]["machine"] == "PC-TWO"

    def test_machine_name_sanitized(self, monkeypatch):
        from phantomeye.intel import machines

        monkeypatch.setattr(machines.platform, "node", lambda: " bad/name:* ")
        assert machines.machine_name() == "bad-name"
        monkeypatch.setattr(machines.platform, "node", lambda: "")
        assert machines.machine_name() == "PC"
