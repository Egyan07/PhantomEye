# =============================================================================
#   machines.py — shared-folder multi-machine alert view
#
#   Each PC writes its recent alerts to <machine>.json in a shared folder.
#   Every dashboard reads all files in that folder to show peers together.
#   Uses only local files; no server, account, or paid service.
# =============================================================================

import json
import os
import platform
import re
import sqlite3
import tempfile
from datetime import datetime

from phantomeye.core import config, settings
from phantomeye.core.config import MULTI_MACHINE_ENABLED, SHARED_ALERTS_DIR
from phantomeye.core.logger import log

_MACHINE_RE = re.compile(r"[^A-Za-z0-9._-]+")
_TIME_FMT = "%Y-%m-%d %H:%M:%S"
_MAX_FILE_BYTES = 2 * 1024 * 1024
_MAX_FILES = 50
_MAX_ALERTS = 500
_ALERT_FIELDS = (
    "timestamp",
    "severity",
    "alert_type",
    "ioc_value",
    "ioc_type",
    "source_feed",
    "context",
    "details",
    "status",
)


def _config() -> tuple[bool, str]:
    enabled = settings.get_bool("multi_machine_enabled", MULTI_MACHINE_ENABLED)
    directory = settings.get_str("shared_alerts_dir", SHARED_ALERTS_DIR).strip()
    return bool(enabled and directory), directory


def machine_name() -> str:
    """Return this computer's display name, safe for a file name."""
    name = _MACHINE_RE.sub("-", platform.node().strip()).strip(".-_")[:64]
    return name or "PC"


def _clean_text(value, limit: int) -> str:
    return str(value if value is not None else "").strip()[:limit]


def _local_alerts() -> list[dict]:
    """Read recent local alerts for export. Never raises."""
    try:
        conn = sqlite3.connect(config.DB_PATH)
        try:
            rows = conn.execute(
                "SELECT timestamp, severity, alert_type, ioc_value, ioc_type, "
                "source_feed, context, details, status FROM alerts "
                "ORDER BY timestamp DESC, id DESC LIMIT ?",
                (_MAX_ALERTS,),
            ).fetchall()
        finally:
            conn.close()
    except sqlite3.Error as e:
        log.debug("Could not read local alerts for sync: %s", e)
        return []
    alerts = []
    for row in rows:
        item = {
            field: _clean_text(value, 2000 if field in ("context", "details") else 200)
            for field, value in zip(_ALERT_FIELDS, row, strict=True)
        }
        if item["timestamp"]:
            alerts.append(item)
    return alerts


def _read_peer_file(path: str) -> dict | None:
    try:
        if os.path.getsize(path) > _MAX_FILE_BYTES:
            return None
        with open(path, encoding="utf-8") as f:
            data = json.load(f)
    except (OSError, ValueError):
        return None
    if not isinstance(data, dict):
        return None
    machine = _MACHINE_RE.sub(
        "-", _clean_text(data.get("machine") or os.path.splitext(os.path.basename(path))[0], 64)
    ).strip(".-_")
    if not machine:
        return None
    raw_alerts = data.get("alerts")
    if not isinstance(raw_alerts, list):
        raw_alerts = []
    alerts = []
    for entry in raw_alerts[:_MAX_ALERTS]:
        if not isinstance(entry, dict):
            continue
        item = {
            field: _clean_text(entry.get(field), 2000 if field in ("context", "details") else 200)
            for field in _ALERT_FIELDS
        }
        if not item["timestamp"] or not item["ioc_value"]:
            continue
        item["machine"] = machine
        alerts.append(item)
    updated_at = _clean_text(data.get("updated_at"), 32)
    return {
        "machine": machine,
        "updated_at": updated_at,
        "alerts": alerts,
        "last_alert": max((a["timestamp"] for a in alerts), default=updated_at or None),
    }


def list_peer_alerts(limit: int = 500) -> dict:
    """Read all peer JSON files from the shared folder and return a combined view."""
    enabled, directory = _config()
    if not enabled:
        return {"enabled": False, "dir": directory, "machines": [], "alerts": []}
    limit = max(1, min(int(limit), 2000))
    if not os.path.isdir(directory):
        return {"enabled": True, "dir": directory, "machines": [], "alerts": []}
    try:
        names = sorted(n for n in os.listdir(directory) if n.lower().endswith(".json"))[:_MAX_FILES]
    except OSError as e:
        log.warning("Could not read shared alerts folder %s: %s", directory, e)
        return {"enabled": True, "dir": directory, "machines": [], "alerts": [], "error": str(e)}
    machines = []
    all_alerts: list[dict] = []
    seen: set[tuple] = set()
    for name in names:
        path = os.path.join(directory, name)
        if not os.path.isfile(path):
            continue
        peer = _read_peer_file(path)
        if not peer:
            continue
        machines.append(
            {
                "machine": peer["machine"],
                "updated_at": peer["updated_at"],
                "alert_count": len(peer["alerts"]),
                "last_alert": peer["last_alert"],
            }
        )
        for item in peer["alerts"]:
            key = (item["machine"], item["timestamp"], item["alert_type"], item["ioc_value"])
            if key in seen:
                continue
            seen.add(key)
            all_alerts.append(item)
    all_alerts.sort(key=lambda a: a["timestamp"], reverse=True)
    machines.sort(key=lambda m: m["machine"].lower())
    return {"enabled": True, "dir": directory, "machines": machines, "alerts": all_alerts[:limit]}


def sync_peers() -> dict:
    """Publish this PC's recent alerts to the shared folder, then read all peers."""
    enabled, directory = _config()
    if not enabled:
        return {"enabled": False, "synced": 0, "machines": [], "alerts": [], "error": "Multi-machine sync is disabled."}
    try:
        os.makedirs(directory, exist_ok=True)
    except OSError as e:
        log.warning("Could not create shared alerts folder %s: %s", directory, e)
        return {"enabled": True, "synced": 0, "machines": [], "alerts": [], "error": str(e)}
    machine = machine_name()
    alerts = _local_alerts()
    payload = {
        "machine": machine,
        "updated_at": datetime.now().strftime(_TIME_FMT),
        "alerts": alerts,
    }
    target = os.path.join(directory, f"{machine}.json")
    try:
        fd, temp_path = tempfile.mkstemp(prefix=f".{machine}.", suffix=".tmp", dir=directory)
        try:
            with os.fdopen(fd, "w", encoding="utf-8") as f:
                json.dump(payload, f)
            os.replace(temp_path, target)
        finally:
            if os.path.exists(temp_path):
                os.remove(temp_path)
    except OSError as e:
        log.warning("Could not write shared alerts file %s: %s", target, e)
        return {"enabled": True, "synced": 0, "machines": [], "alerts": [], "error": str(e)}
    view = list_peer_alerts()
    return {"enabled": True, "synced": len(alerts), "machines": view["machines"], "alerts": view["alerts"]}
