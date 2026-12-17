# =============================================================================
#   siem.py — PhantomEye v2.2
#
#   Small local event store: collects recent Windows Event Log entries
#   (System, Application, Security when admin, and optional Sysmon) through
#   PowerShell, stores normalized rows in SQLite, and returns events around
#   an alert for the timeline view.
# =============================================================================

import json
import sqlite3
import subprocess
from datetime import datetime, timedelta

from phantomeye.core import config
from phantomeye.core.logger import log

_TIME_FMT = "%Y-%m-%d %H:%M:%S"
_MESSAGE_LIMIT = 2000


def _collect_script(hours: int, max_events: int) -> str:
    """Build the fixed PowerShell command. No user input is interpolated."""
    return (
        "$logs = @('System','Application');"
        "if (Get-WinEvent -ListLog 'Microsoft-Windows-Sysmon/Operational' -ErrorAction SilentlyContinue) "
        "{ $logs += 'Microsoft-Windows-Sysmon/Operational' };"
        "$isAdmin = ([Security.Principal.WindowsPrincipal]"
        "[Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole("
        "[Security.Principal.WindowsBuiltInRole]::Administrator);"
        "if ($isAdmin -and (Get-WinEvent -ListLog 'Security' -ErrorAction SilentlyContinue)) "
        "{ $logs += 'Security' };"
        f"$start = (Get-Date).AddHours(-{int(hours)});"
        f"Get-WinEvent -FilterHashtable @{{LogName=$logs; StartTime=$start}} -MaxEvents {int(max_events)} "
        "-ErrorAction SilentlyContinue | Select-Object "
        "@{Name='TimeCreated';Expression={$_.TimeCreated.ToString('yyyy-MM-dd HH:mm:ss')}}, "
        "@{Name='RecordId';Expression={$_.RecordId}}, @{Name='Id';Expression={$_.Id}}, "
        "@{Name='ProviderName';Expression={$_.ProviderName}}, "
        "@{Name='LevelDisplayName';Expression={$_.LevelDisplayName}}, "
        "@{Name='LogName';Expression={$_.LogName}}, @{Name='MachineName';Expression={$_.MachineName}}, "
        "@{Name='Message';Expression={$_.Message}} | ConvertTo-Json -Depth 2 -Compress"
    )


def collect_windows_events(hours: int | None = None, max_events: int | None = None, callback=None) -> list[dict]:
    """Read recent Windows Event Log events. Returns normalized dicts."""
    hours = int(config.EVENT_COLLECT_HOURS if hours is None else hours)
    max_events = int(config.EVENT_MAX_PER_COLLECT if max_events is None else max_events)
    cmd = [
        "powershell",
        "-NoProfile",
        "-NonInteractive",
        "-Command",
        _collect_script(hours, max_events),
    ]
    try:
        proc = subprocess.run(cmd, capture_output=True, text=True, timeout=60)
    except Exception as e:
        log.warning("Windows Event Log collection failed: %s", e)
        if callback:
            callback(f"Event collection failed: {e}")
        return []
    raw = (proc.stdout or "").strip()
    if not raw:
        if callback:
            callback("Event collection returned no events")
        return []
    try:
        data = json.loads(raw)
    except json.JSONDecodeError as e:
        log.warning("Event collection returned invalid JSON: %s", e)
        if callback:
            callback("Event collection returned invalid data")
        return []
    if isinstance(data, dict):
        data = [data]
    if not isinstance(data, list):
        return []
    events: list[dict] = []
    for item in data:
        if not isinstance(item, dict):
            continue
        timestamp = str(item.get("TimeCreated") or "").strip()
        if not timestamp:
            continue
        events.append(
            {
                "timestamp": timestamp,
                "log": str(item.get("LogName") or "").strip()[:120],
                "record_id": item.get("RecordId"),
                "event_id": item.get("Id"),
                "provider": str(item.get("ProviderName") or "").strip()[:200],
                "level": str(item.get("LevelDisplayName") or "").strip()[:60],
                "computer": str(item.get("MachineName") or "").strip()[:200],
                "message": str(item.get("Message") or "").strip()[:_MESSAGE_LIMIT],
            }
        )
    return events


def collect_and_store(callback=None) -> dict:
    """Collect events, store new rows, and prune rows older than retention."""
    events = collect_windows_events(callback=callback)
    if not events:
        return {"collected": 0, "new": 0, "stored": 0}
    new_count = 0
    stored = 0
    try:
        conn = sqlite3.connect(config.DB_PATH)
        try:
            for e in events:
                cur = conn.execute(
                    "INSERT OR IGNORE INTO events "
                    "(timestamp, log, record_id, event_id, provider, level, computer, message) "
                    "VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
                    (
                        e["timestamp"],
                        e["log"],
                        e["record_id"],
                        e["event_id"],
                        e["provider"],
                        e["level"],
                        e["computer"],
                        e["message"],
                    ),
                )
                new_count += cur.rowcount
            cutoff = (datetime.now() - timedelta(days=int(config.EVENT_RETENTION_DAYS))).strftime(_TIME_FMT)
            conn.execute("DELETE FROM events WHERE timestamp < ?", (cutoff,))
            conn.commit()
            stored = conn.execute("SELECT COUNT(*) FROM events").fetchone()[0]
        finally:
            conn.close()
    except sqlite3.Error as e:
        log.warning("Could not store collected events: %s", e)
        if callback:
            callback(f"Could not store events: {e}")
        return {"collected": len(events), "new": 0, "stored": 0}
    msg = f"Event collection complete: {new_count} new of {len(events)} read, {stored} stored"
    if callback:
        callback(msg)
    return {"collected": len(events), "new": new_count, "stored": stored}


def _event_dict(row: tuple) -> dict:
    return {
        "id": row[0],
        "timestamp": row[1],
        "log": row[2],
        "event_id": row[3],
        "provider": row[4],
        "level": row[5],
        "computer": row[6],
        "message": row[7],
    }


def list_events(
    limit: int = 200,
    query: str = "",
    log_name: str = "",
    level: str = "",
    hours: int | None = None,
) -> list[dict]:
    """Return recent events, newest first. Optional text, log, level, and age filters."""
    limit = max(1, min(int(limit), 500))
    sql = "SELECT id, timestamp, log, event_id, provider, level, computer, message FROM events"
    clauses: list[str] = []
    params: list = []
    if query:
        like = f"%{query}%"
        clauses.append("(log LIKE ? OR provider LIKE ? OR level LIKE ? OR computer LIKE ? OR message LIKE ?)")
        params.extend([like] * 5)
    if log_name:
        clauses.append("log = ? COLLATE NOCASE")
        params.append(log_name)
    if level:
        clauses.append("level = ? COLLATE NOCASE")
        params.append(level)
    if hours:
        cutoff = (datetime.now() - timedelta(hours=int(hours))).strftime(_TIME_FMT)
        clauses.append("timestamp >= ?")
        params.append(cutoff)
    if clauses:
        sql += " WHERE " + " AND ".join(clauses)
    sql += " ORDER BY timestamp DESC, id DESC LIMIT ?"
    params.append(limit)
    try:
        conn = sqlite3.connect(config.DB_PATH)
        try:
            rows = conn.execute(sql, params).fetchall()
        finally:
            conn.close()
    except sqlite3.Error as e:
        log.debug("Event list query failed: %s", e)
        return []
    return [_event_dict(row) for row in rows]


def list_events_between(since: str, until: str, limit: int = 50, ioc_value: str = "") -> list[dict]:
    """Return events in a time window, with events matching the IOC first."""
    limit = max(1, min(int(limit), 200))
    like = f"%{ioc_value}%" if ioc_value and ioc_value != "N/A" else "%"
    try:
        conn = sqlite3.connect(config.DB_PATH)
        try:
            rows = conn.execute(
                "SELECT id, timestamp, log, event_id, provider, level, computer, message "
                "FROM events WHERE timestamp BETWEEN ? AND ? "
                "ORDER BY CASE WHEN message LIKE ? OR computer LIKE ? THEN 0 ELSE 1 END, "
                "timestamp ASC, id ASC LIMIT ?",
                (since, until, like, like, limit),
            ).fetchall()
        finally:
            conn.close()
    except sqlite3.Error as e:
        log.debug("Event timeline query failed: %s", e)
        return []
    needle = (ioc_value or "").lower()
    events = []
    for row in rows:
        item = _event_dict(row)
        haystack = f"{item['message']} {item['computer']}".lower()
        item["match"] = bool(needle and needle != "n/a" and needle in haystack)
        events.append(item)
    return events


def events_around_alert(alert: dict, window_minutes: int = 5, limit: int = 50) -> list[dict]:
    """Return events within +/- window_minutes of an alert timestamp."""
    timestamp = str(alert.get("timestamp") or "")
    try:
        center = datetime.strptime(timestamp, _TIME_FMT)
    except ValueError:
        return []
    since = (center - timedelta(minutes=window_minutes)).strftime(_TIME_FMT)
    until = (center + timedelta(minutes=window_minutes)).strftime(_TIME_FMT)
    return list_events_between(since, until, limit=limit, ioc_value=str(alert.get("ioc_value") or ""))


def event_stats() -> dict:
    """Return stored event count and newest event time."""
    try:
        conn = sqlite3.connect(config.DB_PATH)
        try:
            row = conn.execute("SELECT COUNT(*), MAX(timestamp) FROM events").fetchone()
        finally:
            conn.close()
    except sqlite3.Error as e:
        log.debug("Event stats query failed: %s", e)
        return {"total": 0, "last_event": None}
    return {"total": row[0] or 0, "last_event": row[1]}
