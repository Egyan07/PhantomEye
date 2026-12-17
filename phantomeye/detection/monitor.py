# =============================================================================
#   monitor.py — PhantomEye v1.3
#
#   Real-time connection monitor: parses netstat output to list active TCP
#   connections and checks remote IPs against the IOC threat database.
# =============================================================================

import os
import sqlite3
import subprocess
import threading
from datetime import datetime

from phantomeye.core import config, settings
from phantomeye.core.database import is_allowlisted
from phantomeye.core.logger import log
from phantomeye.core.utils import is_private_ip, is_valid_ip
from phantomeye.detection.behavior import check_connection_behavior
from phantomeye.intel.alerts import record_alert
from phantomeye.intel.lookup import is_ioc_known

_monitor_lock = threading.Lock()
_monitor_state = {"running": False, "timestamp": None, "count": 0, "threats": 0}
_monitor_stop = None
_monitor_thread = None


def monitor_enabled() -> bool:
    return settings.get_bool("connection_monitor_enabled", config.CONNECTION_MONITOR_ENABLED)


def monitor_interval() -> int:
    return max(2, settings.get_int("connection_monitor_seconds", config.CONNECTION_MONITOR_SECONDS))


def get_active_connections() -> list[dict]:
    """Parse active TCP connections from netstat -n."""
    try:
        result = subprocess.run(
            ["netstat", "-n", "-p", "TCP"],
            capture_output=True,
            text=True,
            timeout=15,
        )
        return _parse_netstat(result.stdout)
    except Exception as e:
        log.error("Could not run netstat: %s", e)
        return []


def _split_endpoint(addr: str) -> tuple[str, str]:
    """Split 'host:port' or '[v6]:port' into (host, port)."""
    if addr.startswith("["):
        host, _, rest = addr[1:].partition("]")
        return host, rest.lstrip(":")
    host, _, port = addr.rpartition(":")
    return host, port


def _parse_netstat(output: str) -> list[dict]:
    """Parse netstat -n output into structured connection dicts (IPv4 and IPv6)."""
    connections = []
    for line in output.splitlines():
        parts = line.split()
        if len(parts) < 4 or parts[0].upper() != "TCP":
            continue
        local_addr = parts[1]
        remote_ip, remote_port = _split_endpoint(parts[2])
        state = parts[3]
        if not is_valid_ip(remote_ip) or is_private_ip(remote_ip):
            continue
        remote_addr = f"[{remote_ip}]:{remote_port}" if ":" in remote_ip else f"{remote_ip}:{remote_port}"
        connections.append(
            {
                "protocol": "TCP",
                "local_addr": local_addr,
                "remote_addr": remote_addr,
                "remote_ip": remote_ip,
                "remote_port": remote_port,
                "state": state,
            }
        )
    return connections


def check_connections(connections: list[dict], record_alerts: bool = False) -> list[dict]:
    """Check connections against IOC cache. Returns only threats.

    When record_alerts is True, each threat is also written to alert history
    (with the normal 24-hour deduplication).
    """
    threats = []
    seen: set[str] = set()
    for conn in connections:
        ip = conn["remote_ip"]
        if ip in seen:
            continue
        seen.add(ip)
        if is_ioc_known(ip, "ip") and not is_allowlisted(ip, "ip"):
            conn["threat"] = True
            threats.append(conn)

    if record_alerts and threats:
        conn_db = sqlite3.connect(config.DB_PATH)
        try:
            for conn in threats:
                recorded = record_alert(
                    "CRITICAL",
                    "MALICIOUS IP — ACTIVE CONNECTION",
                    conn["remote_ip"],
                    "ip",
                    "connection_monitor",
                    f"Remote {conn['remote_addr']} state={conn['state']}",
                    f"Active {conn['protocol']} connection to a known malicious IP.",
                    conn=conn_db,
                )
                if recorded:
                    conn["alert_created"] = True
            conn_db.commit()
        except Exception as e:
            log.error("Failed to record connection alerts: %s", e)
        finally:
            conn_db.close()

    return threats


def _write_status(scanned_at: str, connections: int, threats: int, interval: int) -> None:
    """Save the latest heartbeat so the dashboard can show monitor state."""
    try:
        conn = sqlite3.connect(config.DB_PATH)
        try:
            conn.execute(
                "INSERT OR REPLACE INTO monitor_status "
                "(id, timestamp, connections, threats, pid, interval_seconds) VALUES (1, ?, ?, ?, ?, ?)",
                (scanned_at, connections, threats, os.getpid(), interval),
            )
            conn.commit()
        finally:
            conn.close()
    except sqlite3.Error as e:
        log.debug("Could not save monitor heartbeat: %s", e)


def _read_status() -> dict | None:
    try:
        conn = sqlite3.connect(config.DB_PATH)
        try:
            row = conn.execute(
                "SELECT timestamp, connections, threats, pid, interval_seconds FROM monitor_status WHERE id = 1"
            ).fetchone()
        finally:
            conn.close()
    except sqlite3.Error as e:
        log.debug("Could not read monitor heartbeat: %s", e)
        return None
    if not row or not row[0]:
        return None
    try:
        scanned_at = datetime.strptime(row[0], "%Y-%m-%d %H:%M:%S")
    except ValueError:
        return None
    interval = max(1, int(row[4] or monitor_interval()))
    age = (datetime.now() - scanned_at).total_seconds()
    return {
        "timestamp": row[0],
        "count": int(row[1] or 0),
        "threats": int(row[2] or 0),
        "pid": row[3],
        "interval": interval,
        "running": age <= max(interval * 3, 15),
    }


def scan_now(interval: int | None = None) -> dict:
    """Check active connections, record alerts, and update the live status."""
    connections = get_active_connections()
    threats = check_connections(connections, record_alerts=True)
    threat_ips = {t["remote_ip"] for t in threats}
    for c in connections:
        c["threat"] = c["remote_ip"] in threat_ips
    scanned_at = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    behavior_hits = check_connection_behavior(connections, scanned_at)
    new_alerts = sum(1 for t in threats if t.get("alert_created"))
    new_alerts += sum(1 for b in behavior_hits if b.get("alert_created"))
    with _monitor_lock:
        _monitor_state.update({"timestamp": scanned_at, "count": len(connections), "threats": len(threats)})
    _write_status(
        scanned_at,
        len(connections),
        len(threats),
        max(1, int(interval if interval is not None else monitor_interval())),
    )
    return {
        "connections": connections,
        "threat_count": len(threats),
        "scanned_at": scanned_at,
        "new_alerts": new_alerts,
        "suspicious_count": len(behavior_hits),
    }


def get_monitor_state() -> dict:
    with _monitor_lock:
        return dict(_monitor_state)


def get_monitor_status() -> dict | None:
    """Return the shared monitor heartbeat, from the database or this process."""
    status = _read_status()
    if status:
        return {
            "count": status["count"],
            "threats": status["threats"],
            "scanned_at": status["timestamp"],
            "running": status["running"],
        }
    live = get_monitor_state()
    if not live.get("timestamp"):
        return None
    scanned_at = datetime.strptime(live["timestamp"], "%Y-%m-%d %H:%M:%S")
    interval = monitor_interval()
    age = (datetime.now() - scanned_at).total_seconds()
    return {
        "count": live["count"],
        "threats": live["threats"],
        "scanned_at": live["timestamp"],
        "running": bool(live.get("running")) and age <= max(interval * 3, 15),
    }


def external_monitor_active() -> bool:
    """True when another process is writing a fresh monitor heartbeat."""
    status = _read_status()
    return bool(status and status["running"] and status["pid"] != os.getpid())


def record_monitor_activity(result: dict) -> None:
    """Log new background alerts to the activity feed (headless monitor)."""
    new_alerts = result.get("new_alerts") or 0
    if not new_alerts:
        return
    try:
        conn = sqlite3.connect(config.DB_PATH)
        try:
            conn.execute(
                "INSERT INTO activity (timestamp, message, level) VALUES (?, ?, ?)",
                (
                    datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
                    f"Live monitor: {new_alerts} new malicious connection alert(s)",
                    "hit",
                ),
            )
            conn.commit()
        finally:
            conn.close()
    except sqlite3.Error as e:
        log.warning("Could not save monitor activity: %s", e)


def start_background_monitor(interval: int | None = None, on_scan=None, respect_external: bool = False) -> bool:
    """Start the daemon connection monitor. Returns False if already running."""
    global _monitor_stop, _monitor_thread
    with _monitor_lock:
        if _monitor_thread is not None and _monitor_thread.is_alive():
            return False
        stop = threading.Event()

        def loop():
            while not stop.is_set():
                current_interval = max(1, int(interval if interval is not None else monitor_interval()))
                try:
                    if monitor_enabled() and not (respect_external and external_monitor_active()):
                        result = scan_now(interval=current_interval)
                        if on_scan:
                            on_scan(result)
                except Exception as e:
                    log.error("Connection monitor failed: %s", e)
                stop.wait(current_interval)

        _monitor_stop = stop
        _monitor_thread = threading.Thread(target=loop, daemon=True, name="phantom-connmon")
        _monitor_state["running"] = True
        _monitor_thread.start()
        return True


def stop_background_monitor() -> None:
    global _monitor_stop, _monitor_thread
    with _monitor_lock:
        if _monitor_stop is not None:
            _monitor_stop.set()
        _monitor_state["running"] = False
        _monitor_stop = None
        _monitor_thread = None
