# =============================================================================
#   webapp.py — PhantomEye v2.2
#
#   Local web frontend server. Standard library only.
#   Serves the static UI in ./web and a small JSON API on 127.0.0.1.
#   Mutating requests require a per-session token (CSRF protection).
# =============================================================================

import csv
import http.client
import io
import json
import os
import platform
import re
import secrets
import sqlite3
import threading
import time
import webbrowser
from datetime import datetime, timedelta
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import parse_qs, unquote, urlparse

from phantomeye.core import config, settings
from phantomeye.core.config import (
    ALERT_HISTORY_LIMIT,
    DB_PATH,
    THREAT_FEEDS,
    VERSION,
    WEB_PORT,
)
from phantomeye.core.custom_feeds import add_custom_feed, load_custom_feeds, remove_custom_feed
from phantomeye.core.database import add_allowlist, init_database, list_allowlist, remove_allowlist
from phantomeye.core.logger import log
from phantomeye.core.utils import (
    is_admin,
    is_valid_domain,
    is_valid_ip,
    is_valid_webhook_url,
)
from phantomeye.detection import siem
from phantomeye.detection.monitor import (
    external_monitor_active,
    get_monitor_status,
    monitor_enabled,
    monitor_interval,
    scan_now,
    start_background_monitor,
    stop_background_monitor,
)
from phantomeye.detection.scanner import analyse_email_headers, scan_dns_cache, scan_firewall_logs
from phantomeye.intel import machines
from phantomeye.intel.feeds import (
    check_stale_feeds,
    feeds_loaded,
    get_last_feed_time,
    load_ioc_cache,
    update_feeds,
)
from phantomeye.intel.lookup import lookup_ioc
from phantomeye.intel.reports import _build_html
from phantomeye.intel.virustotal import enrich_with_virustotal

WEB_DIR = Path(__file__).resolve().parents[2] / "web"
TOKEN = secrets.token_urlsafe(24)
MAX_BODY_BYTES = 2 * 1024 * 1024
RATE_LIMIT_MAX = 60
RATE_LIMIT_WINDOW_SECONDS = 10.0
_LOCAL_HOSTNAMES = frozenset({"127.0.0.1", "localhost", "::1"})
_rate_limit_lock = threading.Lock()
_rate_limit_events: dict[str, list[float]] = {}


class _BodyTooLarge(ValueError):
    """Raised when a request body exceeds MAX_BODY_BYTES."""


def _reset_rate_limits() -> None:
    """Clear rate-limit counters. Used by tests and on server restart."""
    with _rate_limit_lock:
        _rate_limit_events.clear()


def _rate_limit_allows(client_ip: str) -> tuple[bool, int]:
    """Return (allowed, retry_after_seconds) for one client IP."""
    now = time.monotonic()
    cutoff = now - RATE_LIMIT_WINDOW_SECONDS
    with _rate_limit_lock:
        events = [t for t in _rate_limit_events.get(client_ip, []) if t > cutoff]
        if len(events) >= RATE_LIMIT_MAX:
            _rate_limit_events[client_ip] = events
            retry = max(1, int(RATE_LIMIT_WINDOW_SECONDS - (now - events[0])) + 1)
            return False, retry
        events.append(now)
        _rate_limit_events[client_ip] = events
        return True, 0


def _is_allowed_host(host_header: str | None) -> bool:
    """Accept only loopback Host headers to block DNS-rebinding requests."""
    if not host_header:
        return False
    try:
        parsed = urlparse("//" + host_header)
        host = parsed.hostname
        _ = parsed.port
    except ValueError:
        return False
    if not host or host.lower() not in _LOCAL_HOSTNAMES:
        return False
    if parsed.username is not None or parsed.password is not None:
        return False
    return parsed.path == "" and not parsed.query and not parsed.fragment


_job_lock = threading.Lock()
_job: dict = {
    "running": False,
    "kind": None,
    "progress": 0,
    "messages": [],
    "result": None,
    "error": None,
    "started": None,
    "finished": None,
}

VALID_ALERT_STATUSES = ("new", "resolved", "ignored")
_MACHINE_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$")
_EMAIL_RE = re.compile(r"^[^@\s]+@[^@\s]+\.[^@\s]+$")
_SMTP_HOST_RE = re.compile(r"^[A-Za-z0-9._:-]+$")


# ---------------------------------------------------------------------------
#   Helpers
# ---------------------------------------------------------------------------


def _now() -> str:
    return datetime.now().strftime("%Y-%m-%d %H:%M:%S")


def _activity_add(message: str, level: str = "dim") -> None:
    try:
        conn = sqlite3.connect(DB_PATH)
        try:
            conn.execute(
                "INSERT INTO activity (timestamp, message, level) VALUES (?, ?, ?)",
                (_now(), message, level),
            )
            conn.commit()
        finally:
            conn.close()
    except sqlite3.Error as e:
        log.warning("Could not save activity: %s", e)


def _record_scan(kind: str, hits: int, total: int | None = None) -> str:
    timestamp = _now()
    try:
        conn = sqlite3.connect(DB_PATH)
        try:
            conn.execute(
                "INSERT INTO scans (timestamp, kind, hits, total) VALUES (?, ?, ?, ?)",
                (timestamp, kind, int(hits), total),
            )
            conn.commit()
        finally:
            conn.close()
    except sqlite3.Error as e:
        log.warning("Could not save scan history: %s", e)
    return timestamp


def _recent_scans(limit: int = 5) -> list[dict]:
    try:
        conn = sqlite3.connect(DB_PATH)
        try:
            rows = conn.execute(
                "SELECT id, timestamp, kind, hits, total FROM scans ORDER BY id DESC LIMIT ?",
                (int(limit),),
            ).fetchall()
        finally:
            conn.close()
    except sqlite3.Error as e:
        log.warning("Scan history query failed: %s", e)
        return []
    return [{"id": r[0], "timestamp": r[1], "kind": r[2], "hits": r[3] or 0, "total": r[4]} for r in rows]


def _latest_connection_scan() -> dict | None:
    try:
        conn = sqlite3.connect(DB_PATH)
        try:
            row = conn.execute(
                "SELECT timestamp, hits, total FROM scans WHERE kind = 'connections' ORDER BY id DESC LIMIT 1"
            ).fetchone()
        finally:
            conn.close()
    except sqlite3.Error as e:
        log.warning("Connection scan query failed: %s", e)
        return None
    if not row:
        return None
    return {"count": row[2] or 0, "threats": row[1] or 0, "scanned_at": row[0]}


def _job_add_message(message: str, level: str = "dim") -> None:
    entry = {
        "ts": datetime.now().strftime("%H:%M:%S"),
        "message": message,
        "level": level,
    }
    with _job_lock:
        _job["messages"].append(entry)
        if len(_job["messages"]) > 400:
            del _job["messages"][:-400]
    _activity_add(message, level)


def _job_set_progress(value: int) -> None:
    with _job_lock:
        _job["progress"] = max(0, min(100, int(value)))


def _job_snapshot() -> dict:
    with _job_lock:
        return {
            "running": _job["running"],
            "kind": _job["kind"],
            "progress": _job["progress"],
            "messages": [dict(m) for m in _job["messages"][-300:]],
            "result": _job["result"],
            "error": _job["error"],
            "started": _job["started"],
            "finished": _job["finished"],
        }


def _start_job(kind: str, work) -> bool:
    """Run work(emit, set_progress) on a daemon thread. Returns False if busy."""
    with _job_lock:
        if _job["running"]:
            return False
        _job.update(
            {
                "running": True,
                "kind": kind,
                "progress": 0,
                "messages": [],
                "result": None,
                "error": None,
                "started": _now(),
                "finished": None,
            }
        )

    def emit(message: str, level: str = "dim") -> None:
        _job_add_message(message, level)

    def runner() -> None:
        result = None
        error = None
        try:
            result = work(emit, _job_set_progress)
            _job_set_progress(100)
        except Exception as e:  # keep the server alive, surface the error in UI
            log.error("Background job '%s' failed: %s", kind, e)
            error = str(e)
            emit(f"Error: {e}", "error")
        finally:
            with _job_lock:
                _job["running"] = False
                _job["result"] = result
                _job["error"] = error
                _job["finished"] = _now()

    threading.Thread(target=runner, daemon=True).start()
    return True


def _feed_labels() -> dict[str, str]:
    custom = load_custom_feeds()
    labels = {name: cfg.get("label", name) for name, cfg in THREAT_FEEDS.items()}
    labels.update({name: cfg.get("label", name) for name, cfg in custom.items()})
    labels["behavior"] = "Behavior heuristics"
    return labels


def _feeds_payload() -> dict:
    custom = load_custom_feeds()
    all_feeds = {**THREAT_FEEDS, **custom}
    stale = set(check_stale_feeds())
    rows: dict[str, tuple] = {}
    try:
        conn = sqlite3.connect(DB_PATH)
        try:
            cur = conn.cursor()
            cur.execute("SELECT feed_name, ioc_count, last_updated, status FROM feed_status")
            for feed_name, count, updated, status in cur.fetchall():
                rows[feed_name] = (count, updated, status)
        finally:
            conn.close()
    except sqlite3.Error as e:
        log.warning("Feed status query failed: %s", e)

    feeds = []
    for name, cfg in all_feeds.items():
        count, updated, status = rows.get(name, (0, None, "PENDING"))
        healthy = name not in stale and status == "OK"
        if healthy:
            state = "healthy"
        elif name in stale and status == "OK":
            state = "stale"
        elif status == "FAILED":
            state = "failed"
        elif name in stale:
            state = "stale"
        else:
            state = "pending"
        feeds.append(
            {
                "key": name,
                "label": cfg.get("label", name),
                "type": cfg.get("type", "ip"),
                "format": cfg.get("format", ""),
                "custom": name in custom,
                "ioc_count": count or 0,
                "last_updated": updated,
                "status": status,
                "state": state,
            }
        )
    healthy_count = sum(1 for f in feeds if f["state"] == "healthy")
    return {
        "feeds": feeds,
        "healthy": healthy_count,
        "total": len(feeds),
        "total_iocs": feeds_loaded(),
        "last_feed_time": get_last_feed_time(),
    }


def _firewall_status(path: str) -> dict:
    exists = bool(path) and os.path.exists(path)
    readable = False
    if exists:
        try:
            with open(path, "rb") as f:
                f.read(1)
            readable = True
        except OSError:
            readable = False
    return {"path": path, "exists": exists, "readable": readable}


def _setup_checklist(eff: dict, health: dict) -> dict:
    machine_set = bool(eff["admin_pc"].strip()) and eff["admin_pc"].strip().upper() != "ADMINPC"
    fw = health["firewall_log"]
    feeds = health["feeds"]
    monitor = health["monitor"]
    items = [
        {
            "key": "machine_name",
            "label": "Machine name",
            "ok": machine_set,
            "optional": False,
            "detail": "Set in Settings" if not machine_set else eff["admin_pc"],
        },
        {
            "key": "firewall_log",
            "label": "Firewall log",
            "ok": bool(fw["exists"] and fw["readable"]),
            "optional": False,
            "detail": "Found and readable"
            if fw["readable"]
            else ("Exists but cannot be read" if fw["exists"] else "Not found at configured path"),
        },
        {
            "key": "feeds",
            "label": "Threat feeds",
            "ok": feeds["total_iocs"] > 0 and feeds["healthy"] > 0,
            "optional": False,
            "detail": f"{feeds['healthy']} of {feeds['total']} healthy · {feeds['total_iocs']:,} indicators",
        },
        {
            "key": "monitor",
            "label": "Live monitor",
            "ok": bool(monitor["running"]),
            "optional": False,
            "detail": "Running" if monitor["running"] else "Not running · start the logon task or open the dashboard",
        },
        {
            "key": "admin",
            "label": "Administrator rights",
            "ok": bool(health["admin"]),
            "optional": True,
            "detail": "Available" if health["admin"] else "Run as administrator to read firewall logs",
        },
        {
            "key": "email",
            "label": "Email alerts",
            "ok": bool(eff["email_enabled"] and health["email_password_set"]),
            "optional": True,
            "detail": "Configured" if eff["email_enabled"] else "Optional · configure in Settings",
        },
    ]
    return {"items": items, "complete": all(i["ok"] for i in items if not i["optional"])}


def _settings_payload() -> dict:
    eff = settings.effective()
    feeds = _feeds_payload()
    monitor = get_monitor_status() or {}
    fw = _firewall_status(eff["firewall_log"])
    db_ok = True
    db_error = None
    try:
        conn = sqlite3.connect(DB_PATH)
        try:
            conn.execute("SELECT 1").fetchone()
        finally:
            conn.close()
    except Exception as e:
        db_ok = False
        db_error = str(e)
    health = {
        "database": {"ok": db_ok, "path": config.DB_PATH, "error": db_error},
        "feeds": {
            "healthy": feeds["healthy"],
            "total": feeds["total"],
            "total_iocs": feeds["total_iocs"],
            "last_feed_time": feeds["last_feed_time"],
        },
        "monitor": {
            "running": bool(monitor.get("running")),
            "last_check": monitor.get("scanned_at"),
            "connections": monitor.get("count", 0),
            "threats": monitor.get("threats", 0),
        },
        "firewall_log": fw,
        "admin": is_admin(),
        "email_password_set": bool(os.environ.get("PHANTOMEYE_EMAIL_PASSWORD")),
        "virustotal_key_set": bool(os.environ.get("PHANTOMEYE_VT_API_KEY")),
        "webhook_url_set": bool(os.environ.get("PHANTOMEYE_WEBHOOK_URL") or eff["webhook_url"]),
    }
    return {
        "settings": eff,
        "paths": {"log_dir": config.LOG_DIR, "db_path": config.DB_PATH},
        "allowlist": list_allowlist(),
        "health": health,
        "checklist": _setup_checklist(eff, health),
    }


def _validate_settings_body(body: dict) -> tuple[dict, str | None]:
    updates: dict = {}

    if "admin_pc" in body:
        value = body["admin_pc"]
        if not isinstance(value, str) or not _MACHINE_RE.match(value.strip()):
            return {}, "Machine name must be 1-64 letters, numbers, dots, dashes, or underscores."
        updates["admin_pc"] = value.strip()

    if "web_port" in body:
        value = body["web_port"]
        if isinstance(value, bool) or not isinstance(value, int) or not 1024 <= value <= 65535:
            return {}, "Web port must be a number from 1024 to 65535."
        updates["web_port"] = value

    for key in (
        "connection_monitor_enabled",
        "email_enabled",
        "report_enabled",
        "webhook_enabled",
        "virustotal_enabled",
        "multi_machine_enabled",
    ):
        if key in body:
            value = body[key]
            if not isinstance(value, bool):
                return {}, f"{key} must be true or false."
            updates[key] = value

    if "connection_monitor_seconds" in body:
        value = body["connection_monitor_seconds"]
        if isinstance(value, bool) or not isinstance(value, int) or not 2 <= value <= 3600:
            return {}, "Monitor interval must be a number from 2 to 3600 seconds."
        updates["connection_monitor_seconds"] = value

    for key in ("email_from", "email_to"):
        if key in body:
            value = body[key]
            if not isinstance(value, str) or not value.strip():
                return {}, f"{key.replace('_', ' ').title()} is required."
            value = value.strip()
            if not _EMAIL_RE.match(value):
                return {}, f"{key.replace('_', ' ').title()} must be a valid email address."
            updates[key] = value

    if "email_smtp_server" in body:
        value = body["email_smtp_server"]
        if not isinstance(value, str) or not value.strip() or len(value.strip()) > 253:
            return {}, "SMTP server is required."
        value = value.strip()
        if not _SMTP_HOST_RE.match(value):
            return {}, "SMTP server contains invalid characters."
        updates["email_smtp_server"] = value

    if "email_smtp_port" in body:
        value = body["email_smtp_port"]
        if isinstance(value, bool) or not isinstance(value, int) or not 1 <= value <= 65535:
            return {}, "SMTP port must be a number from 1 to 65535."
        updates["email_smtp_port"] = value

    if "webhook_url" in body:
        value = body["webhook_url"]
        if not isinstance(value, str) or len(value.strip()) > 2048:
            return {}, "Webhook URL is invalid (max 2048 characters)."
        value = value.strip()
        if value and not is_valid_webhook_url(value):
            return {}, "Webhook URL must be a valid http(s) URL without embedded credentials."
        updates["webhook_url"] = value

    if "shared_alerts_dir" in body:
        value = body["shared_alerts_dir"]
        if not isinstance(value, str) or len(value.strip()) > 260:
            return {}, "Shared alerts folder path is invalid (max 260 characters)."
        value = value.strip()
        if any(ord(c) < 32 for c in value):
            return {}, "Shared alerts folder path contains control characters."
        updates["shared_alerts_dir"] = value

    if "firewall_log" in body:
        value = body["firewall_log"]
        if not isinstance(value, str) or not value.strip() or len(value.strip()) > 260:
            return {}, "Firewall log path is required (max 260 characters)."
        value = value.strip()
        if any(ord(c) < 32 for c in value):
            return {}, "Firewall log path contains control characters."
        updates["firewall_log"] = value

    if "firewall_log_days" in body:
        value = body["firewall_log_days"]
        if isinstance(value, bool) or not isinstance(value, int) or not 1 <= value <= 365:
            return {}, "Firewall log days must be a number from 1 to 365."
        updates["firewall_log_days"] = value

    merged = settings.effective()
    merged.update(updates)
    if merged["email_enabled"]:
        if not _EMAIL_RE.match(merged["email_from"]) or not _EMAIL_RE.match(merged["email_to"]):
            return {}, "Enter valid From and To email addresses before enabling email."
        if not _SMTP_HOST_RE.match(merged["email_smtp_server"]):
            return {}, "Enter a valid SMTP server before enabling email."
        if not os.environ.get("PHANTOMEYE_EMAIL_PASSWORD"):
            return {}, "Set PHANTOMEYE_EMAIL_PASSWORD in Windows before enabling email alerts."
    if merged.get("report_enabled") and not merged["email_enabled"]:
        return {}, "Enable email alerts before enabling the scheduled report."
    webhook_url = os.environ.get("PHANTOMEYE_WEBHOOK_URL") or merged.get("webhook_url", "")
    if merged.get("webhook_enabled") and not is_valid_webhook_url(webhook_url):
        return {}, "Enter a valid http(s) webhook URL before enabling webhook alerts."
    if merged.get("virustotal_enabled") and not os.environ.get("PHANTOMEYE_VT_API_KEY"):
        return {}, "Set PHANTOMEYE_VT_API_KEY in Windows before enabling VirusTotal lookup."
    if merged.get("multi_machine_enabled") and not merged.get("shared_alerts_dir", "").strip():
        return {}, "Enter a shared folder path before enabling multi-machine alerts."
    return updates, None


def api_settings_update(body: dict) -> tuple[int, dict]:
    updates, error = _validate_settings_body(body)
    if error:
        return 400, {"error": error}
    if updates:
        settings.set_values(updates)
        _activity_add("Settings updated: " + ", ".join(sorted(updates)), "ok")
    return 200, _settings_payload()


def _alert_dict(row: tuple) -> dict:
    return {
        "id": row[0],
        "timestamp": row[1],
        "severity": row[2],
        "alert_type": row[3],
        "ioc_value": row[4],
        "ioc_type": row[5],
        "source_feed": row[6],
        "context": row[7],
        "details": row[8],
        "status": row[9],
    }


def _fetch_alerts(limit: int | None = None, query: str = "") -> list[dict]:
    conn = sqlite3.connect(DB_PATH)
    try:
        cur = conn.cursor()
        sql = (
            "SELECT id, timestamp, severity, alert_type, ioc_value, ioc_type, source_feed, context, details, status "
            "FROM alerts"
        )
        params: list = []
        if query:
            like = f"%{query}%"
            sql += (
                " WHERE ioc_value LIKE ? OR alert_type LIKE ? OR source_feed LIKE ? "
                "OR context LIKE ? OR severity LIKE ? OR details LIKE ?"
            )
            params.extend([like] * 6)
        sql += " ORDER BY id DESC"
        if limit is not None:
            sql += " LIMIT ?"
            params.append(int(limit))
        cur.execute(sql, params)
        return [_alert_dict(r) for r in cur.fetchall()]
    finally:
        conn.close()


def _alert_by_id(alert_id: int) -> dict | None:
    try:
        conn = sqlite3.connect(DB_PATH)
        try:
            row = conn.execute(
                "SELECT id, timestamp, severity, alert_type, ioc_value, ioc_type, "
                "source_feed, context, details, status FROM alerts WHERE id = ?",
                (int(alert_id),),
            ).fetchone()
        finally:
            conn.close()
    except sqlite3.Error as e:
        log.warning("Alert lookup failed: %s", e)
        return None
    if not row:
        return None
    alert = _alert_dict(row)
    how, label = alert.get("source_feed", ""), _feed_labels()
    alert["source_label"] = label.get(how, how)
    return alert


def _overview_payload() -> dict:
    feeds = _feeds_payload()
    labels = _feed_labels()
    conn = sqlite3.connect(DB_PATH)
    alerts: list[dict] = []
    alert_count = 0
    open_alerts = 0
    critical_24h = 0
    alerts_24h: list[dict] = []
    activity: list[dict] = []
    events: list[dict] = []
    try:
        cur = conn.cursor()
        cur.execute("SELECT COUNT(*) FROM alerts")
        alert_count = cur.fetchone()[0]
        cur.execute("SELECT COUNT(*) FROM alerts WHERE status = 'new'")
        open_alerts = cur.fetchone()[0]
        cutoff = (datetime.now() - timedelta(hours=24)).strftime("%Y-%m-%d %H:%M:%S")
        cur.execute(
            "SELECT COUNT(*) FROM alerts WHERE status = 'new' AND severity = 'CRITICAL' AND timestamp >= ?",
            (cutoff,),
        )
        critical_24h = cur.fetchone()[0]
        cur.execute(
            "SELECT id, timestamp, severity, alert_type, ioc_value, ioc_type, source_feed, context, details, status "
            "FROM alerts ORDER BY id DESC LIMIT 5"
        )
        alerts = [_alert_dict(r) for r in cur.fetchall()]
        cur.execute(
            "SELECT timestamp, severity FROM alerts WHERE timestamp >= ? AND status != 'ignored' ORDER BY timestamp",
            (cutoff,),
        )
        alerts_24h = [{"timestamp": r[0], "severity": r[1]} for r in cur.fetchall()]
        cur.execute(
            "SELECT timestamp, message, level FROM activity WHERE timestamp >= ? ORDER BY id",
            (cutoff,),
        )
        events = [
            {
                "ts": r[0][11:19] if r[0] else "",
                "iso": r[0] or "",
                "message": r[1],
                "level": r[2] or "dim",
            }
            for r in cur.fetchall()
        ]
        cur.execute("SELECT timestamp, message, level FROM activity ORDER BY id DESC LIMIT 12")
        activity = [
            {
                "ts": r[0][11:19] if r[0] else "",
                "iso": r[0] or "",
                "message": r[1],
                "level": r[2] or "dim",
            }
            for r in reversed(cur.fetchall())
        ]
    finally:
        conn.close()

    for alert in alerts:
        alert["source_label"] = labels.get(alert["source_feed"], alert["source_feed"])

    # 24 hourly buckets for the pulse line (last 24h): alerts + activity events
    now = datetime.now()
    start = now - timedelta(hours=24)
    buckets = [0] * 24
    for item in alerts_24h:
        try:
            ts = datetime.strptime(item["timestamp"], "%Y-%m-%d %H:%M:%S")
        except (ValueError, KeyError):
            continue
        idx = int((ts - start).total_seconds() // 3600)
        if 0 <= idx < 24:
            buckets[idx] += 2
    for item in events:
        try:
            ts = datetime.strptime(item.get("iso", ""), "%Y-%m-%d %H:%M:%S")
        except ValueError:
            continue
        if ts >= start:
            idx = int((ts - start).total_seconds() // 3600)
            if 0 <= idx < 24:
                buckets[idx] += 1

    scans = _recent_scans(5)
    last_scan = scans[0]["timestamp"] if scans else None
    connections = get_monitor_status() or _latest_connection_scan()
    if connections is not None:
        connections.setdefault("running", False)
    eff = settings.effective()
    overview_health = {
        "feeds": {
            "healthy": feeds["healthy"],
            "total": feeds["total"],
            "total_iocs": feeds["total_iocs"],
        },
        "monitor": {"running": bool(connections and connections.get("running"))},
        "firewall_log": _firewall_status(eff["firewall_log"]),
        "admin": is_admin(),
        "email_password_set": bool(os.environ.get("PHANTOMEYE_EMAIL_PASSWORD")),
    }
    checklist = _setup_checklist(eff, overview_health)
    return {
        "feeds": feeds["feeds"],
        "feeds_healthy": feeds["healthy"],
        "feeds_total": feeds["total"],
        "total_iocs": feeds["total_iocs"],
        "last_feed_time": feeds["last_feed_time"],
        "alerts": alerts,
        "alert_count": alert_count,
        "open_alerts": open_alerts,
        "critical_24h": critical_24h,
        "alerts_24h": alerts_24h,
        "pulse": buckets,
        "activity": activity,
        "scans": scans,
        "last_scan": last_scan,
        "connections": connections,
        "checklist": checklist,
        "job": _job_snapshot(),
        "version": VERSION,
    }


# ---------------------------------------------------------------------------
#   API handlers (return (status, payload, headers?))
# ---------------------------------------------------------------------------


def api_lookup(query: dict) -> tuple[int, dict]:
    value = (query.get("value") or [""])[0]
    try:
        result = lookup_ioc(value)
    except Exception as e:
        return 500, {"error": str(e)}
    result.setdefault("allowlisted", False)
    result.setdefault("whitelisted", result.get("allowlisted", False))
    labels = _feed_labels()
    for match in result.get("matches", []):
        match["source_label"] = labels.get(match.get("source", ""), match.get("source", ""))
    try:
        result = enrich_with_virustotal(result)
    except Exception as e:
        log.warning("VirusTotal enrichment failed: %s", e)
        result["virustotal"] = {"error": str(e)}
    return 200, result


def _validate_indicator(value, ioc_type) -> tuple[str, str] | None:
    value = str(value or "").strip().lower()
    ioc_type = str(ioc_type or "").strip().lower()
    if ioc_type not in ("ip", "domain"):
        return None
    if ioc_type == "ip" and not is_valid_ip(value):
        return None
    if ioc_type == "domain" and not is_valid_domain(value):
        return None
    return value, ioc_type


def api_alert_status(body: dict) -> tuple[int, dict]:
    try:
        alert_id = int(body.get("id"))
    except (TypeError, ValueError):
        return 400, {"error": "Alert id is required."}
    status = str(body.get("status") or "").strip().lower()
    if status not in VALID_ALERT_STATUSES:
        return 400, {"error": f"status must be one of: {', '.join(VALID_ALERT_STATUSES)}"}
    conn = sqlite3.connect(DB_PATH)
    try:
        row = conn.execute("SELECT ioc_value FROM alerts WHERE id = ?", (alert_id,)).fetchone()
        if not row:
            return 404, {"error": "Alert not found."}
        conn.execute("UPDATE alerts SET status = ? WHERE id = ?", (status, alert_id))
        conn.commit()
    finally:
        conn.close()
    _activity_add(f"Alert marked {status}: {row[0]}", "dim")
    return 200, {"ok": True, "id": alert_id, "status": status}


def api_allowlist_add(body: dict) -> tuple[int, dict]:
    parsed = _validate_indicator(body.get("value"), body.get("type") or body.get("ioc_type"))
    if not parsed:
        return 400, {"error": "Enter a valid IP address or domain with type ip or domain."}
    value, ioc_type = parsed
    add_allowlist(value, ioc_type)
    _activity_add(f"Allowlisted {ioc_type}: {value}", "ok")
    return 200, {"ok": True, "value": value, "type": ioc_type}


def api_allowlist_remove(value, ioc_type) -> tuple[int, dict]:
    parsed = _validate_indicator(value, ioc_type)
    if not parsed:
        return 400, {"error": "Enter a valid IP address or domain with type ip or domain."}
    value, ioc_type = parsed
    removed = remove_allowlist(value, ioc_type)
    if removed:
        _activity_add(f"Removed from allowlist: {value}", "dim")
    return 200, {"ok": True, "removed": removed, "value": value, "type": ioc_type}


def api_lookup_bulk(body: dict) -> tuple[int, dict]:
    values = body.get("values") or []
    if not isinstance(values, list):
        return 400, {"error": "values must be a list"}
    values = [str(v).strip() for v in values if str(v).strip()][:500]
    labels = _feed_labels()
    results = []
    for value in values:
        try:
            r = lookup_ioc(value)
            results.append(
                {
                    "value": value,
                    "found": r["found"],
                    "type": r["type"],
                    "error": r.get("error"),
                    "matches": len(r.get("matches", [])),
                    "sources": [labels.get(m.get("source", ""), m.get("source", "")) for m in r.get("matches", [])],
                }
            )
        except Exception as e:
            results.append(
                {"value": value, "found": False, "type": "unknown", "error": str(e), "matches": 0, "sources": []}
            )
    return 200, {"results": results}


def api_email(body: dict) -> tuple[int, dict]:
    headers = body.get("headers") or ""
    if not isinstance(headers, str):
        return 400, {"error": "headers must be a string"}
    if not headers.strip():
        return 400, {"error": "Paste raw email headers first."}
    report = analyse_email_headers(headers)
    suspicious = any(k in report for k in ("SUSPICIOUS", "MALICIOUS", "WARNING"))
    return 200, {"report": report, "suspicious": suspicious}


def api_scan(kind: str) -> tuple[int, dict]:
    if kind == "firewall":

        def work(emit, set_progress):
            emit("Scanning Windows Firewall log…", "dim")
            hits = scan_firewall_logs(callback=lambda m: emit(m, "hit" if "[HIT]" in m else "dim"))
            _record_scan("firewall", len(hits))
            return {"kind": "firewall", "hits": len(hits)}

    elif kind == "dns":

        def work(emit, set_progress):
            emit("Scanning DNS cache…", "dim")
            hits = scan_dns_cache(callback=lambda m: emit(m, "hit" if "[HIT]" in m else "dim"))
            _record_scan("dns", len(hits))
            return {"kind": "dns", "hits": len(hits)}

    else:
        return 400, {"error": "Unknown scan type"}

    if not _start_job(f"scan_{kind}", work):
        return 409, {"error": "Another job is already running."}
    return 200, {"started": True, "kind": f"scan_{kind}"}


def api_feeds_update() -> tuple[int, dict]:
    def work(emit, set_progress):
        all_feeds = len(THREAT_FEEDS) + len(load_custom_feeds())
        done = [0]

        def callback(msg):
            stripped = msg.strip()
            if (
                not stripped.startswith("Downloading:")
                and not stripped.startswith("Feed update complete")
                and (" IOCs (" in msg or "FAILED" in msg)
            ):
                done[0] += 1
            level = "ok" if "complete" in msg.lower() else ("error" if "FAILED" in msg else "dim")
            emit(msg, level)
            set_progress(int(min(done[0], all_feeds) / max(all_feeds, 1) * 100))

        total = update_feeds(callback=callback)
        return {"total_iocs": total}

    if not _start_job("update_feeds", work):
        return 409, {"error": "Another job is already running."}
    return 200, {"started": True, "kind": "update_feeds"}


def api_events_collect() -> tuple[int, dict]:
    def work(emit, set_progress):
        emit("Collecting Windows Event Log events…", "dim")
        result = siem.collect_and_store(callback=lambda m: emit(m, "ok" if "complete" in m.lower() else "dim"))
        level = "ok" if result.get("new") else "dim"
        _activity_add(
            f"Event collection: {result.get('new', 0)} new event(s) from {result.get('collected', 0)} read",
            level,
        )
        return result

    if not _start_job("collect_events", work):
        return 409, {"error": "Another job is already running."}
    return 200, {"started": True, "kind": "collect_events"}


_EVENT_SEARCH_MAX = 20


def _event_searches() -> list[dict]:
    raw = settings.get("event_saved_searches", [])
    if not isinstance(raw, list):
        return []
    result = []
    for item in raw[:_EVENT_SEARCH_MAX]:
        if not isinstance(item, dict):
            continue
        name = str(item.get("name") or "").strip()[:60]
        if not name:
            continue
        try:
            hours = max(0, min(int(item.get("hours") or 0), 8760))
        except (TypeError, ValueError):
            hours = 0
        result.append(
            {
                "name": name,
                "q": str(item.get("q") or "")[:100],
                "log": str(item.get("log") or "")[:60],
                "level": str(item.get("level") or "")[:60],
                "hours": hours,
            }
        )
    return result


def api_event_search_save(body: dict) -> tuple[int, dict]:
    name = str(body.get("name") or "").strip()
    if not name or len(name) > 60:
        return 400, {"error": "Saved search name must be 1-60 characters."}
    q = str(body.get("q") or "").strip()
    log_name = str(body.get("log") or "").strip()
    level = str(body.get("level") or "").strip()
    if len(q) > 100 or len(log_name) > 60 or len(level) > 60:
        return 400, {"error": "Search filters are too long."}
    try:
        hours = int(body.get("hours") or 0)
    except (TypeError, ValueError):
        return 400, {"error": "Search time range must be a number of hours."}
    if hours < 0 or hours > 8760:
        return 400, {"error": "Search time range is out of range."}
    searches = [s for s in _event_searches() if s["name"].lower() != name.lower()]
    if len(searches) >= _EVENT_SEARCH_MAX:
        return 400, {"error": f"Maximum {_EVENT_SEARCH_MAX} saved searches."}
    item = {"name": name, "q": q, "log": log_name, "level": level, "hours": hours}
    searches.append(item)
    searches.sort(key=lambda s: s["name"].lower())
    settings.set_values({"event_saved_searches": searches})
    _activity_add(f"Saved event search: {name}", "ok")
    return 200, {"searches": searches, "saved": item}


def api_event_search_delete(name: str) -> tuple[int, dict]:
    name = str(name or "").strip()
    if not name:
        return 400, {"error": "Search name is required."}
    searches = _event_searches()
    kept = [s for s in searches if s["name"].lower() != name.lower()]
    removed = len(kept) != len(searches)
    if removed:
        settings.set_values({"event_saved_searches": kept})
        _activity_add(f"Removed saved event search: {name}", "dim")
    return 200, {"searches": kept, "removed": removed}


def api_machines_sync() -> tuple[int, dict]:
    result = machines.sync_peers()
    if not result.get("enabled"):
        return 400, {"error": "Multi-machine sync is disabled in Settings."}
    if result.get("error"):
        return 400, {"error": result["error"]}
    _activity_add(
        f"Machine sync: shared {result.get('synced', 0)} local alert(s), "
        f"{len(result.get('machines', []))} machine(s) visible",
        "ok",
    )
    return 200, result


def api_connections_scan() -> tuple[int, dict]:
    result = scan_now()
    connections = result["connections"]
    threat_count = result["threat_count"]
    scanned_at = _record_scan("connections", threat_count, len(connections))
    result["scanned_at"] = scanned_at
    result.pop("new_alerts", None)
    _activity_add(
        f"Connection scan: {len(connections)} public, {threat_count} malicious",
        "hit" if threat_count else "dim",
    )
    return 200, result


def _background_scan_activity(result: dict) -> None:
    if result.get("new_alerts"):
        _activity_add(
            f"Live monitor: {result['new_alerts']} new connection alert(s)",
            "hit",
        )


def api_add_custom_feed(body: dict) -> tuple[int, dict]:
    label = str(body.get("label") or "").strip()
    url = str(body.get("url") or "").strip()
    feed_type = str(body.get("type") or "").strip()
    feed_format = str(body.get("format") or "").strip()
    if not label:
        return 400, {"error": "Give the feed a name."}
    parsed = urlparse(url)
    if parsed.scheme not in ("http", "https") or not parsed.netloc:
        return 400, {"error": "Feed URL must start with http:// or https://."}
    valid_formats = ("plain_ip", "plain_domain", "url_extract", "feodo_csv", "abuse_ssl_csv")
    if feed_type not in ("ip", "domain"):
        return 400, {"error": "Type must be ip or domain."}
    if feed_format not in valid_formats:
        return 400, {"error": f"Format must be one of: {', '.join(valid_formats)}"}
    if not add_custom_feed(label, url, feed_type, feed_format, label):
        return 409, {"error": "A custom feed with that name already exists."}
    _activity_add(f"Custom feed added: {label}", "ok")
    return 200, {"ok": True, "feeds": _feeds_payload()}


def api_remove_custom_feed(key: str) -> tuple[int, dict]:
    if not remove_custom_feed(key):
        return 404, {"error": "Custom feed not found."}
    _activity_add(f"Custom feed removed: {key}", "dim")
    return 200, {"ok": True, "feeds": _feeds_payload()}


def render_csv() -> str:
    alerts = _fetch_alerts()
    out = io.StringIO()
    writer = csv.writer(out)
    writer.writerow(
        [
            "Timestamp",
            "Severity",
            "Alert Type",
            "IOC Value",
            "IOC Type",
            "Source Feed",
            "Context",
            "Details",
            "Status",
        ]
    )
    for a in reversed(alerts):
        writer.writerow(
            [
                a["timestamp"],
                a["severity"],
                a["alert_type"],
                a["ioc_value"],
                a["ioc_type"],
                a["source_feed"],
                a["context"],
                a["details"],
                a["status"],
            ]
        )
    return out.getvalue()


def render_html() -> str:
    alerts = _fetch_alerts()
    rows = [
        (
            a["timestamp"],
            a["severity"],
            a["alert_type"],
            a["ioc_value"],
            a["ioc_type"],
            a["source_feed"],
            a["context"],
            a["details"],
        )
        for a in alerts
    ]
    return _build_html(rows)


def render_blocklist() -> str:
    conn = sqlite3.connect(DB_PATH)
    try:
        cur = conn.cursor()
        cur.execute("SELECT DISTINCT value FROM iocs WHERE type='ip' ORDER BY value")
        ips = [row[0] for row in cur.fetchall()]
    finally:
        conn.close()
    lines = [
        f"# PhantomEye IP Blocklist — {datetime.now().strftime('%Y-%m-%d %H:%M')}",
        f"# Total: {len(ips)} malicious IPs",
        "# Import into your firewall or network appliance",
        "",
    ]
    lines.extend(ips)
    return "\n".join(lines) + "\n"


# ---------------------------------------------------------------------------
#   HTTP handler
# ---------------------------------------------------------------------------


class PhantomHandler(BaseHTTPRequestHandler):
    server_version = f"PhantomEye/{VERSION}"

    def log_message(self, fmt, *args) -> None:  # noqa: A003 — quieter than default
        log.debug("web %s - %s", self.address_string(), fmt % args)

    # ---- helpers ---------------------------------------------------------

    def _send(self, status: int, content_type: str, body: bytes, headers: dict | None = None) -> None:
        self.send_response(status)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("Referrer-Policy", "no-referrer")
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Frame-Options", "DENY")
        if self.close_connection:
            self.send_header("Connection", "close")
        for k, v in (headers or {}).items():
            self.send_header(k, v)
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(body)

    def _json(self, status: int, payload, headers: dict | None = None) -> None:
        self._send(
            status,
            "application/json; charset=utf-8",
            json.dumps(payload).encode("utf-8"),
            headers,
        )

    def _read_json(self) -> dict:
        if self.headers.get("Transfer-Encoding"):
            raise ValueError("Chunked request bodies are not supported")
        raw_length = self.headers.get("Content-Length")
        if raw_length is None:
            return {}
        try:
            length = int(raw_length)
        except (TypeError, ValueError):
            raise ValueError("Invalid Content-Length header") from None
        if length < 0:
            raise ValueError("Invalid Content-Length header")
        if length == 0:
            return {}
        if length > MAX_BODY_BYTES:
            raise _BodyTooLarge("Request body too large")
        raw = self.rfile.read(length)
        try:
            data = json.loads(raw.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError) as e:
            raise ValueError("Invalid JSON body") from e
        if not isinstance(data, dict):
            raise ValueError("JSON body must be an object")
        return data

    def _check_token(self) -> bool:
        return secrets.compare_digest(self.headers.get("X-Phantom-Token", ""), TOKEN)

    def _check_host(self) -> bool:
        if not _is_allowed_host(self.headers.get("Host")):
            self._json(403, {"error": "Invalid Host header."})
            return False
        return True

    def _check_rate_limit(self) -> bool:
        allowed, retry = _rate_limit_allows(self.client_address[0])
        if not allowed:
            self._json(
                429,
                {"error": "Too many requests. Wait a moment and try again."},
                {"Retry-After": str(retry)},
            )
            return False
        return True

    def _serve_static(self, path: str) -> None:
        if path in ("/", "/index.html"):
            index = (WEB_DIR / "index.html").read_text(encoding="utf-8")
            body = index.replace("__PHANTOM_TOKEN__", TOKEN).encode("utf-8")
            self._send(
                200,
                "text/html; charset=utf-8",
                body,
                {
                    "Content-Security-Policy": (
                        "default-src 'self'; img-src 'self' data:; font-src 'self'; "
                        "style-src 'self' 'unsafe-inline'; script-src 'self'; connect-src 'self'"
                    ),
                },
            )
            return

        rel = unquote(path).lstrip("/")
        if "\x00" in rel:
            self._send(400, "text/plain; charset=utf-8", b"Bad request")
            return
        try:
            target = (WEB_DIR / rel).resolve()
            target.relative_to(WEB_DIR)
        except (ValueError, OSError):
            self._send(403, "text/plain; charset=utf-8", b"Forbidden")
            return
        if not target.is_file():
            self._send(404, "text/plain; charset=utf-8", b"Not found")
            return
        mime = {
            ".html": "text/html; charset=utf-8",
            ".css": "text/css; charset=utf-8",
            ".js": "text/javascript; charset=utf-8",
            ".svg": "image/svg+xml",
            ".woff2": "font/woff2",
            ".png": "image/png",
            ".ico": "image/x-icon",
        }.get(target.suffix.lower(), "application/octet-stream")
        self._send(200, mime, target.read_bytes())

    # ---- verbs -----------------------------------------------------------

    def do_GET(self) -> None:  # noqa: N802
        if not self._check_host():
            return
        parsed = urlparse(self.path)
        path = parsed.path
        query = parse_qs(parsed.query)

        if not path.startswith("/api/"):
            self._serve_static(path)
            return

        try:
            if path == "/api/overview":
                self._json(200, _overview_payload())
            elif path == "/api/feeds":
                self._json(200, _feeds_payload())
            elif path == "/api/job":
                self._json(200, _job_snapshot())
            elif path == "/api/settings":
                self._json(200, _settings_payload())
            elif path == "/api/lookup":
                status, payload = api_lookup(query)
                self._json(status, payload)
            elif path == "/api/alerts":
                try:
                    limit = min(int((query.get("limit") or [ALERT_HISTORY_LIMIT])[0]), 2000)
                except ValueError:
                    limit = ALERT_HISTORY_LIMIT
                q = (query.get("q") or [""])[0].strip()
                alerts = _fetch_alerts(limit=limit, query=q)
                labels = _feed_labels()
                for a in alerts:
                    a["source_label"] = labels.get(a["source_feed"], a["source_feed"])
                self._json(200, {"alerts": alerts, "limit": limit, "total": len(alerts)})
            elif path == "/api/events":
                try:
                    limit = max(1, min(int((query.get("limit") or [200])[0]), 500))
                except ValueError:
                    limit = 200
                try:
                    hours = max(0, int((query.get("hours") or [0])[0]))
                except ValueError:
                    hours = 0
                filters = {
                    "q": (query.get("q") or [""])[0].strip(),
                    "log": (query.get("log") or [""])[0].strip(),
                    "level": (query.get("level") or [""])[0].strip(),
                    "hours": hours,
                }
                events = siem.list_events(
                    limit=limit,
                    query=filters["q"],
                    log_name=filters["log"],
                    level=filters["level"],
                    hours=filters["hours"] or None,
                )
                self._json(
                    200,
                    {
                        "events": events,
                        "total": len(events),
                        "stats": siem.event_stats(),
                        "filters": filters,
                        "searches": _event_searches(),
                    },
                )
            elif path == "/api/machines":
                try:
                    limit = max(1, min(int((query.get("limit") or [500])[0]), 2000))
                except ValueError:
                    limit = 500
                data = machines.list_peer_alerts(limit=limit)
                data["total"] = len(data.get("alerts", []))
                self._json(200, data)
            elif path == "/api/events/correlate":
                try:
                    alert_id = int((query.get("alert_id") or ["0"])[0])
                except ValueError:
                    alert_id = 0
                alert = _alert_by_id(alert_id)
                if not alert:
                    self._json(404, {"error": "Alert not found"})
                else:
                    self._json(200, {"alert": alert, "events": siem.events_around_alert(alert)})
            elif path == "/api/alerts/export":
                fmt = (query.get("format") or ["csv"])[0].lower()
                stamp = datetime.now().strftime("%Y%m%d")
                if fmt == "csv":
                    data = render_csv().encode("utf-8")
                    self._send(
                        200,
                        "text/csv; charset=utf-8",
                        data,
                        {"Content-Disposition": f'attachment; filename="PhantomEye_Alerts_{stamp}.csv"'},
                    )
                elif fmt == "html":
                    data = render_html().encode("utf-8")
                    self._send(
                        200,
                        "text/html; charset=utf-8",
                        data,
                        {"Content-Disposition": f'attachment; filename="PhantomEye_Report_{stamp}.html"'},
                    )
                else:
                    self._json(400, {"error": "format must be csv or html"})
            elif path == "/api/feeds/blocklist":
                data = render_blocklist().encode("utf-8")
                self._send(
                    200,
                    "text/plain; charset=utf-8",
                    data,
                    {
                        "Content-Disposition": (
                            f'attachment; filename="PhantomEye_Blocklist_{datetime.now().strftime("%Y%m%d")}.txt"'
                        )
                    },
                )
            elif path == "/api/version":
                self._json(
                    200,
                    {
                        "version": VERSION,
                        "author": "Egyan07",
                        "license": "MIT",
                        "project": "https://github.com/Egyan07/PhantomEye",
                        "python": platform.python_version(),
                        "paths": {"log_dir": config.LOG_DIR, "db_path": config.DB_PATH},
                    },
                )
            else:
                self._json(404, {"error": "Not found"})
        except Exception as e:
            log.error("API GET %s failed: %s", path, e)
            self._json(500, {"error": str(e)})

    def do_POST(self) -> None:  # noqa: N802
        if not self._check_host():
            return
        parsed = urlparse(self.path)
        path = parsed.path
        if not path.startswith("/api/"):
            self._json(404, {"error": "Not found"})
            return
        if not self._check_rate_limit():
            return
        if not self._check_token():
            self._json(403, {"error": "Invalid session token. Reload the page."})
            return
        try:
            body = self._read_json()
        except _BodyTooLarge as e:
            self.close_connection = True
            self._json(413, {"error": str(e)})
            return
        except ValueError as e:
            self._json(400, {"error": str(e)})
            return

        try:
            if path == "/api/lookup/bulk":
                status, payload = api_lookup_bulk(body)
                self._json(status, payload)
            elif path == "/api/email/analyse":
                status, payload = api_email(body)
                self._json(status, payload)
            elif path == "/api/scan":
                status, payload = api_scan(str(body.get("kind") or ""))
                self._json(status, payload)
            elif path == "/api/feeds/update":
                status, payload = api_feeds_update()
                self._json(status, payload)
            elif path == "/api/events/collect":
                status, payload = api_events_collect()
                self._json(status, payload)
            elif path == "/api/events/searches":
                status, payload = api_event_search_save(body)
                self._json(status, payload)
            elif path == "/api/machines/sync":
                status, payload = api_machines_sync()
                self._json(status, payload)
            elif path == "/api/feeds/custom":
                status, payload = api_add_custom_feed(body)
                self._json(status, payload)
            elif path == "/api/connections/scan":
                status, payload = api_connections_scan()
                self._json(status, payload)
            elif path == "/api/alerts/status":
                status, payload = api_alert_status(body)
                self._json(status, payload)
            elif path == "/api/allowlist":
                status, payload = api_allowlist_add(body)
                self._json(status, payload)
            elif path == "/api/settings":
                status, payload = api_settings_update(body)
                self._json(status, payload)
            else:
                self._json(404, {"error": "Not found"})
        except Exception as e:
            log.error("API POST %s failed: %s", path, e)
            self._json(500, {"error": str(e)})

    def do_DELETE(self) -> None:  # noqa: N802
        if not self._check_host():
            return
        parsed = urlparse(self.path)
        path = parsed.path
        if not path.startswith("/api/"):
            self._json(404, {"error": "Not found"})
            return
        if not self._check_rate_limit():
            return
        if not self._check_token():
            self._json(403, {"error": "Invalid session token. Reload the page."})
            return
        query = parse_qs(parsed.query)
        try:
            if path == "/api/alerts":
                conn = sqlite3.connect(DB_PATH)
                try:
                    cur = conn.cursor()
                    cur.execute("DELETE FROM alerts")
                    deleted = cur.rowcount
                    conn.commit()
                finally:
                    conn.close()
                _activity_add(f"Alert history cleared ({deleted} removed)", "dim")
                self._json(200, {"ok": True, "deleted": deleted})
            elif path == "/api/feeds/custom":
                key = (query.get("key") or [""])[0]
                status, payload = api_remove_custom_feed(key)
                self._json(status, payload)
            elif path == "/api/allowlist":
                value = (query.get("value") or [""])[0]
                ioc_type = (query.get("type") or query.get("ioc_type") or [""])[0]
                status, payload = api_allowlist_remove(value, ioc_type)
                self._json(status, payload)
            elif path == "/api/events/searches":
                name = (query.get("name") or [""])[0]
                status, payload = api_event_search_delete(name)
                self._json(status, payload)
            else:
                self._json(404, {"error": "Not found"})
        except Exception as e:
            log.error("API DELETE %s failed: %s", path, e)
            self._json(500, {"error": str(e)})


# ---------------------------------------------------------------------------
#   Entry point
# ---------------------------------------------------------------------------


def _existing_instance(host: str, port: int) -> str | None:
    """Return the URL of a PhantomEye server already listening on host:port."""
    conn = http.client.HTTPConnection(host, port, timeout=0.6)
    try:
        conn.request("GET", "/api/version")
        resp = conn.getresponse()
        data = json.loads(resp.read().decode("utf-8"))
    except Exception:
        return None
    finally:
        conn.close()
    if data.get("version") == VERSION:
        return f"http://{host}:{port}/"
    return None


def run_server(host: str = "127.0.0.1", port: int | None = None, open_browser: bool = True) -> None:
    """Start the local web UI server (blocking until Ctrl+C)."""
    if port is None:
        port = settings.get_int("web_port", WEB_PORT)
    if not 1 <= port <= 65535:
        port = WEB_PORT
    existing = _existing_instance(host, port)
    if existing:
        print(f"PhantomEye is already running at {existing}")
        if open_browser:
            webbrowser.open(existing)
        return

    init_database()
    load_ioc_cache()

    try:
        httpd = ThreadingHTTPServer((host, port), PhantomHandler)
    except OSError:
        httpd = ThreadingHTTPServer((host, 0), PhantomHandler)
    httpd.daemon_threads = True
    actual_port = httpd.server_address[1]
    url = f"http://{host}:{actual_port}/"
    print(f"PhantomEye v{VERSION} is running at {url}")
    print("Press Ctrl+C to stop.")
    log.info("Web UI listening at %s", url)
    if monitor_enabled() and start_background_monitor(None, _background_scan_activity, respect_external=True):
        if external_monitor_active():
            print("Live connection monitor is running as a background task")
        else:
            print(f"Live connection monitor running every {monitor_interval()}s")

    if open_browser:
        threading.Timer(0.4, lambda: webbrowser.open(url)).start()

    try:
        httpd.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        stop_background_monitor()
        httpd.server_close()


if __name__ == "__main__":
    run_server()
