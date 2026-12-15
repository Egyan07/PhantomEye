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
import secrets
import sqlite3
import threading
import webbrowser
from datetime import datetime, timedelta
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import parse_qs, unquote, urlparse

from config import (
    ALERT_HISTORY_LIMIT,
    CONNECTION_MONITOR_ENABLED,
    CONNECTION_MONITOR_SECONDS,
    DB_PATH,
    THREAT_FEEDS,
    VERSION,
    WEB_PORT,
)
from custom_feeds import add_custom_feed, load_custom_feeds, remove_custom_feed
from database import add_allowlist, init_database, remove_allowlist
from feeds import (
    check_stale_feeds,
    feeds_loaded,
    get_last_feed_time,
    load_ioc_cache,
    update_feeds,
)
from logger import log
from lookup import lookup_ioc
from monitor import (
    get_monitor_state,
    scan_now,
    start_background_monitor,
    stop_background_monitor,
)
from reports import _build_html
from scanner import analyse_email_headers, scan_dns_cache, scan_firewall_logs
from utils import is_valid_domain, is_valid_ip

WEB_DIR = Path(__file__).resolve().parent / "web"
TOKEN = secrets.token_urlsafe(24)
MAX_BODY_BYTES = 2 * 1024 * 1024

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
    live = get_monitor_state()
    connections = (
        {
            "count": live["count"],
            "threats": live["threats"],
            "scanned_at": live["timestamp"],
            "running": live["running"],
        }
        if live.get("timestamp")
        else _latest_connection_scan()
    )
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
            f"Live monitor: {result['new_alerts']} new malicious connection alert(s)",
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
        for k, v in (headers or {}).items():
            self.send_header(k, v)
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(body)

    def _json(self, status: int, payload) -> None:
        self._send(status, "application/json; charset=utf-8", json.dumps(payload).encode("utf-8"))

    def _read_json(self) -> dict:
        try:
            length = int(self.headers.get("Content-Length") or 0)
        except ValueError:
            length = 0
        if length <= 0:
            return {}
        if length > MAX_BODY_BYTES:
            raise ValueError("Request body too large")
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
                    "X-Frame-Options": "DENY",
                },
            )
            return

        rel = unquote(path).lstrip("/")
        target = (WEB_DIR / rel).resolve()
        try:
            target.relative_to(WEB_DIR)
        except ValueError:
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
                self._json(200, {"version": VERSION})
            else:
                self._json(404, {"error": "Not found"})
        except Exception as e:
            log.error("API GET %s failed: %s", path, e)
            self._json(500, {"error": str(e)})

    def do_POST(self) -> None:  # noqa: N802
        parsed = urlparse(self.path)
        path = parsed.path
        if not path.startswith("/api/"):
            self._json(404, {"error": "Not found"})
            return
        if not self._check_token():
            self._json(403, {"error": "Invalid session token. Reload the page."})
            return
        try:
            body = self._read_json()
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
            else:
                self._json(404, {"error": "Not found"})
        except Exception as e:
            log.error("API POST %s failed: %s", path, e)
            self._json(500, {"error": str(e)})

    def do_DELETE(self) -> None:  # noqa: N802
        parsed = urlparse(self.path)
        path = parsed.path
        if not path.startswith("/api/"):
            self._json(404, {"error": "Not found"})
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


def run_server(host: str = "127.0.0.1", port: int = WEB_PORT, open_browser: bool = True) -> None:
    """Start the local web UI server (blocking until Ctrl+C)."""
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
    if CONNECTION_MONITOR_ENABLED and start_background_monitor(CONNECTION_MONITOR_SECONDS, _background_scan_activity):
        print(f"Live connection monitor running every {CONNECTION_MONITOR_SECONDS}s")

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
