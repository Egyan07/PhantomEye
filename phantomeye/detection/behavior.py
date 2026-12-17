# =============================================================================
#   behavior.py — PhantomEye v2.2
#
#   Heuristic behavior checks on local data: suspicious outbound ports,
#   connection bursts, possible beaconing, and DNS anomalies. These raise
#   MEDIUM "SUSPICIOUS" alerts and are not confirmed malware.
# =============================================================================

import math
import sqlite3
from collections import Counter, defaultdict, deque
from datetime import datetime, timedelta
from itertools import pairwise

from phantomeye.core import config
from phantomeye.core.logger import log
from phantomeye.core.utils import is_private_ip, is_valid_domain, is_valid_ip, is_whitelisted
from phantomeye.intel.alerts import record_alert

SUSPICIOUS_PORTS = frozenset({1337, 4444, 5555, 6667, 9001})
BURST_THRESHOLD = 10
BURST_WINDOW_SECONDS = 60
BEACON_MIN_HITS = 4
BEACON_WINDOW_MINUTES = 30
BEACON_MIN_INTERVAL = 15.0
BEACON_MAX_INTERVAL = 600.0
BEACON_MAX_JITTER = 0.25
DNS_LONG_LABEL = 40
DNS_ENTROPY_MIN_LEN = 32
DNS_ENTROPY_MIN = 3.5
DNS_SUBDOMAIN_FLOOD = 20

_TIME_FMT = "%Y-%m-%d %H:%M:%S"
_HEURISTIC_NOTE = "Heuristic signal only — not confirmed malware. Review before acting."

_previous_endpoints: set[str] = set()


def reset_state() -> None:
    """Forget the previous connection snapshot. Used by tests."""
    _previous_endpoints.clear()


def _raise_alert(
    conn: sqlite3.Connection,
    alert_type: str,
    ioc_value: str,
    ioc_type: str,
    context: str,
    detail: str,
) -> bool:
    recorded = record_alert(
        "MEDIUM",
        f"SUSPICIOUS — {alert_type}",
        ioc_value,
        ioc_type,
        "behavior",
        context,
        f"{detail} {_HEURISTIC_NOTE}",
        conn=conn,
    )
    if recorded and conn is not None:
        conn.commit()
    return recorded


def check_suspicious_ports(connections: list[dict], conn: sqlite3.Connection) -> list[dict]:
    """Alert on active connections to common backdoor / RAT ports."""
    created: list[dict] = []
    seen: set[tuple[str, int]] = set()
    for c in connections:
        ip = str(c.get("remote_ip") or "").strip()
        try:
            port = int(c.get("remote_port") or 0)
        except (TypeError, ValueError):
            continue
        if port not in SUSPICIOUS_PORTS or not is_valid_ip(ip) or is_private_ip(ip):
            continue
        if (ip, port) in seen:
            continue
        seen.add((ip, port))
        context = f"Remote {c.get('remote_addr') or ip} state={c.get('state', '')}"
        recorded = _raise_alert(
            conn,
            f"OUTBOUND PORT {port}",
            ip,
            "ip",
            context,
            f"Active TCP connection to remote port {port}, a common backdoor/RAT port.",
        )
        created.append({"ioc": ip, "type": "ip", "rule": "port", "alert_created": recorded})
    return created


def detect_firewall_behavior(log_path: str, cutoff: datetime, conn: sqlite3.Connection, callback=None) -> list[dict]:
    """Find connection bursts and suspicious outbound ports in a firewall log."""
    created: list[dict] = []
    windows: dict[str, deque] = defaultdict(deque)
    burst_alerted: set[str] = set()
    port_alerted: set[tuple[str, int]] = set()

    try:
        with open(log_path, encoding="utf-8", errors="ignore") as f:
            for line in f:
                line = line.strip()
                if not line or line.startswith("#"):
                    continue
                parts = line.split()
                if len(parts) < 6:
                    continue
                try:
                    log_time = datetime.strptime(f"{parts[0]} {parts[1]}", _TIME_FMT)
                except ValueError:
                    continue
                if log_time < cutoff:
                    continue
                action = parts[2].upper()
                if action not in ("ALLOW", "DROP"):
                    continue
                src_ip = parts[4]
                dst_ip = parts[5]
                src_public = is_valid_ip(src_ip) and not is_private_ip(src_ip)
                dst_public = is_valid_ip(dst_ip) and not is_private_ip(dst_ip)
                remote_ip = src_ip if src_public else (dst_ip if dst_public else "")
                if not remote_ip:
                    continue
                timestamp = f"{parts[0]} {parts[1]}"

                # Burst: many firewall events for one remote IP in a short window.
                dq = windows[remote_ip]
                dq.append(log_time)
                while (log_time - dq[0]).total_seconds() > BURST_WINDOW_SECONDS:
                    dq.popleft()
                if len(dq) >= BURST_THRESHOLD and remote_ip not in burst_alerted:
                    burst_alerted.add(remote_ip)
                    context = (
                        f"{len(dq)} firewall events for {remote_ip} within {BURST_WINDOW_SECONDS}s ending {timestamp}"
                    )
                    recorded = _raise_alert(
                        conn,
                        "CONNECTION BURST",
                        remote_ip,
                        "ip",
                        context,
                        "Repeated connection attempts or blocks from one IP in a short window.",
                    )
                    created.append({"ioc": remote_ip, "type": "ip", "rule": "burst", "alert_created": recorded})
                    msg = f"[SUSPICIOUS] Connection burst from {remote_ip} ({len(dq)} events/{BURST_WINDOW_SECONDS}s)"
                    log.warning(msg)
                    if callback:
                        callback(msg)

                # Suspicious outbound port allowed through the firewall.
                if action == "ALLOW" and dst_public and len(parts) > 7:
                    try:
                        dst_port = int(parts[7])
                    except ValueError:
                        dst_port = 0
                    if dst_port in SUSPICIOUS_PORTS and (dst_ip, dst_port) not in port_alerted:
                        port_alerted.add((dst_ip, dst_port))
                        context = f"Firewall log — {dst_ip}:{dst_port} action=ALLOW at {timestamp}"
                        recorded = _raise_alert(
                            conn,
                            f"OUTBOUND PORT {dst_port}",
                            dst_ip,
                            "ip",
                            context,
                            f"Outbound connection allowed to remote port {dst_port}, a common backdoor/RAT port.",
                        )
                        created.append({"ioc": dst_ip, "type": "ip", "rule": "port", "alert_created": recorded})
                        msg = f"[SUSPICIOUS] Outbound port {dst_port} to {dst_ip}"
                        log.warning(msg)
                        if callback:
                            callback(msg)
    except (PermissionError, OSError) as e:
        log.debug("Firewall behavior scan skipped: %s", e)
    return created


def observe_connections(connections: list[dict], timestamp: str, conn: sqlite3.Connection) -> int:
    """Store newly seen connection endpoints for beaconing checks."""
    global _previous_endpoints
    endpoints: set[str] = set()
    new_rows: list[tuple[str, str, str]] = []
    for c in connections:
        ip = str(c.get("remote_ip") or "").strip()
        port = str(c.get("remote_port") or "").strip()
        if not is_valid_ip(ip) or is_private_ip(ip):
            continue
        key = f"{ip}:{port}"
        endpoints.add(key)
        if key not in _previous_endpoints:
            new_rows.append((timestamp, ip, port))
    _previous_endpoints.clear()
    _previous_endpoints.update(endpoints)
    if not new_rows:
        return 0
    try:
        now = datetime.strptime(timestamp, _TIME_FMT)
    except ValueError:
        now = datetime.now()
    cutoff = (now - timedelta(days=1)).strftime(_TIME_FMT)
    conn.execute("DELETE FROM connection_observations WHERE timestamp < ?", (cutoff,))
    conn.executemany(
        "INSERT INTO connection_observations (timestamp, remote_ip, remote_port) VALUES (?, ?, ?)",
        new_rows,
    )
    conn.commit()
    return len(new_rows)


def detect_beaconing(timestamp: str, conn: sqlite3.Connection) -> list[dict]:
    """Flag a remote endpoint contacted repeatedly at a regular interval."""
    created: list[dict] = []
    try:
        now = datetime.strptime(timestamp, _TIME_FMT)
    except ValueError:
        now = datetime.now()
    since = (now - timedelta(minutes=BEACON_WINDOW_MINUTES)).strftime(_TIME_FMT)
    rows = conn.execute(
        "SELECT remote_ip, remote_port, timestamp FROM connection_observations "
        "WHERE timestamp >= ? AND timestamp <= ? ORDER BY remote_ip, remote_port, timestamp",
        (since, timestamp),
    ).fetchall()
    by_endpoint: dict[tuple[str, str], list[datetime]] = defaultdict(list)
    for ip, port, ts in rows:
        try:
            by_endpoint[(ip, port)].append(datetime.strptime(ts, _TIME_FMT))
        except ValueError:
            continue
    alerted_ips: set[str] = set()
    for (ip, port), times in by_endpoint.items():
        times = sorted(set(times))
        if len(times) < BEACON_MIN_HITS or ip in alerted_ips:
            continue
        intervals = [(b - a).total_seconds() for a, b in pairwise(times)]
        intervals = [i for i in intervals if i > 0]
        if len(intervals) < BEACON_MIN_HITS - 1:
            continue
        mean = sum(intervals) / len(intervals)
        if not BEACON_MIN_INTERVAL <= mean <= BEACON_MAX_INTERVAL:
            continue
        variance = sum((i - mean) ** 2 for i in intervals) / len(intervals)
        if math.sqrt(variance) / mean > BEACON_MAX_JITTER:
            continue
        alerted_ips.add(ip)
        context = f"{len(times)} new connections to {ip}:{port} every ~{mean:.0f}s"
        recorded = _raise_alert(
            conn,
            "POSSIBLE BEACONING",
            ip,
            "ip",
            context,
            "Regular repeated connections to one remote endpoint may indicate beaconing.",
        )
        created.append({"ioc": ip, "type": "ip", "rule": "beacon", "alert_created": recorded})
    return created


def check_connection_behavior(
    connections: list[dict], timestamp: str, conn: sqlite3.Connection | None = None
) -> list[dict]:
    """Run port, observation, and beaconing checks for a monitor scan."""
    own = conn is None
    if own:
        conn = sqlite3.connect(config.DB_PATH)
    created: list[dict] = []
    try:
        created.extend(check_suspicious_ports(connections, conn))
        try:
            observe_connections(connections, timestamp, conn)
            created.extend(detect_beaconing(timestamp, conn))
        except sqlite3.Error as e:
            log.debug("Beaconing checks skipped: %s", e)
    finally:
        if own:
            conn.close()
    return created


def _entropy(text: str) -> float:
    if not text:
        return 0.0
    counts = Counter(text)
    length = len(text)
    return -sum((count / length) * math.log2(count / length) for count in counts.values())


def detect_dns_behavior(domains: list[str], conn: sqlite3.Connection, callback=None) -> list[dict]:
    """Flag long/high-entropy DNS labels and subdomain floods in the DNS cache."""
    created: list[dict] = []
    groups: dict[str, set[str]] = defaultdict(set)
    flagged: set[str] = set()

    for raw in domains:
        domain = str(raw or "").strip().lower().rstrip(".")
        if not is_valid_domain(domain):
            continue
        if is_whitelisted(domain, "domain"):
            continue
        labels = domain.split(".")
        if len(labels) < 2:
            continue
        base = ".".join(labels[-2:])
        if len(labels) > 2:
            groups[base].add(domain)
        longest = max(labels[:-1], key=len)
        reason = ""
        if len(longest) >= DNS_LONG_LABEL:
            reason = f"DNS label is {len(longest)} characters long"
        elif len(longest) >= DNS_ENTROPY_MIN_LEN and _entropy(longest) >= DNS_ENTROPY_MIN:
            reason = f"DNS label looks random (entropy {_entropy(longest):.1f})"
        if reason and domain not in flagged:
            flagged.add(domain)
            recorded = _raise_alert(
                conn,
                "DNS ANOMALY",
                domain,
                "domain",
                f"DNS cache entry {domain}",
                f"{reason}, which can indicate DNS tunneling or malware domains.",
            )
            created.append({"ioc": domain, "type": "domain", "rule": "dns_label", "alert_created": recorded})
            msg = f"[SUSPICIOUS] DNS anomaly: {domain} — {reason}"
            log.warning(msg)
            if callback:
                callback(msg)

    for base, subs in groups.items():
        if len(subs) < DNS_SUBDOMAIN_FLOOD:
            continue
        recorded = _raise_alert(
            conn,
            "DNS SUBDOMAIN FLOOD",
            base,
            "domain",
            f"{len(subs)} subdomains of {base} in DNS cache",
            "Many unique subdomains under one base domain can indicate DNS tunneling or a domain-generation algorithm.",
        )
        created.append({"ioc": base, "type": "domain", "rule": "dns_flood", "alert_created": recorded})
        msg = f"[SUSPICIOUS] DNS subdomain flood: {len(subs)} subdomains of {base}"
        log.warning(msg)
        if callback:
            callback(msg)
    return created
