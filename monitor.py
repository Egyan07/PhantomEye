# =============================================================================
#   monitor.py — PhantomEye v1.3
#
#   Real-time connection monitor: parses netstat output to list active TCP
#   connections and checks remote IPs against the IOC threat database.
# =============================================================================

import sqlite3
import subprocess

from alerts import record_alert
from config import DB_PATH
from database import is_allowlisted
from logger import log
from lookup import is_ioc_known
from utils import is_private_ip, is_valid_ip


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
        conn_db = sqlite3.connect(DB_PATH)
        try:
            for conn in threats:
                record_alert(
                    "CRITICAL",
                    "MALICIOUS IP — ACTIVE CONNECTION",
                    conn["remote_ip"],
                    "ip",
                    "connection_monitor",
                    f"Remote {conn['remote_addr']} state={conn['state']}",
                    f"Active {conn['protocol']} connection to a known malicious IP.",
                    conn=conn_db,
                )
            conn_db.commit()
        except Exception as e:
            log.error("Failed to record connection alerts: %s", e)
        finally:
            conn_db.close()

    return threats
