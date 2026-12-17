# =============================================================================
#   scanner.py — PhantomEye v1.2
#
#   Three scan engines:
#     scan_firewall_logs()    — Windows Firewall pfirewall.log
#     scan_dns_cache()        — Windows DNS resolver cache via PowerShell
#     analyse_email_headers() — Raw email header IOC extraction
#
#   FIXES v1.2:
#   - scan_firewall_logs now also checks src_ip (inbound from malicious IP).
#   - analyse_email_headers: IP extraction no longer triggered by any "[" in
#     a line — now restricted to Received: headers only, eliminating false
#     positives from Message-ID, Content-Type, etc.
#   - Bare except: pass replaced with logged warnings.
#   - Domain deduplication cap ([:20]) raised to 50 for better coverage.
# =============================================================================

import json
import os
import re
import sqlite3
import subprocess
from datetime import datetime, timedelta
from pathlib import Path

from phantomeye.core import settings
from phantomeye.core.config import DB_PATH, FIREWALL_LOG, FIREWALL_LOG_DAYS
from phantomeye.core.logger import log
from phantomeye.core.utils import is_private_ip, is_valid_domain, is_valid_ip, is_whitelisted
from phantomeye.detection.behavior import detect_dns_behavior, detect_firewall_behavior
from phantomeye.intel import lookup
from phantomeye.intel.alerts import record_alert
from phantomeye.intel.lookup import is_ioc_known

# ---------------------------------------------------------------------------
#   Shared helper
# ---------------------------------------------------------------------------


def _record_and_commit(
    severity: str,
    alert_type: str,
    ioc_value: str,
    ioc_type: str,
    source_feed: str,
    context: str,
    details: str,
    conn: sqlite3.Connection,
) -> bool:
    """Record an alert and commit in one call. Returns True if new alert."""
    recorded = record_alert(
        severity=severity,
        alert_type=alert_type,
        ioc_value=ioc_value,
        ioc_type=ioc_type,
        source_feed=source_feed,
        context=context,
        details=details,
        conn=conn,
    )
    conn.commit()
    return recorded


# ---------------------------------------------------------------------------
#   Firewall log scanner
# ---------------------------------------------------------------------------


def _rust_scanner_path() -> str | None:
    """Return the built Rust firewall-log scanner path, or None."""
    root = Path(__file__).resolve().parents[2]
    names = (
        ["phantom_logscan.exe", "phantom_logscan"] if os.name == "nt" else ["phantom_logscan", "phantom_logscan.exe"]
    )
    candidates = [root / name for name in names]
    candidates += [root / "native" / "logscan" / "target" / "release" / name for name in names]
    for path in candidates:
        if path.is_file():
            return str(path)
    return None


def _scan_firewall_with_rust(log_path: str, cutoff: str) -> list[dict] | None:
    """Run the Rust log scanner. Returns None so the caller can use the Python fallback."""
    exe = _rust_scanner_path()
    if not exe:
        return None
    try:
        cache = lookup.get_ioc_cache()
        ioc_ips = sorted(ip for ip in cache.get("ip", set()) if is_valid_ip(ip) and not is_private_ip(ip))
        if not ioc_ips:
            return []
        proc = subprocess.Popen(
            [exe, log_path, cutoff],
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
        )
        try:
            out, err = proc.communicate("\n".join(ioc_ips), timeout=60)
        except subprocess.TimeoutExpired:
            proc.kill()
            proc.communicate()
            log.warning("Rust firewall scanner timed out; using Python fallback")
            return None
        if proc.returncode != 0:
            log.warning("Rust firewall scanner failed: %s", (err or "").strip()[:200])
            return None
        data = json.loads(out or "[]")
        if not isinstance(data, list):
            return None
        return [
            h
            for h in data
            if isinstance(h, dict)
            and h.get("ioc")
            and h.get("direction") in ("outbound", "inbound")
            and h.get("action") in ("ALLOW", "DROP")
            and h.get("time")
        ]
    except Exception as e:
        log.warning("Rust firewall scanner unavailable: %s", e)
        return None


def _record_firewall_hit(direction: str, ioc: str, action: str, timestamp: str, conn, callback=None) -> dict:
    if direction == "outbound":
        if action == "DROP":
            sev = "CRITICAL"
            a_type = "MALICIOUS IP — BLOCKED BY FIREWALL (infection indicator)"
            detail = (
                "A machine on this network attempted to connect to a known "
                "malicious IP and was blocked by the firewall. This strongly "
                "indicates an infected machine."
            )
        else:
            sev = "CRITICAL"
            a_type = "MALICIOUS IP IN FIREWALL LOG — ACTIVE OUTBOUND CONNECTION"
            detail = (
                "An outbound connection to a known malicious IP was allowed "
                "through the firewall. Investigate immediately."
            )
        context = f"Firewall log — dst — action={action} at {timestamp}"
        recorded = _record_and_commit(sev, a_type, ioc, "ip", "firewall_scan", context, detail, conn)
        hit = {
            "ioc": ioc,
            "type": "ip",
            "direction": "outbound",
            "action": action,
            "context": context,
        }
        label = "dst"
    else:
        sev = "HIGH"
        a_type = "MALICIOUS IP — INBOUND CONNECTION ATTEMPT"
        detail = f"A connection attempt was received from a known malicious IP. Action taken by firewall: {action}."
        context = f"Firewall log — src — action={action} at {timestamp}"
        recorded = _record_and_commit(sev, a_type, ioc, "ip", "firewall_scan", context, detail, conn)
        hit = {
            "ioc": ioc,
            "type": "ip",
            "direction": "inbound",
            "action": action,
            "context": context,
        }
        label = "src"
    msg = f"[HIT] {ioc} ({label}) — {action} — {'(new alert)' if recorded else '(dedupe)'}"
    log.warning(msg)
    if callback:
        callback(msg)
    return hit


def scan_firewall_logs(callback=None) -> list[dict]:
    """
    Parse Windows Firewall log and check destination AND source IPs against
    the threat intelligence database.

    - ALLOW + malicious dst_ip → active outbound C2 connection (CRITICAL)
    - DROP  + malicious dst_ip → infection attempt caught by firewall (CRITICAL)
    - ALLOW/DROP + malicious src_ip → inbound scan/attack from known bad actor (HIGH)
    """
    log.info("Scanning Windows Firewall logs...")
    firewall_log = settings.get_str("firewall_log", FIREWALL_LOG)
    firewall_log_days = max(1, settings.get_int("firewall_log_days", FIREWALL_LOG_DAYS))

    if not os.path.exists(firewall_log):
        msg = (
            f"Firewall log not found: {firewall_log}\n"
            "Enable logging: Windows Defender Firewall → Advanced Settings "
            "→ Properties → each Profile → Logging"
        )
        log.warning(msg)
        if callback:
            callback("WARNING: " + msg)
        return []

    hits = []
    cutoff = datetime.now() - timedelta(days=firewall_log_days)
    cutoff_str = cutoff.strftime("%Y-%m-%d %H:%M:%S")
    checked = set()

    conn = sqlite3.connect(DB_PATH)
    try:
        rust_hits = _scan_firewall_with_rust(firewall_log, cutoff_str)
        if rust_hits is not None:
            for item in rust_hits:
                ioc = str(item["ioc"]).strip().lower()
                direction = item["direction"]
                action = str(item["action"]).upper()
                timestamp = str(item["time"])
                key = ("dst" if direction == "outbound" else "src", ioc)
                if key in checked:
                    continue
                checked.add(key)
                hits.append(_record_firewall_hit(direction, ioc, action, timestamp, conn, callback))
        else:
            with open(firewall_log, encoding="utf-8", errors="ignore") as f:
                for line in f:
                    line = line.strip()
                    if line.startswith("#") or not line:
                        continue

                    # Format: date time action protocol src-ip dst-ip src-port dst-port ...
                    parts = line.split()
                    if len(parts) < 6:
                        continue

                    try:
                        log_time = datetime.strptime(f"{parts[0]} {parts[1]}", "%Y-%m-%d %H:%M:%S")
                        if log_time < cutoff:
                            continue
                    except ValueError:
                        continue

                    action = parts[2].upper() if len(parts) > 2 else ""
                    src_ip = parts[4] if len(parts) > 4 else ""
                    dst_ip = parts[5] if len(parts) > 5 else ""

                    if action not in ("ALLOW", "DROP"):
                        continue

                    timestamp = f"{parts[0]} {parts[1]}"
                    # --- Check destination IP (outbound / egress) ---
                    if is_valid_ip(dst_ip) and not is_private_ip(dst_ip):
                        key = ("dst", dst_ip)
                        if key not in checked:
                            checked.add(key)
                            if is_ioc_known(dst_ip, "ip"):
                                hits.append(_record_firewall_hit("outbound", dst_ip, action, timestamp, conn, callback))

                    # --- Check source IP (inbound / ingress) ---
                    if is_valid_ip(src_ip) and not is_private_ip(src_ip):
                        key = ("src", src_ip)
                        if key not in checked:
                            checked.add(key)
                            if is_ioc_known(src_ip, "ip"):
                                hits.append(_record_firewall_hit("inbound", src_ip, action, timestamp, conn, callback))

        detect_firewall_behavior(firewall_log, cutoff, conn, callback)

    except PermissionError:
        msg = "Cannot read firewall log — run as Administrator"
        log.error(msg)
        if callback:
            callback(f"ERROR: {msg}")
    except OSError as e:
        log.error("Error reading firewall log: %s", e)
        if callback:
            callback(f"ERROR reading firewall log: {e}")
    finally:
        conn.close()

    unique_ips = len({k[1] for k in checked})
    log.info("Firewall scan complete. %d unique IPs checked, %d malicious hits.", unique_ips, len(hits))
    if callback:
        callback(f"Firewall scan: {unique_ips} IPs checked, {len(hits)} malicious hits")
    return hits


# ---------------------------------------------------------------------------
#   DNS cache scanner
# ---------------------------------------------------------------------------


def scan_dns_cache(callback=None) -> list[dict]:
    """
    Read the Windows DNS resolver cache via PowerShell and check all domains
    against the threat intelligence database.
    """
    log.info("Scanning DNS cache...")
    hits = []

    try:
        ps_cmd = "Get-DnsClientCache | Select-Object -ExpandProperty Entry | Sort-Object -Unique"
        proc_result = subprocess.run(
            ["powershell", "-NoProfile", "-NonInteractive", "-Command", ps_cmd],
            capture_output=True,
            text=True,
            timeout=30,
        )
        if proc_result.returncode != 0 and proc_result.stderr:
            log.warning("PowerShell DNS cache stderr: %s", proc_result.stderr.strip())
        domains = [d.strip().lower() for d in proc_result.stdout.splitlines() if d.strip()]
    except Exception as e:
        log.error("Could not read DNS cache: %s", e)
        if callback:
            callback(f"ERROR reading DNS cache: {e}")
        return []

    checked = set()
    conn = sqlite3.connect(DB_PATH)
    try:
        for domain in domains:
            if not is_valid_domain(domain) or domain in checked:
                continue
            if is_whitelisted(domain, "domain"):
                continue

            checked.add(domain)

            if not is_ioc_known(domain, "domain"):
                continue

            context = "Found in Windows DNS resolver cache"
            recorded = _record_and_commit(
                "CRITICAL",
                "MALICIOUS DOMAIN IN DNS CACHE",
                domain,
                "domain",
                "dns_scan",
                context,
                "Machine recently resolved this known malicious domain.",
                conn,
            )

            hit = {"ioc": domain, "type": "domain", "context": context}
            hits.append(hit)
            msg = f"[HIT] {domain} — {'(new alert)' if recorded else '(dedupe)'}"
            log.warning(msg)
            if callback:
                callback(msg)

        detect_dns_behavior(domains, conn, callback)
    except Exception as e:
        log.error("DNS scan error: %s", e)
    finally:
        conn.close()

    log.info("DNS scan complete. %d domains checked, %d hits.", len(checked), len(hits))
    if callback:
        callback(f"DNS scan: {len(checked)} domains checked, {len(hits)} malicious hits")
    return hits


# ---------------------------------------------------------------------------
#   Email header analyser
# ---------------------------------------------------------------------------


def analyse_email_headers(header_text: str, callback=None) -> str:
    """
    Parse raw email headers, extract all sender/relay IPs and domains,
    check each against the threat intelligence feeds.

    FIX: IP extraction now restricted to lines starting with 'Received:'.
         Previously any line containing '[' was also searched, causing false
         positives from Message-ID headers and other bracketed fields.
    """
    # Unfold folded headers: continuation lines start with whitespace and belong
    # to the header line above them (Received: headers from relays often wrap).
    lines: list[str] = []
    for raw in header_text.splitlines():
        if raw[:1] in (" ", "\t") and lines:
            lines[-1] += " " + raw.strip()
        else:
            lines.append(raw)

    ip_pattern = re.compile(r"\b(\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3})\b")
    domain_pattern = re.compile(r"from\s+([a-zA-Z0-9.\-]+\.[a-zA-Z]{2,})", re.IGNORECASE)

    # --- Extract From and Reply-To domains ---
    from_domain = ""
    reply_domain = ""
    for line in lines:
        ll = line.lower()
        if ll.startswith("from:") and not from_domain:
            m = re.search(r"@([a-zA-Z0-9.\-]+)", line)
            if m:
                from_domain = m.group(1).lower()
        if ll.startswith("reply-to:") and not reply_domain:
            m = re.search(r"@([a-zA-Z0-9.\-]+)", line)
            if m:
                reply_domain = m.group(1).lower()

    mismatch_alert = bool(from_domain and reply_domain and from_domain != reply_domain)

    # --- Extract IPs from Received: headers only (FIX: removed "[" in line branch) ---
    received_ips = []
    for line in lines:
        if line.lower().startswith("received:"):
            for ip in ip_pattern.findall(line):
                if is_valid_ip(ip) and not is_private_ip(ip):
                    received_ips.append(ip)

    # --- Extract domains from Received: headers ---
    received_domains = []
    for line in lines:
        if line.lower().startswith("received:"):
            for domain in domain_pattern.findall(line):
                domain = domain.lower().strip(".")
                if is_valid_domain(domain) and not is_whitelisted(domain, "domain"):
                    received_domains.append(domain)

    # --- Build report ---
    report = []
    report.append("=" * 60)
    report.append("  PhantomEye — Email Header Analysis")
    report.append("=" * 60)

    if from_domain:
        report.append(f"  From domain   : {from_domain}")
    if reply_domain:
        report.append(f"  Reply-To      : {reply_domain}")
    if mismatch_alert:
        report.append("  WARNING: From != Reply-To — possible phishing redirect!")

    unique_ips = list(dict.fromkeys(received_ips))
    unique_domains = list(dict.fromkeys(received_domains))[:50]  # raised from 20 to 50

    report.append(f"  IPs found     : {len(unique_ips)}")
    report.append(f"  Domains found : {len(unique_domains)}")
    report.append("-" * 60)

    threat_count = 0
    conn = sqlite3.connect(DB_PATH)
    try:
        for ip in unique_ips:
            hit = is_ioc_known(ip, "ip")
            if hit:
                threat_count += 1
                record_alert(
                    "CRITICAL",
                    "MALICIOUS IP IN EMAIL HEADER",
                    ip,
                    "ip",
                    "email_analysis",
                    "Email header analysis",
                    "",
                    conn=conn,
                )
                conn.commit()
                report.append(f"  IP  {ip:<20} MALICIOUS")
            else:
                report.append(f"  IP  {ip:<20} Clean")

        for domain in unique_domains:
            if is_whitelisted(domain, "domain"):
                continue
            hit = is_ioc_known(domain, "domain")
            if hit:
                threat_count += 1
                record_alert(
                    "CRITICAL",
                    "MALICIOUS DOMAIN IN EMAIL HEADER",
                    domain,
                    "domain",
                    "email_analysis",
                    "Email header analysis",
                    "",
                    conn=conn,
                )
                conn.commit()
                report.append(f"  DOM {domain:<35} MALICIOUS")
            else:
                report.append(f"  DOM {domain:<35} Clean")
    except Exception as e:
        log.error("Email header analysis error: %s", e)
        report.append(f"  ERROR during analysis: {e}")
    finally:
        conn.close()

    report.append("-" * 60)
    if threat_count > 0 or mismatch_alert:
        report.append(f"  VERDICT: SUSPICIOUS — {threat_count} threat(s) detected")
        report.append("  Do NOT click links or open attachments in this email.")
    else:
        report.append("  VERDICT: No known threats found in email headers.")
        report.append("  Note: Clean headers don't guarantee the email is safe.")
    report.append("=" * 60)

    return "\n".join(report)
