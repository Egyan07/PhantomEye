# =============================================================================
#
#   ██████╗ ██╗  ██╗ █████╗ ███╗   ██╗████████╗ ██████╗ ███╗   ███╗
#   ██╔══██╗██║  ██║██╔══██╗████╗  ██║╚══██╔══╝██╔═══██╗████╗ ████║
#   ██████╔╝███████║███████║██╔██╗ ██║   ██║   ██║   ██║██╔████╔██║
#   ██╔═══╝ ██╔══██║██╔══██║██║╚██╗██║   ██║   ██║   ██║██║╚██╔╝██║
#   ██║     ██║  ██║██║  ██║██║ ╚████║   ██║   ╚██████╔╝██║ ╚═╝ ██║
#   ╚═╝     ╚═╝  ╚═╝╚═╝  ╚═╝╚═╝  ╚═══╝   ╚═╝    ╚═════╝ ╚═╝     ╚═╝
#
#   ███████╗██╗   ██╗███████╗
#   ██╔════╝╚██╗ ██╔╝██╔════╝
#   █████╗   ╚████╔╝ █████╗
#   ██╔══╝    ╚██╔╝  ██╔══╝
#   ███████╗   ██║   ███████╗
#   ╚══════╝   ╚═╝   ╚══════╝
#
# =============================================================================
#   Tool    : PhantomEye v2.2
#   Author  : Coded by Egyan
#   Purpose : Threat Intelligence Platform — auto-checks your network against
#             known malware IPs, C2 servers, phishing domains, and spam senders.
#
#   Modes:
#     (no args) | --gui | --web : launch the local web dashboard
#     --update-feeds            : download and refresh all threat feeds
#     --scan                    : headless firewall + DNS scan (scheduled task)
#     --monitor                 : headless live connection monitor (logon task)
#     --collect-events          : collect Windows Event Log / Sysmon events (scheduled task)
#     --send-report             : email an HTML summary of recent alerts (scheduled task)
#     --sync-peers              : share recent alerts through a shared folder (scheduled task)
#     --lookup <ioc>            : check one IP, domain, or URL
#     --check                   : config, database, and feed health check
#     --doctor                  : detailed diagnostics (Python, admin, DB, feeds, monitor, tasks)
#     --backup                  : back up the database to LOG_DIR\backups
#     --restore <file>          : restore the database from a backup file
#     --version                 : print version
#
#   The web dashboard is served by webapp.py on 127.0.0.1 using only the
#   Python standard library. The UI assets live in ./web.
# =============================================================================

import argparse
import contextlib
import os
import sys
import traceback

from phantomeye.core.config import VERSION
from phantomeye.core.database import init_database
from phantomeye.core.logger import log
from phantomeye.detection.scanner import scan_dns_cache, scan_firewall_logs
from phantomeye.intel.alerts import record_alert
from phantomeye.intel.feeds import load_ioc_cache, update_feeds
from phantomeye.intel.lookup import format_lookup_result, lookup_ioc


def _print_banner() -> None:
    from datetime import datetime

    print()
    print("=" * 65)
    print(f"  PhantomEye v{VERSION}  —  Threat Intelligence Platform")
    print("  Coded by Egyan")
    print(f"  {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}")
    print("=" * 65)
    print()


def _build_arg_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="main",
        description=f"PhantomEye v{VERSION} — Threat Intelligence Platform\nCoded by Egyan",
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    group = parser.add_mutually_exclusive_group(required=True)
    group.add_argument("--gui", action="store_true", help="Launch the local web dashboard")
    group.add_argument("--web", action="store_true", help="Alias for --gui (local web dashboard)")
    group.add_argument("--update-feeds", action="store_true", help="Download / refresh all threat feeds")
    group.add_argument("--scan", action="store_true", help="Run firewall + DNS scan (headless, for scheduled task)")
    group.add_argument(
        "--monitor", action="store_true", help="Run the live connection monitor (headless, for logon task)"
    )
    group.add_argument(
        "--lookup", metavar="IP_OR_DOMAIN", help="Check a single IP or domain against the threat database"
    )
    group.add_argument(
        "--collect-events",
        action="store_true",
        help="Collect recent Windows Event Log / Sysmon events into SQLite",
    )
    group.add_argument(
        "--send-report",
        action="store_true",
        help="Email an HTML summary of recent alerts",
    )
    group.add_argument(
        "--sync-peers",
        action="store_true",
        help="Publish recent alerts to the shared multi-machine folder",
    )
    group.add_argument("--version", action="store_true", help="Print version and exit")
    group.add_argument("--check", action="store_true", help="Validate config, DB connectivity, and feed health")
    group.add_argument(
        "--doctor", action="store_true", help="Run detailed diagnostics (Python, admin, DB, feeds, monitor, tasks)"
    )
    group.add_argument("--backup", action="store_true", help="Back up the database to LOG_DIR\\backups")
    group.add_argument("--restore", metavar="BACKUP_FILE", help="Restore the database from a backup file")
    return parser


def main() -> None:
    _print_banner()

    # No arguments → launch the local web dashboard (double-click / shortcut use)
    if len(sys.argv) < 2:
        _launch_web()
        return

    parser = _build_arg_parser()
    args = parser.parse_args()

    if args.version:
        print(f"PhantomEye v{VERSION}")
        return

    if args.check:
        _run_check()
        return

    if args.doctor:
        _run_diagnostics(detailed=True)
        return

    if args.backup:
        _run_backup()
        return

    if args.restore:
        _run_restore(args.restore)
        return

    if args.gui or args.web:
        _launch_web()
        return

    if args.monitor:
        _run_monitor()
        return

    # All other modes need the DB
    init_database()

    if args.update_feeds:
        log.info("Mode: --update-feeds")
        update_feeds()

    elif args.scan:
        log.info("Mode: --scan")
        load_ioc_cache()
        fw_hits = scan_firewall_logs()
        dns_hits = scan_dns_cache()
        total = len(fw_hits) + len(dns_hits)
        print(f"\nScan complete. {total} malicious IOC(s) detected.")
        if total > 0:
            print("Open the dashboard and check Alerts for details.")

    elif args.lookup:
        load_ioc_cache()
        from phantomeye.intel.virustotal import enrich_with_virustotal

        result = enrich_with_virustotal(lookup_ioc(args.lookup))
        print(format_lookup_result(result))

    elif args.collect_events:
        log.info("Mode: --collect-events")
        from phantomeye.detection.siem import collect_and_store

        result = collect_and_store(callback=print)
        print(f"Event collection complete: {result['new']} new of {result['collected']} read.")

    elif args.send_report:
        log.info("Mode: --send-report")
        from phantomeye.intel.reports import send_report_email

        result = send_report_email()
        if result.get("sent"):
            print(f"Report sent: {result['alerts']} alert(s) in the last {result['hours']} hours.")
        else:
            print(f"Report not sent: {result.get('reason', 'unknown error')}")

    elif args.sync_peers:
        log.info("Mode: --sync-peers")
        from phantomeye.intel.machines import sync_peers

        result = sync_peers()
        if not result.get("enabled"):
            print("Multi-machine sync is disabled in Settings.")
        elif result.get("error"):
            print(f"Sync failed: {result['error']}")
            sys.exit(1)
        else:
            print(
                f"Synced {result.get('synced', 0)} local alert(s); "
                f"{len(result.get('machines', []))} machine(s) visible in the shared folder."
            )


def _scheduled_task_exists(task_name: str) -> bool:
    """Return True if the Windows scheduled task exists."""
    import subprocess

    try:
        result = subprocess.run(
            ["schtasks", "/Query", "/TN", task_name],
            capture_output=True,
            text=True,
            timeout=10,
        )
        return result.returncode == 0
    except Exception:
        return False


def _sysmon_status() -> tuple[bool, bool]:
    """Return (installed, running) for the optional Sysmon service."""
    import subprocess

    if os.name != "nt":
        return False, False
    try:
        result = subprocess.run(
            [
                "powershell",
                "-NoProfile",
                "-NonInteractive",
                "-Command",
                "$s = Get-Service -Name Sysmon -ErrorAction SilentlyContinue; if ($s) { $s.Status.ToString() }",
            ],
            capture_output=True,
            text=True,
            timeout=10,
        )
    except Exception:
        return False, False
    status = (result.stdout or "").strip().lower()
    return bool(status), status == "running"


def _run_check() -> None:
    """Validate config, DB connectivity, and feed health."""
    _run_diagnostics(detailed=False)


def _run_diagnostics(detailed: bool = False) -> None:
    """
    Run health checks. Exits with code 0 (all OK) or 1 (issues found).
    Detailed mode adds Python, admin, DB records, monitor, tasks, helper, and
    email checks.
    """
    import os
    import platform
    import sqlite3

    from phantomeye.core import settings
    from phantomeye.core.config import DB_PATH, FEEDS_DIR, LOG_DIR, THREAT_FEEDS
    from phantomeye.core.custom_feeds import load_custom_feeds
    from phantomeye.core.database import database_integrity, get_schema_version
    from phantomeye.core.utils import is_admin
    from phantomeye.intel.feeds import check_stale_feeds, feeds_loaded, get_last_feed_time

    issues = []
    print("PhantomEye Doctor" if detailed else "PhantomEye Health Check")
    print("=" * 40)

    if detailed:
        py_ok = sys.version_info >= (3, 10)
        print(f"  [{'OK' if py_ok else 'FAIL'}] Python {platform.python_version()}")
        if not py_ok:
            issues.append("Python 3.10+ required")
        admin = is_admin()
        print(f"  [{'OK' if admin else 'WARN'}] Administrator rights: {'yes' if admin else 'no'}")
        if not admin:
            issues.append("Not running as administrator")

    # Config paths
    for label, path in [("LOG_DIR", LOG_DIR), ("FEEDS_DIR", FEEDS_DIR)]:
        if os.path.isdir(path):
            print(f"  [OK] {label}: {path}")
        else:
            print(f"  [WARN] {label} not found: {path}")
            issues.append(f"{label} missing")

    if detailed and os.path.isdir(LOG_DIR):
        try:
            probe = os.path.join(LOG_DIR, ".phantomeye_write_test")
            with open(probe, "w", encoding="utf-8") as f:
                f.write("ok")
            os.remove(probe)
            print("  [OK] Data folder writable")
        except OSError as e:
            print(f"  [FAIL] Data folder not writable: {e}")
            issues.append("Data folder not writable")

    # DB connectivity, integrity, and schema version
    db_ok = False
    try:
        init_database()
        integrity = database_integrity(DB_PATH)
        if integrity != "ok":
            print(f"  [FAIL] Database integrity: {integrity}")
            issues.append("Database integrity check failed")
        else:
            db_ok = True
            schema = get_schema_version(DB_PATH)
            print(f"  [OK] Database: {DB_PATH} (schema v{schema}, integrity ok)")
    except Exception as e:
        print(f"  [FAIL] Database error: {e}")
        issues.append(f"DB error: {e}")

    if detailed and db_ok:
        try:
            conn = sqlite3.connect(DB_PATH)
            try:
                counts = {
                    table: conn.execute(f"SELECT COUNT(*) FROM {table}").fetchone()[0]
                    for table in ("iocs", "alerts", "allowlist", "scans", "events")
                }
            finally:
                conn.close()
            print(
                f"  [OK] Records: {counts['iocs']:,} IOCs, {counts['alerts']:,} alerts, "
                f"{counts['allowlist']:,} allowlisted, {counts['scans']:,} scans, "
                f"{counts['events']:,} events"
            )
        except sqlite3.Error as e:
            print(f"  [WARN] Could not read record counts: {e}")
            issues.append("Record count failed")

    eff = settings.effective()
    firewall_log = eff["firewall_log"]
    if os.path.exists(firewall_log):
        print(f"  [OK] Firewall log: {firewall_log}")
    else:
        print(f"  [WARN] Firewall log not found: {firewall_log}")
        print("         Enable logging in Windows Defender Firewall → Advanced Settings")
        issues.append("Firewall log missing")

    # Feed health
    load_ioc_cache()
    stale = check_stale_feeds()
    all_feeds = {**THREAT_FEEDS, **load_custom_feeds()}
    if stale:
        print(f"  [WARN] {len(stale)} feed(s) failed or never downloaded:")
        for f in stale:
            print(f"         - {all_feeds.get(f, {}).get('label', f)}")
        issues.append(f"{len(stale)} stale feeds")
    else:
        print(f"  [OK] All {len(all_feeds)} feeds are up-to-date")

    total = feeds_loaded()
    print(f"  [OK] IOCs in database: {total:,}")
    print(f"  [OK] Last feed update: {get_last_feed_time()}")

    if detailed:
        from phantomeye.detection.monitor import get_monitor_status, monitor_interval

        status = get_monitor_status()
        if status and status.get("running"):
            print(
                f"  [OK] Live monitor: running, last check {status.get('scanned_at')} "
                f"({status.get('count', 0)} connections, {status.get('threats', 0)} threats)"
            )
        else:
            print(f"  [WARN] Live monitor: not running (interval {monitor_interval()}s)")
            issues.append("Live monitor not running")

        if os.name == "nt":
            for task in (
                "PhantomEye Feed Update",
                "PhantomEye Morning Scan",
                "PhantomEye Monitor",
                "PhantomEye Events",
                "PhantomEye Report",
                "PhantomEye Sync",
            ):
                if _scheduled_task_exists(task):
                    print(f"  [OK] Scheduled task: {task}")
                else:
                    print(f"  [WARN] Scheduled task missing: {task}")
                    issues.append(f"Task missing: {task}")
        else:
            print("  [SKIP] Scheduled tasks: Windows only")

        if os.name == "nt":
            sysmon_installed, sysmon_running = _sysmon_status()
            if sysmon_running:
                print("  [OK] Sysmon: installed and running")
            elif sysmon_installed:
                print("  [INFO] Sysmon: installed but not running")
            else:
                print("  [INFO] Sysmon: not installed (optional)")
        else:
            print("  [SKIP] Sysmon: Windows only")

        helper = os.path.join(os.path.dirname(os.path.abspath(__file__)), "phantom_logscan.exe")
        if os.path.exists(helper):
            print(f"  [OK] Rust log scanner: {helper}")
        else:
            print("  [INFO] Rust log scanner: not found (Python fallback)")

        if eff["email_enabled"]:
            if os.environ.get("PHANTOMEYE_EMAIL_PASSWORD"):
                print("  [OK] Email alerts: enabled, password set")
            else:
                print("  [WARN] Email alerts: enabled but PHANTOMEYE_EMAIL_PASSWORD is not set")
                issues.append("Email password missing")
        else:
            print("  [INFO] Email alerts: disabled (optional)")
        if eff["report_enabled"]:
            if os.environ.get("PHANTOMEYE_EMAIL_PASSWORD"):
                print("  [OK] Scheduled report: enabled")
            else:
                print("  [WARN] Scheduled report: enabled but PHANTOMEYE_EMAIL_PASSWORD is not set")
                issues.append("Report email password missing")
        else:
            print("  [INFO] Scheduled report: disabled (optional)")
        if eff["webhook_enabled"]:
            from phantomeye.core.utils import is_valid_webhook_url

            webhook_url = os.environ.get("PHANTOMEYE_WEBHOOK_URL") or eff["webhook_url"]
            if is_valid_webhook_url(webhook_url):
                print("  [OK] Webhook alerts: configured")
            else:
                print("  [WARN] Webhook alerts: enabled but URL is missing or invalid")
                issues.append("Webhook URL missing")
        else:
            print("  [INFO] Webhook alerts: disabled (optional)")
        if eff["virustotal_enabled"]:
            if os.environ.get("PHANTOMEYE_VT_API_KEY"):
                print("  [OK] VirusTotal lookup: enabled, API key set")
            else:
                print("  [WARN] VirusTotal lookup: enabled but PHANTOMEYE_VT_API_KEY is not set")
                issues.append("VirusTotal API key missing")
        else:
            print("  [INFO] VirusTotal lookup: disabled (optional)")
        if eff["multi_machine_enabled"]:
            if eff["shared_alerts_dir"]:
                print(f"  [OK] Multi-machine view: shared folder {eff['shared_alerts_dir']}")
            else:
                print("  [WARN] Multi-machine view: enabled but shared folder is not set")
                issues.append("Shared alerts folder missing")
        else:
            print("  [INFO] Multi-machine view: disabled (optional)")
        print(
            f"  [INFO] Settings: machine={eff['admin_pc']}, web port={eff['web_port']}, "
            f"monitor interval={eff['connection_monitor_seconds']}s"
        )

    print("=" * 40)
    if issues:
        print(f"Issues found: {len(issues)}")
        for i in issues:
            print(f"  - {i}")
        sys.exit(1)
    print("All checks passed.")
    sys.exit(0)


def _run_backup() -> None:
    """Write a timestamped database backup to LOG_DIR/backups."""
    from phantomeye.core.database import backup_database

    init_database()
    try:
        path = backup_database()
    except Exception as e:
        print(f"Backup failed: {e}")
        sys.exit(1)
    print(f"Backup saved: {path}")


def _run_restore(source: str) -> None:
    """Restore the database from a backup file, keeping a safety copy first."""
    from phantomeye.core.database import restore_database

    try:
        safety = restore_database(source)
    except Exception as e:
        print(f"Restore failed: {e}")
        sys.exit(1)
    print(f"Database restored from: {source}")
    if safety:
        print(f"Previous database saved: {safety}")


def _run_monitor() -> None:
    """Run the live connection monitor until stopped (logon task / manual)."""
    import time

    from phantomeye.detection.monitor import (
        monitor_enabled,
        monitor_interval,
        record_monitor_activity,
        start_background_monitor,
        stop_background_monitor,
    )

    init_database()
    load_ioc_cache()
    log.info("Mode: --monitor")
    if not monitor_enabled():
        print("Connection monitor is disabled in settings. Enable it or run --gui.")
        return
    if not start_background_monitor(None, record_monitor_activity):
        print("Connection monitor is already running in this process.")
        return
    print(f"Connection monitor running every {monitor_interval()}s. Press Ctrl+C to stop.")
    try:
        while True:
            time.sleep(1)
    except KeyboardInterrupt:
        pass
    finally:
        stop_background_monitor()


def _launch_web() -> None:
    """Launch the local web dashboard (opens the default browser)."""
    from phantomeye.server.webapp import run_server

    run_server()


if __name__ == "__main__":
    try:
        main()
    except KeyboardInterrupt:
        log.info("PhantomEye stopped by user.")
    except Exception as e:
        log.critical("PhantomEye crashed: %s", e)
        log.critical(traceback.format_exc())
        with contextlib.suppress(Exception):
            record_alert(
                "CRITICAL",
                "PHANTOMEYE CRASHED",
                "N/A",
                "system",
                "internal",
                "main.py",
                str(e),
            )
        sys.exit(1)
