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
#     --lookup <ioc>            : check one IP, domain, or URL
#     --check                   : config, database, and feed health check
#     --version                 : print version
#
#   The web dashboard is served by webapp.py on 127.0.0.1 using only the
#   Python standard library. The UI assets live in ./web.
# =============================================================================

import argparse
import contextlib
import sys
import traceback

from alerts import record_alert
from config import VERSION
from database import init_database
from feeds import load_ioc_cache, update_feeds
from logger import log
from lookup import format_lookup_result, lookup_ioc
from scanner import scan_dns_cache, scan_firewall_logs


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
        "--lookup", metavar="IP_OR_DOMAIN", help="Check a single IP or domain against the threat database"
    )
    group.add_argument("--version", action="store_true", help="Print version and exit")
    group.add_argument("--check", action="store_true", help="Validate config, DB connectivity, and feed health")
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

    if args.gui or args.web:
        _launch_web()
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
        result = lookup_ioc(args.lookup)
        print(format_lookup_result(result))


def _run_check() -> None:
    """
    Validate config, DB connectivity, and feed health.
    Exits with code 0 (all OK) or 1 (issues found).
    """
    import os

    from config import DB_PATH, FEEDS_DIR, FIREWALL_LOG, LOG_DIR, THREAT_FEEDS
    from feeds import check_stale_feeds

    issues = []
    print("PhantomEye Health Check")
    print("=" * 40)

    # Config paths
    for label, path in [("LOG_DIR", LOG_DIR), ("FEEDS_DIR", FEEDS_DIR)]:
        if os.path.isdir(path):
            print(f"  [OK] {label}: {path}")
        else:
            print(f"  [WARN] {label} not found: {path}")
            issues.append(f"{label} missing")

    if os.path.exists(FIREWALL_LOG):
        print(f"  [OK] Firewall log: {FIREWALL_LOG}")
    else:
        print(f"  [WARN] Firewall log not found: {FIREWALL_LOG}")
        print("         Enable logging in Windows Defender Firewall → Advanced Settings")
        issues.append("Firewall log missing")

    # DB connectivity
    try:
        init_database()
        print(f"  [OK] Database: {DB_PATH}")
    except Exception as e:
        print(f"  [FAIL] Database error: {e}")
        issues.append(f"DB error: {e}")

    # Feed health
    load_ioc_cache()
    stale = check_stale_feeds()
    if stale:
        print(f"  [WARN] {len(stale)} feed(s) failed or never downloaded:")
        for f in stale:
            print(f"         - {THREAT_FEEDS[f]['label']}")
        issues.append(f"{len(stale)} stale feeds")
    else:
        print(f"  [OK] All {len(THREAT_FEEDS)} feeds are up-to-date")

    from feeds import feeds_loaded, get_last_feed_time

    total = feeds_loaded()
    print(f"  [OK] IOCs in database: {total:,}")
    print(f"  [OK] Last feed update: {get_last_feed_time()}")

    print("=" * 40)
    if issues:
        print(f"Issues found: {len(issues)}")
        for i in issues:
            print(f"  - {i}")
        sys.exit(1)
    else:
        print("All checks passed.")
        sys.exit(0)


def _launch_web() -> None:
    """Launch the local web dashboard (opens the default browser)."""
    from webapp import run_server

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
