# Changelog

All notable changes to PhantomEye are documented here.

## Unreleased

### Live monitoring and Rust helper

- Added a background live connection monitor that checks active TCP connections every 10 seconds while the web app runs, respects the allowlist and 24h dedupe, and records alerts even when the page is closed
- Added an optional unsigned Rust firewall-log scanner helper (`native/logscan`); Python keeps the UI, database, workflow, and fallback scanner
- `build_native.bat` builds the Rust helper locally; `Install_PhantomEye.bat` copies it when present and stays unsigned

### Alert triage and persistence

- Alerts now carry a status (`new`, `resolved`, `ignored`) with a status selector, status filter, and an open-alert count in the sidebar
- Added an allowlist managed from alerts and lookup results: allowlisted indicators are suppressed from new alerts and connection matches, and existing alerts for them are marked `ignored`
- Lookup reports allowlisted indicators and exposes Allowlist / Remove from allowlist actions
- Firewall, DNS, and connection scans are saved in the `scans` table and shown in a new Recent scans card
- Activity feed is persisted in the `activity` table instead of memory
- Existing databases are migrated automatically to add `alerts.status` plus the `allowlist`, `scans`, and `activity` tables
- CSV export includes a Status column

## v2.2.0

### New local web dashboard

- Replaced the Tkinter desktop app with a local web UI: `webapp.py` (standard-library HTTP server on `127.0.0.1`) serving `web/` (vanilla HTML/CSS/JS, no build step, no runtime dependencies)
- Views: Overview, Lookup (single + bulk), Email Headers, Alerts, Feeds, Connections
- Dark console theme with self-hosted Geist / Geist Mono fonts and a new minimal **P.** monogram logo + favicon
- Per-session `X-Phantom-Token` header protects POST/DELETE requests; strict CSP and path-traversal guard on static files
- Background jobs (feed update, firewall/DNS scan) run on a server thread with live progress and logs
- Alerts: filter, copy/lookup row actions, CSV/HTML export, confirmed clear-all
- Feeds: add/remove custom feeds with validation, update-all progress, stale/failed health states, blocklist export
- Connections: scan now + live polling mode, malicious-match banner, alerts recorded with 24h deduplication
- `python main.py` (no arguments) and `--gui` / `--web` launch the web dashboard and open the default browser
- Installer generates a one-click launcher and Desktop/Start Menu shortcuts; the uninstaller removes them
- Opening the dashboard again reuses the running server instead of starting a second one
- Installer and uninstaller updated for the web UI (copy `web/` and `webapp.py`, generate the launcher; no `gui/` folder)

### Audit fixes

- **Database:** new `ioc_sources` table tracks every feed that lists an indicator (migrated from existing `iocs.source`), plus an alerts dedupe index
- **Feeds:** bulk upsert via `executemany`; feed updates record all sources and prune indicators no longer listed by any feed; orphan sources removed; 50 MB download cap with cached-file fallback; stale check uses `FEED_REFRESH_HOURS`
- **Lookup:** invalid input returns an explicit error; matches join `ioc_sources` for multi-source results; subdomain matches report the parent's sources; URL auto-strip retained
- **Scanner:** folded email headers are unfolded before IP/domain extraction
- **Geolocation:** switched to `ipwho.is` with an in-memory cache (no key required)
- **Alerts:** desktop `msg.exe` notification runs off the request thread; email body text no longer references old branding
- **Monitor:** IPv6 endpoints parsed correctly; `check_connections(record_alerts=True)` records alerts on matching connections
- **Custom feeds:** URL scheme, type, and format validated; feed keys sanitised
- **Reports:** severity classes cover CRITICAL / HIGH / INFO
- **Security/logging:** whitelist checks use precomputed frozensets; log file handler is created lazily so importing modules does not create directories
- Removed all "Red Parrot Accounting Ltd" references; placeholder email addresses now use `example.com`

### Tests and docs

- Added `tests/test_webapp.py` (21 tests) for the web API, token protection, static assets, custom-feed lifecycle, and job runner
- Removed `tests/test_theme.py`; updated monitor and geolocation tests
- 236 tests passing
- CI now also runs a `windows-latest` job; syntax check covers `webapp.py`
- README, screenshots, banner, SECURITY.md, installer and uninstaller brought up to date

## v2.1.0

- **New:** Bulk lookup — paste multiple IPs/domains, check all at once
- **New:** IOC blocklist export — export all malicious IPs as a firewall-ready blocklist file
- **New:** Alert search/filter — real-time search box in Alert History tab
- **New:** Right-click context menu on alerts — copy IOC or quick lookup
- **New:** Clickable stat cards on Dashboard (extensible with click handlers)
- **New:** Live status bar clock
- **New:** 47 new tests (222 total) — covers CLI, theme, and expanded edge cases across all modules
- **Improved:** Lookup tab now supports single and bulk modes

## v2.0.0

- **New:** Custom feed support — add/remove your own threat feed URLs via GUI or JSON config
- **New:** Feed update progress bar on Dashboard
- **New:** Database indexes on hot columns (ioc value, alert timestamp) for faster queries
- **New:** 18 input validation security tests (path traversal, injection, oversized input)
- **New:** GitHub Release automation workflow
- **Improved:** 175 total tests (27 new: custom feeds, security validation)

## v1.5.0

- **New:** Tooltips on all buttons across all 6 tabs
- **New:** Keyboard shortcuts — F5 (refresh), Ctrl+U (update feeds), Ctrl+F (firewall scan), Ctrl+D (DNS scan), Ctrl+1-6 (switch tabs)
- **New:** Shortcuts info bar on Dashboard
- **New:** SECURITY.md — vulnerability reporting policy
- **New:** GitHub issue templates (structured bug reports and feature requests)
- **New:** Dependabot — automated dependency update monitoring
- **New:** CodeQL — SAST security scanning in CI

## v1.4.0

- **New:** IP geolocation enrichment — lookup results show country, city, ISP, and AS number (via ip-api.com)
- **New:** HTML report export — generate dark-themed HTML reports from alert history
- **New:** Real-time connection monitor tab — polls netstat and checks active connections against threat feeds
- **New:** Tooltip widget — hover tooltips on dashboard buttons
- **New:** `monitor.py` — netstat parsing and IOC checking module
- **New:** `reports.py` — self-contained HTML report generation
- **New:** `gui/tab_monitor.py` — connection monitor GUI tab
- **New:** `gui/tooltip.py` — reusable tooltip component
- **Improved:** 148 total tests (28 new: geolocation, reports, monitor)

## v1.3.0

- **New:** 28 scanner tests (firewall log, DNS cache, email header analysis) — 120+ total
- **New:** Type hints added to all modules (Python 3.10+ syntax)
- **New:** Ruff linting and format checking in CI
- **New:** README rewrite with banner, badges, comparison table, architecture diagram
- **New:** CHANGELOG.md (this file)
- **Improved:** CI now runs lint and format checks alongside tests

## v1.2.1

- Fixed: `database.py` — `init_database()` connection leak (no `try/finally`)
- Fixed: `alerts.py` — `smtplib.SMTP()` missing `timeout=30` (blocked on unreachable server)
- Fixed: `feeds.py` — `load_ioc_cache()` connection leak (`conn.close()` inside try block)
- Fixed: `feeds.py` — `update_feeds()` connection leak (no `try/finally` wrapper)
- Fixed: `feeds.py` — `check_stale_feeds()` connection leak (same pattern)

## v1.2

- Fixed: IPv6 validation rewritten with stdlib `ipaddress` module
- Fixed: `messagebox` calls moved off background threads (GUI crashes)
- Fixed: `init_database` / `load_ioc_cache` no longer called twice on `--gui`
- Fixed: Empty lookup query returns explicit error
- Fixed: SMTP uses `ssl.create_default_context()` (cert verification)
- Fixed: Email IP extraction restricted to `Received:` headers only
- Fixed: Firewall scanner checks source IP (inbound attacks)
- Fixed: Double whitelist check removed from feed parser
- Fixed: All `except: pass` replaced with logged warnings
- New: `_meta_cache` — zero extra DB connections per lookup
- New: `--version` and `--check` CLI flags
- New: Feed health warning card on Dashboard
- New: 92 unit tests (utils, feeds, lookup, alerts, database)
- Improved: `is_private_ip` catches multicast, reserved, unspecified ranges
- Improved: `parse_feed` builds set directly

## v1.1

- Refactored from single 1,512-line file into 14 modules
- Fixed: Lookup and email analysis run in background threads
- Fixed: Firewall scanner checks ALLOW and DROP entries
- Fixed: Alert deduplication (24-hour window)
- Fixed: Email password from environment variable
- New: Export alerts to CSV

## v1.0

- Initial release
