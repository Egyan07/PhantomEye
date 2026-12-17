# Changelog

All notable changes to PhantomEye are documented here.

## Unreleased

### Notifications, reports, and integrations (v2.2.1)

- Added optional webhook alerts for Slack, Teams, and Discord; configure in Settings or with `PHANTOMEYE_WEBHOOK_URL`, with URL validation and credential rejection
- Added daily scheduled HTML report emails (`--send-report`, **PhantomEye Report** task at 7:00 AM), using the existing SMTP settings and `PHANTOMEYE_EMAIL_PASSWORD`
- Added optional VirusTotal lookup for IPs, domains, and MD5/SHA-1/SHA-256 file hashes; off by default, uses `PHANTOMEYE_VT_API_KEY` (free key), and warns in the UI that indicators leave the machine
- Added shared-folder multi-machine view: each PC writes recent alerts as JSON to `SHARED_ALERTS_DIR` (`--sync-peers`, **PhantomEye Sync** task every 15 minutes), and the new Machines view shows all PCs with size/count limits and safe file parsing
- Added Events filters (log, level, time range), saved searches through `/api/events/searches`, and a Sysmon check in `--doctor`
- Updated the installer with **PhantomEye Report** and **PhantomEye Sync** tasks and uninstall cleanup; installer packages the `phantomeye` package
- Added 30 tests (327 total) for webhooks, report emails, VirusTotal, machine sync, event filters/saved searches, new settings, API routes, and CLI flags

### Project layout

- Moved app modules into the `phantomeye` package: `core/` (config, logger, utils, settings, database, custom_feeds), `intel/` (feeds, lookup, geolocation, alerts, reports), `detection/` (scanner, behavior, monitor, siem), and `server/` (webapp); `main.py` stays at the repository root as the entry point
- Updated imports, tests, installer packaging, CI syntax checks, and README layout for the package

### Behavior heuristics (Phase 7)

- Added `behavior.py` with heuristic checks for suspicious outbound ports (4444, 1337, 5555, 6667, 9001), firewall connection bursts, possible beaconing from connection observations, and DNS anomalies (long or high-entropy labels and subdomain floods)
- Heuristic alerts use `source_feed="behavior"`, severity `MEDIUM`, and alert types prefixed `SUSPICIOUS — `; they are signals, not confirmed malware, and follow existing dedupe and allowlist rules
- Hooked behavior checks into firewall scans, DNS cache scans, and the live connection monitor; monitor results include `suspicious_count`
- Added the `connection_observations` table (schema v2) for beaconing history

### Local event timeline (Phase 8)

- Added `siem.py` to collect recent Windows Event Log events (System, Application, Security when admin, and optional Sysmon) with a fixed PowerShell command, store them in the new `events` table, deduplicate by log and record ID, and prune after `EVENT_RETENTION_DAYS` (7 days)
- Added a CLI mode (`--collect-events`) and a **PhantomEye Events** scheduled task every 15 minutes; `--doctor` now checks the task and event count
- Added the Events view plus alert timeline modal with `/api/events`, `/api/events/correlate`, and `/api/events/collect`; each alert row has a Timeline button showing events within ±5 minutes and highlights matches for the alert indicator
- Added 17 tests (297 total) for behavior checks, event collection, storage, dedupe, retention, timeline correlation, event APIs, and the CLI flag

### Security hardening

- Added loopback `Host` header validation (`127.0.0.1`, `localhost`, `::1`) to block DNS-rebinding requests; other Host values return HTTP 403
- Added a per-client mutation rate limit: 60 POST/DELETE requests per 10 seconds, then HTTP 429 with `Retry-After`
- Request bodies over 2 MB now return HTTP 413 and close the connection; invalid `Content-Length` and chunked bodies return HTTP 400
- Added `X-Frame-Options: DENY` to all responses and hardened static file handling against null bytes and path errors
- Hardened subprocess and path handling: validate the desktop alert machine name before `msg.exe`, kill the Rust scanner on timeout, restrict feed file names to safe characters, and reject custom feed URLs with embedded credentials, whitespace, or control characters
- Added `pip-audit` to CI and `requirements.txt`; no known vulnerabilities in current dev dependencies
- Added `THREAT_MODEL.md`; updated `SECURITY.md`, `README.md`, and release notes
- Added 9 security tests (280 total): Host header checks, 413 limit, invalid `Content-Length`, 429 rate limit, security headers and null-byte paths, feed name, machine name, custom URL, and Rust timeout behavior

### Product polish

- Added an About view with version, author, license, Python version, data paths, privacy summary, and links to the project, privacy policy, and security policy; `/api/version` now returns this metadata
- Added `web/assets/favicon.ico` as an `.ico` favicon fallback alongside the existing SVG icon
- Added `PRIVACY.md` and `RELEASE_NOTES.md`, and linked them from the README and About view
- Improved empty states: contextual "No matching alerts" for filtered alerts, a lookup start prompt, and feed setup guidance
- Refreshed README screenshots and added Settings and About screenshots

### Reliability and recovery

- Added SQLite schema versioning via `PRAGMA user_version` (schema v1); a database from a newer schema is rejected instead of being modified
- Corrupt database files are moved to `<name>.corrupt-<timestamp>` and a fresh database is created automatically, so the app can start without losing the file
- Added `--backup` (timestamped copy in `LOG_DIR\backups`) and `--restore <file>` (validates integrity and required tables, saves a safety copy first, then restores and migrates)
- Extended `--check` with database integrity and schema version; added `--doctor` for Python, admin rights, writable data folder, record counts, firewall log, feeds, monitor heartbeat, scheduled tasks, Rust helper, email, and settings
- Fixed `--check` crashing when a custom feed was stale (label lookup now covers custom feeds)
- Added 16 tests (271 total): schema versioning, corrupt recovery, backup/restore, diagnostics, Windows CLI/task flows, and large firewall-log and feed parsing performance
- Moved `is_admin()` to `utils.py` and reused it in the web app and doctor

### Windows installer

- Replaced the batch installers with an unsigned Inno Setup installer (`installer/PhantomEye.iss`): app files go to `C:\Program Files\PhantomEye`, data stays in `C:\SecurityLogs\PhantomEye`, with Desktop and Start Menu shortcuts, an Add/Remove Programs entry, a custom icon, and version metadata
- The setup checks Python 3.10+ before installing, creates the three scheduled tasks for the current user, downloads feeds, and offers to launch the dashboard; the uninstaller stops and removes the tasks, then asks whether to keep the data folder
- Added `build_installer.bat` and `assets/phantom_eye.ico`; the release workflow now builds the Rust helper and installer on Windows for `v*` tags and uploads the setup plus SHA256 checksums, and CI compiles the installer script

### Settings and first-run setup

- Added a SQLite `settings` table and a Settings tab for machine name, web port, monitor interval, email, firewall log, allowlist, and health status
- Settings override `config.py` defaults; log folder and database path remain read-only so data files are not moved by accident
- Added a first-run checklist on Overview for machine name, firewall log, feeds, live monitor, admin rights, and optional email
- Monitor interval/enabled, desktop machine name, email settings, and firewall log path now apply from settings at runtime

### Live monitoring and Rust helper

- Added a headless `--monitor` mode and an at-logon **PhantomEye Monitor** scheduled task, so live connection checks run without the browser and write alerts plus a heartbeat to SQLite
- The dashboard reads the shared heartbeat and shows **Monitor running / stopped** with the last check time; the web server keeps a fallback monitor when the logon task is absent
- Added a background live connection monitor that checks active TCP connections every 10 seconds while the web app runs, respects the allowlist and 24h dedupe, and records alerts even when the page is closed
- Added an optional unsigned Rust firewall-log scanner helper (`native/logscan`); Python keeps the UI, database, workflow, and fallback scanner
- `build_native.bat` builds the Rust helper locally; the installer copies it when present and stays unsigned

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
