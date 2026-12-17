<p align="center">
  <img src="assets/banner.png" alt="PhantomEye banner" width="100%"/>
</p>

<p align="center">
  <a href="https://github.com/Egyan07/PhantomEye/actions/workflows/ci.yml"><img src="https://img.shields.io/github/actions/workflow/status/Egyan07/PhantomEye/ci.yml?label=CI&logo=githubactions&logoColor=white" alt="CI"></a>
  <img src="https://img.shields.io/badge/tests-327%20passing-brightgreen" alt="Tests">
  <img src="https://img.shields.io/badge/python-3.10%2B-3776AB?logo=python&logoColor=white" alt="Python 3.10+">
  <img src="https://img.shields.io/badge/dependencies-zero-brightgreen" alt="Dependencies">
  <a href="https://github.com/Egyan07/PhantomEye/blob/main/LICENSE"><img src="https://img.shields.io/github/license/Egyan07/PhantomEye" alt="License"></a>
  <a href="https://github.com/Egyan07/PhantomEye/releases/latest"><img src="https://img.shields.io/badge/version-2.2.0-blue" alt="Version 2.2.0"></a>
</p>

<p align="center">
  <strong>8 threat feeds · local web dashboard · 327 tests · behavior checks · event timeline · multi-machine view · zero dependencies</strong>
</p>

<p align="center">
  Author: <a href="https://github.com/Egyan07">Egyan07</a>
</p>

> **Windows only.** PhantomEye reads Windows Firewall logs, the Windows DNS resolver cache, and registers Windows Scheduled Tasks. It requires Windows 10 or later.

---

## What Is PhantomEye?

PhantomEye is a free, zero-dependency threat intelligence platform for Windows. It downloads indicators of compromise (IOCs) from 8 public threat feeds, then checks your firewall logs, DNS cache, email headers, and active TCP connections against known-bad IPs and domains. It also runs local behavior heuristics, stores a short Windows Event Log timeline for alert triage, and can share alerts between PCs through a shared folder. Matches become timestamped alerts in a local web dashboard, with optional desktop, email, and webhook notifications.

It runs entirely on the Python standard library. There is no cloud account, no agent, no build step, and no third-party runtime package. The web UI is served by a small local HTTP server on `127.0.0.1` and opens in your default browser.

---

## How It Works

```
┌──────────┐     ┌──────────┐     ┌──────────┐     ┌──────────┐
│  UPDATE  │────▶│   SCAN   │────▶│  ALERT   │────▶│  REVIEW  │
│          │     │          │     │          │     │          │
│ 8 feeds  │     │ Firewall │     │ Desktop  │     │ Web UI   │
│ fetched  │     │ DNS cache│     │ + email  │     │ + CSV /  │
│ & cached │     │ Email    │     │ notify   │     │ HTML     │
│          │     │ netstat  │     │          │     │ export   │
└──────────┘     └──────────┘     └──────────┘     └──────────┘
```

---

## Screenshots

![Overview](screenshots/Dashboard.png)

| IP / Domain Lookup | Alert History |
|:-:|:-:|
| ![IP Domain Lookup](screenshots/IP-Domain%20Lookup.png) | ![Alert History](screenshots/Alert%20History.png) |

| Settings | About |
|:-:|:-:|
| ![Settings](screenshots/Settings.png) | ![About](screenshots/About.png) |

---

## Features

### Detection

| Feature | Description |
|---|---|
| Firewall Log Scanner | Checks Windows Firewall log entries for outbound and inbound connections to known malicious IPs |
| Behavior heuristics (Phase 7) | Flags suspicious outbound ports (4444, 1337, etc.), connection bursts, possible beaconing, and DNS anomalies (long labels, high entropy, subdomain floods) as `SUSPICIOUS` `MEDIUM` alerts; these are heuristic signals, not confirmed malware |
| DNS Cache Scanner | Reads the Windows DNS resolver cache and flags domains matching threat feeds |
| Email Header Analyser | Paste raw Outlook headers; extracts and checks every relay IP and sender domain, including folded headers |
| IP / Domain / Hash Lookup | Instant verdict with feed sources; accepts IPs, domains, IPv6, full URLs (auto-stripped), and MD5/SHA-1/SHA-256 file hashes |
| Optional VirusTotal lookup | Off by default. With a free `PHANTOMEYE_VT_API_KEY`, single lookups show VirusTotal malicious/suspicious/harmless counts for IPs, domains, and file hashes; the indicator leaves the machine only when enabled |
| Multi-feed matching | Each indicator is tracked per feed in `ioc_sources`, so results name every feed that flags it |
| Subdomain matching | A subdomain of a listed domain resolves to the parent entry and reports its sources |
| Bulk lookup | Paste multiple IPs or domains (up to 500 lines) and check them together |
| IP Geolocation | IP hits include city, country, ISP, org, and AS number via `ipwho.is` (cached in memory) |
| Connection Monitor | Scans active public TCP peers via `netstat` and flags matches; a logon task checks every 10 seconds without the browser, and the dashboard shows running state plus the last check |
| Rust firewall-log helper | Optional unsigned Rust binary handles heavy firewall-log scanning; Python keeps the UI, database, workflow, and fallback scanner |
| Custom feeds | Add or remove your own feed URLs from the Feeds view; validated URL, type, and format |

### Monitoring

| Feature | Description |
|---|---|
| Scheduled feed updates | Windows Scheduled Task refreshes all 8 feeds every 6 hours |
| Scheduled morning scan | Daily 6:00 AM headless firewall + DNS scan |
| Local event timeline (Phase 8) | Scheduled task collects Windows System, Application, Security (when admin), and optional Sysmon events every 15 minutes into local SQLite; Events view filters by text, log, level, and time, saves named searches, and each alert has a Timeline button showing events within ±5 minutes |
| Scheduled report summaries | Daily task at 7:00 AM emails an HTML summary of the last 24 hours of alerts; enable it in Settings and configure SMTP |
| Webhook alerts | Optional new-alert posts to Slack, Teams, or Discord incoming webhook URLs; URL is stored in local Settings or `PHANTOMEYE_WEBHOOK_URL` |
| Multi-machine view | Optional shared-folder sync: each PC writes its recent alerts as JSON and the Machines view shows all PCs' alerts; no server or paid service |
| Alert deduplication | The same indicator does not re-alert within 24 hours |
| Desktop notifications | Non-blocking `msg.exe` toast to `ADMIN_PC` on new alerts |
| Email notifications | Optional SMTP alerts with TLS and verified server certificates |
| Alert history | Timestamped log with search, status filter, status triage, copy, lookup, allowlist, CSV export, HTML report, and clear-all |
| Alert triage | Mark alerts New, Resolved, or Ignored; the sidebar badge shows open alerts only |
| Allowlist | Allowlist an indicator from an alert or lookup result to suppress future alerts; existing alerts are marked Ignored |
| Scan history and activity | Firewall, DNS, and connection scans plus the activity feed are stored in SQLite and survive restarts |
| Feed health | Per-feed IOC count, last update time, and Healthy / Stale / Failed / Pending state |
| Feed update progress | Live progress bar and log while feeds download and are ingested |
| IOC blocklist export | Export all malicious IPs as a firewall-ready text file |
| Global search | Press `/` in the top bar to jump to a lookup or filter alerts |
| Settings page | Machine name, web port, monitor interval, email, firewall log path, allowlist, and live health in the dashboard; values are stored in SQLite over `phantomeye/core/config.py` defaults |
| First-run checklist | Overview checklist shows machine name, firewall log, feeds, live monitor, admin rights, and optional email setup |

### Developer Experience

| Feature | Description |
|---|---|
| Local web dashboard | Python stdlib HTTP server + vanilla HTML/CSS/JS, self-hosted fonts, no npm or build step |
| About view | In-app version, author, license, Python version, data paths, privacy summary, and links to the project, privacy policy, and security policy |
| Windows installer | Inno Setup installer puts app files in `C:\Program Files\PhantomEye`, keeps data in `C:\SecurityLogs\PhantomEye`, adds shortcuts and an Add/Remove Programs entry |
| Single instance | Opening the dashboard again reuses the running server instead of starting a second one |
| 327 unit tests | Covers utils, feeds, lookup, alerts, notifications, VirusTotal, machines, database, scanners, behavior checks, event timeline, geolocation, reports, monitor, custom feeds, security, CLI, web app, and reliability |
| Zero runtime dependencies | Runs entirely on the Python standard library |
| Health check CLI | `python main.py --check` validates config, database integrity/schema, and feed freshness; `--doctor` adds Python, admin, monitor, tasks, event count, helper, and email checks |
| Backup and restore | `--backup` writes a timestamped copy to `LOG_DIR\backups`; `--restore <file>` validates the backup, saves a safety copy, and restores it |
| Cross-platform CI | Tests on Ubuntu (Python 3.10–3.13) and Windows (Python 3.12), plus Ruff lint/format |
| CodeQL SAST | Automated security scanning on every push |
| Session-token API | Mutating web requests require a per-session `X-Phantom-Token` header; server binds to `127.0.0.1` only |

---

## Threat Feeds

All built-in feeds are free and require no account or API key.

| Feed | Type | Coverage |
|---|---|---|
| Feodo Tracker | IP | Botnet C2 servers |
| Emerging Threats | IP | Compromised hosts |
| CINS Score | IP | Known bad actors |
| Abuse.ch SSL Blacklist | IP | Malicious SSL certificates |
| URLhaus | Domain | Malware download URLs |
| OpenPhish | Domain | Active phishing sites |
| Botvrij.eu | Domain | Malicious domains |
| Botvrij.eu | IP | Malicious IPs |

Feed updates replace each feed's source rows and prune indicators that no feed lists any more. Built-in feeds download with a 50 MB size limit and fall back to the cached copy when a download fails.

---

## Quick Start

### Option A: installer (recommended)

1. Download `PhantomEye-Setup-<version>.exe` from [Releases](https://github.com/Egyan07/PhantomEye/releases)
2. Check its SHA256 hash against the `.sha256` file in the same release (`certutil -hashfile PhantomEye-Setup-<version>.exe SHA256`)
3. Make sure Python 3.10 or later is installed and on PATH (tick **Add python.exe to PATH** in the Python installer)
4. Run the setup and approve the administrator prompt
5. The installer copies the app to `C:\Program Files\PhantomEye`, creates Desktop and Start Menu shortcuts, creates the scheduled tasks, downloads feeds, and offers to launch the dashboard

The installer and Rust helper are unsigned. Windows may show an "Unknown publisher" warning. Choose **More info > Run anyway** if you trust the download.

The installer checks Python 3.10 or later before it copies files. Your data stays in `C:\SecurityLogs\PhantomEye` (database, logs, feeds, reports, custom feeds). App files live in `C:\Program Files\PhantomEye`.

Uninstall from Windows Settings > Apps. The uninstaller removes the scheduled tasks and shortcuts, then asks whether to keep the data. Choose **Yes** to keep it (recommended for upgrades and reinstalls); choose **No** to delete `C:\SecurityLogs\PhantomEye`.

To build the installer from source: install Inno Setup 6.3 or later, optionally run `build_native.bat` to build the unsigned Rust helper, then run `build_installer.bat`. The setup and `.sha256` file are written to `installer\Output`.

The installer creates six Windows Scheduled Tasks:

- **Feed update**: every 6 hours
- **Morning scan**: daily at 6:00 AM
- **Live monitor**: at logon, every 10 seconds while you are signed in
- **Events**: every 15 minutes, collects recent Windows Event Log and optional Sysmon events
- **Report**: daily at 7:00 AM, emails the scheduled summary when enabled
- **Sync**: every 15 minutes, shares alerts through the shared folder when multi-machine view is enabled

All six run as your user account, not SYSTEM. The live monitor writes a heartbeat to the database, so the web dashboard reads the same monitor state. If the logon task is not installed, `--gui` falls back to a monitor inside the web server.

Open PhantomEye at any time with the **PhantomEye** shortcut on your Desktop or Start Menu. You can also double-click `Start_PhantomEye.bat` in the install folder (`C:\Program Files\PhantomEye`). The dashboard opens in your browser. Close the launcher window to stop PhantomEye.

### Option B: manual

```bash
git clone https://github.com/Egyan07/PhantomEye.git
cd PhantomEye

# Edit phantomeye/core/config.py and set ADMIN_PC to your machine name

# Update feeds
python main.py --update-feeds

# Launch the local web dashboard (opens http://127.0.0.1:8765)
python main.py --gui
```

If you used the installer, double-click the PhantomEye shortcut instead of typing the command. `python main.py` with no arguments does the same as `--gui`. If port `8765` is already in use, the server picks a free port and prints the URL.

---

## Testing

```bash
pip install pytest
pytest tests/ -v
```

| Test suite | File | Coverage |
|---|---|---|
| Utilities | `test_utils.py` | IP/domain validation, whitelist, URL stripping |
| Feeds | `test_feeds.py` | Parsing, caching, multi-source ingestion, pruning, size cap, staleness |
| Lookup | `test_lookup.py` | Lookup engine, invalid input, multi-source and subdomain matches |
| Alerts | `test_alerts.py` | Dispatch, deduplication, email formatting |
| Database | `test_database.py` | Schema creation, read/write, `ioc_sources` migration |
| Reliability | `test_reliability.py` | Schema versioning, corrupt DB recovery, backup/restore, `--check`/`--doctor`, Windows flows, large-input performance |
| Scanner | `test_scanner.py` | Firewall, DNS, and email scanners (including folded headers) |
| Geolocation | `test_geolocation.py` | `ipwho.is` payloads, caching, error handling |
| Reports | `test_reports.py` | HTML report generation, severity classes |
| Monitor | `test_monitor.py` | Netstat parsing (IPv4/IPv6), connection checks, alert recording |
| Notifications | `test_notifications.py` | Webhook payloads for Slack/Teams/Discord, failures, scheduled report email |
| VirusTotal | `test_virustotal.py` | Optional API key lookup, hash validation, HTTP errors, enrichment |
| Machines | `test_machines.py` | Shared-folder sync, peer files, sanitizing, bad-file handling |
| Behavior checks | `test_behavior.py` | Suspicious ports, firewall bursts, beaconing, DNS anomalies, monitor hook |
| Event timeline | `test_siem.py` | Windows Event Log parsing, storage, dedupe, retention pruning, alert correlation |
| Custom Feeds | `test_custom_feeds.py` | Custom feed CRUD, validation, persistence |
| Security | `test_security.py` | Path traversal, injection, oversized input, feed name, machine name, URL validation, Rust timeout |
| CLI | `test_main.py` | Argument parsing, version flag, check mode, banner output |
| Web app | `test_webapp.py` | API payloads, lookup/bulk labels, custom feeds, events API/filters/saved searches, machines API, settings validation, job runner, token protection, Host-header checks, body limit, rate limit, static assets, exports |

CI runs the suite on Ubuntu (Python 3.10, 3.11, 3.12, 3.13) and Windows (Python 3.12). It also runs Ruff and `pip-audit` against `requirements.txt`.

---

## Architecture

```
                        ┌─────────────┐
                        │   main.py   │
                        │   (CLI)     │
                        └──────┬──────┘
                               │
        ┌──────────────┬───────┴────────┬─────────────────┐
        │              │                │                 │
  ┌─────▼─────┐  ┌─────▼─────┐   ┌──────▼──────┐   ┌──────▼──────┐
  │ feeds.py  │  │scanner.py │   │ webapp.py   │   │ monitor.py  │
  │ download  │  │ firewall  │   │ stdlib HTTP │   │ netstat     │
  │ parse     │  │ DNS cache │   │ JSON API    │   │ connections │
  │ ingest    │  │ email hdr │   │ job runner  │   │ reports.py  │
  │           │  │           │   │             │   │ HTML report │
  │custom_    │  │geolocation│   │  web/       │   │             │
  │feeds.py   │  │ .py       │   │  index.html │   │             │
  └─────┬─────┘  └─────┬─────┘   │  app.css/js │   └──────┬──────┘
        │              │         └──────┬──────┘          │
        └──────────────┴────────────────┴─────────────────┘
                               │
                     ┌─────────▼─────────┐
                     │     lookup.py     │
                     │ O(1) IOC lookup   │
                     │ (in-memory cache) │
                     └─────────┬─────────┘
                               │
          ┌────────────────────┼────────────────────┐
          │                    │                    │
    ┌─────▼─────┐        ┌─────▼─────┐        ┌─────▼─────┐
    │ alerts.py │        │database.py│        │ utils.py  │
    │ dispatch  │        │ SQLite    │        │ validate  │
    │ + email   │        │ iocs      │        │ parse     │
    │           │        │ioc_sources│        │ whitelist │
    └───────────┘        └───────────┘        └───────────┘
```

Project layout:

```
main.py                  CLI entry point and launcher
phantomeye/
  core/                  config, logger, utils, settings, database, custom_feeds
  intel/                 feeds, lookup, geolocation, alerts, reports
  detection/             scanner, behavior, monitor, siem
  server/                webapp
web/                     dashboard HTML, CSS, JS, fonts, icons
tests/                   pytest suite
```

Key files:

- `main.py` — CLI entry point and launcher
- `phantomeye/core/` — `config.py`, `logger.py`, `utils.py`, `settings.py`, `database.py`, `custom_feeds.py`
- `phantomeye/intel/` — `feeds.py`, `lookup.py`, `geolocation.py`, `alerts.py`, `reports.py`, `virustotal.py`, `machines.py`
- `phantomeye/detection/` — `scanner.py`, `behavior.py`, `monitor.py`, `siem.py`
- `phantomeye/server/webapp.py` — local HTTP server, JSON API, background jobs, session token check
- `web/` — `index.html`, `assets/app.css`, `assets/app.js`, self-hosted Geist fonts, favicon

---

<details>
<summary><strong>CLI Reference</strong></summary>

| Command | Description |
|---|---|
| `python main.py` | Launch the local web dashboard |
| `python main.py --gui` | Launch the local web dashboard (same as no arguments) |
| `python main.py --web` | Alias for `--gui` |
| `python main.py --update-feeds` | Download and ingest all threat feeds |
| `python main.py --scan` | Run a headless firewall + DNS scan (for Task Scheduler) |
| `python main.py --monitor` | Run the live connection monitor without the browser (for the logon task) |
| `python main.py --collect-events` | Collect recent Windows Event Log / Sysmon events into SQLite (for the events task) |
| `python main.py --send-report` | Email an HTML summary of recent alerts (for the report task) |
| `python main.py --sync-peers` | Share recent alerts through the shared folder (for the sync task) |
| `python main.py --lookup <ioc>` | Look up a single IP, domain, or URL |
| `python main.py --check` | Validate config, database integrity/schema, and feed health |
| `python main.py --doctor` | Detailed diagnostics: Python, admin rights, data folder, database records, firewall log, feeds, monitor, tasks, helper, email |
| `python main.py --backup` | Back up the database to `LOG_DIR\backups` |
| `python main.py --restore <file>` | Restore the database from a backup file (keeps a safety copy first) |
| `python main.py --version` | Print the current version |

</details>

---

## Configuration

`phantomeye/core/config.py` holds the defaults. Use **Settings** in the dashboard for normal changes; saved values go to the SQLite `settings` table and override the defaults. Log folder and database path stay in `phantomeye/core/config.py` so the app does not move data by accident. The web port applies after a restart.

| Setting | Default | Description |
|---|---|---|
| `VERSION` | `"2.2.0"` | Tool version |
| `ADMIN_PC` | `"ADMINPC"` | Machine name used for `msg.exe` desktop alerts |
| `WEB_PORT` | `8765` | Preferred port for the local web dashboard |
| `FEED_REFRESH_HOURS` | `6` | Hours between scheduled feed updates |
| `FIREWALL_LOG` | `C:\Windows\System32\LogFiles\Firewall\pfirewall.log` | Windows Firewall log path |
| `FIREWALL_LOG_DAYS` | `1` | Days of firewall log to scan |
| `ALERT_DEDUPE_HOURS` | `24` | Minimum hours before the same indicator alerts again |
| `ALERT_HISTORY_LIMIT` | `500` | Default alert history limit shown in the dashboard |
| `EVENT_COLLECT_HOURS` | `24` | Hours of Windows Event Log / Sysmon events to read per collection |
| `EVENT_RETENTION_DAYS` | `7` | Days to keep collected events in SQLite |
| `EVENT_MAX_PER_COLLECT` | `300` | Maximum events read per collection run |
| `REPORT_ENABLED` | `False` | Enable the daily scheduled HTML report email |
| `REPORT_HOURS` | `24` | Hours of alerts included in the scheduled report |
| `WEBHOOK_ENABLED` | `False` | Enable webhook alerts |
| `WEBHOOK_URL` | `""` | Default webhook URL (Slack, Teams, or Discord); `PHANTOMEYE_WEBHOOK_URL` overrides it |
| `WEBHOOK_TIMEOUT` | `10` | Webhook request timeout in seconds |
| `VIRUSTOTAL_ENABLED` | `False` | Enable optional VirusTotal lookup; needs `PHANTOMEYE_VT_API_KEY` |
| `MULTI_MACHINE_ENABLED` | `False` | Enable shared-folder multi-machine view |
| `SHARED_ALERTS_DIR` | `""` | Shared folder path for multi-machine alert JSON files |
| `EMAIL_ENABLED` | `False` | Enable SMTP email alerts |
| `EMAIL_FROM` / `EMAIL_TO` | `phantomeye@example.com` / `admin@example.com` | Replace with your own addresses before enabling email |
| `EMAIL_SMTP_SERVER` | `"smtp.gmail.com"` | SMTP server address |
| `EMAIL_SMTP_PORT` | `587` | SMTP port (STARTTLS) |
| `WHITELIST_IPS` / `WHITELIST_DOMAINS` | localhost + common vendors | Always treated as safe (subdomains included) |
| `LOG_DIR` / `DB_PATH` / `FEEDS_DIR` | `C:\SecurityLogs\PhantomEye\...` | Storage paths |
| Custom feeds | `custom_feeds.json` in `LOG_DIR` | Managed from the Feeds view or by editing the file |

Feed staleness is flagged when a feed has never succeeded, has status `FAILED`, or is older than `max(24, 2 × FEED_REFRESH_HOURS)` hours.

### Email password

Store your SMTP password as a Windows environment variable. Never hardcode it:

```powershell
# Run PowerShell as Administrator
[System.Environment]::SetEnvironmentVariable(
  'PHANTOMEYE_EMAIL_PASSWORD', 'your_app_password', 'Machine')
```

---

## Security

| Area | Measure |
|---|---|
| Network | Built-in feed downloads use HTTPS; custom feeds must use `http(s)` with no embedded credentials. Data leaves the machine only through optional email reports, webhook alerts, `ipwho.is` geolocation, and VirusTotal lookups when you enable them. Multi-machine sync writes alert JSON files to the shared folder you choose |
| Web UI | Binds to `127.0.0.1` only; only loopback `Host` headers (`127.0.0.1`, `localhost`, `::1`) are accepted; POST/DELETE require the per-session `X-Phantom-Token` header; CSP blocks inline scripts; `X-Frame-Options: DENY`; static file paths cannot escape `web/`; responses use `no-store` |
| Request limits | Bodies over 2 MB return HTTP 413 and close the connection; invalid `Content-Length` and chunked bodies return HTTP 400; mutations are limited to 60 requests per 10 seconds per client IP (HTTP 429 with `Retry-After`) |
| Email | SMTP uses TLS with `ssl.create_default_context()`, so the server certificate is verified |
| Credentials | Email password and VirusTotal API key are read from environment variables at runtime, never stored in config or database; webhook URLs reject embedded credentials |
| Database | Local SQLite only, no remote connections, no user data uploaded; collected Windows Event Log / Sysmon events stay local and are pruned after `EVENT_RETENTION_DAYS` (7 days by default) |
| Input validation | IPs validated with the `ipaddress` stdlib, domains sanitised before lookup, URLs stripped automatically, feed URLs must be `http(s)` |
| Feed safety | Downloads capped at 50 MB, cached copy used on failure, custom feed keys and feed file names sanitised, custom feed URLs reject credentials and whitespace |
| Alert integrity | 24-hour deduplication prevents alert flooding; history capped at a configurable limit |
| Subprocesses | Argument lists only (no `shell=True`); desktop alert machine name validated before `msg.exe`; event collection uses a fixed PowerShell command with no user input; Rust helper killed after its 60-second timeout |
| Resource safety | Database connections wrapped in `try/finally`; SMTP calls use a 30-second timeout; background jobs run on daemon threads |
| Dependencies | Standard library only at runtime; `pip-audit` in CI; Dependabot updates pip and GitHub Actions weekly |
| SAST scanning | CodeQL analysis on every push/PR and weekly schedule |

For privacy details, see [PRIVACY.md](PRIVACY.md). For the full threat model, see [THREAT_MODEL.md](THREAT_MODEL.md). For vulnerability reporting, see [SECURITY.md](SECURITY.md). Release highlights are in [RELEASE_NOTES.md](RELEASE_NOTES.md).

---

## Enabling Windows Firewall Logging

For the firewall scanner to detect threats, Windows must be configured to log connections:

1. Open **Windows Defender Firewall with Advanced Security**
2. Click **Windows Defender Firewall Properties**
3. On each profile tab (Domain, Private, Public):
   - Logging → Customize
   - Log successful connections: **Yes**
   - Log dropped packets: **Yes**
4. Click **OK** and close the window

---

## Limitations

| Limitation | Detail |
|---|---|
| Windows only | Reads Windows Firewall logs, DNS cache, and `netstat`; does not run on Linux or macOS |
| Known-bad detection + heuristics | Matches public threat feeds and runs heuristic behavior checks; `SUSPICIOUS` alerts are signals, not proof of malware, and can flag benign activity |
| Event visibility | Security log events require running as administrator; Sysmon events appear only if Sysmon is installed; collected events are kept for 7 days by default |
| External lookups | VirusTotal is off by default and sends the queried indicator to virustotal.com; the free public API has a small per-minute quota. Webhook and SMTP features need your own free URL/account |
| Multi-machine scope | All PCs must reach the same shared folder (network share or synced folder); there is no central server or remote blocking |
| Feed lag | Public feeds typically lag 24 to 72 hours behind live threats |
| No real-time blocking | Detects and alerts; does not drop packets or kill processes |
| Single machine | Scans the local machine only; no multi-host or network-wide deployment |
| Browser required | The dashboard needs a modern browser (Edge, Chrome, Firefox, Safari) on the same machine |
| Geolocation quota | `ipwho.is` is a free public endpoint; lookups are cached in memory and failures are non-fatal |

---

## Troubleshooting

| Symptom | Fix |
|---|---|
| Dashboard does not open | Double-click the PhantomEye shortcut (installer) or run `python main.py --gui`. Check the launcher window for the printed URL (it may have chosen another port if `WEB_PORT` was busy) and open it manually |
| "No feeds loaded" on first launch | Run `python main.py --update-feeds` or wait for the scheduled task |
| Feeds show Stale | Run `python main.py --update-feeds` or use **Update feeds** in the dashboard |
| Firewall scan finds nothing | Enable firewall logging, see [Enabling Windows Firewall Logging](#enabling-windows-firewall-logging) |
| Events view is empty | Run `python main.py --collect-events` or click **Collect events**; Security log entries need an elevated run, and Sysmon entries need Sysmon installed |
| Report email is not sent | Enable email alerts and the daily report in Settings, set `PHANTOMEYE_EMAIL_PASSWORD`, and run `python main.py --send-report` to test |
| Webhook alerts do not arrive | Check the URL and enable the option in Settings, or set `PHANTOMEYE_WEBHOOK_URL`; run `--doctor` for the status |
| VirusTotal says unavailable | Set `PHANTOMEYE_VT_API_KEY` to a free API key, enable the option in Settings, and check the network |
| Machines view is empty | Set the same shared folder on every PC in Settings, then click **Sync now** or wait for the sync task |
| Email alerts not sending | Verify `EMAIL_ENABLED = True` and that `PHANTOMEYE_EMAIL_PASSWORD` is set; check `EMAIL_FROM` / `EMAIL_TO` |
| Desktop alerts do not appear | Set `ADMIN_PC` to your exact Windows machine name |
| Permission errors on install | Run the setup and approve the administrator prompt |
| Setup says Python 3.10 or later is required | Install Python from https://www.python.org/downloads/ and tick **Add python.exe to PATH**, then run the setup again |
| A request says "Invalid session token" | Reload the page; tokens are per server session and reset when the server restarts |
| Database is corrupt | On startup the app moves it to `phantom_eye.db.corrupt-<timestamp>` and creates a new database. Restore a backup with `python main.py --restore <file>` |

---

## Contributing

### Development setup

```bash
git clone https://github.com/Egyan07/PhantomEye.git
cd PhantomEye
pip install pytest ruff
pytest tests/ -v
```

There is no frontend build step. Edit files in `web/` and refresh the browser.

### Pull request checklist

- [ ] All existing tests pass (`pytest tests/ -v`)
- [ ] New code has corresponding tests
- [ ] No new runtime dependencies (stdlib only)
- [ ] `ruff check .` and `ruff format --check .` pass
- [ ] Commit messages are clear and descriptive

---

## Roadmap

| Item | Status |
|---|---|
| VirusTotal API integration | Done (optional, free API key) |
| Scheduled report summaries (HTML email) | Done |
| Multi-machine alert aggregation | Done (shared folder) |
| Linux / macOS firewall log support | Future |
| Plugin system for third-party scanners | Future |

---

## Disclaimer

PhantomEye is a **known-bad detector with heuristic behavior checks**. It matches your network activity against public threat intelligence feeds that typically lag 24 to 72 hours behind novel attacks, and flags suspicious behavior as `SUSPICIOUS` alerts. Heuristics can flag benign activity and are not proof of malware. PhantomEye is not a replacement for a full EDR, SIEM, or managed security service. It is designed to raise the security floor for small businesses and home labs that currently have no automated threat monitoring.

---

## License

[MIT License](LICENSE), free to use, modify and distribute.

---

<p align="center"><em>PhantomEye. Local threat watch.</em></p>
