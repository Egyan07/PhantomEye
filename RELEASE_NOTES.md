# PhantomEye v2.2.1 Release Notes

PhantomEye is a free, local threat-intelligence tool for Windows. It matches
your firewall logs, DNS cache, email headers, and active connections against
public threat feeds, then shows alerts in a local web dashboard.

## Highlights

- **Clean package layout (v2.2.1).** App modules now live in the `phantomeye` package (`core`, `intel`, `detection`, `server`). `main.py` stays at the root as the entry point.
- **Event timeline filters and saved searches.** Filter events by text, log, level, and time. Save named searches in SQLite. `--doctor` now reports Sysmon status.
- **Scheduled report summaries.** Enable the daily report in Settings to email an HTML summary of the last 24 hours of alerts at 7:00 AM.
- **Webhook alerts.** Optionally send new alerts to Slack, Teams, or Discord incoming webhooks.
- **Optional VirusTotal lookup.** Off by default. Add a free `PHANTOMEYE_VT_API_KEY` to see VirusTotal counts for IPs, domains, and file hashes.
- **Multi-machine view.** Share recent alerts through a shared folder and see all PCs in the new Machines view.
- **Behavior heuristics (Phase 7).** New checks flag suspicious outbound ports, connection bursts, possible beaconing, and DNS anomalies as `SUSPICIOUS` `MEDIUM` alerts. These are heuristic signals, not confirmed malware.
- **Local event timeline (Phase 8).** A scheduled task collects Windows Event Log and optional Sysmon events every 15 minutes into local SQLite (7-day retention). The Events view lists them, and each alert has a Timeline button showing events within ±5 minutes.
- **Local web dashboard.** `webapp.py` serves the `web/` UI on `127.0.0.1` with
  no runtime dependencies and no build step.
- **Live connection monitor.** A logon task runs headless checks every 10
  seconds and writes a heartbeat; the dashboard shows running state and the
  last check. The web server keeps a fallback monitor when the task is absent.
- **Settings and first-run checklist.** Machine name, web port, monitor
  interval, email, firewall log path, and allowlist are stored in SQLite over
  `config.py` defaults. The overview checklist tracks required setup.
- **Alert triage and history.** Mark alerts New, Resolved, or Ignored, allowlist
  indicators, and keep scan and activity history across restarts.
- **Windows installer.** The unsigned Inno Setup installer checks Python 3.10+,
  installs app files to `C:\Program Files\PhantomEye`, keeps data in
  `C:\SecurityLogs\PhantomEye`, adds shortcuts and scheduled tasks, and asks
  whether to keep data on uninstall.
- **Reliability tools.** `--check` validates health, `--doctor` prints detailed
  diagnostics, `--backup` and `--restore` protect the database, schema versions
  are tracked, and corrupt database files are moved aside automatically.
- **Product polish.** Added an About view, `.ico` favicon fallback, empty-state
  guidance, `PRIVACY.md`, and this release notes file.
- **Security hardening.** Added loopback Host header validation, a mutation rate
  limit, a 413 body size limit, safer subprocess and path handling, `pip-audit`
  in CI, and `THREAT_MODEL.md`.

## Install

1. Download `PhantomEye-Setup-2.2.1.exe` and its `.sha256` file from the
   [Releases](https://github.com/Egyan07/PhantomEye/releases) page.
2. Verify the setup hash:

   ```powershell
   certutil -hashfile PhantomEye-Setup-2.2.1.exe SHA256
   ```

3. Make sure Python 3.10 or later is installed and on PATH.
4. Run the setup and approve the administrator prompt.

The installer and Rust helper are unsigned. Windows may show an "Unknown
publisher" warning. Choose **More info > Run anyway** if you trust the download.

## Upgrade notes

- Close the running dashboard before upgrading.
- Existing data in `C:\SecurityLogs\PhantomEye` is kept and the database is
  migrated automatically to schema v2. No new schema version is needed for v2.2.1.
- The installer now creates six scheduled tasks: **Feed Update**, **Morning Scan**, **Monitor**, **Events**, **Report**, and **Sync**. Uninstall removes all of them.
- App modules moved into `phantomeye/`. `python main.py` and existing commands work the same way.
- Back up first with `python main.py --backup` if you want an extra copy.
- The old `Install_PhantomEye.bat` and `Uninstall_PhantomEye.bat` scripts were
  removed. Use the installer from Releases or `build_installer.bat` from source.

## Documentation

- Full change history: [CHANGELOG.md](CHANGELOG.md)
- Privacy details: [PRIVACY.md](PRIVACY.md)
- Security policy: [SECURITY.md](SECURITY.md)
- Threat model: [THREAT_MODEL.md](THREAT_MODEL.md)
- Setup and CLI reference: [README.md](README.md)
