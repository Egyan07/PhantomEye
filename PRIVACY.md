# PhantomEye Privacy Policy

PhantomEye is a local threat-monitoring tool for Windows. It has no account,
no telemetry, and no cloud service. This page explains what stays on your
machine and what leaves it.

## Data stored on your machine

Everything below stays in `C:\SecurityLogs\PhantomEye` (or the folder set in
`phantomeye/core/config.py`):

- SQLite database (`phantom_eye.db`): downloaded threat indicators, feed status,
  alert history, scan history, activity log, settings, allowlist, the live
  monitor heartbeat, short connection observations, and recent Windows Event
  Log / Sysmon events (pruned after 7 days by default). Backups created with
  `--backup` go to `backups\`.
- Downloaded threat feed files in `feeds\`.
- Rotating application log (`phantom_eye.log`, 10 MB x 5 files).
- Custom feed definitions (`custom_feeds.json`).
- Optional webhook URL in the `settings` table (or `PHANTOMEYE_WEBHOOK_URL`).
- When multi-machine view is enabled, PhantomEye writes recent alert JSON files
  to the shared folder you choose. Anyone with access to that folder can read them.
- Exported CSV, HTML, or blocklist files, only when you choose to export them.

Alert details can include IP addresses, domains, and context from your own
firewall log, DNS cache, email headers you paste, active connections, or local
behavior checks. Collected Windows Event Log / Sysmon entries can include
process, account, and network details from your machine. All of that data is
stored locally and is not uploaded anywhere by PhantomEye.

## Network connections

| Destination | When | What is sent |
|---|---|---|
| Built-in threat feed providers | When feeds download (scheduled every 6 hours or manually) | A standard HTTPS request with the `PhantomEye/<version>` user agent. Your IP address is visible to the feed provider. |
| Custom feed URLs | When feeds download | The URL you configured. Use `https://` for custom feeds. |
| `ipwho.is` | When you run a single IP lookup | The IP address you looked up, over HTTPS, to show country, city, ISP, org, and AS number. Single lookups of clean and malicious IPs both call this service. |
| Your SMTP server | When email alerts or the daily report are enabled | Alert severity, type, indicator, context, details, timestamp, and the HTML report summary, sent from and to the addresses you configured. |
| Slack, Teams, or Discord webhook URL | Only when webhook alerts are enabled | Alert severity, type, indicator, context, details, and timestamp. |
| `virustotal.com` | Only when optional VirusTotal lookup is enabled | The looked-up IP address, domain, or file hash. The free API key is sent in the request header. |
| Shared alerts folder | Only when multi-machine view is enabled | Recent alert JSON files (timestamp, severity, type, indicator, context, details, status) written to the folder you configure. |

No analytics, crash reports, usage data, or device identifiers are sent. If
you run a custom feed on a private URL, that URL is not shared by PhantomEye
except with the server at that URL.

## Email password

The SMTP password is read at runtime from the Windows environment variable
`PHANTOMEYE_EMAIL_PASSWORD`. The VirusTotal API key is read from
`PHANTOMEYE_VT_API_KEY`. Neither secret is written to config, the database,
logs, or the web UI.

## Desktop notifications

When desktop alerts are enabled, PhantomEye calls Windows `msg.exe` with the
machine name in `ADMIN_PC` (or the Settings value). That sends a short alert
summary to the configured machine on your local network. If `ADMIN_PC` is
blank, no desktop message is sent.

## Data retention and deletion

You control the data. Clear alerts from the dashboard, delete exported files,
or remove the data folder. When you uninstall PhantomEye, the uninstaller asks
whether to keep `C:\SecurityLogs\PhantomEye`. Choose **No** to delete it.

The web dashboard binds to `127.0.0.1` only. It is not exposed to your network.

## Third-party services

Threat feed providers, `ipwho.is`, your SMTP provider, and GitHub (if you
visit the project links) have their own privacy policies. PhantomEye does not
control them.

## Contact

Questions or privacy concerns: open an issue at
<https://github.com/Egyan07/PhantomEye/issues>. For security reports, follow
[SECURITY.md](SECURITY.md).
