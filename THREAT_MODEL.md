# PhantomEye Threat Model

This document describes the security assumptions and controls for PhantomEye
v2.2. It covers the local web dashboard, CLI, feed downloads, scanners, and
optional notifications.

## Scope and assets

PhantomEye runs on one Windows machine. It has no server, no user accounts,
and no cloud backend. The main assets are:

- **Local data:** firewall log excerpts, DNS cache entries, active connection
  details, short connection observations for behavior checks, recent Windows
  Event Log / Sysmon events, pasted email headers, alerts, scan history, and
  the optional webhook URL or shared-folder path in `C:\SecurityLogs\PhantomEye`.
  Optional multi-machine sync writes alert JSON to the shared folder the user
  chooses.
- **Credentials:** the SMTP password in `PHANTOMEYE_EMAIL_PASSWORD`, the
  optional VirusTotal API key in `PHANTOMEYE_VT_API_KEY`, and optional
  `PHANTOMEYE_WEBHOOK_URL`.
- **Configuration:** settings in SQLite, custom feed definitions in
  `custom_feeds.json`, and `phantomeye/core/config.py` defaults.
- **Alert integrity:** alert deduplication, status changes, and the allowlist.

## Trust boundaries and adversaries

### 1. A hostile web page in the same browser

A remote page could try cross-site requests, DNS rebinding, clickjacking, or
script injection against the local dashboard.

Controls:

- The server binds to `127.0.0.1` only.
- Every request must have a loopback `Host` header (`127.0.0.1`, `localhost`,
  or `::1`). Other Host values get HTTP 403. This blocks DNS-rebinding attacks.
- POST and DELETE requests need the per-session `X-Phantom-Token` header,
  compared with `secrets.compare_digest`. A cross-site page cannot read the
  token.
- No CORS headers are sent. API responses are JSON with `nosniff` and
  `no-store`.
- The page uses a strict Content-Security-Policy with no inline scripts.
  `X-Frame-Options: DENY` blocks framing.
- Static files are resolved inside `web/`; traversal, null bytes, and paths
  that escape the folder are rejected.
- All user-supplied text is escaped before it is inserted into the HTML.

### 2. Malicious or malformed threat feed content

Feeds are public third-party data and may contain junk, huge files, or hostile
strings.

Controls:

- Downloads are capped at 50 MB; oversized downloads fall back to the cached
  file.
- Feed names must match `^[A-Za-z0-9_]+$` before they are used in file paths.
- Custom feed URLs must be `http` or `https`, with no embedded credentials,
  whitespace, control characters, or values over 2048 characters.
- IPs and domains are validated before storage or lookup.
- All SQL uses parameterized queries.
- Feed parsing has no `eval`, shell, or dynamic import.

### 3. Local API abuse and resource exhaustion

A local process or a buggy browser tab could send oversized bodies, broken
headers, or rapid mutation requests.

Controls:

- Request bodies over 2 MB get HTTP 413 and the connection is closed.
- Invalid `Content-Length` values and chunked request bodies get HTTP 400.
- Mutation requests (POST and DELETE) are limited to 60 requests per 10
  seconds per client IP. Over the limit returns HTTP 429 with `Retry-After`.
- Bulk lookup is capped at 500 lines; alert history and feed downloads have
  fixed limits.
- Background jobs run one at a time on a daemon thread.

### 4. Command execution and file paths

PhantomEye starts Windows utilities (`msg.exe`, `netstat`, PowerShell, and the
optional Rust helper).

Controls:

- Subprocesses always use argument lists, never `shell=True`.
- The PowerShell DNS-cache command is a fixed string with no user input.
- Event collection uses a fixed PowerShell command with no user input and
  returns normalized JSON stored only in local SQLite; events are pruned after
  7 days by default.
- The desktop alert machine name must match `^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$`
  before it is passed to `msg.exe`; alert text has control characters removed
  and is length-limited.
- The Rust helper path is fixed next to the app or in the local build folder.
  It runs with a 60-second timeout and is killed if it times out.
- The firewall log path and other settings are validated for length and
  control characters. Restore and backup paths are CLI-only and checked
  against the active database.
- The event collection API endpoint requires the same session token and
  loopback checks as other POST routes.
- Webhook URLs must be `http(s)` with no embedded credentials; the URL is
  validated again before sending.
- VirusTotal uses a fixed HTTPS API base with a validated IP, domain, or
  hex hash. The API key is read at runtime and never logged or returned.
- Shared-folder JSON files are capped at 2 MB, 50 files, and 500 alerts per
  file; invalid files are ignored, and peer text is escaped in the UI.

### 5. Credential and data exposure

Controls:

- The SMTP password is read from the environment at runtime and is never
  stored in SQLite, `phantomeye/core/config.py`, logs, or the web UI.
- SMTP uses TLS with certificate verification. Built-in feeds use HTTPS.
- The app sends no telemetry, analytics, or crash reports.
- Data stays in the local data folder. See [PRIVACY.md](PRIVACY.md).

### 6. Supply chain and build artifacts

Controls:

- Runtime uses the Python standard library only. There are no pip packages to
  install or audit at runtime.
- Dev and test dependencies are limited to pytest, pytest-cov, ruff, and
  pip-audit in `requirements.txt`.
- CI runs `pip-audit -r requirements.txt`, CodeQL static analysis, and
  Ruff lint/format checks.
- Dependabot checks pip and GitHub Actions updates weekly.
- The installer and Rust helper are unsigned by design. Users should verify
  the SHA256 checksum from the release page.

## Out of scope

- An attacker with administrator rights or physical access to the machine.
- A compromised operating system, browser, or feed provider.
- Zero-day or unknown threats not present in public feeds. Behavior
  heuristics are signals, not malware confirmation, and can flag benign
  activity.
- Third-party VirusTotal data, webhook delivery, or access control on the
  shared multi-machine folder.
- Accuracy or availability of third-party feeds and `ipwho.is`.
- Malware already running on the machine with the same user rights as
  PhantomEye.

## Review triggers

Review this model when a change touches request handling, authentication or
tokens, subprocess calls, file paths, feed parsing, notification code, or
build/release dependencies.
