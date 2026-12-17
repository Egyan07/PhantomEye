# Security Policy

## Supported Versions

| Version | Supported |
|---------|-----------|
| 2.2.x   | Yes       |
| < 2.2   | No        |

## Reporting a Vulnerability

If you discover a security vulnerability in PhantomEye, please report it responsibly.

**Email:** alexisegyan1232@gmail.com

**What to include:**
- Description of the vulnerability
- Steps to reproduce
- Affected version(s)
- Potential impact

**Response timeline:**
- Acknowledgement within 48 hours
- Status update within 7 days
- Fix or mitigation within 30 days for confirmed issues

**Please do not:**
- Open a public GitHub issue for security vulnerabilities
- Share vulnerability details publicly before a fix is released

## Security design

PhantomEye is a local Windows tool. It has no login and no cloud service. Its
main controls are:

- **Loopback only:** the web UI binds to `127.0.0.1` and accepts only
  `127.0.0.1`, `localhost`, or `::1` in the `Host` header. Other Host values
  get HTTP 403, which blocks DNS-rebinding requests.
- **CSRF token:** POST and DELETE API requests require the per-session
  `X-Phantom-Token` header, checked with a constant-time compare.
- **Request limits:** bodies over 2 MB get HTTP 413 and the connection closes;
  invalid `Content-Length` and chunked bodies get HTTP 400. Mutations are
  limited to 60 requests per 10 seconds per client IP and return HTTP 429 with
  `Retry-After` when exceeded.
- **Browser headers:** strict Content-Security-Policy on the dashboard,
  `X-Frame-Options: DENY`, `X-Content-Type-Options: nosniff`,
  `Referrer-Policy: no-referrer`, and `Cache-Control: no-store`.
- **Static files:** paths are resolved inside `web/`; traversal and null bytes
  are rejected.
- **Input and SQL:** IPs and domains are validated before use; all SQLite
  queries use parameters.
- **Subprocesses:** no `shell=True`; commands use argument lists. The desktop
  alert machine name is validated before `msg.exe`. The Rust helper has a
  60-second timeout and is killed on timeout.
- **Feed safety:** downloads are capped at 50 MB; feed names are restricted to
  safe characters; custom feed URLs must be `http` or `https` without embedded
  credentials, whitespace, or control characters.
- **Credentials:** the SMTP password comes from `PHANTOMEYE_EMAIL_PASSWORD`
  and is never stored in the database, `phantomeye/core/config.py`, logs, or the web UI. The
  optional VirusTotal key (`PHANTOMEYE_VT_API_KEY`) and webhook URL
  (`PHANTOMEYE_WEBHOOK_URL`) follow the same environment-variable rule. SMTP
  uses TLS with certificate verification.
- **Supply chain:** runtime uses the Python standard library only. Dev
  dependencies are in `requirements.txt`, checked weekly by Dependabot and by
  `pip-audit` in CI, with CodeQL analysis on pushes and a weekly schedule.
- **Build artifacts:** the Windows installer and Rust helper are unsigned by
  design. Verify the SHA-256 checksum published with each release.

See [THREAT_MODEL.md](THREAT_MODEL.md) for the full threat model and
[PRIVACY.md](PRIVACY.md) for the data flow and privacy details.

## Scope

The following are in scope for security reports:

- SQL injection or database manipulation
- Path traversal or file system access
- Code injection or command injection
- Authentication bypass (email credentials, session token)
- Sensitive data exposure
- Denial of service via crafted input, oversized bodies, or request floods
- Web UI: token bypass, local-only binding, Host header validation,
  DNS-rebinding, CSRF, CSP, and clickjacking issues

The following are out of scope:

- Social engineering attacks
- Attacks requiring physical access or administrator rights
- Third-party feed availability or accuracy
- Issues in dependencies (report upstream)
- Unsigned installer or Rust helper warnings
