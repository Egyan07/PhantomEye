# =============================================================================
#   reports.py — PhantomEye v1.3
#
#   Self-contained dark-themed HTML report generator for alert history.
#   No third-party dependencies — stdlib only.
# =============================================================================

import sqlite3
from datetime import datetime, timedelta

from phantomeye.core import config, settings
from phantomeye.core.config import DB_PATH
from phantomeye.core.logger import log


def generate_alert_report(output_path: str) -> int:
    """Generate HTML report from alert history. Returns alert count."""
    alerts = _fetch_alerts()
    html = _build_html(alerts)
    with open(output_path, "w", encoding="utf-8") as f:
        f.write(html)
    log.info("HTML report written: %s (%d alerts)", output_path, len(alerts))
    return len(alerts)


def _fetch_alerts(since: str | None = None) -> list[tuple]:
    """Fetch alerts from DB, newest first. Optionally only alerts since a timestamp."""
    try:
        conn = sqlite3.connect(DB_PATH)
        try:
            cur = conn.cursor()
            sql = (
                "SELECT timestamp, severity, alert_type, ioc_value, ioc_type, source_feed, context, details FROM alerts"
            )
            params: tuple = ()
            if since:
                sql += " WHERE timestamp >= ?"
                params = (since,)
            sql += " ORDER BY id DESC"
            cur.execute(sql, params)
            return cur.fetchall()
        finally:
            conn.close()
    except Exception as e:
        log.error("Could not fetch alerts for report: %s", e)
        return []


def send_report_email(hours: int | None = None) -> dict:
    """Email an HTML summary of recent alerts. Returns a status dict."""
    from phantomeye.intel import alerts as alerts_module

    if not settings.get_bool("email_enabled", config.EMAIL_ENABLED):
        return {"sent": False, "reason": "Email alerts are disabled in Settings."}
    if not alerts_module.email_password_set():
        return {"sent": False, "reason": "PHANTOMEYE_EMAIL_PASSWORD is not set."}
    hours = int(config.REPORT_HOURS if hours is None else hours)
    since = (datetime.now() - timedelta(hours=hours)).strftime("%Y-%m-%d %H:%M:%S")
    alerts = _fetch_alerts(since=since)
    html = _build_html(alerts)
    text = f"PhantomEye report summary: {len(alerts)} alert(s) in the last {hours} hours.\n"
    if alerts:
        text += "\n".join(f"- {a[0]} [{a[1]}] {a[2]}: {a[3]} ({a[6]})" for a in alerts[:50])
    subject = f"[PhantomEye] Daily report — {len(alerts)} alert(s)"
    try:
        sent = alerts_module.send_email_message(subject, text, html_body=html)
    except Exception as e:
        log.error("Scheduled report email failed: %s", e)
        return {"sent": False, "reason": str(e)}
    if not sent:
        return {"sent": False, "reason": "Email was not sent."}
    log.info("Scheduled report email sent (%d alerts)", len(alerts))
    return {"sent": True, "alerts": len(alerts), "hours": hours}


def _esc(text: str) -> str:
    """Escape HTML special characters."""
    return str(text).replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;").replace('"', "&quot;")


def _build_html(alerts: list[tuple]) -> str:
    """Build self-contained dark-themed HTML report."""
    now = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    rows = []
    for a in alerts:
        timestamp, severity, alert_type, ioc_value, ioc_type, source_feed, context, details = a
        sev_class = {"CRITICAL": "critical", "HIGH": "high"}.get(severity, "info")
        rows.append(
            f"<tr class='{sev_class}'>"
            f"<td>{_esc(timestamp)}</td>"
            f"<td>{_esc(severity)}</td>"
            f"<td>{_esc(alert_type)}</td>"
            f"<td><strong>{_esc(ioc_value)}</strong></td>"
            f"<td>{_esc(ioc_type)}</td>"
            f"<td>{_esc(source_feed)}</td>"
            f"<td>{_esc(context)}</td>"
            f"</tr>"
        )
    table_rows = "\n".join(rows) if rows else "<tr><td colspan='7'>No alerts recorded.</td></tr>"

    return f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1.0">
<title>PhantomEye Alert Report</title>
<style>
  body {{ background: #0d1117; color: #e6edf3; font-family: Consolas, monospace; margin: 0; padding: 20px; }}
  h1 {{ color: #2ea043; margin-bottom: 4px; }}
  .meta {{ color: #8b949e; margin-bottom: 20px; }}
  table {{ border-collapse: collapse; width: 100%; }}
  th {{ background: #1f6feb; color: white; padding: 10px 8px; text-align: left; }}
  td {{ padding: 8px; border-bottom: 1px solid #30363d; }}
  tr.critical td {{ color: #f85149; }}
  tr.high td {{ color: #d29922; }}
  tr.info td {{ color: #8b949e; }}
  .footer {{ margin-top: 30px; color: #30363d; font-size: 12px; }}
</style>
</head>
<body>
<h1>PhantomEye — Alert Report</h1>
<p class="meta">Generated: {_esc(now)} | Total alerts: {len(alerts)}</p>
<table>
<thead>
<tr><th>Time</th><th>Severity</th><th>Alert Type</th><th>IOC</th><th>Type</th><th>Source</th><th>Context</th></tr>
</thead>
<tbody>
{table_rows}
</tbody>
</table>
<p class="footer">PhantomEye</p>
</body>
</html>"""
