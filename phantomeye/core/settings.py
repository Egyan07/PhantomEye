# =============================================================================
#   settings.py — runtime settings stored in SQLite
#
#   config.py stays the default. User changes saved in the settings table
#   override defaults without editing files.
# =============================================================================

import json
import sqlite3

from phantomeye.core import config

_KEYS = (
    "admin_pc",
    "web_port",
    "connection_monitor_enabled",
    "connection_monitor_seconds",
    "email_enabled",
    "email_from",
    "email_to",
    "email_smtp_server",
    "email_smtp_port",
    "report_enabled",
    "webhook_enabled",
    "webhook_url",
    "virustotal_enabled",
    "multi_machine_enabled",
    "shared_alerts_dir",
    "event_saved_searches",
    "firewall_log",
    "firewall_log_days",
)


def _read(key: str):
    try:
        conn = sqlite3.connect(config.DB_PATH)
        try:
            row = conn.execute("SELECT value FROM settings WHERE key = ?", (key,)).fetchone()
        finally:
            conn.close()
    except sqlite3.Error:
        return None
    if not row:
        return None
    try:
        return json.loads(row[0])
    except (TypeError, ValueError):
        return None


def get(key: str, default=None):
    value = _read(key)
    return default if value is None else value


def get_str(key: str, default: str) -> str:
    value = get(key)
    return str(value) if value is not None else default


def get_int(key: str, default: int) -> int:
    value = get(key)
    try:
        return int(value)
    except (TypeError, ValueError):
        return default


def get_bool(key: str, default: bool) -> bool:
    value = get(key)
    if isinstance(value, bool):
        return value
    if isinstance(value, str):
        return value.strip().lower() in ("1", "true", "yes", "on")
    return default


def set_values(values: dict) -> None:
    conn = sqlite3.connect(config.DB_PATH)
    try:
        for key, value in values.items():
            if key not in _KEYS:
                continue
            conn.execute(
                "INSERT INTO settings (key, value) VALUES (?, ?) ON CONFLICT(key) DO UPDATE SET value = excluded.value",
                (key, json.dumps(value)),
            )
        conn.commit()
    finally:
        conn.close()


def effective() -> dict:
    """Return current settings with config.py defaults filled in."""
    return {
        "admin_pc": get_str("admin_pc", config.ADMIN_PC),
        "web_port": get_int("web_port", config.WEB_PORT),
        "connection_monitor_enabled": get_bool("connection_monitor_enabled", config.CONNECTION_MONITOR_ENABLED),
        "connection_monitor_seconds": get_int("connection_monitor_seconds", config.CONNECTION_MONITOR_SECONDS),
        "email_enabled": get_bool("email_enabled", config.EMAIL_ENABLED),
        "email_from": get_str("email_from", config.EMAIL_FROM),
        "email_to": get_str("email_to", config.EMAIL_TO),
        "email_smtp_server": get_str("email_smtp_server", config.EMAIL_SMTP_SERVER),
        "email_smtp_port": get_int("email_smtp_port", config.EMAIL_SMTP_PORT),
        "report_enabled": get_bool("report_enabled", config.REPORT_ENABLED),
        "webhook_enabled": get_bool("webhook_enabled", config.WEBHOOK_ENABLED),
        "webhook_url": get_str("webhook_url", config.WEBHOOK_URL),
        "virustotal_enabled": get_bool("virustotal_enabled", config.VIRUSTOTAL_ENABLED),
        "multi_machine_enabled": get_bool("multi_machine_enabled", config.MULTI_MACHINE_ENABLED),
        "shared_alerts_dir": get_str("shared_alerts_dir", config.SHARED_ALERTS_DIR),
        "firewall_log": get_str("firewall_log", config.FIREWALL_LOG),
        "firewall_log_days": get_int("firewall_log_days", config.FIREWALL_LOG_DAYS),
    }
