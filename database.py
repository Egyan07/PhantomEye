# =============================================================================
#   database.py — PhantomEye v1.2.1
#
#   Database initialisation.
#
#   FIX v1.2.1:
#   - init_database: connection now closed in a finally block — was leaked
#     on any exception between sqlite3.connect() and conn.close().
# =============================================================================

import os
import sqlite3
from datetime import datetime

import config
from config import DB_PATH
from logger import log


def init_database() -> None:
    """Create all tables if they do not already exist."""
    # FIX: wrap in try/finally so the connection is always closed even if
    # a CREATE TABLE statement raises (e.g. DB path not writable).
    # Previously any exception between sqlite3.connect() and conn.close()
    # would leave the file handle open until the GC collected it.
    conn = sqlite3.connect(DB_PATH)
    try:
        cur = conn.cursor()

        # IOC storage — all malicious IPs and domains
        cur.execute("""
            CREATE TABLE IF NOT EXISTS iocs (
                id           INTEGER PRIMARY KEY AUTOINCREMENT,
                type         TEXT,
                value        TEXT,
                threat_type  TEXT,
                source       TEXT,
                first_added  TEXT,
                last_updated TEXT,
                UNIQUE(type, value)
            )
        """)

        # Feed status — track when each feed was last downloaded
        cur.execute("""
            CREATE TABLE IF NOT EXISTS feed_status (
                feed_name    TEXT PRIMARY KEY,
                label        TEXT,
                last_updated TEXT,
                ioc_count    INTEGER,
                status       TEXT
            )
        """)

        # Alert history — every threat hit ever raised
        cur.execute("""
            CREATE TABLE IF NOT EXISTS alerts (
                id           INTEGER PRIMARY KEY AUTOINCREMENT,
                timestamp    TEXT,
                severity     TEXT,
                alert_type   TEXT,
                ioc_value    TEXT,
                ioc_type     TEXT,
                source_feed  TEXT,
                context      TEXT,
                details      TEXT,
                status       TEXT NOT NULL DEFAULT 'new'
            )
        """)

        # Migration: add status to alert tables created before v2.3
        cols = {row[1] for row in cur.execute("PRAGMA table_info(alerts)").fetchall()}
        if "status" not in cols:
            cur.execute("ALTER TABLE alerts ADD COLUMN status TEXT NOT NULL DEFAULT 'new'")

        # Allowlist — indicators marked safe from the web UI
        cur.execute(
            """
            CREATE TABLE IF NOT EXISTS allowlist (
                value    TEXT NOT NULL,
                ioc_type TEXT NOT NULL,
                added_at TEXT,
                PRIMARY KEY (value, ioc_type)
            )
        """
        )

        # Scan history — one row per completed firewall, DNS, or connection scan
        cur.execute(
            """
            CREATE TABLE IF NOT EXISTS scans (
                id        INTEGER PRIMARY KEY AUTOINCREMENT,
                timestamp TEXT,
                kind      TEXT,
                hits      INTEGER,
                total     INTEGER
            )
        """
        )

        # Activity feed — persisted so it survives a restart
        cur.execute(
            """
            CREATE TABLE IF NOT EXISTS activity (
                id        INTEGER PRIMARY KEY AUTOINCREMENT,
                timestamp TEXT,
                message   TEXT,
                level     TEXT
            )
        """
        )

        # IOC sources — one row per (type, value, feed) so multi-feed matches are kept
        cur.execute("""
            CREATE TABLE IF NOT EXISTS ioc_sources (
                type   TEXT NOT NULL,
                value  TEXT NOT NULL,
                source TEXT NOT NULL,
                PRIMARY KEY (type, value, source)
            )
        """)

        # Migration: seed ioc_sources from the legacy iocs.source column
        cur.execute("""
            INSERT OR IGNORE INTO ioc_sources (type, value, source)
            SELECT type, value, source FROM iocs
            WHERE source IS NOT NULL AND source != ''
        """)

        # Indexes for frequently-queried columns
        cur.execute("CREATE INDEX IF NOT EXISTS idx_iocs_value ON iocs(value)")
        cur.execute("CREATE INDEX IF NOT EXISTS idx_iocs_type_value ON iocs(type, value)")
        cur.execute("CREATE INDEX IF NOT EXISTS idx_alerts_ioc_value ON alerts(ioc_value)")
        cur.execute("CREATE INDEX IF NOT EXISTS idx_alerts_timestamp ON alerts(timestamp)")
        cur.execute("CREATE INDEX IF NOT EXISTS idx_alerts_dedupe ON alerts(ioc_value, timestamp)")
        cur.execute("CREATE INDEX IF NOT EXISTS idx_alerts_status ON alerts(status)")

        conn.commit()
    finally:
        conn.close()
    log.info("Database ready: %s", DB_PATH)


# ---------------------------------------------------------------------------
#   Allowlist helpers
# ---------------------------------------------------------------------------


def is_allowlisted(value: str, ioc_type: str, conn: sqlite3.Connection | None = None) -> bool:
    """Return True if the user allowlisted this indicator from the web UI."""
    own = conn is None
    if own:
        db_path = config.DB_PATH
        if not os.path.exists(db_path):
            return False
        conn = sqlite3.connect(db_path)
    try:
        row = conn.execute(
            "SELECT 1 FROM allowlist WHERE value = ? AND ioc_type = ?",
            (value.strip().lower(), ioc_type),
        ).fetchone()
        return row is not None
    except sqlite3.Error as e:
        log.debug("Allowlist check failed: %s", e)
        return False
    finally:
        if own:
            conn.close()


def add_allowlist(value: str, ioc_type: str) -> None:
    """Allowlist an indicator and mark its existing alerts as ignored."""
    value = value.strip().lower()
    conn = sqlite3.connect(config.DB_PATH)
    try:
        conn.execute(
            "INSERT OR REPLACE INTO allowlist (value, ioc_type, added_at) VALUES (?, ?, ?)",
            (value, ioc_type, datetime.now().strftime("%Y-%m-%d %H:%M:%S")),
        )
        conn.execute(
            "UPDATE alerts SET status = 'ignored' WHERE lower(ioc_value) = ? AND ioc_type = ?",
            (value, ioc_type),
        )
        conn.commit()
    finally:
        conn.close()


def remove_allowlist(value: str, ioc_type: str) -> bool:
    """Remove an indicator from the allowlist. Returns True if it was present."""
    conn = sqlite3.connect(config.DB_PATH)
    try:
        cur = conn.execute(
            "DELETE FROM allowlist WHERE value = ? AND ioc_type = ?",
            (value.strip().lower(), ioc_type),
        )
        conn.commit()
        return cur.rowcount > 0
    finally:
        conn.close()
