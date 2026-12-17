# =============================================================================
#   database.py — PhantomEye v2.2
#
#   Database initialisation, schema versioning, corrupt-file recovery, and
#   backup/restore helpers.
# =============================================================================

import contextlib
import os
import sqlite3
from datetime import datetime

from phantomeye.core import config
from phantomeye.core.logger import log

# Kept as a module attribute for compatibility; functions read config.DB_PATH.
DB_PATH = config.DB_PATH

SCHEMA_VERSION = 2
_CORRUPT_MARKERS = (
    "file is not a database",
    "database disk image is malformed",
    "malformed",
    "file is encrypted",
)


def _init_schema(db_path: str) -> None:
    """Create tables, run migrations, and set the schema version."""
    conn = sqlite3.connect(db_path)
    cur = conn.cursor()
    try:
        version = cur.execute("PRAGMA user_version").fetchone()[0]
        if version > SCHEMA_VERSION:
            raise RuntimeError(f"Database schema version {version} is newer than supported version {SCHEMA_VERSION}")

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

        # Recent connection observations for behavior checks (beaconing)
        cur.execute(
            """
            CREATE TABLE IF NOT EXISTS connection_observations (
                id          INTEGER PRIMARY KEY AUTOINCREMENT,
                timestamp   TEXT,
                remote_ip   TEXT,
                remote_port TEXT
            )
        """
        )

        # Local mini-SIEM: normalized Windows Event Log / Sysmon events
        cur.execute(
            """
            CREATE TABLE IF NOT EXISTS events (
                id        INTEGER PRIMARY KEY AUTOINCREMENT,
                timestamp TEXT,
                log       TEXT,
                record_id INTEGER,
                event_id  INTEGER,
                provider  TEXT,
                level     TEXT,
                computer  TEXT,
                message   TEXT,
                UNIQUE(log, record_id)
            )
        """
        )

        # Live monitor heartbeat — one row shared by headless and web monitors
        cur.execute(
            """
            CREATE TABLE IF NOT EXISTS monitor_status (
                id               INTEGER PRIMARY KEY CHECK (id = 1),
                timestamp        TEXT,
                connections      INTEGER,
                threats          INTEGER,
                pid              INTEGER,
                interval_seconds INTEGER
            )
        """
        )

        # Runtime settings — overrides config.py defaults without editing files
        cur.execute(
            """
            CREATE TABLE IF NOT EXISTS settings (
                key   TEXT PRIMARY KEY,
                value TEXT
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
        cur.execute("CREATE INDEX IF NOT EXISTS idx_conn_obs_ip_time ON connection_observations(remote_ip, timestamp)")
        cur.execute("CREATE INDEX IF NOT EXISTS idx_conn_obs_time ON connection_observations(timestamp)")
        cur.execute("CREATE INDEX IF NOT EXISTS idx_events_timestamp ON events(timestamp)")

        cur.execute(f"PRAGMA user_version = {SCHEMA_VERSION}")
        conn.commit()
    finally:
        cur.close()
        conn.close()


def _is_corrupt_error(exc: sqlite3.DatabaseError) -> bool:
    message = str(exc).lower()
    return any(marker in message for marker in _CORRUPT_MARKERS)


def _unique_path(path: str) -> str:
    """Return path, or path with a numeric suffix if it already exists."""
    if not os.path.exists(path):
        return path
    counter = 1
    while os.path.exists(f"{path}-{counter}"):
        counter += 1
    return f"{path}-{counter}"


def _quarantine_corrupt_db(db_path: str) -> str:
    """Move a corrupt database (and sidecar files) aside and return the new path."""
    stamp = datetime.now().strftime("%Y%m%d-%H%M%S")
    backup = _unique_path(f"{db_path}.corrupt-{stamp}")
    os.replace(db_path, backup)
    for suffix in ("-wal", "-shm", "-journal"):
        sidecar = db_path + suffix
        if os.path.exists(sidecar):
            with contextlib.suppress(OSError):
                os.replace(sidecar, backup + suffix)
    return backup


def init_database() -> None:
    """Create all tables if they do not already exist.

    A corrupt database file is moved aside to <name>.corrupt-<timestamp> and a
    fresh database is created, so the app can start without losing the file.
    """
    db_path = config.DB_PATH
    try:
        _init_schema(db_path)
    except sqlite3.DatabaseError as e:
        if not _is_corrupt_error(e) or not os.path.exists(db_path):
            raise
        backup = _quarantine_corrupt_db(db_path)
        log.warning("Database was corrupt (%s). Moved to %s and created a new database.", e, backup)
        _init_schema(db_path)
    log.info("Database ready: %s", db_path)


def get_schema_version(db_path: str | None = None) -> int:
    """Return the SQLite user_version of the database."""
    conn = sqlite3.connect(db_path or config.DB_PATH)
    try:
        return conn.execute("PRAGMA user_version").fetchone()[0]
    finally:
        conn.close()


def database_integrity(db_path: str | None = None) -> str:
    """Run SQLite's integrity check and return its result (usually 'ok')."""
    conn = sqlite3.connect(db_path or config.DB_PATH)
    try:
        row = conn.execute("PRAGMA integrity_check").fetchone()
        return row[0] if row else "unknown"
    finally:
        conn.close()


def backup_database(dest_path: str | None = None) -> str:
    """Write a consistent copy of the database and return the backup path."""
    db_path = config.DB_PATH
    if not os.path.exists(db_path):
        raise FileNotFoundError(f"Database not found: {db_path}")
    if dest_path is None:
        backup_dir = os.path.join(config.LOG_DIR, "backups")
        os.makedirs(backup_dir, exist_ok=True)
        stamp = datetime.now().strftime("%Y%m%d-%H%M%S")
        dest_path = _unique_path(os.path.join(backup_dir, f"phantom_eye-{stamp}.db"))
    src = sqlite3.connect(db_path)
    try:
        dst = sqlite3.connect(dest_path)
        try:
            src.backup(dst)
        finally:
            dst.close()
    finally:
        src.close()
    return dest_path


def restore_database(source_path: str) -> str:
    """Replace the active database with a backup. Returns the safety backup path."""
    db_path = config.DB_PATH
    if not os.path.isfile(source_path):
        raise FileNotFoundError(f"Backup file not found: {source_path}")
    if os.path.abspath(source_path) == os.path.abspath(db_path):
        raise ValueError("Restore source is the active database.")
    src = sqlite3.connect(source_path)
    try:
        integrity = src.execute("PRAGMA integrity_check").fetchone()
        if not integrity or integrity[0] != "ok":
            raise ValueError("Backup file failed the SQLite integrity check.")
        tables = {row[0] for row in src.execute("SELECT name FROM sqlite_master WHERE type='table'")}
        missing = {"iocs", "alerts", "feed_status"} - tables
        if missing:
            raise ValueError("Backup file is not a PhantomEye database (missing: " + ", ".join(sorted(missing)) + ")")

        safety = ""
        if os.path.exists(db_path):
            try:
                current_ok = database_integrity(db_path) == "ok"
            except sqlite3.Error:
                current_ok = False
            try:
                safety = backup_database() if current_ok else _quarantine_corrupt_db(db_path)
            except (sqlite3.Error, OSError) as e:
                log.warning("Could not back up the current database before restore: %s", e)

        dst = sqlite3.connect(db_path)
        try:
            src.backup(dst)
        finally:
            dst.close()
    finally:
        src.close()
    init_database()
    return safety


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


def list_allowlist() -> list[dict]:
    """Return all allowlisted indicators, newest first."""
    try:
        conn = sqlite3.connect(config.DB_PATH)
        try:
            rows = conn.execute(
                "SELECT value, ioc_type, added_at FROM allowlist ORDER BY added_at DESC, value"
            ).fetchall()
        finally:
            conn.close()
    except sqlite3.Error as e:
        log.debug("Allowlist query failed: %s", e)
        return []
    return [{"value": r[0], "type": r[1], "added_at": r[2]} for r in rows]
