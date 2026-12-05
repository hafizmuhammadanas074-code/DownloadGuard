import sqlite3
from pathlib import Path
from datetime import datetime


import sys

if getattr(sys, "frozen", False):
    PROJECT_DIR = Path(sys.executable).resolve().parent
else:
    PROJECT_DIR = Path(__file__).resolve().parent.parent

DATABASE_DIR = PROJECT_DIR / "database"
DATABASE_PATH = DATABASE_DIR / "downloadguard.db"


def initialize_database():
    """Create the scan history and quarantine history tables."""

    DATABASE_DIR.mkdir(parents=True, exist_ok=True)

    with sqlite3.connect(DATABASE_PATH) as connection:

        connection.execute("""
            CREATE TABLE IF NOT EXISTS scan_history (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                scanned_at TEXT NOT NULL,
                file_path TEXT NOT NULL,
                clamav_result TEXT NOT NULL,
                yara_result TEXT NOT NULL,
                overall_status TEXT NOT NULL,
                details TEXT
            )
        """)

        connection.execute("""
            CREATE TABLE IF NOT EXISTS quarantine_history (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                scan_history_id INTEGER NOT NULL,
                original_path TEXT NOT NULL,
                quarantine_path TEXT NOT NULL,
                quarantined_at TEXT NOT NULL,
                status TEXT NOT NULL DEFAULT 'QUARANTINED',
                details TEXT,
                FOREIGN KEY (scan_history_id)
                    REFERENCES scan_history(id)
            )
        """)


def save_scan(file_path, clamav_result, yara_result,
              overall_status, details=""):
    """Save one scan result to SQLite."""

    with sqlite3.connect(DATABASE_PATH) as connection:

        connection.execute("""
            INSERT INTO scan_history (
                scanned_at,
                file_path,
                clamav_result,
                yara_result,
                overall_status,
                details
            )
            VALUES (?, ?, ?, ?, ?, ?)
        """, (
            datetime.now().astimezone().isoformat(timespec="seconds"),
            str(file_path),
            clamav_result,
            yara_result,
            overall_status,
            details
        ))


def get_recent_scans(limit=100):
    """Return the most recent scan records."""

    with sqlite3.connect(DATABASE_PATH) as connection:

        connection.row_factory = sqlite3.Row

        rows = connection.execute("""
            SELECT *
            FROM scan_history
            ORDER BY id DESC
            LIMIT ?
        """, (limit,)).fetchall()

    return [dict(row) for row in rows]


def get_scan_by_id(scan_id):
    """Retrieve one scan record using its database ID."""

    with sqlite3.connect(DATABASE_PATH) as connection:

        connection.row_factory = sqlite3.Row

        row = connection.execute("""
            SELECT *
            FROM scan_history
            WHERE id = ?
        """, (scan_id,)).fetchone()

    return dict(row) if row else None


def save_quarantine(scan_history_id, original_path,
                    quarantine_path, details=""):
    """Record a successful quarantine operation."""

    with sqlite3.connect(DATABASE_PATH) as connection:

        connection.execute("""
            INSERT INTO quarantine_history (
                scan_history_id,
                original_path,
                quarantine_path,
                quarantined_at,
                status,
                details
            )
            VALUES (?, ?, ?, ?, ?, ?)
        """, (
            scan_history_id,
            str(original_path),
            str(quarantine_path),
            datetime.now().astimezone().isoformat(timespec="seconds"),
            "QUARANTINED",
            details
        ))


def get_recent_quarantines(limit=100):
    """Return recent quarantine records."""

    with sqlite3.connect(DATABASE_PATH) as connection:

        connection.row_factory = sqlite3.Row

        rows = connection.execute("""
            SELECT *
            FROM quarantine_history
            ORDER BY id DESC
            LIMIT ?
        """, (limit,)).fetchall()

    return [dict(row) for row in rows]


def get_quarantine_by_id(quarantine_id):
    """Retrieve one quarantine record using its ID."""

    with sqlite3.connect(DATABASE_PATH) as connection:

        connection.row_factory = sqlite3.Row

        row = connection.execute("""
            SELECT *
            FROM quarantine_history
            WHERE id = ?
        """, (quarantine_id,)).fetchone()

    return dict(row) if row else None


def mark_quarantine_restored(quarantine_id):
    """Mark a quarantine record as restored."""

    with sqlite3.connect(DATABASE_PATH) as connection:

        cursor = connection.execute("""
            UPDATE quarantine_history
            SET status = 'RESTORED'
            WHERE id = ? AND status = 'QUARANTINED'
        """, (quarantine_id,))

        return cursor.rowcount == 1

