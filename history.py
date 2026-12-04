
import sqlite3
import os


DATABASE = os.path.join("output", "scan_history.db")


def initialize_database():
    """Create the scan history database and table."""

    os.makedirs("output", exist_ok=True)

    with sqlite3.connect(DATABASE) as connection:

        connection.execute("""
            CREATE TABLE IF NOT EXISTS scan_history (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                target_url TEXT NOT NULL,
                page_title TEXT,
                status_code INTEGER,
                scan_time TEXT,
                total_indicators INTEGER,
                ip_count INTEGER,
                cve_count INTEGER,
                hash_count INTEGER,
                url_count INTEGER,
                domain_count INTEGER
            )
        """)


def save_scan(data, indicators, timestamp):
    """Save one completed scan to the database."""

    initialize_database()

    counts = {
        key: len(indicators.get(key, []))
        for key in [
            "ip_addresses",
            "cve_ids",
            "hashes",
            "urls",
            "domains"
        ]
    }

    total = sum(counts.values())

    with sqlite3.connect(DATABASE) as connection:

        connection.execute("""
            INSERT INTO scan_history (
                target_url,
                page_title,
                status_code,
                scan_time,
                total_indicators,
                ip_count,
                cve_count,
                hash_count,
                url_count,
                domain_count
            )
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        """, (
            data["url"],
            data["title"],
            data["status_code"],
            timestamp,
            total,
            counts["ip_addresses"],
            counts["cve_ids"],
            counts["hashes"],
            counts["urls"],
            counts["domains"]
        ))


def get_scan_history():
    """Retrieve previous scans, newest first."""

    initialize_database()

    with sqlite3.connect(DATABASE) as connection:

        connection.row_factory = sqlite3.Row

        rows = connection.execute("""
            SELECT *
            FROM scan_history
            ORDER BY id DESC
        """).fetchall()

    return [dict(row) for row in rows]
