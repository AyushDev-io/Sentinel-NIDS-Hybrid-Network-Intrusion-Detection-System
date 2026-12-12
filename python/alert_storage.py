"""SQLite persistence layer for ANOMALOUS traffic window alerts."""

from __future__ import annotations

import sqlite3
from contextlib import closing
from datetime import datetime, timezone
from pathlib import Path

DEFAULT_ALERTS_DB = Path("data/alerts.db")

CREATE_ALERTS_TABLE_SQL = """
CREATE TABLE IF NOT EXISTS alerts (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    timestamp TEXT NOT NULL,
    window_start TEXT NOT NULL,
    window_end TEXT NOT NULL,
    prediction TEXT NOT NULL CHECK (prediction = 'ANOMALOUS'),
    anomaly_score REAL NOT NULL,
    packet_count INTEGER NOT NULL,
    total_bytes INTEGER NOT NULL,
    packets_per_second REAL NOT NULL,
    bytes_per_second REAL NOT NULL,
    tcp_packet_count INTEGER NOT NULL,
    udp_packet_count INTEGER NOT NULL,
    source TEXT NOT NULL,
    UNIQUE (source, window_start, window_end)
);
"""

INSERT_ALERT_SQL = """
INSERT OR IGNORE INTO alerts (
    timestamp,
    window_start,
    window_end,
    prediction,
    anomaly_score,
    packet_count,
    total_bytes,
    packets_per_second,
    bytes_per_second,
    tcp_packet_count,
    udp_packet_count,
    source
) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?);
"""

SELECT_RECENT_ALERTS_SQL = """
SELECT
    id,
    timestamp,
    window_start,
    window_end,
    prediction,
    anomaly_score,
    packet_count,
    total_bytes,
    packets_per_second,
    bytes_per_second,
    tcp_packet_count,
    udp_packet_count,
    source
FROM alerts
ORDER BY id DESC
LIMIT ?;
"""


def utc_now_iso() -> str:
    """Return current UTC timestamp in explicit ISO-8601 format."""
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _connect(db_path: Path) -> sqlite3.Connection:
    try:
        db_path.parent.mkdir(parents=True, exist_ok=True)
        conn = sqlite3.connect(db_path)
        conn.row_factory = sqlite3.Row
        return conn
    except sqlite3.Error as exc:
        raise RuntimeError(f"Failed to connect to alerts database '{db_path}': {exc}") from exc


def init_alerts_db(db_path: Path = DEFAULT_ALERTS_DB) -> None:
    """Create the SQLite database and alerts table if they do not exist."""
    try:
        with closing(_connect(db_path)) as conn:
            with conn:
                conn.execute(CREATE_ALERTS_TABLE_SQL)
    except sqlite3.Error as exc:
        raise RuntimeError(f"Failed to initialize alerts table in '{db_path}': {exc}") from exc


def save_alert(
    alert: dict,
    db_path: Path = DEFAULT_ALERTS_DB,
) -> bool:
    """
    Persist a single ANOMALOUS alert row using parameterized SQL.

    Returns True if inserted, False if skipped due to duplicate (source, window_start, window_end).
    """
    prediction = str(alert.get("prediction", "")).strip()
    if prediction != "ANOMALOUS":
        raise ValueError(f"Only ANOMALOUS windows may be stored as alerts (got '{prediction}').")

    init_alerts_db(db_path)
    created_ts = str(alert.get("timestamp") or utc_now_iso())
    params = (
        created_ts,
        str(alert["window_start"]),
        str(alert["window_end"]),
        prediction,
        float(alert["anomaly_score"]),
        int(alert["packet_count"]),
        int(alert["total_bytes"]),
        float(alert["packets_per_second"]),
        float(alert["bytes_per_second"]),
        int(alert["tcp_packet_count"]),
        int(alert["udp_packet_count"]),
        str(alert["source"]),
    )

    try:
        with closing(_connect(db_path)) as conn:
            with conn:
                cur = conn.execute(INSERT_ALERT_SQL, params)
                return cur.rowcount > 0
    except sqlite3.Error as exc:
        raise RuntimeError(f"Failed to save alert to '{db_path}': {exc}") from exc


def get_recent_alerts(
    limit: int = 20,
    db_path: Path = DEFAULT_ALERTS_DB,
) -> list[dict]:
    """Retrieve the most recent stored alerts, newest first."""
    if limit <= 0:
        raise ValueError("limit must be a positive integer.")

    init_alerts_db(db_path)
    try:
        with closing(_connect(db_path)) as conn:
            rows = conn.execute(SELECT_RECENT_ALERTS_SQL, (int(limit),)).fetchall()
            return [dict(r) for r in rows]
    except sqlite3.Error as exc:
        raise RuntimeError(f"Failed to query alerts from '{db_path}': {exc}") from exc
