"""SQLite persistence layer for ANOMALOUS traffic window alerts (Phase 3 + Phase 4)."""

from __future__ import annotations

import sqlite3
from contextlib import closing
from datetime import datetime, timezone
from pathlib import Path

DEFAULT_ALERTS_DB = Path("data/alerts.db")
VALID_SEVERITIES = ("LOW", "MEDIUM", "HIGH", "CRITICAL")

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
    severity TEXT NOT NULL DEFAULT 'MEDIUM',
    detection_type TEXT NOT NULL DEFAULT 'ANOMALOUS_BEHAVIOR',
    src_ip TEXT NOT NULL DEFAULT '',
    dst_ip TEXT NOT NULL DEFAULT '',
    protocol TEXT NOT NULL DEFAULT '',
    reason TEXT NOT NULL DEFAULT '',
    UNIQUE (source, window_start, window_end)
);
"""

PHASE4_MIGRATION_COLUMNS: tuple[tuple[str, str], ...] = (
    ("severity", "TEXT NOT NULL DEFAULT 'MEDIUM'"),
    ("detection_type", "TEXT NOT NULL DEFAULT 'ANOMALOUS_BEHAVIOR'"),
    ("src_ip", "TEXT NOT NULL DEFAULT ''"),
    ("dst_ip", "TEXT NOT NULL DEFAULT ''"),
    ("protocol", "TEXT NOT NULL DEFAULT ''"),
    ("reason", "TEXT NOT NULL DEFAULT ''"),
)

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
    source,
    severity,
    detection_type,
    src_ip,
    dst_ip,
    protocol,
    reason
) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?);
"""

BASE_SELECT_COLUMNS = """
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
    source,
    severity,
    detection_type,
    src_ip,
    dst_ip,
    protocol,
    reason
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
    """Create the SQLite database and alerts table, migrating Phase 3 schemas if needed."""
    try:
        with closing(_connect(db_path)) as conn:
            with conn:
                conn.execute(CREATE_ALERTS_TABLE_SQL)
                existing_cols = {
                    row["name"]
                    for row in conn.execute("PRAGMA table_info(alerts);").fetchall()
                }
                for col_name, col_def in PHASE4_MIGRATION_COLUMNS:
                    if col_name not in existing_cols:
                        conn.execute(f"ALTER TABLE alerts ADD COLUMN {col_name} {col_def};")
                conn.execute("CREATE INDEX IF NOT EXISTS idx_alerts_severity ON alerts (severity);")
    except sqlite3.Error as exc:
        raise RuntimeError(f"Failed to initialize alerts table in '{db_path}': {exc}") from exc


def _parse_iso_epoch(ts_str: str) -> float | None:
    try:
        cleaned = ts_str.replace("Z", "+00:00")
        return datetime.fromisoformat(cleaned).timestamp()
    except (ValueError, TypeError):
        return None


def save_alert(
    alert: dict,
    db_path: Path = DEFAULT_ALERTS_DB,
    dedup_cooldown_seconds: int = 0,
    ensure_schema: bool = True,
) -> bool:
    """
    Persist a single ANOMALOUS alert row using parameterized SQL.

    Returns True if inserted, False if skipped due to duplicate (source, window_start, window_end)
    or optional same-(detection_type, src_ip, dst_ip) cooldown window.
    """
    prediction = str(alert.get("prediction", "")).strip()
    if prediction != "ANOMALOUS":
        raise ValueError(f"Only ANOMALOUS windows may be stored as alerts (got '{prediction}').")

    severity = str(alert.get("severity") or "MEDIUM").strip().upper()
    if severity not in VALID_SEVERITIES:
        raise ValueError(f"Invalid alert severity '{severity}'; expected one of {VALID_SEVERITIES}.")

    detection_type = str(alert.get("detection_type") or "ANOMALOUS_BEHAVIOR").strip()
    src_ip = str(alert.get("src_ip") or "").strip()
    dst_ip = str(alert.get("dst_ip") or "").strip()
    protocol = str(alert.get("protocol") or "").strip()
    reason = str(alert.get("reason") or alert.get("detection_reason") or "ML IsolationForest anomaly").strip()

    if ensure_schema:
        init_alerts_db(db_path)
    created_ts = str(alert.get("timestamp") or utc_now_iso())
    win_start = str(alert["window_start"])

    try:
        with closing(_connect(db_path)) as conn:
            with conn:
                if dedup_cooldown_seconds > 0 and src_ip and dst_ip:
                    cur_epoch = _parse_iso_epoch(win_start)
                    if cur_epoch is not None:
                        recent = conn.execute(
                            """
                            SELECT window_start FROM alerts
                            WHERE detection_type = ? AND src_ip = ? AND dst_ip = ?
                            ORDER BY id DESC LIMIT 1;
                            """,
                            (detection_type, src_ip, dst_ip),
                        ).fetchone()
                        if recent is not None:
                            prev_epoch = _parse_iso_epoch(str(recent["window_start"]))
                            if prev_epoch is not None and abs(cur_epoch - prev_epoch) <= dedup_cooldown_seconds:
                                return False

                params = (
                    created_ts,
                    win_start,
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
                    severity,
                    detection_type,
                    src_ip,
                    dst_ip,
                    protocol,
                    reason,
                )
                cur = conn.execute(INSERT_ALERT_SQL, params)
                return cur.rowcount > 0
    except sqlite3.Error as exc:
        raise RuntimeError(f"Failed to save alert to '{db_path}': {exc}") from exc


def get_recent_alerts(
    limit: int = 20,
    db_path: Path = DEFAULT_ALERTS_DB,
    severity: str | None = None,
    detection_type: str | None = None,
) -> list[dict]:
    """Retrieve the most recent stored alerts, newest first, with optional severity/type filters."""
    if limit <= 0:
        raise ValueError("limit must be a positive integer.")

    clauses: list[str] = []
    params: list[object] = []
    if severity is not None:
        sev_norm = severity.strip().upper()
        if sev_norm not in VALID_SEVERITIES:
            raise ValueError(f"Invalid severity filter '{severity}'; expected one of {VALID_SEVERITIES}.")
        clauses.append("severity = ?")
        params.append(sev_norm)

    if detection_type is not None:
        clauses.append("detection_type = ?")
        params.append(detection_type.strip().upper())

    where_sql = f"WHERE {' AND '.join(clauses)}" if clauses else ""
    query = f"SELECT {BASE_SELECT_COLUMNS} FROM alerts {where_sql} ORDER BY id DESC LIMIT ?;"
    params.append(int(limit))

    init_alerts_db(db_path)
    try:
        with closing(_connect(db_path)) as conn:
            rows = conn.execute(query, tuple(params)).fetchall()
            return [dict(r) for r in rows]
    except sqlite3.Error as exc:
        raise RuntimeError(f"Failed to query alerts from '{db_path}': {exc}") from exc
