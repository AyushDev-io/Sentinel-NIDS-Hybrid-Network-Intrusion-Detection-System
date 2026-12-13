"""Structured JSON-lines logging and persistent monitoring statistics for NIDS."""

from __future__ import annotations

import json
import logging
from datetime import datetime, timezone
from logging.handlers import RotatingFileHandler
from pathlib import Path
from typing import Any

DEFAULT_LOG_PATH = Path("logs/nids.log")
DEFAULT_STATS_PATH = Path("reports/monitoring_stats.json")

SEVERITY_KEYS = ("LOW", "MEDIUM", "HIGH", "CRITICAL")


def utc_now_iso() -> str:
    """Return current UTC timestamp in ISO-8601 format."""
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def default_monitoring_stats() -> dict[str, Any]:
    """Return an empty initialized monitoring statistics dictionary."""
    return {
        "total_runs": 0,
        "total_rows_read": 0,
        "total_skipped_rows": 0,
        "total_windows_processed": 0,
        "total_anomalous_windows": 0,
        "total_alerts_saved": 0,
        "total_duplicates_skipped": 0,
        "total_errors": 0,
        "alerts_by_severity": {k: 0 for k in SEVERITY_KEYS},
        "alerts_by_type": {},
        "last_run_utc": None,
        "last_source": None,
        "last_elapsed_ms": 0.0,
        "last_rows_per_sec": 0.0,
    }


def log_event(
    event_type: str,
    level: str,
    message: str,
    log_path: Path = DEFAULT_LOG_PATH,
    **fields: Any,
) -> dict[str, Any]:
    """
    Append a structured JSON log record to `log_path` using RotatingFileHandler.

    Closes the handler after emission so Windows test cleanup never hits locked file handles.
    """
    log_path.parent.mkdir(parents=True, exist_ok=True)
    record: dict[str, Any] = {
        "timestamp_utc": utc_now_iso(),
        "level": level.upper(),
        "event_type": event_type,
        "message": message,
        **fields,
    }
    payload = json.dumps(record, default=str)

    logger = logging.getLogger(f"nids.monitor.{log_path.resolve()}")
    logger.setLevel(logging.INFO)
    logger.propagate = False

    handler = RotatingFileHandler(
        log_path,
        maxBytes=5 * 1024 * 1024,
        backupCount=3,
        encoding="utf-8",
    )
    handler.setFormatter(logging.Formatter("%(message)s"))
    logger.addHandler(handler)
    try:
        log_fn = getattr(logger, level.lower(), logger.info)
        log_fn(payload)
        handler.flush()
    finally:
        logger.removeHandler(handler)
        handler.close()

    return record


def load_monitoring_stats(stats_path: Path = DEFAULT_STATS_PATH) -> dict[str, Any]:
    """Load persisted monitoring statistics JSON, returning defaults if missing or corrupt."""
    base = default_monitoring_stats()
    if not stats_path.exists():
        return base
    try:
        loaded = json.loads(stats_path.read_text(encoding="utf-8"))
        if not isinstance(loaded, dict):
            return base
        for k, v in base.items():
            if k not in loaded:
                loaded[k] = v
        if not isinstance(loaded.get("alerts_by_severity"), dict):
            loaded["alerts_by_severity"] = {k: 0 for k in SEVERITY_KEYS}
        else:
            for k in SEVERITY_KEYS:
                loaded["alerts_by_severity"].setdefault(k, 0)
        if not isinstance(loaded.get("alerts_by_type"), dict):
            loaded["alerts_by_type"] = {}
        return loaded
    except (OSError, json.JSONDecodeError):
        return base


def _save_monitoring_stats(stats: dict[str, Any], stats_path: Path) -> None:
    stats_path.parent.mkdir(parents=True, exist_ok=True)
    stats_path.write_text(json.dumps(stats, indent=2), encoding="utf-8")


def record_run_stats(
    stats_path: Path,
    *,
    source: str,
    rows_read: int,
    skipped_rows: int,
    windows_processed: int,
    anomalous_count: int,
    alerts_saved: int,
    duplicates_skipped: int,
    elapsed_ms: float,
    severity_counts: dict[str, int] | None = None,
    type_counts: dict[str, int] | None = None,
) -> dict[str, Any]:
    """Update cumulative monitoring counters after a successful detection run."""
    stats = load_monitoring_stats(stats_path)
    stats["total_runs"] += 1
    stats["total_rows_read"] += int(rows_read)
    stats["total_skipped_rows"] += int(skipped_rows)
    stats["total_windows_processed"] += int(windows_processed)
    stats["total_anomalous_windows"] += int(anomalous_count)
    stats["total_alerts_saved"] += int(alerts_saved)
    stats["total_duplicates_skipped"] += int(duplicates_skipped)

    if severity_counts:
        for sev, cnt in severity_counts.items():
            if sev in stats["alerts_by_severity"]:
                stats["alerts_by_severity"][sev] += int(cnt)

    if type_counts:
        for dtype, cnt in type_counts.items():
            stats["alerts_by_type"][dtype] = int(stats["alerts_by_type"].get(dtype, 0)) + int(cnt)

    elapsed_sec = max(elapsed_ms / 1000.0, 1e-6)
    stats["last_run_utc"] = utc_now_iso()
    stats["last_source"] = str(source)
    stats["last_elapsed_ms"] = round(float(elapsed_ms), 3)
    stats["last_rows_per_sec"] = round(float(rows_read) / elapsed_sec, 2)

    _save_monitoring_stats(stats, stats_path)
    return stats


def record_error_stats(stats_path: Path) -> dict[str, Any]:
    """Increment total error count in monitoring statistics."""
    stats = load_monitoring_stats(stats_path)
    stats["total_errors"] += 1
    stats["last_run_utc"] = utc_now_iso()
    _save_monitoring_stats(stats, stats_path)
    return stats
