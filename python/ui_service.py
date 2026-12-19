"""Backend Integration Service bridging Streamlit UI to NIDS detection and telemetry modules."""

from __future__ import annotations

import json
import sqlite3
import subprocess
import threading
import time
from collections import deque
from contextlib import closing
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

import pandas as pd

try:
    from python.advanced_detection import DEFAULT_CONFIG as DETECTION_RULE_CONFIG
    from python.alert_storage import (
        ALERT_COLUMNS,
        DEFAULT_ALERTS_DB,
        VALID_SEVERITIES,
        init_alerts_db,
        utc_now_iso,
    )
    from python.live_capture import (
        BaseCaptureSource,
        PcapReplayStreamSource,
        probe_capture_capabilities,
        select_capture_source,
    )
    from python.main import run_detection_and_alerting
    from python.monitoring import (
        DEFAULT_LOG_PATH,
        DEFAULT_STATS_PATH,
        load_monitoring_stats,
        log_event,
    )
    from python.common import (
        build_eth_ipv4_icmp,
        build_eth_ipv4_tcp,
        build_eth_ipv4_udp,
        write_pcap,
    )
    from python.multilevel_detector import FlowRuleConfig
    from python.predict import load_model_artifacts
    from python.reliability import PASSIVE_MODE_ONLY, get_system_resource_usage
    from python.streaming_pipeline import StreamingDetectionRunner
except ModuleNotFoundError:
    from advanced_detection import DEFAULT_CONFIG as DETECTION_RULE_CONFIG
    from alert_storage import (
        ALERT_COLUMNS,
        DEFAULT_ALERTS_DB,
        VALID_SEVERITIES,
        init_alerts_db,
        utc_now_iso,
    )
    from live_capture import (
        BaseCaptureSource,
        PcapReplayStreamSource,
        probe_capture_capabilities,
        select_capture_source,
    )
    from main import run_detection_and_alerting
    from monitoring import (
        DEFAULT_LOG_PATH,
        DEFAULT_STATS_PATH,
        load_monitoring_stats,
        log_event,
    )
    from common import (
        build_eth_ipv4_icmp,
        build_eth_ipv4_tcp,
        build_eth_ipv4_udp,
        write_pcap,
    )
    from multilevel_detector import FlowRuleConfig
    from predict import load_model_artifacts
    from reliability import PASSIVE_MODE_ONLY, get_system_resource_usage
    from streaming_pipeline import StreamingDetectionRunner

ALERTS_COLUMNS = list(ALERT_COLUMNS)


@dataclass(frozen=True)
class NidsPaths:
    """Resolved workspace paths consumed across frontend views without hardcoding cwd."""

    root_dir: Path
    db_path: Path
    models_dir: Path
    stats_path: Path
    status_path: Path
    log_path: Path
    pcap_bin_path: Path
    model_report_path: Path
    traffic_summary_path: Path
    sample_pcap_path: Path
    sample_csv_path: Path


def get_default_paths(root_dir: Path | None = None) -> NidsPaths:
    """Return canonical NidsPaths anchored at the repository root."""
    root = Path(root_dir) if root_dir is not None else Path(__file__).resolve().parent.parent
    return NidsPaths(
        root_dir=root,
        db_path=root / DEFAULT_ALERTS_DB,
        models_dir=root / "models",
        stats_path=root / DEFAULT_STATS_PATH,
        status_path=root / "reports" / "live_status.json",
        log_path=root / DEFAULT_LOG_PATH,
        pcap_bin_path=root / "build" / "pcap_analyzer.exe",
        model_report_path=root / "reports" / "model_comparison_results.json",
        traffic_summary_path=root / "data" / "output" / "traffic_summary.json",
        sample_pcap_path=root / "data" / "input" / "sample.pcap",
        sample_csv_path=root / "data" / "output" / "packets.csv",
    )


def _read_json_safe(path: Path, default: Any) -> Any:
    if not path.exists():
        return default
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return default


def _parse_utc_epoch(ts_str: str | None) -> float | None:
    if not ts_str or not isinstance(ts_str, str):
        return None
    try:
        cleaned = ts_str.strip().replace("Z", "+00:00")
        return datetime.fromisoformat(cleaned).timestamp()
    except (ValueError, TypeError):
        return None


def _safe_int(value: Any, default: int = 0) -> int:
    try:
        return int(value)
    except (TypeError, ValueError):
        return default


def _safe_float(value: Any, default: float = 0.0) -> float:
    try:
        val = float(value)
        return val if val == val else default
    except (TypeError, ValueError):
        return default


def read_live_status_safe(status_path: Path) -> tuple[dict[str, Any], dict[str, Any]]:
    """
    Read and sanitize live_status.json safely, enforcing bounded telemetry caps.

    Handles missing, empty, or malformed JSON files gracefully without raising.
    """
    base_status: dict[str, Any] = {
        "capture_status": "idle",
        "recent_windows": [],
        "protocol_counts": {},
        "recent_flows": [],
    }
    path = Path(status_path)
    if not path.exists():
        return base_status, {
            "status": "missing",
            "message": f"Live telemetry file '{path.name}' has not been created yet.",
            "updated_at_utc": None,
            "age_seconds": None,
        }

    try:
        raw_text = path.read_text(encoding="utf-8")
    except OSError as exc:
        return base_status, {
            "status": "io_error",
            "message": f"Unable to read live telemetry file: {exc}",
            "updated_at_utc": None,
            "age_seconds": None,
        }

    if not raw_text.strip():
        return base_status, {
            "status": "empty",
            "message": "Live telemetry file is empty.",
            "updated_at_utc": None,
            "age_seconds": None,
        }

    try:
        loaded = json.loads(raw_text)
    except json.JSONDecodeError as exc:
        return base_status, {
            "status": "malformed",
            "message": f"Malformed live telemetry JSON ignored ({exc.msg}).",
            "updated_at_utc": None,
            "age_seconds": None,
        }

    if not isinstance(loaded, dict):
        return base_status, {
            "status": "malformed",
            "message": "Malformed live telemetry payload (expected JSON object).",
            "updated_at_utc": None,
            "age_seconds": None,
        }

    sanitized = dict(loaded)
    raw_windows = loaded.get("recent_windows")
    clean_windows: list[dict[str, Any]] = []
    if isinstance(raw_windows, list):
        for item in raw_windows[-120:]:
            if isinstance(item, dict):
                clean_windows.append(item)
    sanitized["recent_windows"] = clean_windows

    raw_flows = loaded.get("recent_flows")
    clean_flows: list[dict[str, Any]] = []
    if isinstance(raw_flows, list):
        for item in raw_flows[-25:]:
            if isinstance(item, dict):
                clean_flows.append(item)
    sanitized["recent_flows"] = clean_flows

    raw_protos = loaded.get("protocol_counts")
    clean_protos: dict[str, int] = {}
    if isinstance(raw_protos, dict):
        for key, val in raw_protos.items():
            cnt = _safe_int(val, -1)
            if cnt >= 0:
                clean_protos[str(key).upper()] = cnt
    sanitized["protocol_counts"] = clean_protos

    updated_utc = loaded.get("updated_at_utc") if isinstance(loaded.get("updated_at_utc"), str) else None
    epoch = _parse_utc_epoch(updated_utc)
    age_s = max(0.0, datetime.now(timezone.utc).timestamp() - epoch) if epoch is not None else None

    return sanitized, {
        "status": "ok",
        "message": None,
        "updated_at_utc": updated_utc,
        "age_seconds": round(age_s, 1) if age_s is not None else None,
    }


def parse_detection_layers(reason: str | None, source: str = "") -> list[str]:
    """
    Extract verified detection-layer labels from persisted alert reason text.

    Does not fabricate layer activations or confidence metrics when absent.
    """
    text = str(reason or "").strip()
    layers: list[str] = []
    if "L1_FLOW" in text:
        layers.append("L1 Flow")
    if "L2_WINDOW" in text:
        layers.append("L2 Window ML")
    if "L3_CORRELATION" in text:
        layers.append("L3 Temporal")
    if layers:
        return layers

    lowered = text.lower()
    if "temporally correlated" in lowered:
        return ["L2 Window ML", "Batch Temporal"]
    if "isolationforest" in lowered or "ml " in lowered:
        return ["L2 Window ML"]
    if any(tok in lowered for tok in ("flood pattern", "port scan", "brute-force", "burst")):
        return ["L2 Behavioral Rules"]
    if source:
        return ["Detection Pipeline"]
    return ["Unknown Layer"]


def load_recent_log_events(log_path: Path, *, limit: int = 100) -> tuple[list[dict[str, Any]], dict[str, Any]]:
    """Read tail JSON-lines events from logs/nids.log safely without loading large logs."""
    path = Path(log_path)
    if not path.exists():
        return [], {"exists": False, "error_count": 0, "warning_count": 0, "malformed_lines": 0, "total_read": 0}

    tail_lines: deque[str] = deque(maxlen=max(1, int(limit)))
    try:
        with path.open("r", encoding="utf-8", errors="replace") as f:
            for line in f:
                if line.strip():
                    tail_lines.append(line.strip())
    except OSError as exc:
        return [], {
            "exists": True,
            "error_count": 1,
            "warning_count": 0,
            "malformed_lines": 0,
            "total_read": 0,
            "read_error": str(exc),
        }

    events: list[dict[str, Any]] = []
    malformed = 0
    errors = 0
    warnings = 0
    for raw in reversed(tail_lines):
        try:
            obj = json.loads(raw)
        except json.JSONDecodeError:
            malformed += 1
            continue
        if not isinstance(obj, dict):
            malformed += 1
            continue
        lvl = str(obj.get("level", "INFO")).upper()
        if lvl == "ERROR":
            errors += 1
        elif lvl == "WARNING":
            warnings += 1
        events.append(obj)

    return events, {
        "exists": True,
        "error_count": errors,
        "warning_count": warnings,
        "malformed_lines": malformed,
        "total_read": len(events),
    }


def evaluate_detection_engine_status(
    *,
    model_info: dict[str, Any],
    live_status: dict[str, Any],
    telemetry_meta: dict[str, Any],
    caps: dict[str, Any],
    is_session_running: bool,
    db_meta: dict[str, Any] | None = None,
    mon_stats: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Compute honest operational statuses for L1, L2, L3, Packet Capture, and overall engine health."""
    live_cap = live_status.get("capture") if isinstance(live_status.get("capture"), dict) else {}
    live_running = bool(is_session_running) or bool(live_cap.get("running", False)) or (
        live_status.get("capture_status") == "running"
    )
    cap_mode = str(live_cap.get("mode", "") or "")
    cap_errors = _safe_int(live_cap.get("capture_errors", 0))
    last_cap_err = live_cap.get("last_error")

    l1_cfg = FlowRuleConfig()
    models_ok = bool(model_info.get("models_available", False))
    npcap_ok = bool(caps.get("npcap_installed", False))
    raw_ok = bool(caps.get("raw_socket_available", False))

    if live_running:
        if cap_mode in {"npcap_live", "raw_socket_live"}:
            cap_label = "Active (Live NIC)"
        else:
            cap_label = "Active (PCAP Replay)"
        cap_state = "healthy" if cap_errors == 0 else "warning"
    elif npcap_ok or raw_ok:
        cap_label = "Standby (NIC Ready)"
        cap_state = "standby"
    else:
        cap_label = "Standby (Replay Only)"
        cap_state = "standby"

    if not models_ok:
        l2_label = "Error (Models Missing)"
        l2_state = "error"
    elif live_running:
        l2_label = "Active (Scoring)"
        l2_state = "healthy"
    else:
        l2_label = "Standby (Verified)" if model_info.get("sha256_verified") else "Standby (Loaded)"
        l2_state = "healthy"

    l1_label = "Active" if live_running else "Standby (Ready)"
    l3_label = "Active" if live_running else "Standby (Ready)"

    components = [
        {
            "id": "L1",
            "name": "L1 Flow Rules",
            "status": l1_label,
            "state": "healthy" if live_running else "standby",
            "detail": f"SYN>={l1_cfg.syn_flood_min_syn}, Flow>={int(l1_cfg.flow_flood_min_pps)} pkt/s",
        },
        {
            "id": "L2",
            "name": "L2 Window ML",
            "status": l2_label,
            "state": l2_state,
            "detail": f"{model_info.get('algorithm', 'IsolationForest')} ({model_info.get('feature_count', 0)}f)"
            if models_ok
            else str(model_info.get("error") or "Artifacts unavailable"),
        },
        {
            "id": "L3",
            "name": "L3 Temporal Correlation",
            "status": l3_label,
            "state": "healthy" if live_running else "standby",
            "detail": "5-window horizon (>=12 ports)",
        },
        {
            "id": "CAP",
            "name": "Packet Capture",
            "status": cap_label,
            "state": cap_state,
            "detail": (
                f"{cap_mode or caps.get('recommended_mode', 'fallback_pcap_stream')}"
                + (f" · Errors: {cap_errors}" if cap_errors else "")
            ),
        },
    ]

    # Deterministic health score from real verifiable subsystem checks (no fake numbers)
    checks_passed = 0
    total_checks = 4
    if models_ok:
        checks_passed += 1
    if db_meta is None or db_meta.get("status") in {"ok", "missing_database", "missing_table"}:
        checks_passed += 1
    if telemetry_meta.get("status") in {"ok", "missing"}:
        checks_passed += 1
    if cap_errors == 0 and not last_cap_err:
        checks_passed += 1

    health_pct = int(round((checks_passed / total_checks) * 100))
    total_mon_errors = _safe_int((mon_stats or {}).get("total_errors", 0))

    if not models_ok:
        overall_label = "DEGRADED"
        overall_sub = str(model_info.get("error") or "Model artifacts unavailable")
        overall_state = "error"
    elif telemetry_meta.get("status") == "malformed":
        overall_label = "DEGRADED"
        overall_sub = str(telemetry_meta.get("message") or "Malformed live telemetry")
        overall_state = "warning"
    elif cap_errors > 0 or total_mon_errors > 0:
        overall_label = "ATTENTION"
        overall_sub = f"{cap_errors} capture error(s), {total_mon_errors} pipeline error(s)"
        overall_state = "warning"
    elif live_running:
        overall_label = "HEALTHY"
        overall_sub = "All detection layers active"
        overall_state = "healthy"
    else:
        overall_label = "STANDBY"
        overall_sub = "Models verified; awaiting capture stream"
        overall_state = "healthy"

    return {
        "overall_label": overall_label,
        "overall_sub": overall_sub,
        "overall_state": overall_state,
        "health_pct": health_pct,
        "components": components,
        "live_running": live_running,
    }


def _connect_ro(db_path: Path) -> sqlite3.Connection:
    ro_uri = f"{Path(db_path).resolve().as_uri()}?mode=ro"
    return sqlite3.connect(ro_uri, uri=True)


def _inspect_alerts_table(db_path: Path) -> tuple[bool, bool, str | None]:
    """Check DB presence and alerts table existence without mutating a missing file."""
    if not db_path.exists():
        return False, False, f"Alerts database not found at '{db_path}'."
    try:
        with closing(_connect_ro(db_path)) as conn:
            row = conn.execute(
                "SELECT name FROM sqlite_master WHERE type='table' AND name='alerts';"
            ).fetchone()
            if row is None:
                return True, False, f"Database '{db_path}' exists but has no 'alerts' table yet."
            return True, True, None
    except sqlite3.Error as exc:
        return True, False, f"Failed to inspect SQLite database '{db_path}': {exc}"


def _unavailable_db_status(db_exists: bool, issue: str | None) -> str:
    if not db_exists:
        return "missing_database"
    if issue and "Failed to inspect SQLite database" in issue:
        return "db_error"
    return "missing_table"


def _layer_sql_clause(layer: str) -> tuple[str, list[Any]] | None:
    """Build a parameterized SQL clause matching parse_detection_layers() semantics."""
    norm = layer.strip()
    if not norm or norm == "ALL":
        return None
    mapping = {
        "L1 Flow": ("reason LIKE ?", ["%L1_FLOW%"]),
        "L2 Window ML": (
            "(reason LIKE ? OR LOWER(reason) LIKE ? OR LOWER(reason) LIKE ?)",
            ["%L2_WINDOW%", "%isolationforest%", "%temporally correlated%"],
        ),
        "L3 Temporal": ("reason LIKE ?", ["%L3_CORRELATION%"]),
        "L2 Behavioral Rules": (
            "(reason NOT LIKE ? AND reason NOT LIKE ? AND reason NOT LIKE ? AND "
            "(LOWER(reason) LIKE ? OR LOWER(reason) LIKE ? OR LOWER(reason) LIKE ? OR LOWER(reason) LIKE ?))",
            ["%L1_FLOW%", "%L2_WINDOW%", "%L3_CORRELATION%", "%flood pattern%", "%port scan%", "%brute-force%", "%burst%"],
        ),
        "Batch Temporal": (
            "(reason NOT LIKE ? AND reason NOT LIKE ? AND reason NOT LIKE ? AND LOWER(reason) LIKE ?)",
            ["%L1_FLOW%", "%L2_WINDOW%", "%L3_CORRELATION%", "%temporally correlated%"],
        ),
    }
    if norm in mapping:
        return mapping[norm]
    return ("LOWER(reason) LIKE ?", [f"%{norm.lower()}%"])


def compute_time_bounds(preset: str, *, reference_utc: str | None = None) -> tuple[str | None, str | None]:
    """Convert preset time-range selection into UTC ISO-8601 (time_from, time_to) bounds."""
    norm = str(preset or "All Time").strip()
    deltas = {
        "Last 15 min": timedelta(minutes=15),
        "Last 1 hour": timedelta(hours=1),
        "Last 6 hours": timedelta(hours=6),
        "Last 24 hours": timedelta(hours=24),
        "Last 7 days": timedelta(days=7),
    }
    delta = deltas.get(norm)
    if delta is None:
        return None, None
    ref_epoch = _parse_utc_epoch(reference_utc)
    anchor = datetime.fromtimestamp(ref_epoch, tz=timezone.utc) if ref_epoch is not None else datetime.now(timezone.utc)
    start_dt = anchor - delta
    return start_dt.strftime("%Y-%m-%dT%H:%M:%SZ"), None


def get_alerts_watermark(db_path: Path) -> dict[str, Any]:
    """Fetch O(1)/indexed max alert ID, row count, and latest timestamp without scanning full rows."""
    db_exists, table_exists, issue = _inspect_alerts_table(Path(db_path))
    if not db_exists or not table_exists:
        return {
            "db_exists": db_exists,
            "table_exists": table_exists,
            "status": _unavailable_db_status(db_exists, issue),
            "message": issue,
            "max_id": 0,
            "total_count": 0,
            "latest_timestamp": None,
        }
    try:
        with closing(_connect_ro(db_path)) as conn:
            row = conn.execute(
                "SELECT COALESCE(MAX(id), 0), COUNT(*), MAX(timestamp) FROM alerts;"
            ).fetchone()
        return {
            "db_exists": True,
            "table_exists": True,
            "status": "ok",
            "message": None,
            "max_id": int(row[0] or 0),
            "total_count": int(row[1] or 0),
            "latest_timestamp": str(row[2]) if row[2] is not None else None,
        }
    except sqlite3.Error as exc:
        return {
            "db_exists": True,
            "table_exists": False,
            "status": "db_error",
            "message": f"SQLite watermark error: {exc}",
            "max_id": 0,
            "total_count": 0,
            "latest_timestamp": None,
        }


def get_alert_severity_counts(db_path: Path) -> dict[str, Any]:
    """Compute exact persisted severity counts from SQLite using idx_alerts_severity."""
    counts = {s: 0 for s in VALID_SEVERITIES}
    db_exists, table_exists, issue = _inspect_alerts_table(Path(db_path))
    if not db_exists or not table_exists:
        return {
            "status": _unavailable_db_status(db_exists, issue),
            "message": issue,
            "total": 0,
            "by_severity": counts,
        }
    try:
        with closing(_connect_ro(db_path)) as conn:
            rows = conn.execute(
                "SELECT UPPER(severity) AS sev, COUNT(*) AS cnt FROM alerts GROUP BY UPPER(severity);"
            ).fetchall()
        total = 0
        for sev_val, cnt_val in rows:
            sev_key = str(sev_val or "").upper()
            cnt_int = int(cnt_val or 0)
            total += cnt_int
            if sev_key in counts:
                counts[sev_key] = cnt_int
        return {
            "status": "ok",
            "message": None,
            "total": total,
            "by_severity": counts,
        }
    except sqlite3.Error as exc:
        return {
            "status": "db_error",
            "message": f"SQLite aggregation error: {exc}",
            "total": 0,
            "by_severity": counts,
        }


def query_alerts_dataframe(
    db_path: Path,
    *,
    severity: str | None = None,
    detection_type: str | None = None,
    protocol: str | None = None,
    layer: str | None = None,
    src_ip: str = "",
    dst_ip: str = "",
    time_from: str | None = None,
    time_to: str | None = None,
    search_text: str = "",
    after_id: int | None = None,
    limit: int = 500,
) -> tuple[pd.DataFrame, dict[str, Any]]:
    """
    Query alerts from the primary SQLite database safely.

    Supports severity, category, protocol, detection layer, source/destination IP,
    UTC time-range, free-text search, and incremental after_id retrieval.
    Handles missing or corrupt databases gracefully without creating duplicate DBs.
    """
    if limit <= 0:
        raise ValueError("limit must be a positive integer.")

    db_exists, table_exists, issue = _inspect_alerts_table(Path(db_path))
    if not db_exists or not table_exists:
        return pd.DataFrame(columns=ALERTS_COLUMNS), {
            "db_exists": db_exists,
            "table_exists": table_exists,
            "status": _unavailable_db_status(db_exists, issue),
            "message": issue,
            "total_matching": 0,
            "max_id": 0,
        }

    clauses: list[str] = []
    params: list[Any] = []

    if after_id is not None and int(after_id) > 0:
        clauses.append("id > ?")
        params.append(int(after_id))

    if severity and severity != "ALL":
        sev = severity.strip().upper()
        if sev not in VALID_SEVERITIES:
            raise ValueError(f"Invalid severity '{severity}'; expected one of {VALID_SEVERITIES}.")
        clauses.append("UPPER(severity) = ?")
        params.append(sev)

    if detection_type and detection_type != "ALL":
        clauses.append("UPPER(detection_type) = ?")
        params.append(detection_type.strip().upper())

    if protocol and protocol != "ALL":
        clauses.append("UPPER(protocol) = ?")
        params.append(protocol.strip().upper())

    if layer and layer != "ALL":
        layer_clause = _layer_sql_clause(layer)
        if layer_clause is not None:
            sql_frag, sql_params = layer_clause
            clauses.append(sql_frag)
            params.extend(sql_params)

    clean_src = (src_ip or "").strip()
    if clean_src:
        clauses.append("src_ip LIKE ?")
        params.append(f"%{clean_src}%")

    clean_dst = (dst_ip or "").strip()
    if clean_dst:
        clauses.append("dst_ip LIKE ?")
        params.append(f"%{clean_dst}%")

    clean_t_from = (time_from or "").strip()
    if clean_t_from:
        clauses.append("timestamp >= ?")
        params.append(clean_t_from)

    clean_t_to = (time_to or "").strip()
    if clean_t_to:
        clauses.append("timestamp <= ?")
        params.append(clean_t_to)

    clean_search = (search_text or "").strip()
    if clean_search:
        like_term = f"%{clean_search}%"
        clauses.append(
            "(src_ip LIKE ? OR dst_ip LIKE ? OR reason LIKE ? OR detection_type LIKE ? OR source LIKE ?)"
        )
        params.extend([like_term, like_term, like_term, like_term, like_term])

    where_sql = f"WHERE {' AND '.join(clauses)}" if clauses else ""
    cols_sql = ", ".join(ALERTS_COLUMNS)
    query_sql = f"SELECT {cols_sql} FROM alerts {where_sql} ORDER BY id DESC LIMIT ?;"
    count_sql = f"SELECT COUNT(*), COALESCE(MAX(id), 0) FROM alerts {where_sql};"

    try:
        with closing(_connect_ro(db_path)) as conn:
            conn.row_factory = sqlite3.Row
            agg_row = conn.execute(count_sql, tuple(params)).fetchone()
            total_matching = int(agg_row[0] or 0)
            max_id = int(agg_row[1] or 0)
            rows = conn.execute(query_sql, tuple([*params, int(limit)])).fetchall()
        df = pd.DataFrame([dict(r) for r in rows], columns=ALERTS_COLUMNS)
        return df, {
            "db_exists": True,
            "table_exists": True,
            "status": "ok",
            "message": None,
            "total_matching": total_matching,
            "max_id": max_id,
        }
    except sqlite3.Error as exc:
        return pd.DataFrame(columns=ALERTS_COLUMNS), {
            "db_exists": True,
            "table_exists": False,
            "status": "db_error",
            "message": f"SQLite query error: {exc}",
            "total_matching": 0,
            "max_id": 0,
        }


def query_alerts_incremental(
    db_path: Path,
    *,
    cached_df: pd.DataFrame | None = None,
    last_seen_id: int = 0,
    cached_total_rows: int = 0,
    cached_total_matching: int = 0,
    cached_filter_sig: tuple[Any, ...] | None = None,
    watermark: dict[str, Any] | None = None,
    severity: str | None = None,
    detection_type: str | None = None,
    protocol: str | None = None,
    layer: str | None = None,
    src_ip: str = "",
    dst_ip: str = "",
    time_from: str | None = None,
    time_to: str | None = None,
    search_text: str = "",
    limit: int = 250,
) -> tuple[pd.DataFrame, dict[str, Any], dict[str, Any]]:
    """
    Incrementally fetch only newly appended alerts (`id > last_seen_id`) when filters
    and historical rows are unchanged, falling back to a full filtered query otherwise.
    """
    filter_sig = (
        severity or "ALL",
        detection_type or "ALL",
        protocol or "ALL",
        layer or "ALL",
        (src_ip or "").strip(),
        (dst_ip or "").strip(),
        (time_from or "").strip(),
        (time_to or "").strip(),
        (search_text or "").strip(),
        int(limit),
    )

    watermark = watermark if watermark is not None else get_alerts_watermark(db_path)
    if watermark["status"] != "ok":
        return (
            pd.DataFrame(columns=ALERTS_COLUMNS),
            {
                "db_exists": watermark["db_exists"],
                "table_exists": watermark["table_exists"],
                "status": watermark["status"],
                "message": watermark["message"],
                "total_matching": 0,
                "max_id": 0,
            },
            {"mode": "error", "new_ids": [], "watermark": watermark, "filter_sig": filter_sig},
        )

    cur_max_id = int(watermark["max_id"])
    cur_total_rows = int(watermark["total_count"])

    can_incremental = (
        cached_df is not None
        and cached_filter_sig == filter_sig
        and last_seen_id > 0
        and cur_total_rows >= cached_total_rows
        and cur_max_id >= last_seen_id
    )

    if can_incremental and cur_max_id == last_seen_id and cur_total_rows == cached_total_rows:
        return (
            cached_df,
            {
                "db_exists": True,
                "table_exists": True,
                "status": "ok",
                "message": None,
                "total_matching": cached_total_matching,
                "max_id": cur_max_id,
            },
            {"mode": "cached", "new_ids": [], "watermark": watermark, "filter_sig": filter_sig},
        )

    if can_incremental and cur_max_id > last_seen_id:
        delta_df, delta_meta = query_alerts_dataframe(
            db_path,
            severity=severity,
            detection_type=detection_type,
            protocol=protocol,
            layer=layer,
            src_ip=src_ip,
            dst_ip=dst_ip,
            time_from=time_from,
            time_to=time_to,
            search_text=search_text,
            after_id=last_seen_id,
            limit=limit,
        )
        if delta_meta.get("status") != "ok":
            return delta_df, delta_meta, {"mode": "error", "new_ids": [], "watermark": watermark, "filter_sig": filter_sig}

        if delta_df.empty:
            return (
                cached_df,
                {
                    "db_exists": True,
                    "table_exists": True,
                    "status": "ok",
                    "message": None,
                    "total_matching": cached_total_matching,
                    "max_id": cur_max_id,
                },
                {"mode": "incremental_empty", "new_ids": [], "watermark": watermark, "filter_sig": filter_sig},
            )

        new_ids = [int(x) for x in delta_df["id"].tolist()]
        merged = pd.concat([delta_df, cached_df], ignore_index=True)
        merged = merged.drop_duplicates(subset=["id"], keep="first").sort_values("id", ascending=False).head(limit).reset_index(drop=True)
        return (
            merged,
            {
                "db_exists": True,
                "table_exists": True,
                "status": "ok",
                "message": None,
                "total_matching": int(cached_total_matching) + int(delta_meta.get("total_matching", len(delta_df))),
                "max_id": cur_max_id,
            },
            {"mode": "incremental", "new_ids": new_ids, "watermark": watermark, "filter_sig": filter_sig},
        )

    full_df, full_meta = query_alerts_dataframe(
        db_path,
        severity=severity,
        detection_type=detection_type,
        protocol=protocol,
        layer=layer,
        src_ip=src_ip,
        dst_ip=dst_ip,
        time_from=time_from,
        time_to=time_to,
        search_text=search_text,
        limit=limit,
    )
    return (
        full_df,
        full_meta,
        {"mode": "full", "new_ids": [], "watermark": watermark, "filter_sig": filter_sig},
    )


def check_models_status(models_dir: Path) -> dict[str, Any]:
    """Inspect active IsolationForest artifacts, SHA-256 verification, and v2 candidate models."""
    models_dir = Path(models_dir)
    info: dict[str, Any] = {
        "models_available": False,
        "error": None,
        "algorithm": "N/A",
        "feature_count": 0,
        "feature_columns": [],
        "window_seconds": 1.0,
        "threshold": 0.0,
        "trained_at_utc": None,
        "sha256_verified": False,
        "metadata": {},
        "v2_candidate_models": [],
    }
    try:
        _, _, meta = load_model_artifacts(models_dir, use_cache=True)
        info["models_available"] = True
        info["metadata"] = meta
        info["algorithm"] = str(meta.get("hyperparameters", {}).get("algorithm", "IsolationForest"))
        info["feature_columns"] = list(meta.get("feature_columns", []))
        info["feature_count"] = len(info["feature_columns"])
        info["window_seconds"] = float(meta.get("window_seconds", 1.0))
        info["threshold"] = float(meta.get("hyperparameters", {}).get("anomaly_score_threshold", 0.0))
        info["trained_at_utc"] = meta.get("trained_at_utc")
        info["sha256_verified"] = isinstance(meta.get("artifacts_sha256"), dict) and len(meta["artifacts_sha256"]) > 0
    except Exception as exc:
        info["error"] = str(exc)

    v2_dir = models_dir / "v2_candidates"
    if v2_dir.exists():
        for artifact in sorted(v2_dir.glob("*.joblib")):
            info["v2_candidate_models"].append(
                {
                    "name": artifact.name,
                    "size_kib": round(artifact.stat().st_size / 1024.0, 1),
                }
            )
    return info


def load_overview_telemetry(
    paths: NidsPaths,
    *,
    include_capabilities: bool = True,
    alerts_data: tuple[pd.DataFrame, dict[str, Any]] | None = None,
) -> dict[str, Any]:
    """Assemble overview dashboard metrics from existing DB, JSON telemetry, and model state."""
    mon_stats = load_monitoring_stats(paths.stats_path)
    live_status, telemetry_meta = read_live_status_safe(paths.status_path)

    if alerts_data is not None:
        alerts_df, db_meta = alerts_data
    else:
        alerts_df, db_meta = query_alerts_dataframe(paths.db_path, limit=1000)

    model_info = check_models_status(paths.models_dir)
    caps = probe_capture_capabilities() if include_capabilities else {}
    resources = get_system_resource_usage()

    by_severity = {s: 0 for s in VALID_SEVERITIES}
    by_type: dict[str, int] = {}
    by_protocol: dict[str, int] = {}
    top_sources: list[dict[str, Any]] = []

    if not alerts_df.empty:
        sev_counts = alerts_df["severity"].fillna("MEDIUM").str.upper().value_counts()
        for sev, cnt in sev_counts.items():
            if sev in by_severity:
                by_severity[sev] = int(cnt)
        by_type = {str(k): int(v) for k, v in alerts_df["detection_type"].fillna("UNKNOWN").value_counts().items()}
        by_protocol = {
            str(k or "OTHER"): int(v)
            for k, v in alerts_df["protocol"].replace("", "OTHER").fillna("OTHER").value_counts().items()
        }
        src_filtered = alerts_df[alerts_df["src_ip"].fillna("") != ""]
        if not src_filtered.empty:
            grp = (
                src_filtered.groupby("src_ip")
                .agg(
                    alert_count=("id", "count"),
                    last_seen=("timestamp", "max"),
                    peak_pps=("packets_per_second", "max"),
                    worst_score=("anomaly_score", "min"),
                )
                .sort_values("alert_count", ascending=False)
                .head(10)
                .reset_index()
            )
            top_sources = grp.to_dict(orient="records")

    live_cap = live_status.get("capture") if isinstance(live_status.get("capture"), dict) else {}
    live_running = bool(live_cap.get("running", False)) or live_status.get("capture_status") == "running"

    total_windows = int(mon_stats.get("total_windows_processed", 0))
    anomalous_windows = int(mon_stats.get("total_anomalous_windows", 0))
    if "windows_processed" in live_status:
        if live_running or total_windows == 0:
            total_windows = max(total_windows, _safe_int(live_status.get("windows_processed", 0)))
            anomalous_windows = max(anomalous_windows, _safe_int(live_status.get("anomalous_windows", 0)))
    benign_windows = max(0, total_windows - anomalous_windows)

    packets_processed = max(
        _safe_int(mon_stats.get("total_rows_read", 0)),
        _safe_int(live_cap.get("packets_captured", 0)),
    )
    if not alerts_df.empty:
        packets_processed = max(packets_processed, int(alerts_df["packet_count"].sum()))

    recent_windows = list(live_status.get("recent_windows") or [])
    recent_flows = list(live_status.get("recent_flows") or [])
    live_proto_counts = dict(live_status.get("protocol_counts") or {})
    protocol_source = "live_telemetry" if live_proto_counts else "none"
    if not live_proto_counts:
        traffic_summary = _read_json_safe(paths.traffic_summary_path, {})
        if isinstance(traffic_summary, dict) and traffic_summary:
            for key, label in (
                ("tcp_packets", "TCP"),
                ("udp_packets", "UDP"),
                ("icmp_packets", "ICMP"),
                ("other_packets", "OTHER"),
            ):
                val = _safe_int(traffic_summary.get(key, 0))
                if val > 0:
                    live_proto_counts[label] = val
            if live_proto_counts:
                protocol_source = "traffic_summary"
        if not live_proto_counts and not alerts_df.empty:
            tcp_sum = int(alerts_df["tcp_packet_count"].sum())
            udp_sum = int(alerts_df["udp_packet_count"].sum())
            total_sum = int(alerts_df["packet_count"].sum())
            other_sum = max(0, total_sum - tcp_sum - udp_sum)
            if tcp_sum > 0:
                live_proto_counts["TCP"] = tcp_sum
            if udp_sum > 0:
                live_proto_counts["UDP"] = udp_sum
            if other_sum > 0:
                live_proto_counts["OTHER"] = other_sum
            if live_proto_counts:
                protocol_source = "alerts_history"

    active_flows = _safe_int(live_status.get("active_flows", 0))
    if active_flows == 0 and recent_windows:
        active_flows = _safe_int(recent_windows[-1].get("active_flows", 0))
    if active_flows == 0 and recent_flows:
        active_flows = len(recent_flows)

    engine_health = evaluate_detection_engine_status(
        model_info=model_info,
        live_status=live_status,
        telemetry_meta=telemetry_meta,
        caps=caps,
        is_session_running=live_running,
        db_meta=db_meta,
        mon_stats=mon_stats,
    )

    if not model_info["models_available"]:
        op_status = "DEGRADED (MISSING MODELS)"
    elif live_running:
        mode = str(live_cap.get("mode", "unknown"))
        op_status = "ACTIVE LIVE CAPTURE" if mode in {"npcap_live", "raw_socket_live"} else "ACTIVE DEMO PCAP STREAM"
    elif db_meta["total_matching"] > 0 or recent_windows:
        op_status = "PASSIVE STANDBY (TELEMETRY READY)"
    else:
        op_status = "PASSIVE IDLE (NO ALERTS YET)"

    processing_rate_pps = _safe_float(live_status.get("throughput_pps", 0.0))
    if processing_rate_pps == 0.0 and not live_running:
        processing_rate_pps = _safe_float(mon_stats.get("last_rows_per_sec", 0.0))

    return {
        "operational_status": op_status,
        "passive_mode_only": PASSIVE_MODE_ONLY,
        "models_available": model_info["models_available"],
        "model_info": model_info,
        "db_meta": db_meta,
        "total_packets_processed": packets_processed,
        "active_flows": active_flows,
        "total_alerts": int(db_meta.get("total_matching", 0)),
        "critical_alerts": by_severity["CRITICAL"],
        "high_alerts": by_severity["HIGH"],
        "medium_alerts": by_severity["MEDIUM"],
        "low_alerts": by_severity["LOW"],
        "critical_high_alerts": by_severity["CRITICAL"] + by_severity["HIGH"],
        "total_windows": total_windows,
        "benign_windows": benign_windows,
        "anomalous_windows": anomalous_windows,
        "by_severity": by_severity,
        "by_type": by_type,
        "by_protocol": by_protocol,
        "protocol_counts": live_proto_counts,
        "protocol_source": protocol_source,
        "recent_windows": recent_windows,
        "recent_flows": recent_flows,
        "top_sources": top_sources,
        "recent_alerts": alerts_df.head(15),
        "all_alerts": alerts_df,
        "monitoring_stats": mon_stats,
        "live_status": live_status,
        "telemetry_meta": telemetry_meta,
        "engine_health": engine_health,
        "processing_rate_pps": round(processing_rate_pps, 2),
        "last_updated_utc": telemetry_meta.get("updated_at_utc") or mon_stats.get("last_run_utc"),
        "resources": resources,
        "capabilities": caps,
    }


def _format_comparison_rows(items: list[dict[str, Any]]) -> list[dict[str, Any]]:
    return [
        {
            "Model": item.get("model_name"),
            "Accuracy": round(float(item.get("accuracy", 0.0)), 4),
            "Precision": round(float(item.get("precision", 0.0)), 4),
            "Recall": round(float(item.get("recall", 0.0)), 4),
            "F1-Score": round(float(item.get("f1_score", 0.0)), 4),
            "FPR": round(float(item.get("false_positive_rate", 0.0)), 4),
            "FN": int(item.get("false_negatives", 0)),
        }
        for item in items
    ]


def load_analytics_data(
    paths: NidsPaths,
    *,
    alerts_data: tuple[pd.DataFrame, dict[str, Any]] | None = None,
) -> dict[str, Any]:
    """Prepare analytical breakdowns from SQLite alerts, traffic summary JSON, and model benchmark metrics."""
    if alerts_data is not None:
        alerts_df, db_meta = alerts_data
    else:
        alerts_df, db_meta = query_alerts_dataframe(paths.db_path, limit=5000)
    mon_stats = load_monitoring_stats(paths.stats_path)
    traffic_summary = _read_json_safe(paths.traffic_summary_path, {})
    model_cmp = _read_json_safe(paths.model_report_path, {})

    proto_counts: dict[str, int] = {}
    if not alerts_df.empty:
        tcp_sum = int(alerts_df["tcp_packet_count"].sum())
        udp_sum = int(alerts_df["udp_packet_count"].sum())
        total_sum = int(alerts_df["packet_count"].sum())
        other_sum = max(0, total_sum - tcp_sum - udp_sum)
        if tcp_sum > 0:
            proto_counts["TCP"] = tcp_sum
        if udp_sum > 0:
            proto_counts["UDP"] = udp_sum
        if other_sum > 0:
            proto_counts["ICMP / OTHER"] = other_sum
    elif isinstance(traffic_summary, dict) and traffic_summary:
        for key, label in (
            ("tcp_packets", "TCP"),
            ("udp_packets", "UDP"),
            ("icmp_packets", "ICMP"),
            ("other_packets", "OTHER"),
        ):
            val = int(traffic_summary.get(key, 0) or 0)
            if val > 0:
                proto_counts[label] = val

    window_cmp_rows = (
        _format_comparison_rows(model_cmp.get("window_comparison_day1_to_day2", []))
        if isinstance(model_cmp, dict)
        else []
    )
    flow_cmp_rows = (
        _format_comparison_rows(model_cmp.get("flow_comparison_day1_to_day2", []))
        if isinstance(model_cmp, dict)
        else []
    )

    total_win = int(mon_stats.get("total_windows_processed", 0))
    anom_win = int(mon_stats.get("total_anomalous_windows", 0))
    if not alerts_df.empty and total_win < len(alerts_df):
        anom_win = max(anom_win, len(alerts_df))
        total_win = max(total_win, anom_win)
    benign_win = max(0, total_win - anom_win)

    trends_df = pd.DataFrame()
    layer_counts: dict[str, int] = {}
    source_summary_df = pd.DataFrame()
    if not alerts_df.empty:
        trends_df = alerts_df.sort_values("id", ascending=True).copy()
        for reason_val, src_val in zip(trends_df["reason"].fillna(""), trends_df["source"].fillna("")):
            for lyr in parse_detection_layers(str(reason_val), str(src_val)):
                layer_counts[lyr] = layer_counts.get(lyr, 0) + 1
        src_filtered = trends_df[trends_df["src_ip"].fillna("") != ""]
        if not src_filtered.empty:
            source_summary_df = (
                src_filtered.groupby("src_ip")
                .agg(
                    alerts=("id", "count"),
                    critical_count=("severity", lambda s: int((s.str.upper() == "CRITICAL").sum())),
                    high_count=("severity", lambda s: int((s.str.upper() == "HIGH").sum())),
                    peak_pps=("packets_per_second", "max"),
                    worst_anomaly_score=("anomaly_score", "min"),
                    categories=("detection_type", lambda s: ", ".join(sorted(set(s.dropna().astype(str))))),
                    last_seen=("timestamp", "max"),
                )
                .sort_values(["alerts", "peak_pps"], ascending=[False, False])
                .reset_index()
            )

    return {
        "db_meta": db_meta,
        "alerts_df": alerts_df,
        "protocol_counts": proto_counts,
        "benign_windows": benign_win,
        "anomalous_windows": anom_win,
        "trends_df": trends_df,
        "layer_counts": layer_counts,
        "source_summary_df": source_summary_df,
        "window_model_comparison": pd.DataFrame(window_cmp_rows),
        "flow_model_comparison": pd.DataFrame(flow_cmp_rows),
        "monitoring_stats": mon_stats,
        "traffic_summary": traffic_summary,
    }


def get_system_inventory(paths: NidsPaths) -> dict[str, Any]:
    """Collect model, database, C++ analyzer, capture capability, telemetry, and error inventory."""
    model_info = check_models_status(paths.models_dir)
    caps = probe_capture_capabilities()
    resources = get_system_resource_usage()
    _, db_meta = query_alerts_dataframe(paths.db_path, limit=1)
    mon_stats = load_monitoring_stats(paths.stats_path)
    live_status, telemetry_meta = read_live_status_safe(paths.status_path)
    log_events, log_summary = load_recent_log_events(paths.log_path, limit=100)

    db_size_kib = round(paths.db_path.stat().st_size / 1024.0, 2) if paths.db_path.exists() else 0.0
    cpp_exists = paths.pcap_bin_path.exists()
    cpp_size_kib = round(paths.pcap_bin_path.stat().st_size / 1024.0, 2) if cpp_exists else 0.0

    live_cap = live_status.get("capture") if isinstance(live_status.get("capture"), dict) else {}
    live_running = bool(live_cap.get("running", False)) or live_status.get("capture_status") == "running"
    engine_health = evaluate_detection_engine_status(
        model_info=model_info,
        live_status=live_status,
        telemetry_meta=telemetry_meta,
        caps=caps,
        is_session_running=live_running,
        db_meta=db_meta,
        mon_stats=mon_stats,
    )

    l1_cfg = FlowRuleConfig()
    return {
        "passive_mode_only": PASSIVE_MODE_ONLY,
        "model_info": model_info,
        "capabilities": caps,
        "resources": resources,
        "database": {
            "path": str(paths.db_path),
            "exists": db_meta["db_exists"],
            "table_exists": db_meta["table_exists"],
            "size_kib": db_size_kib,
            "total_alerts": int(db_meta.get("total_matching", 0)),
            "status_message": db_meta.get("message") or "Connected & healthy",
        },
        "cpp_analyzer": {
            "path": str(paths.pcap_bin_path),
            "available": cpp_exists,
            "size_kib": cpp_size_kib,
        },
        "monitoring_stats": mon_stats,
        "live_status": live_status,
        "telemetry_meta": telemetry_meta,
        "engine_health": engine_health,
        "log_events": log_events,
        "log_summary": log_summary,
        "detection_thresholds": {
            "iforest_threshold": model_info.get("threshold", 0.0),
            "dos_min_pps_flood": DETECTION_RULE_CONFIG.dos_min_pps_flood,
            "dos_min_pps_unconditional": DETECTION_RULE_CONFIG.dos_min_pps_unconditional,
            "dos_min_bps_flood": DETECTION_RULE_CONFIG.dos_min_bps_flood,
            "port_scan_min_ports_per_src": DETECTION_RULE_CONFIG.port_scan_min_ports_per_src,
            "brute_force_min_auth_pkts": DETECTION_RULE_CONFIG.brute_force_min_auth_pkts,
            "l1_syn_flood_min_syn": l1_cfg.syn_flood_min_syn,
            "l1_flow_flood_min_pps": l1_cfg.flow_flood_min_pps,
        },
        "config": {
            "models_dir": str(paths.models_dir),
            "stats_path": str(paths.stats_path),
            "status_path": str(paths.status_path),
            "log_path": str(paths.log_path),
            "v1_feature_count": model_info["feature_count"] or 13,
            "v2_flow_feature_count": 28,
            "v2_window_feature_count": 35,
            "default_window_seconds": model_info["window_seconds"],
        },
    }


def generate_controlled_demo_pcap(dest_path: Path) -> Path:
    """
    Create a small controlled multi-scenario .pcap (Benign + SYN flood + UDP flood + Port scan)
    for offline / PCAP demonstration replay when Npcap live NIC capture is unavailable.
    """
    dest_path = Path(dest_path)
    dest_path.parent.mkdir(parents=True, exist_ok=True)
    base_ts = int(time.time()) - 15
    records: list[tuple[int, int, bytes]] = []

    # 3 seconds benign HTTP/DNS/ICMP
    for s in range(3):
        ts = base_ts + s
        for i in range(4):
            records.append((ts, i * 25000, build_eth_ipv4_tcp(f"192.168.1.{10 + (i % 2)}", "10.0.0.20", 42000 + i, 443, flags=0x18, payload=160)))
            records.append((ts, i * 25000 + 5000, build_eth_ipv4_udp("192.168.1.11", "8.8.8.8", 53000 + i, 53, payload=48)))
        records.append((ts, 900000, build_eth_ipv4_icmp("192.168.1.10", "10.0.0.1")))

    # 2 seconds SYN flood (120 SYN packets/s, ACK=0)
    for s in range(3, 5):
        ts = base_ts + s
        for i in range(120):
            records.append((ts, i * 4000, build_eth_ipv4_tcp("192.168.1.88", "10.0.0.10", 50000 + i, 80, flags=0x02, payload=0)))

    # 2 seconds UDP flood (1200 packets/s)
    udp_pkt = build_eth_ipv4_udp("192.168.1.50", "10.0.0.99", 12345, 53, payload=480)
    for s in range(5, 7):
        ts = base_ts + s
        for i in range(1200):
            records.append((ts, i * 600, udp_pkt))

    # 2 seconds Port scan (24 distinct ports/s)
    for s in range(7, 9):
        ts = base_ts + s
        for p in range(24):
            records.append((ts, p * 5000, build_eth_ipv4_tcp("192.168.1.90", "10.0.0.50", 55000 + p, 1000 + p, flags=0x02, payload=0)))

    return write_pcap(dest_path, records)


class CaptureSessionManager:
    """
    Non-blocking controller managing background live NIC capture or PCAP replay streaming.

    Enforces clear separation between genuine live NIC sniffing and demonstration PCAP replay.
    """

    def __init__(self, paths: NidsPaths | None = None) -> None:
        self.paths = paths or get_default_paths()
        self._lock = threading.Lock()
        self._thread: threading.Thread | None = None
        self._source: BaseCaptureSource | None = None
        self._runner: StreamingDetectionRunner | None = None
        self._mode_label: str = "idle"
        self._is_demo_data: bool = False
        self._started_utc: str | None = None
        self._finished_utc: str | None = None
        self._last_result: dict[str, Any] | None = None
        self._last_error: str | None = None
        self._session_alert_floor_id: int = 0

    def _current_max_alert_id(self) -> int:
        db_exists, table_exists, _ = _inspect_alerts_table(self.paths.db_path)
        if not db_exists or not table_exists:
            return 0
        try:
            with closing(_connect_ro(self.paths.db_path)) as conn:
                val = conn.execute("SELECT COALESCE(MAX(id), 0) FROM alerts;").fetchone()[0]
                return int(val or 0)
        except sqlite3.Error:
            return 0

    def is_running(self) -> bool:
        with self._lock:
            return self._thread is not None and self._thread.is_alive()

    def start_session(
        self,
        *,
        mode: str = "live_nic",
        interface: str | None = None,
        pcap_path: Path | None = None,
        max_seconds: float | None = 30.0,
        window_seconds: float = 1.0,
        dedup_cooldown: int = 5,
        realtime_pacing: bool = True,
    ) -> dict[str, Any]:
        """Validate configuration and start capture/replay in a background daemon thread."""
        if window_seconds <= 0:
            raise ValueError("window_seconds must be positive.")
        if max_seconds is not None and max_seconds <= 0:
            raise ValueError("max_seconds must be positive.")
        if dedup_cooldown < 0:
            raise ValueError("dedup_cooldown must be non-negative.")
        if mode not in {"live_nic", "demo_pcap_replay"}:
            raise ValueError(f"Unsupported capture session mode '{mode}'.")

        with self._lock:
            if self._thread is not None and self._thread.is_alive():
                return {"started": False, "reason": "A capture session is already running."}

            # Ensure models exist before launching thread
            model_info = check_models_status(self.paths.models_dir)
            if not model_info["models_available"]:
                raise RuntimeError(f"Model artifacts unavailable: {model_info['error']}")

            if mode == "live_nic":
                caps = probe_capture_capabilities()
                if not caps["npcap_installed"] and not caps["raw_socket_available"]:
                    raise RuntimeError(
                        "Live NIC capture is unavailable on this host: Npcap (wpcap.dll) is not installed "
                        "and Windows raw sockets require Administrator privileges. Select 'PCAP Replay Stream (Demo)' instead."
                    )
                source = select_capture_source(interface=interface)
                is_demo = False
                label = f"live:{interface or source.mode_name}"
                stop_on_eof = False
            else:
                if pcap_path is None:
                    raise ValueError("pcap_path is required for demo_pcap_replay mode.")
                target_pcap = Path(pcap_path)
                if not target_pcap.exists():
                    raise FileNotFoundError(f"PCAP file not found: {target_pcap}")
                source = PcapReplayStreamSource(target_pcap, realtime_pacing=realtime_pacing)
                is_demo = True
                label = f"demo_replay:{target_pcap.name}"
                stop_on_eof = True

            init_alerts_db(self.paths.db_path)
            runner = StreamingDetectionRunner(
                models_dir=self.paths.models_dir,
                db_path=self.paths.db_path,
                window_seconds=window_seconds,
                log_path=self.paths.log_path,
                stats_path=self.paths.stats_path,
                status_path=self.paths.status_path,
                dedup_cooldown_seconds=dedup_cooldown,
            )

            self._source = source
            self._runner = runner
            self._mode_label = "LIVE NIC CAPTURE" if not is_demo else "DEMONSTRATION / PCAP REPLAY"
            self._is_demo_data = is_demo
            self._started_utc = utc_now_iso()
            self._finished_utc = None
            self._last_result = None
            self._last_error = None
            self._session_alert_floor_id = self._current_max_alert_id()

            def _worker() -> None:
                try:
                    rep = runner.run_source(
                        source,
                        max_seconds=max_seconds,
                        source_label=label,
                        stop_on_eof=stop_on_eof,
                    )
                    with self._lock:
                        self._last_result = {
                            k: v for k, v in rep.items() if k != "window_results"
                        }
                except Exception as exc:
                    log_event("ui_capture_error", "ERROR", str(exc), log_path=self.paths.log_path)
                    with self._lock:
                        self._last_error = str(exc)
                finally:
                    with self._lock:
                        self._finished_utc = utc_now_iso()

            self._thread = threading.Thread(target=_worker, name="nids-ui-capture", daemon=True)
            self._thread.start()

            return {
                "started": True,
                "mode_label": self._mode_label,
                "is_demo_data": is_demo,
                "started_utc": self._started_utc,
            }

    def stop_session(self, join_timeout: float = 4.0) -> dict[str, Any]:
        """Cooperatively stop the background capture thread without blocking the caller indefinitely."""
        with self._lock:
            src = self._source
            thr = self._thread

        if src is not None:
            src.stop(join_timeout=join_timeout)
        if thr is not None and thr.is_alive():
            thr.join(timeout=join_timeout)

        return self.get_state()

    def get_state(self) -> dict[str, Any]:
        """Return non-blocking snapshot of background capture progress and new session alerts."""
        with self._lock:
            running = self._thread is not None and self._thread.is_alive()
            src_stats = self._source.stats() if self._source is not None else {}
            runner = self._runner
            mode_label = self._mode_label
            is_demo = self._is_demo_data
            started_utc = self._started_utc
            finished_utc = self._finished_utc
            last_result = self._last_result
            last_error = self._last_error
            floor_id = self._session_alert_floor_id

        live_json, telemetry_meta = read_live_status_safe(self.paths.status_path)
        new_alerts_df, _ = query_alerts_dataframe(self.paths.db_path, limit=100)
        if not new_alerts_df.empty and floor_id > 0:
            new_alerts_df = new_alerts_df[new_alerts_df["id"] > floor_id].copy()

        runner_stats = {}
        if runner is not None:
            runner_stats = runner.get_telemetry_snapshot()
            if running:
                live_json = {
                    **live_json,
                    "capture_status": "running",
                    "capture": src_stats,
                    "buffer": runner.buffer.stats(),
                    **runner_stats,
                }

        return {
            "running": running,
            "mode_label": mode_label,
            "is_demo_data": is_demo,
            "started_utc": started_utc,
            "finished_utc": finished_utc,
            "capture_stats": src_stats,
            "runner_stats": runner_stats,
            "live_status": live_json,
            "telemetry_meta": telemetry_meta,
            "new_alerts": new_alerts_df,
            "last_result": last_result,
            "last_error": last_error,
        }

    def run_offline_csv(
        self,
        csv_path: Path,
        *,
        use_advanced: bool = True,
        adaptive: bool = True,
        dedup_cooldown: int = 5,
    ) -> dict[str, Any]:
        """Run existing batch detection pipeline on a packets.csv file cleanly."""
        target = Path(csv_path)
        if not target.exists():
            raise FileNotFoundError(f"Packets CSV not found: {target}")
        res = run_detection_and_alerting(
            target,
            models_dir=self.paths.models_dir,
            db_path=self.paths.db_path,
            use_advanced=use_advanced,
            adaptive=adaptive,
            dedup_cooldown_seconds=dedup_cooldown,
            log_path=self.paths.log_path,
            stats_path=self.paths.stats_path,
        )
        return {k: v for k, v in res.items() if k != "predictions"}

    def run_offline_pcap(self, pcap_path: Path) -> dict[str, Any]:
        """Extract packets via C++ pcap_analyzer.exe (when available) and run offline detection."""
        target = Path(pcap_path)
        if not target.exists():
            raise FileNotFoundError(f"PCAP file not found: {target}")
        if self.paths.pcap_bin_path.exists():
            out_dir = self.paths.sample_csv_path.parent
            out_dir.mkdir(parents=True, exist_ok=True)
            proc = subprocess.run(
                [str(self.paths.pcap_bin_path), str(target), str(out_dir)],
                capture_output=True,
                text=True,
                timeout=30,
            )
            if proc.returncode != 0:
                raise RuntimeError(f"C++ pcap_analyzer failed: {proc.stderr or proc.stdout}")
            return self.run_offline_csv(out_dir / "packets.csv")

        # Fallback to pure Python PCAP reader -> StreamingDetectionRunner
        src = PcapReplayStreamSource(target, realtime_pacing=False)
        runner = StreamingDetectionRunner(
            models_dir=self.paths.models_dir,
            db_path=self.paths.db_path,
            log_path=self.paths.log_path,
            stats_path=self.paths.stats_path,
            status_path=self.paths.status_path,
        )
        rep = runner.run_source(src, source_label=f"offline_pcap:{target.name}", stop_on_eof=True)
        return {k: v for k, v in rep.items() if k != "window_results"}

    def save_uploaded_pcap(
        self,
        raw_bytes: bytes,
        *,
        filename: str = "uploaded_capture.pcap",
        max_bytes: int = 5 * 1024 * 1024,
    ) -> Path:
        """Validate classic libpcap magic bytes and persist a bounded upload in the active workspace."""
        if not raw_bytes or len(raw_bytes) < 24:
            raise ValueError("Uploaded file is too small to be a valid libpcap (.pcap) capture.")
        if len(raw_bytes) > max_bytes:
            limit_mib = max_bytes / (1024.0 * 1024.0)
            raise ValueError(f"Uploaded PCAP exceeds the {limit_mib:.1f} MiB limit.")

        magic = raw_bytes[:4]
        if magic == b"\x0a\x0d\x0d\x0a":
            raise ValueError(
                "PCAPNG files are not supported by the pure-Python replay parser; export as classic libpcap (.pcap)."
            )
        if magic not in {
            b"\xd4\xc3\xb2\xa1",
            b"\xa1\xb2\xc3\xd4",
            b"\x4d\x3c\xb2\xa1",
            b"\xa1\xb2\x3c\x4d",
        }:
            raise ValueError("Invalid PCAP header: expected classic libpcap (.pcap) magic bytes.")

        safe_stem = "".join(ch if ch.isalnum() or ch in {"-", "_"} else "_" for ch in Path(filename).stem)[:40] or "upload"
        dest_dir = self.paths.status_path.parent / "uploads"
        dest_dir.mkdir(parents=True, exist_ok=True)
        dest_path = dest_dir / f"{safe_stem}.pcap"
        dest_path.write_bytes(raw_bytes)
        return dest_path


def is_public_cloud_env() -> bool:
    """Detect whether the app runs in a public cloud / multi-tenant hosted demo environment."""
    import os

    override = os.environ.get("NIDS_PUBLIC_DEMO", "").strip().lower()
    if override in {"0", "false", "no", "off"}:
        return False
    if override in {"1", "true", "yes", "on"}:
        return True

    for key in ("STREAMLIT_SHARING_MODE", "IS_STREAMLIT_CLOUD", "STREAMLIT_CLOUD"):
        if os.environ.get(key):
            return True

    return os.name != "nt" and Path("/mount/src").exists()


def build_isolated_paths(
    base_paths: NidsPaths,
    workspace_dir: Path,
    *,
    seed_paths: NidsPaths | None = None,
) -> NidsPaths:
    """
    Construct an isolated per-session NidsPaths backed by workspace_dir while sharing
    read-only model artifacts and repository sample inputs from base_paths.
    """
    import shutil
    from dataclasses import replace

    ws = Path(workspace_dir)
    data_dir = ws / "data"
    out_dir = data_dir / "output"
    logs_dir = ws / "logs"
    reports_dir = ws / "reports"
    for folder in (data_dir, out_dir, logs_dir, reports_dir):
        folder.mkdir(parents=True, exist_ok=True)

    isolated = replace(
        base_paths,
        db_path=data_dir / "alerts.db",
        log_path=logs_dir / "nids.log",
        stats_path=reports_dir / "monitoring_stats.json",
        status_path=reports_dir / "live_status.json",
        sample_csv_path=out_dir / "packets.csv",
    )

    if seed_paths is not None:
        pairs = (
            (seed_paths.db_path, isolated.db_path),
            (seed_paths.log_path, isolated.log_path),
            (seed_paths.stats_path, isolated.stats_path),
            (seed_paths.status_path, isolated.status_path),
        )
        for src, dst in pairs:
            if src.exists() and not dst.exists():
                shutil.copy2(src, dst)

    return isolated


def ensure_demo_workspace_seeded(
    paths: NidsPaths,
    *,
    root_dir: Path | None = None,
    demo_pcap: Path | None = None,
    force: bool = False,
) -> dict[str, Any]:
    """
    Populate a fresh workspace once using the real ML + L1/L2/L3 pipeline over the
    tracked multi-attack demo PCAP (data/input/ui_demo_replay.pcap).
    """
    if not force and (paths.db_path.exists() or paths.status_path.exists()):
        return {"seeded": False, "reason": "workspace_already_initialized"}

    model_info = check_models_status(paths.models_dir)
    if not model_info["models_available"]:
        return {"seeded": False, "reason": "models_unavailable", "error": model_info.get("error")}

    candidate_pcap = demo_pcap
    if candidate_pcap is None and root_dir is not None:
        candidate_pcap = Path(root_dir) / "data" / "input" / "ui_demo_replay.pcap"
    if candidate_pcap is None:
        candidate_pcap = paths.models_dir.parent / "data" / "input" / "ui_demo_replay.pcap"

    if not candidate_pcap.exists():
        candidate_pcap = paths.status_path.parent / "ui_demo_replay_seed.pcap"
        generate_controlled_demo_pcap(candidate_pcap)

    init_alerts_db(paths.db_path)
    src = PcapReplayStreamSource(candidate_pcap, realtime_pacing=False)
    runner = StreamingDetectionRunner(
        models_dir=paths.models_dir,
        db_path=paths.db_path,
        log_path=paths.log_path,
        stats_path=paths.stats_path,
        status_path=paths.status_path,
        dedup_cooldown_seconds=5,
    )
    report = runner.run_source(src, source_label=f"seed_demo:{candidate_pcap.name}", stop_on_eof=True)
    return {
        "seeded": True,
        "pcap": str(candidate_pcap),
        "packets": report.get("packets_processed", report.get("total_packets")),
        "alerts": report.get("alerts_created", report.get("total_alerts")),
    }


def cleanup_stale_session_workspaces(
    session_root: Path,
    *,
    max_age_seconds: int = 7200,
    keep_latest: int = 20,
) -> int:
    """Remove expired temporary per-session cloud sandboxes so disk usage stays bounded."""
    import shutil

    root = Path(session_root)
    if not root.exists():
        return 0

    now = time.time()
    dirs = [p for p in root.iterdir() if p.is_dir()]
    dirs.sort(key=lambda p: p.stat().st_mtime, reverse=True)
    removed = 0
    for idx, folder in enumerate(dirs):
        age = now - folder.stat().st_mtime
        if idx >= keep_latest or age > max_age_seconds:
            try:
                shutil.rmtree(folder, ignore_errors=True)
                removed += 1
            except OSError:
                pass
    return removed
