"""Backend Integration Service bridging Streamlit UI to NIDS detection and telemetry modules."""

from __future__ import annotations

import json
import sqlite3
import subprocess
import threading
import time
from contextlib import closing
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import pandas as pd

try:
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
    from python.predict import load_model_artifacts
    from python.reliability import PASSIVE_MODE_ONLY, get_system_resource_usage
    from python.streaming_pipeline import StreamingDetectionRunner
except ModuleNotFoundError:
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


def query_alerts_dataframe(
    db_path: Path,
    *,
    severity: str | None = None,
    detection_type: str | None = None,
    protocol: str | None = None,
    search_text: str = "",
    limit: int = 500,
) -> tuple[pd.DataFrame, dict[str, Any]]:
    """
    Query alerts from the primary SQLite database safely.

    Handles missing or empty databases gracefully without raising or creating duplicate DBs.
    """
    if limit <= 0:
        raise ValueError("limit must be a positive integer.")

    db_exists, table_exists, issue = _inspect_alerts_table(Path(db_path))
    if not db_exists or not table_exists:
        return pd.DataFrame(columns=ALERTS_COLUMNS), {
            "db_exists": db_exists,
            "table_exists": table_exists,
            "status": "missing_database" if not db_exists else "missing_table",
            "message": issue,
            "total_matching": 0,
        }

    clauses: list[str] = []
    params: list[Any] = []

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
    count_sql = f"SELECT COUNT(*) FROM alerts {where_sql};"

    try:
        with closing(_connect_ro(db_path)) as conn:
            conn.row_factory = sqlite3.Row
            total_matching = int(conn.execute(count_sql, tuple(params)).fetchone()[0])
            rows = conn.execute(query_sql, tuple([*params, int(limit)])).fetchall()
        df = pd.DataFrame([dict(r) for r in rows], columns=ALERTS_COLUMNS)
        return df, {
            "db_exists": True,
            "table_exists": True,
            "status": "ok",
            "message": None,
            "total_matching": total_matching,
        }
    except sqlite3.Error as exc:
        return pd.DataFrame(columns=ALERTS_COLUMNS), {
            "db_exists": True,
            "table_exists": False,
            "status": "db_error",
            "message": f"SQLite query error: {exc}",
            "total_matching": 0,
        }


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


def load_overview_telemetry(paths: NidsPaths, *, include_capabilities: bool = True) -> dict[str, Any]:
    """Assemble overview dashboard metrics from existing DB, JSON telemetry, and model state."""
    mon_stats = load_monitoring_stats(paths.stats_path)
    live_status = _read_json_safe(paths.status_path, {"capture_status": "idle"})
    if not isinstance(live_status, dict):
        live_status = {"capture_status": "idle"}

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
                .agg(alert_count=("id", "count"), last_seen=("timestamp", "max"), peak_pps=("packets_per_second", "max"))
                .sort_values("alert_count", ascending=False)
                .head(10)
                .reset_index()
            )
            top_sources = grp.to_dict(orient="records")

    live_cap = live_status.get("capture") if isinstance(live_status.get("capture"), dict) else {}
    live_running = bool(live_cap.get("running", False)) or live_status.get("capture_status") == "running"

    total_windows = int(mon_stats.get("total_windows_processed", 0))
    anomalous_windows = int(mon_stats.get("total_anomalous_windows", 0))
    if live_running and "windows_processed" in live_status:
        total_windows = max(total_windows, int(live_status.get("windows_processed", 0)))
        anomalous_windows = max(anomalous_windows, int(live_status.get("anomalous_windows", 0)))
    benign_windows = max(0, total_windows - anomalous_windows)

    packets_processed = max(
        int(mon_stats.get("total_rows_read", 0)),
        int(live_cap.get("packets_captured", 0)),
    )
    if not alerts_df.empty:
        packets_processed = max(packets_processed, int(alerts_df["packet_count"].sum()))

    if not model_info["models_available"]:
        op_status = "DEGRADED (MISSING MODELS)"
    elif live_running:
        mode = str(live_cap.get("mode", "unknown"))
        op_status = "ACTIVE LIVE CAPTURE" if mode in {"npcap_live", "raw_socket_live"} else "ACTIVE DEMO PCAP STREAM"
    elif db_meta["total_matching"] > 0:
        op_status = "PASSIVE STANDBY (TELEMETRY READY)"
    else:
        op_status = "PASSIVE IDLE (NO ALERTS YET)"

    return {
        "operational_status": op_status,
        "passive_mode_only": PASSIVE_MODE_ONLY,
        "models_available": model_info["models_available"],
        "model_info": model_info,
        "db_meta": db_meta,
        "total_packets_processed": packets_processed,
        "total_alerts": int(db_meta.get("total_matching", 0)),
        "critical_high_alerts": by_severity["CRITICAL"] + by_severity["HIGH"],
        "total_windows": total_windows,
        "benign_windows": benign_windows,
        "anomalous_windows": anomalous_windows,
        "by_severity": by_severity,
        "by_type": by_type,
        "by_protocol": by_protocol,
        "top_sources": top_sources,
        "recent_alerts": alerts_df.head(15),
        "all_alerts": alerts_df,
        "monitoring_stats": mon_stats,
        "live_status": live_status,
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


def load_analytics_data(paths: NidsPaths) -> dict[str, Any]:
    """Prepare analytical breakdowns from SQLite alerts, traffic summary JSON, and model benchmark metrics."""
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
    if not alerts_df.empty:
        trends_df = alerts_df.sort_values("id", ascending=True).copy()

    return {
        "db_meta": db_meta,
        "alerts_df": alerts_df,
        "protocol_counts": proto_counts,
        "benign_windows": benign_win,
        "anomalous_windows": anom_win,
        "trends_df": trends_df,
        "window_model_comparison": pd.DataFrame(window_cmp_rows),
        "flow_model_comparison": pd.DataFrame(flow_cmp_rows),
        "monitoring_stats": mon_stats,
        "traffic_summary": traffic_summary,
    }


def get_system_inventory(paths: NidsPaths) -> dict[str, Any]:
    """Collect model, database, C++ analyzer, capture capability, and configuration inventory."""
    model_info = check_models_status(paths.models_dir)
    caps = probe_capture_capabilities()
    resources = get_system_resource_usage()
    _, db_meta = query_alerts_dataframe(paths.db_path, limit=1)
    mon_stats = load_monitoring_stats(paths.stats_path)

    db_size_kib = round(paths.db_path.stat().st_size / 1024.0, 2) if paths.db_path.exists() else 0.0
    cpp_exists = paths.pcap_bin_path.exists()
    cpp_size_kib = round(paths.pcap_bin_path.stat().st_size / 1024.0, 2) if cpp_exists else 0.0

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
                        "and Windows raw sockets require Administrator privileges. Select 'Demonstration PCAP Replay' instead."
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

        live_json = _read_json_safe(self.paths.status_path, {})
        new_alerts_df, _ = query_alerts_dataframe(self.paths.db_path, limit=100)
        if not new_alerts_df.empty and floor_id > 0:
            new_alerts_df = new_alerts_df[new_alerts_df["id"] > floor_id].copy()

        runner_stats = {}
        if runner is not None:
            runner_stats = {
                "windows_processed": runner.windows_processed,
                "normal_windows": runner.normal_windows,
                "anomalous_windows": runner.anomalous_windows,
                "alerts_saved": runner.alerts_saved,
                "duplicates_skipped": runner.duplicates_skipped,
                "throughput_pps": round(runner.last_throughput_pps, 2),
                "throughput_bps": round(runner.last_throughput_bps, 2),
                "last_confidence": round(runner.last_confidence, 4),
            }

        return {
            "running": running,
            "mode_label": mode_label,
            "is_demo_data": is_demo,
            "started_utc": started_utc,
            "finished_utc": finished_utc,
            "capture_stats": src_stats,
            "runner_stats": runner_stats,
            "live_status": live_json if isinstance(live_json, dict) else {},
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
