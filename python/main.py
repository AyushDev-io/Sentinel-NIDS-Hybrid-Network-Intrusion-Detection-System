"""End-to-end NIDS CLI: hybrid detection on packets.csv, SQLite alerts, and monitoring."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

try:
    from python.alert_storage import VALID_SEVERITIES, get_recent_alerts, init_alerts_db, save_alert, utc_now_iso
    from python.dashboard import serve_dashboard
    from python.detect import detect_from_packets_csv
    from python.live_capture import probe_capture_capabilities, select_capture_source
    from python.monitoring import (
        load_monitoring_stats,
        log_event,
        record_error_stats,
        record_run_stats,
    )
    from python.streaming_pipeline import StreamingDetectionRunner
except ModuleNotFoundError:
    from alert_storage import VALID_SEVERITIES, get_recent_alerts, init_alerts_db, save_alert, utc_now_iso
    from dashboard import serve_dashboard
    from detect import detect_from_packets_csv
    from live_capture import probe_capture_capabilities, select_capture_source
    from monitoring import (
        load_monitoring_stats,
        log_event,
        record_error_stats,
        record_run_stats,
    )
    from streaming_pipeline import StreamingDetectionRunner


def run_detection_and_alerting(
    packets_csv: Path,
    models_dir: Path,
    db_path: Path,
    *,
    use_advanced: bool = True,
    adaptive: bool = True,
    dedup_cooldown_seconds: int = 0,
    log_path: Path | None = None,
    stats_path: Path | None = None,
) -> dict:
    """Run inference on packets.csv, persist prioritized alerts, and emit structured monitoring logs."""
    mode = "adaptive" if (use_advanced and adaptive) else ("advanced" if use_advanced else "baseline")
    if log_path is not None:
        log_event(
            "detection_started",
            "INFO",
            f"Starting {mode} detection on {packets_csv}",
            log_path=log_path,
            source=str(packets_csv),
            mode=mode,
        )

    result = detect_from_packets_csv(packets_csv, models_dir, use_advanced=use_advanced, adaptive=adaptive)
    preds = result["predictions"]

    if log_path is not None and result.get("skipped_rows", 0) > 0:
        log_event(
            "validation_warning",
            "WARNING",
            f"Skipped {result['skipped_rows']} malformed row(s) in {packets_csv}",
            log_path=log_path,
            source=str(packets_csv),
            skipped_rows=result["skipped_rows"],
        )

    alerts_saved = 0
    duplicates_skipped = 0
    severity_counts = {lvl: 0 for lvl in VALID_SEVERITIES}
    type_counts: dict[str, int] = {}

    if not preds.empty:
        anomalous_rows = preds.loc[preds["prediction"] == "ANOMALOUS"]
        if not anomalous_rows.empty:
            init_alerts_db(db_path)
        for row in anomalous_rows.itertuples(index=False):
            severity = str(getattr(row, "severity", "MEDIUM") or "MEDIUM")
            det_type = str(getattr(row, "detection_type", "ANOMALOUS_BEHAVIOR") or "ANOMALOUS_BEHAVIOR")
            src_ip = str(getattr(row, "src_ip", "") or "")
            dst_ip = str(getattr(row, "dst_ip", "") or "")
            protocol = str(getattr(row, "protocol", "") or "")
            reason = str(getattr(row, "detection_reason", "ML IsolationForest anomaly") or "")

            alert_record = {
                "timestamp": utc_now_iso(),
                "window_start": row.window_start_utc,
                "window_end": row.window_end_utc,
                "prediction": "ANOMALOUS",
                "anomaly_score": float(row.anomaly_score),
                "packet_count": int(row.packet_count),
                "total_bytes": int(row.total_bytes),
                "packets_per_second": float(row.packets_per_second),
                "bytes_per_second": float(row.bytes_per_second),
                "tcp_packet_count": int(row.tcp_packet_count),
                "udp_packet_count": int(row.udp_packet_count),
                "source": str(packets_csv),
                "severity": severity,
                "detection_type": det_type,
                "src_ip": src_ip,
                "dst_ip": dst_ip,
                "protocol": protocol,
                "reason": reason,
            }
            inserted = save_alert(
                alert_record,
                db_path=db_path,
                dedup_cooldown_seconds=dedup_cooldown_seconds,
                ensure_schema=False,
            )

            print(f"[ALERT] [{severity}] {det_type} — ANOMALOUS TRAFFIC — requires investigation")
            print(f"Timestamp: {alert_record['window_start']} -> {alert_record['window_end']}")
            print(f"Flow: {src_ip or 'N/A'} -> {dst_ip or 'N/A'} ({protocol or 'N/A'})")
            print(f"Reason: {reason}")
            print(f"Packets/sec: {alert_record['packets_per_second']:.2f} | Bytes/sec: {alert_record['bytes_per_second']:.2f}")
            print(f"Anomaly score: {alert_record['anomaly_score']:.6f}")
            if inserted:
                alerts_saved += 1
                if severity in severity_counts:
                    severity_counts[severity] += 1
                type_counts[det_type] = type_counts.get(det_type, 0) + 1
                if log_path is not None:
                    log_event(
                        "alert_generated",
                        "WARNING",
                        reason,
                        log_path=log_path,
                        severity=severity,
                        detection_type=det_type,
                        src_ip=src_ip,
                        dst_ip=dst_ip,
                        protocol=protocol,
                        anomaly_score=round(float(row.anomaly_score), 6),
                        window_start=row.window_start_utc,
                        source=str(packets_csv),
                    )
                print("Alert saved to database.\n")
            else:
                duplicates_skipped += 1
                print("Duplicate alert suppressed; skipped.\n")

    if log_path is not None:
        log_event(
            "detection_completed",
            "INFO",
            f"Completed {packets_csv}",
            log_path=log_path,
            windows_processed=result["windows_processed"],
            normal_count=result["normal_count"],
            anomalous_count=result["anomalous_count"],
            alerts_saved=alerts_saved,
            duplicates_skipped=duplicates_skipped,
            skipped_rows=result["skipped_rows"],
            elapsed_ms=round(float(result.get("elapsed_ms", 0.0)), 3),
        )

    if stats_path is not None:
        record_run_stats(
            stats_path,
            source=str(packets_csv),
            rows_read=result.get("rows_read", 0),
            skipped_rows=result["skipped_rows"],
            windows_processed=result["windows_processed"],
            anomalous_count=result["anomalous_count"],
            alerts_saved=alerts_saved,
            duplicates_skipped=duplicates_skipped,
            elapsed_ms=float(result.get("elapsed_ms", 0.0)),
            severity_counts=severity_counts,
            type_counts=type_counts,
        )

    return {
        **result,
        "alerts_saved": alerts_saved,
        "duplicates_skipped": duplicates_skipped,
        "severity_counts": severity_counts,
        "type_counts": type_counts,
    }


def print_stored_alerts(
    limit: int,
    db_path: Path,
    severity: str | None = None,
    detection_type: str | None = None,
) -> int:
    """Display recent alerts stored in SQLite."""
    alerts = get_recent_alerts(
        limit=limit,
        db_path=db_path,
        severity=severity,
        detection_type=detection_type,
    )
    if not alerts:
        print(f"No stored alerts found in {db_path}.")
        return 0

    print(f"Showing {len(alerts)} most recent alert(s) from {db_path}:")
    for a in alerts:
        print(
            f"#{a['id']} | [{a['severity']}] {a['detection_type']} | "
            f"logged_utc={a['timestamp']} | window={a['window_start']}..{a['window_end']} | "
            f"{a['src_ip'] or 'N/A'}->{a['dst_ip'] or 'N/A'} ({a['protocol'] or 'N/A'}) | "
            f"score={a['anomaly_score']:.6f} | pkt/s={a['packets_per_second']:.2f} | "
            f"B/s={a['bytes_per_second']:.2f} | reason={a['reason']} | source={a['source']}"
        )
    return 0


def print_monitoring_stats(stats_path: Path) -> int:
    """Display cumulative monitoring statistics as formatted JSON."""
    stats = load_monitoring_stats(stats_path)
    print(json.dumps(stats, indent=2))
    return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="Run NIDS anomaly detection on packet-level CSVs or inspect stored SQLite alerts."
    )
    parser.add_argument("packets_csv", nargs="?", help="Path to packets.csv generated by C++ pcap_analyzer.")
    parser.add_argument(
        "--alerts",
        nargs="?",
        const=20,
        type=int,
        metavar="LIMIT",
        help="Show stored alerts from SQLite (default limit: 20).",
    )
    parser.add_argument(
        "--severity",
        choices=list(VALID_SEVERITIES),
        default=None,
        help="Optional severity filter when listing alerts.",
    )
    parser.add_argument(
        "--type",
        dest="detection_type",
        default=None,
        help="Optional detection type filter when listing alerts (e.g. DOS_FLOOD, PORT_SCAN).",
    )
    parser.add_argument(
        "--dedup-cooldown",
        type=int,
        default=0,
        metavar="SECONDS",
        help="Optional cooldown window (seconds) to suppress repeated alerts for identical flow/type.",
    )
    parser.add_argument(
        "--baseline",
        action="store_true",
        help="Run ML-only baseline without hybrid behavioral rules.",
    )
    parser.add_argument(
        "--no-adaptive",
        action="store_true",
        help="Disable adaptive temporal correlation and confidence scoring.",
    )
    parser.add_argument(
        "--stats",
        action="store_true",
        help="Display cumulative monitoring statistics from JSON.",
    )
    parser.add_argument(
        "--db",
        default=None,
        help="Optional SQLite database path (defaults to data/alerts.db).",
    )
    parser.add_argument(
        "--log-file",
        default=None,
        help="Optional structured log file path (defaults to logs/nids.log).",
    )
    parser.add_argument(
        "--stats-file",
        default=None,
        help="Optional monitoring statistics JSON path (defaults to reports/monitoring_stats.json).",
    )
    parser.add_argument(
        "--status-file",
        default=None,
        help="Optional live telemetry status JSON path (defaults to reports/live_status.json).",
    )
    parser.add_argument(
        "--probe-capture",
        action="store_true",
        help="Inspect Npcap, raw-socket privileges, and network interfaces.",
    )
    parser.add_argument(
        "--live",
        action="store_true",
        help="Run continuous streaming detection (Npcap/raw-socket live or --fallback-pcap stream).",
    )
    parser.add_argument(
        "--interface",
        default=None,
        help="Optional network interface name or IPv4 address for --live mode.",
    )
    parser.add_argument(
        "--fallback-pcap",
        default=None,
        help="Optional .pcap path used when Npcap/admin live capture is unavailable.",
    )
    parser.add_argument(
        "--window-seconds",
        type=float,
        default=1.0,
        help="Streaming window duration in seconds (default: 1.0).",
    )
    parser.add_argument(
        "--slide-seconds",
        type=float,
        default=None,
        help="Optional sliding step in seconds (default: equal to --window-seconds).",
    )
    parser.add_argument(
        "--max-seconds",
        type=float,
        default=None,
        help="Optional maximum capture duration in seconds for --live mode.",
    )
    parser.add_argument(
        "--dashboard",
        action="store_true",
        help="Launch the real-data HTTP monitoring dashboard.",
    )
    parser.add_argument(
        "--port",
        type=int,
        default=8080,
        help="HTTP port for --dashboard (default: 8080).",
    )
    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)

    root = Path(__file__).resolve().parent.parent
    db_path = Path(args.db) if args.db else root / "data" / "alerts.db"
    log_path = Path(args.log_file) if args.log_file else root / "logs" / "nids.log"
    stats_path = Path(args.stats_file) if args.stats_file else root / "reports" / "monitoring_stats.json"
    status_path = Path(args.status_file) if args.status_file else root / "reports" / "live_status.json"
    models_dir = root / "models"

    try:
        if args.dedup_cooldown < 0:
            raise ValueError("--dedup-cooldown must be >= 0.")
        if args.window_seconds <= 0:
            raise ValueError("--window-seconds must be positive.")
        if args.slide_seconds is not None and (args.slide_seconds <= 0 or args.slide_seconds > args.window_seconds):
            raise ValueError("--slide-seconds must be > 0 and <= --window-seconds.")
        if args.max_seconds is not None and args.max_seconds <= 0:
            raise ValueError("--max-seconds must be positive.")
        if args.port < 1 or args.port > 65535:
            raise ValueError("--port must be between 1 and 65535.")

        if args.probe_capture:
            print(json.dumps(probe_capture_capabilities(), indent=2))
            return 0

        if args.dashboard:
            return serve_dashboard(
                port=args.port,
                db_path=db_path,
                stats_path=stats_path,
                status_path=status_path,
            )

        if args.live:
            fallback = Path(args.fallback_pcap) if args.fallback_pcap else None
            source = select_capture_source(interface=args.interface, fallback_pcap=fallback)
            runner = StreamingDetectionRunner(
                models_dir=models_dir,
                db_path=db_path,
                window_seconds=args.window_seconds,
                slide_seconds=args.slide_seconds,
                log_path=log_path,
                stats_path=stats_path,
                status_path=status_path,
                dedup_cooldown_seconds=args.dedup_cooldown if args.dedup_cooldown > 0 else 30,
            )
            src_label = str(fallback) if fallback is not None else f"live:{args.interface or source.mode_name}"
            rep = runner.run_source(
                source,
                max_seconds=args.max_seconds,
                source_label=src_label,
                stop_on_eof=(fallback is not None),
            )
            print(
                f"Streaming Summary ({source.mode_name}): packets={rep['buffer_stats']['packets_ingested']}, "
                f"windows={rep['windows_processed']}, NORMAL={rep['normal_windows']}, "
                f"ANOMALOUS={rep['anomalous_windows']}, alerts_saved={rep['alerts_saved']}, "
                f"avg_latency_ms={rep['avg_latency_ms']}, peak_latency_ms={rep['peak_latency_ms']}"
            )
            return 0

        if args.stats:
            return print_monitoring_stats(stats_path=stats_path)

        if args.alerts is not None:
            return print_stored_alerts(
                limit=args.alerts,
                db_path=db_path,
                severity=args.severity,
                detection_type=args.detection_type,
            )

        if not args.packets_csv:
            parser.print_help(sys.stderr)
            return 1

        res = run_detection_and_alerting(
            Path(args.packets_csv),
            models_dir=models_dir,
            db_path=db_path,
            use_advanced=not args.baseline,
            adaptive=not args.no_adaptive,
            dedup_cooldown_seconds=args.dedup_cooldown,
            log_path=log_path,
            stats_path=stats_path,
        )
        print(
            f"Summary: windows={res['windows_processed']}, "
            f"NORMAL={res['normal_count']}, "
            f"ANOMALOUS={res['anomalous_count']}, "
            f"alerts_saved={res['alerts_saved']}, "
            f"duplicates_skipped={res['duplicates_skipped']}, "
            f"skipped_rows={res['skipped_rows']}"
        )
        return 0
    except Exception as exc:
        log_event("detection_error", "ERROR", str(exc), log_path=log_path)
        record_error_stats(stats_path)
        print(f"Error: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
