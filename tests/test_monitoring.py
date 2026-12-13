import json
from pathlib import Path

import pandas as pd
import pytest

from python.main import main as cli_main
from python.main import run_detection_and_alerting
from python.monitoring import load_monitoring_stats, log_event, record_error_stats, record_run_stats

ROOT_DIR = Path(__file__).resolve().parent.parent
MODELS_DIR = ROOT_DIR / "models"


def test_structured_logging_and_stats_accumulation(tmp_path: Path) -> None:
    log_path = tmp_path / "logs" / "nids.log"
    stats_path = tmp_path / "reports" / "monitoring_stats.json"
    db_path = tmp_path / "alerts.db"

    rows = [
        {
            "packet_index": 1,
            "timestamp": "bad_ts",
            "packet_size": 60,
            "captured_size": 60,
            "src_ip": "192.168.1.10",
            "dst_ip": "10.0.0.1",
            "src_port": 1234,
            "dst_port": 80,
            "protocol": "TCP",
            "truncated": "false",
        }
    ]
    for i in range(25):
        rows.append(
            {
                "packet_index": i + 2,
                "timestamp": 1700000500.0 + i * 0.01,
                "packet_size": 60,
                "captured_size": 60,
                "src_ip": "192.168.1.90",
                "dst_ip": "10.0.0.50",
                "src_port": 50000 + i,
                "dst_port": 2000 + i,
                "protocol": "TCP",
                "truncated": "false",
            }
        )
    csv_path = tmp_path / "scan_with_bad_row.csv"
    pd.DataFrame(rows).to_csv(csv_path, index=False)

    res = run_detection_and_alerting(
        csv_path,
        MODELS_DIR,
        db_path,
        log_path=log_path,
        stats_path=stats_path,
    )
    assert res["alerts_saved"] == 1
    assert res["skipped_rows"] == 1

    log_lines = [json.loads(line) for line in log_path.read_text(encoding="utf-8").splitlines() if line.strip()]
    event_types = [entry["event_type"] for entry in log_lines]
    assert "detection_started" in event_types
    assert "validation_warning" in event_types
    assert "alert_generated" in event_types
    assert "detection_completed" in event_types

    stats = load_monitoring_stats(stats_path)
    assert stats["total_runs"] == 1
    assert stats["total_rows_read"] == 26
    assert stats["total_skipped_rows"] == 1
    assert stats["total_alerts_saved"] == 1
    assert stats["alerts_by_type"]["PORT_SCAN"] == 1
    assert stats["alerts_by_severity"]["MEDIUM"] == 1


def test_corrupt_stats_file_recovers_cleanly(tmp_path: Path) -> None:
    stats_path = tmp_path / "corrupt.json"
    stats_path.write_text("{not valid json", encoding="utf-8")

    stats = load_monitoring_stats(stats_path)
    assert stats["total_runs"] == 0

    record_error_stats(stats_path)
    updated = load_monitoring_stats(stats_path)
    assert updated["total_errors"] == 1

    record_run_stats(
        stats_path,
        source="x.csv",
        rows_read=10,
        skipped_rows=0,
        windows_processed=1,
        anomalous_count=0,
        alerts_saved=0,
        duplicates_skipped=0,
        elapsed_ms=5.0,
    )
    assert load_monitoring_stats(stats_path)["total_runs"] == 1


def test_cli_stats_and_error_logging(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    log_path = tmp_path / "nids.log"
    stats_path = tmp_path / "stats.json"
    db_path = tmp_path / "alerts.db"

    rc_err = cli_main(
        [
            str(tmp_path / "missing.csv"),
            "--db",
            str(db_path),
            "--log-file",
            str(log_path),
            "--stats-file",
            str(stats_path),
        ]
    )
    assert rc_err == 1
    err_out = capsys.readouterr().err
    assert "Input file not found" in err_out

    log_entries = [json.loads(line) for line in log_path.read_text(encoding="utf-8").splitlines() if line.strip()]
    assert [e["event_type"] for e in log_entries] == ["detection_started", "detection_error"]
    assert log_entries[-1]["level"] == "ERROR"

    rc_stats = cli_main(["--stats", "--stats-file", str(stats_path)])
    assert rc_stats == 0
    stats_out = json.loads(capsys.readouterr().out)
    assert stats_out["total_errors"] == 1

    # Direct log_event sanity check
    rec = log_event("custom_test", "INFO", "hello", log_path=log_path, extra_field=42)
    assert rec["extra_field"] == 42
