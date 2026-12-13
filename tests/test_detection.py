import socket
import struct
import subprocess
from pathlib import Path

import pandas as pd
import pytest

from python.alert_storage import get_recent_alerts
from python.detect import detect_from_packets_csv
from python.feature_extraction import FEATURE_COLUMNS
from python.main import main as cli_main
from python.main import run_detection_and_alerting
from python.predict import load_model_artifacts

ROOT_DIR = Path(__file__).resolve().parent.parent
MODELS_DIR = ROOT_DIR / "models"
ANALYZER_EXE = ROOT_DIR / "build" / "pcap_analyzer.exe"


def test_model_artifacts_load_and_match_feature_order() -> None:
    preproc, model, metadata = load_model_artifacts(MODELS_DIR)
    assert model is not None
    assert preproc is not None
    assert metadata["feature_columns"] == FEATURE_COLUMNS
    assert getattr(model, "n_features_in_", None) == len(FEATURE_COLUMNS)


def test_detect_phase1_smoke_sample() -> None:
    res = detect_from_packets_csv(ROOT_DIR / "data" / "output" / "packets.csv", MODELS_DIR)
    assert res["windows_processed"] == 5
    assert res["normal_count"] + res["anomalous_count"] == 5
    assert res["skipped_rows"] == 0
    preds = res["predictions"]
    for col in FEATURE_COLUMNS:
        assert col in preds.columns
    assert set(preds["prediction"]).issubset({"NORMAL", "ANOMALOUS"})


def test_detect_empty_and_malformed_csv(tmp_path: Path) -> None:
    empty_csv = tmp_path / "empty.csv"
    empty_csv.write_text("", encoding="utf-8")
    res_empty = detect_from_packets_csv(empty_csv, MODELS_DIR)
    assert res_empty["windows_processed"] == 0
    assert res_empty["skipped_rows"] == 0

    malformed_csv = tmp_path / "malformed.csv"
    malformed_csv.write_text(
        "packet_index,timestamp,packet_size,captured_size,src_ip,dst_ip,src_port,dst_port,protocol,truncated\n"
        "1,not_a_ts,64,64,10.0.0.1,10.0.0.2,1234,80,TCP,false\n"
        "2,1700000000.5,-10,64,10.0.0.1,10.0.0.2,1234,80,TCP,false\n"
        "3,1700000001.5,64,64,10.0.0.1,10.0.0.2,1234,80,TCP,false\n",
        encoding="utf-8",
    )
    res_mal = detect_from_packets_csv(malformed_csv, MODELS_DIR)
    assert res_mal["windows_processed"] == 1
    assert res_mal["skipped_rows"] == 2


def test_detect_rejects_missing_columns(tmp_path: Path) -> None:
    bad_csv = tmp_path / "bad_schema.csv"
    pd.DataFrame([{"foo": 1, "bar": 2}]).to_csv(bad_csv, index=False)
    with pytest.raises(ValueError, match="missing columns"):
        detect_from_packets_csv(bad_csv, MODELS_DIR)


def test_normal_not_stored_and_anomalous_stored_via_local_pcap_replay(tmp_path: Path) -> None:
    """End-to-end local PCAP replay smoke test: 1 quiet NORMAL second + 1 synthetic burst second."""
    assert ANALYZER_EXE.exists(), f"Missing C++ binary: {ANALYZER_EXE}"
    pcap_path = tmp_path / "synthetic_replay.pcap"
    cpp_out = tmp_path / "cpp_out"
    db_path = tmp_path / "alerts.db"

    eth_ipv4_hdr = b"\x00" * 12 + struct.pack("!H", 0x0800)
    udp_payload = struct.pack("!HHHH", 12345, 53, 508, 0) + b"A" * 500
    ip_hdr = struct.pack(
        "!BBHHHBBH4s4s",
        0x45,
        0,
        20 + len(udp_payload),
        1,
        0,
        64,
        17,
        0,
        socket.inet_aton("192.168.1.50"),
        socket.inet_aton("10.0.0.99"),
    )
    frame = eth_ipv4_hdr + ip_hdr + udp_payload

    with pcap_path.open("wb") as f:
        f.write(struct.pack("<IHHIIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 1))
        # Quiet second (1 packet -> expected NORMAL)
        f.write(struct.pack("<IIII", 1700000100, 100000, len(frame), len(frame)))
        f.write(frame)
        # Burst second (1500 UDP packets in 1s -> expected ANOMALOUS)
        for i in range(1500):
            f.write(struct.pack("<IIII", 1700000105, i * 500, len(frame), len(frame)))
            f.write(frame)

    proc = subprocess.run([str(ANALYZER_EXE), str(pcap_path), str(cpp_out)], capture_output=True, text=True, check=False)
    assert proc.returncode == 0, proc.stderr

    packets_csv = cpp_out / "packets.csv"
    res = run_detection_and_alerting(packets_csv, MODELS_DIR, db_path)
    assert res["windows_processed"] == 2
    assert res["normal_count"] == 1
    assert res["anomalous_count"] == 1
    assert res["alerts_saved"] == 1

    stored = get_recent_alerts(limit=10, db_path=db_path)
    assert len(stored) == 1
    assert stored[0]["prediction"] == "ANOMALOUS"
    assert stored[0]["packet_count"] == 1500

    # Running a second time triggers transparent duplicate suppression.
    res_dup = run_detection_and_alerting(packets_csv, MODELS_DIR, db_path)
    assert res_dup["alerts_saved"] == 0
    assert res_dup["duplicates_skipped"] == 1
    assert len(get_recent_alerts(limit=10, db_path=db_path)) == 1


def test_cli_alerts_retrieval_empty_and_populated(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    db_path = tmp_path / "cli_alerts.db"
    log_path = tmp_path / "cli.log"
    stats_path = tmp_path / "cli_stats.json"
    rc_empty = cli_main(["--alerts", "--db", str(db_path)])
    assert rc_empty == 0
    assert "No stored alerts found" in capsys.readouterr().out

    # Run Phase 1 sample.csv (all NORMAL -> still 0 alerts in DB)
    rc_normal = cli_main(
        [
            str(ROOT_DIR / "data" / "output" / "packets.csv"),
            "--db",
            str(db_path),
            "--log-file",
            str(log_path),
            "--stats-file",
            str(stats_path),
        ]
    )
    assert rc_normal == 0
    assert "alerts_saved=0" in capsys.readouterr().out
    assert get_recent_alerts(limit=10, db_path=db_path) == []


def test_baseline_flag_and_invalid_chunk_size(tmp_path: Path) -> None:
    res_base = detect_from_packets_csv(ROOT_DIR / "data" / "output" / "packets.csv", MODELS_DIR, use_advanced=False)
    assert res_base["mode"] == "baseline"
    assert res_base["windows_processed"] == 5

    with pytest.raises(ValueError, match="chunk_size must be positive"):
        detect_from_packets_csv(ROOT_DIR / "data" / "output" / "packets.csv", MODELS_DIR, chunk_size=0)

    with pytest.raises(FileNotFoundError):
        detect_from_packets_csv(tmp_path / "nonexistent.csv", MODELS_DIR)
