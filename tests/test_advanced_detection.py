from pathlib import Path

import pandas as pd
import pytest

from python.advanced_detection import (
    apply_hybrid_detection,
    assign_severity,
    evaluate_window_rules,
    extract_packet_window_context,
)
from python.detect import detect_from_packets_csv
from python.predict import clear_artifact_cache, load_model_artifacts

ROOT_DIR = Path(__file__).resolve().parent.parent
MODELS_DIR = ROOT_DIR / "models"


def _write_packets_csv(path: Path, rows: list[dict]) -> Path:
    pd.DataFrame(rows).to_csv(path, index=False)
    return path


def test_detects_port_scan_from_packets(tmp_path: Path) -> None:
    rows = [
        {
            "packet_index": i + 1,
            "timestamp": 1700000010.0 + i * 0.01,
            "packet_size": 60,
            "captured_size": 60,
            "src_ip": "192.168.1.90",
            "dst_ip": "10.0.0.50",
            "src_port": 55000 + i,
            "dst_port": 1000 + i,
            "protocol": "TCP",
            "truncated": "false",
        }
        for i in range(25)
    ]
    csv_path = _write_packets_csv(tmp_path / "portscan.csv", rows)
    res = detect_from_packets_csv(csv_path, MODELS_DIR, use_advanced=True)
    preds = res["predictions"]

    assert len(preds) == 1
    row = preds.iloc[0]
    assert row["prediction"] == "ANOMALOUS"
    assert row["detection_type"] == "PORT_SCAN"
    assert row["severity"] in {"MEDIUM", "HIGH"}
    assert row["src_ip"] == "192.168.1.90"
    assert row["dst_ip"] == "10.0.0.50"
    assert row["protocol"] == "TCP"
    assert "Port scan" in row["detection_reason"]


def test_detects_brute_force_on_auth_port(tmp_path: Path) -> None:
    rows = [
        {
            "packet_index": i + 1,
            "timestamp": 1700000020.0 + i * 0.02,
            "packet_size": 74,
            "captured_size": 74,
            "src_ip": "192.168.1.77",
            "dst_ip": "10.0.0.10",
            "src_port": 51000 + i,
            "dst_port": 22,
            "protocol": "TCP",
            "truncated": "false",
        }
        for i in range(30)
    ]
    csv_path = _write_packets_csv(tmp_path / "bruteforce.csv", rows)
    res = detect_from_packets_csv(csv_path, MODELS_DIR, use_advanced=True)
    row = res["predictions"].iloc[0]

    assert row["prediction"] == "ANOMALOUS"
    assert row["detection_type"] == "BRUTE_FORCE"
    assert row["severity"] in {"MEDIUM", "HIGH"}
    assert row["src_ip"] == "192.168.1.77"
    assert row["dst_ip"] == "10.0.0.10"
    assert "22" in row["detection_reason"]


def test_detects_dos_flood_critical(tmp_path: Path) -> None:
    rows = [
        {
            "packet_index": i + 1,
            "timestamp": 1700000030.0 + (i * 0.0005),
            "packet_size": 542,
            "captured_size": 542,
            "src_ip": "192.168.1.50",
            "dst_ip": "10.0.0.99",
            "src_port": 12345,
            "dst_port": 53,
            "protocol": "UDP",
            "truncated": "false",
        }
        for i in range(1500)
    ]
    csv_path = _write_packets_csv(tmp_path / "dos.csv", rows)
    res = detect_from_packets_csv(csv_path, MODELS_DIR, use_advanced=True)
    row = res["predictions"].iloc[0]

    assert row["prediction"] == "ANOMALOUS"
    assert row["detection_type"] == "DOS_FLOOD"
    assert row["severity"] == "CRITICAL"
    assert row["protocol"] == "UDP"
    assert "flood" in row["detection_reason"].lower()


def test_borderline_ml_false_positive_suppression() -> None:
    benign_web_like = {
        "packet_count": 650.0,
        "packets_per_second": 650.0,
        "bytes_per_second": 150000.0,
        "average_packet_size": 230.0,
        "tcp_ratio": 0.90,
        "udp_ratio": 0.10,
        "unique_source_ips": 3.0,
        "unique_destination_ips": 5.0,
        "unique_destination_ports": 5.0,
        "anomaly_score": -0.015,
    }
    dtype, sev, reason, flagged = evaluate_window_rules(benign_web_like, threshold=0.0)
    assert flagged is False
    assert dtype == "NORMAL"
    assert sev == "NONE"
    assert "Suppressed borderline ML score" in reason


def test_severity_assignment_levels() -> None:
    assert assign_severity("NORMAL", 0.2, 10.0, 500.0) == "NONE"
    assert assign_severity("ANOMALOUS_BEHAVIOR", -0.01, 50.0, 5000.0) == "LOW"
    assert assign_severity("PORT_SCAN", -0.02, 25.0, 1500.0, 20.0) == "MEDIUM"
    assert assign_severity("PORT_SCAN", -0.05, 250.0, 15000.0, 60.0) == "HIGH"
    assert assign_severity("DOS_FLOOD", -0.15, 2000.0, 1_200_000.0) == "CRITICAL"


def test_chunked_streaming_and_unsorted_fallback_parity(tmp_path: Path) -> None:
    rows = []
    idx = 0
    for sec in range(5):
        for p in range(30):
            idx += 1
            rows.append(
                {
                    "packet_index": idx,
                    "timestamp": 1700000100.0 + sec + (p * 0.01),
                    "packet_size": 100 + p,
                    "captured_size": 100 + p,
                    "src_ip": f"192.168.1.{(p % 3) + 1}",
                    "dst_ip": "10.0.0.5",
                    "src_port": 40000 + p,
                    "dst_port": 443 if sec < 4 else 1000 + p,
                    "protocol": "TCP",
                    "truncated": "false",
                }
            )
    sorted_csv = _write_packets_csv(tmp_path / "sorted.csv", rows)
    res_full = detect_from_packets_csv(sorted_csv, MODELS_DIR, chunk_size=1000)
    res_chunk = detect_from_packets_csv(sorted_csv, MODELS_DIR, chunk_size=25)

    pd.testing.assert_frame_equal(res_full["predictions"], res_chunk["predictions"])

    # Reverse row order so chunks cross already-flushed windows and trigger unsorted fallback
    unsorted_csv = _write_packets_csv(tmp_path / "unsorted.csv", list(reversed(rows)))
    res_unsorted = detect_from_packets_csv(unsorted_csv, MODELS_DIR, chunk_size=25)
    pd.testing.assert_frame_equal(res_full["predictions"], res_unsorted["predictions"])


def test_artifact_cache_returns_same_objects() -> None:
    clear_artifact_cache()
    pre1, mod1, meta1 = load_model_artifacts(MODELS_DIR, use_cache=True)
    pre2, mod2, meta2 = load_model_artifacts(MODELS_DIR, use_cache=True)
    assert pre1 is pre2
    assert mod1 is mod2
    assert meta1 is meta2


def test_empty_context_and_empty_hybrid_frame() -> None:
    empty_pkts = pd.DataFrame(columns=["timestamp", "packet_size", "src_ip", "dst_ip", "dst_port", "protocol"])
    ctx = extract_packet_window_context(empty_pkts)
    assert ctx.empty

    empty_preds = pd.DataFrame(columns=["window_start", "anomaly_score"])
    out = apply_hybrid_detection(empty_preds, ctx)
    assert out.empty
    assert "severity" in out.columns
    assert "detection_type" in out.columns
