from pathlib import Path

import joblib
import numpy as np
import pandas as pd
import pytest

from python.adaptive_detection import AdaptiveConfig, SlidingWindowCorrelator, apply_adaptive_detection
from python.detect import detect_from_packets_csv
from python.feature_engineering_v2 import (
    SCHEMA_VERSION_V1,
    SCHEMA_VERSION_V2_COMMON,
    SCHEMA_VERSION_V2_FLOW_RICH,
    SCHEMA_VERSION_V2_WINDOW_RICH,
    V2_COMMON_WINDOW_COLUMNS,
    V2_FLOW_RICH_COLUMNS,
    V2_WINDOW_RICH_COLUMNS,
    extract_v2_common_from_packets,
    extract_v2_flow_rich_features,
    extract_v2_window_features_from_flows,
    get_schema_columns,
)
from python.feature_extraction import FEATURE_COLUMNS as V1_COLUMNS
from python.main import main as cli_main

ROOT_DIR = Path(__file__).resolve().parent.parent
MODELS_DIR = ROOT_DIR / "models"


def test_versioned_feature_schemas_preserve_v1_and_prevent_leakage() -> None:
    assert get_schema_columns(SCHEMA_VERSION_V1) == V1_COLUMNS
    assert len(get_schema_columns(SCHEMA_VERSION_V2_COMMON)) == 26
    assert get_schema_columns(SCHEMA_VERSION_V2_COMMON)[:13] == V1_COLUMNS
    assert len(get_schema_columns(SCHEMA_VERSION_V2_WINDOW_RICH)) == 35
    assert len(get_schema_columns(SCHEMA_VERSION_V2_FLOW_RICH)) == 28

    leakage_cols = {"Source IP", "Destination IP", "Timestamp", "Inbound", "Source Port", "src_ip", "dst_ip"}
    for schema in (SCHEMA_VERSION_V2_COMMON, SCHEMA_VERSION_V2_WINDOW_RICH, SCHEMA_VERSION_V2_FLOW_RICH):
        assert leakage_cols.isdisjoint(set(get_schema_columns(schema)))

    with pytest.raises(ValueError, match="Unknown feature schema"):
        get_schema_columns("v99_unknown")


def test_v2_common_from_packets_computes_iat_size_and_temporal() -> None:
    packets_csv = ROOT_DIR / "data" / "output" / "packets.csv"
    pkt_df = pd.read_csv(packets_csv)
    v2 = extract_v2_common_from_packets(pkt_df)
    assert list(v2.columns) == ["window_start", *V2_COMMON_WINDOW_COLUMNS]
    assert len(v2) == 5
    assert np.isfinite(v2[V2_COMMON_WINDOW_COLUMNS].to_numpy()).all()

    # Multi-packet window with known timestamps & sizes
    burst = pd.DataFrame(
        [
            {"timestamp": 100.000, "packet_size": 60, "src_ip": "10.0.0.1", "dst_ip": "10.0.0.2", "dst_port": 22, "protocol": "TCP"},
            {"timestamp": 100.001, "packet_size": 100, "src_ip": "10.0.0.1", "dst_ip": "10.0.0.2", "dst_port": 22, "protocol": "TCP"},
            {"timestamp": 100.003, "packet_size": 140, "src_ip": "10.0.0.1", "dst_ip": "10.0.0.2", "dst_port": 22, "protocol": "TCP"},
            {"timestamp": 101.000, "packet_size": 80, "src_ip": "10.0.0.1", "dst_ip": "10.0.0.2", "dst_port": 443, "protocol": "TCP"},
        ]
    )
    out = extract_v2_common_from_packets(burst, window_seconds=1.0)
    assert len(out) == 2
    assert out.iloc[0]["min_packet_size"] == 60.0
    assert out.iloc[0]["max_packet_size"] == 140.0
    assert out.iloc[0]["packet_size_std"] == pytest.approx(40.0)
    assert out.iloc[0]["iat_min_us"] == pytest.approx(1000.0)
    assert out.iloc[0]["iat_mean_us"] == pytest.approx(1500.0)
    assert out.iloc[0]["mean_flow_duration_us"] == pytest.approx(3000.0)
    assert out.iloc[1]["rolling_3w_packet_mean"] == pytest.approx(2.0)


def test_v2_flow_rich_handles_cicids2017_shape_and_inf() -> None:
    df = pd.DataFrame(
        [
            {
                "Destination Port": 80,
                "Flow Duration": 100,
                "Total Fwd Packets": 3,
                "Total Backward Packets": 1,
                "Total Length of Fwd Packets": 180.0,
                "Total Length of Bwd Packets": 60.0,
                "Flow Bytes/s": np.inf,
                "Flow Packets/s": np.inf,
                "Fwd Packets/s": 30000.0,
                "Bwd Packets/s": 10000.0,
                "Flow IAT Mean": 33.3,
                "Flow IAT Std": 10.0,
                "Flow IAT Max": 50.0,
                "Flow IAT Min": 20.0,
                "Min Packet Length": 60.0,
                "Max Packet Length": 60.0,
                "Packet Length Mean": 60.0,
                "Packet Length Std": 0.0,
                "Avg Fwd Segment Size": 60.0,
                "Avg Bwd Segment Size": 60.0,
                "FIN Flag Count": 0,
                "SYN Flag Count": 1,
                "RST Flag Count": 0,
                "PSH Flag Count": 0,
                "ACK Flag Count": 2,
                "Down/Up Ratio": 0.0,
                "Label": "DDoS",
            }
        ]
    )
    out = extract_v2_flow_rich_features(df)
    assert list(out.columns) == [*V2_FLOW_RICH_COLUMNS, "Label", "is_attack"]
    assert np.isfinite(out[V2_FLOW_RICH_COLUMNS].to_numpy()).all()
    assert out.iloc[0]["zero_pkt_len_std_flag"] == 1.0
    assert out.iloc[0]["syn_to_ack_ratio"] == pytest.approx(0.5)
    assert out.iloc[0]["is_attack"] == 1


def test_v2_window_rich_from_flows_extracts_35_features() -> None:
    flows = pd.DataFrame(
        [
            {
                "Source IP": "172.16.0.5",
                "Source Port": 50000,
                "Destination IP": "192.168.50.4",
                "Destination Port": 5060,
                "Protocol": 17,
                "Timestamp": "2018-11-03 10:00:00.100000",
                "Flow Duration": 2.0,
                "Total Fwd Packets": 2,
                "Total Backward Packets": 0,
                "Total Length of Fwd Packets": 458.0,
                "Total Length of Bwd Packets": 0.0,
                "Flow Bytes/s": 229000000.0,
                "Flow Packets/s": 1000000.0,
                "Flow IAT Mean": 2.0,
                "Flow IAT Std": 0.0,
                "Flow IAT Max": 2.0,
                "Flow IAT Min": 2.0,
                "Min Packet Length": 229.0,
                "Max Packet Length": 229.0,
                "Packet Length Mean": 229.0,
                "Packet Length Std": 0.0,
                "FIN Flag Count": 0,
                "SYN Flag Count": 0,
                "RST Flag Count": 0,
                "PSH Flag Count": 0,
                "ACK Flag Count": 0,
                "Down/Up Ratio": 0.0,
                "Label": "Portmap",
            }
        ]
    )
    out = extract_v2_window_features_from_flows(flows, include_flags=True)
    assert list(out.columns) == ["window_start", *V2_WINDOW_RICH_COLUMNS, "is_attack", "attack_flow_count", "window_label"]
    assert out.iloc[0]["zero_std_flow_ratio"] == 1.0
    assert out.iloc[0]["max_flow_packets_per_sec"] == 1000000.0


def test_adaptive_temporal_correlation_and_isolation_suppression() -> None:
    # Window 0: isolated borderline 0.72 -> stays NORMAL (0.72 < 0.80)
    # Window 1 & 2: consecutive 0.72 & 0.72 -> Window 2 gets temporal_boost (+0.14 => 0.86 >= 0.80)
    df = pd.DataFrame(
        [
            {"window_start": 100.0, "packet_count": 10.0, "packets_per_second": 10.0, "bytes_per_second": 500.0, "unique_destination_ports": 1.0, "tcp_ratio": 1.0, "udp_ratio": 0.0, "dominant_src_ip": "10.0.0.1"},
            {"window_start": 105.0, "packet_count": 12.0, "packets_per_second": 12.0, "bytes_per_second": 600.0, "unique_destination_ports": 1.0, "tcp_ratio": 1.0, "udp_ratio": 0.0, "dominant_src_ip": "10.0.0.2"},
            {"window_start": 106.0, "packet_count": 12.0, "packets_per_second": 12.0, "bytes_per_second": 600.0, "unique_destination_ports": 1.0, "tcp_ratio": 1.0, "udp_ratio": 0.0, "dominant_src_ip": "10.0.0.2"},
        ]
    )
    # Set window 0 prob low so window 1 isn't correlated to window 0, then window 1->2 correlates!
    probs = np.array([0.20, 0.72, 0.72])
    out = apply_adaptive_detection(df, ml_probabilities=probs, config=AdaptiveConfig())
    assert list(out["predicted_is_attack"]) == [0, 0, 1]
    assert bool(out.iloc[2]["temporal_correlated"]) is True
    assert out.iloc[2]["confidence"] >= 0.80
    assert out.iloc[2]["source_risk_score"] > 0.0


def test_correlator_and_adaptive_cli_flags(tmp_path: Path) -> None:
    corr = SlidingWindowCorrelator(history_len=3)
    c1, hits1, risk1 = corr.step(src_ip="1.2.3.4", raw_ml_prob=0.70, rule_flagged=False, soft_floor=0.68)
    assert c1 is False and hits1 == 0 and risk1 == 0.0
    c2, hits2, risk2 = corr.step(src_ip="1.2.3.4", raw_ml_prob=0.70, rule_flagged=False, soft_floor=0.68)
    assert c2 is True and hits2 == 1 and risk2 == 1.0

    # Verify detect_from_packets_csv adaptive=True/False and CLI --no-adaptive
    sample_csv = ROOT_DIR / "data" / "output" / "packets.csv"
    res_adapt = detect_from_packets_csv(sample_csv, MODELS_DIR, adaptive=True)
    assert "confidence" in res_adapt["predictions"].columns
    assert "temporal_correlated" in res_adapt["predictions"].columns

    rc = cli_main(
        [
            str(sample_csv),
            "--no-adaptive",
            "--db",
            str(tmp_path / "a.db"),
            "--log-file",
            str(tmp_path / "l.log"),
            "--stats-file",
            str(tmp_path / "s.json"),
        ]
    )
    assert rc == 0


def test_saved_phase5_candidate_models_load_and_score() -> None:
    p5_dir = MODELS_DIR / "phase5"
    if not (p5_dir / "hgb_v2_window_rich.joblib").exists():
        pytest.skip("Phase 5 candidate models not trained yet.")
    rf = joblib.load(p5_dir / "rf_v2_window_rich.joblib")
    hgb = joblib.load(p5_dir / "hgb_v2_window_rich.joblib")
    x_dummy = np.zeros((2, len(V2_WINDOW_RICH_COLUMNS)), dtype=float)
    p_rf = rf.predict_proba(x_dummy)
    p_hgb = hgb.predict_proba(x_dummy)
    assert p_rf.shape == (2, 2)
    assert p_hgb.shape == (2, 2)
