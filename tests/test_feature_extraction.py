from pathlib import Path

import numpy as np
import pandas as pd
import pytest

from python.feature_extraction import (
    FEATURE_COLUMNS,
    extract_features_from_flows,
    extract_features_from_packets,
)
from python.preprocessing import clean_flow_dataframe

ROOT_DIR = Path(__file__).resolve().parent.parent


def test_packet_feature_extraction_on_phase1_output() -> None:
    packets_csv = ROOT_DIR / "data" / "output" / "packets.csv"
    df = pd.read_csv(packets_csv)
    feats = extract_features_from_packets(df, window_seconds=1.0)

    assert list(feats.columns) == ["window_start", *FEATURE_COLUMNS]
    assert len(feats) == 5
    assert feats["packet_count"].sum() == 5.0
    assert feats["total_bytes"].sum() == 216.0
    assert not feats[FEATURE_COLUMNS].isna().any().any()

    # Window 3 is ARP (no IP/port); unique_source_ips must be 0, protocol_diversity 1.
    arp_row = feats.iloc[3]
    assert arp_row["unique_source_ips"] == 0.0
    assert arp_row["unique_destination_ports"] == 0.0
    assert arp_row["protocol_diversity"] == 1.0


def test_flow_adapter_matches_packet_schema() -> None:
    flows = pd.DataFrame(
        [
            {
                "Source IP": "192.168.1.10",
                "Source Port": 50000,
                "Destination IP": "10.0.0.5",
                "Destination Port": 443,
                "Protocol": 6,
                "Timestamp": "2018-12-01 10:00:00.100000",
                "Flow Duration": 1000,
                "Total Fwd Packets": 3,
                "Total Backward Packets": 2,
                "Total Length of Fwd Packets": 300.0,
                "Total Length of Bwd Packets": 200.0,
                "Label": "BENIGN",
            },
            {
                "Source IP": "192.168.1.20",
                "Source Port": 53000,
                "Destination IP": "8.8.8.8",
                "Destination Port": 53,
                "Protocol": 17,
                "Timestamp": "2018-12-01 10:00:00.800000",
                "Flow Duration": 500,
                "Total Fwd Packets": 1,
                "Total Backward Packets": 1,
                "Total Length of Fwd Packets": 60.0,
                "Total Length of Bwd Packets": 80.0,
                "Label": "Portmap",
            },
        ]
    )
    cleaned, stats = clean_flow_dataframe(flows)
    assert stats["clean_rows"] == 2

    feats = extract_features_from_flows(cleaned, window_seconds=1.0)
    assert len(feats) == 1
    for col in FEATURE_COLUMNS:
        assert col in feats.columns

    row = feats.iloc[0]
    assert row["packet_count"] == pytest.approx(7.0)
    assert row["total_bytes"] == pytest.approx(640.0)
    assert row["tcp_packet_count"] == pytest.approx(5.0)
    assert row["udp_packet_count"] == pytest.approx(2.0)
    assert row["unique_source_ips"] == pytest.approx(2.0)
    assert row["unique_destination_ips"] == pytest.approx(2.0)
    assert row["unique_destination_ports"] == pytest.approx(2.0)
    assert row["protocol_diversity"] == pytest.approx(2.0)
    assert row["tcp_ratio"] == pytest.approx(5.0 / 7.0)
    assert row["udp_ratio"] == pytest.approx(2.0 / 7.0)
    assert row["is_attack"] == 1
    assert row["window_label"] == "Portmap"


def test_preprocessing_and_feature_edge_cases() -> None:
    bad_flows = pd.DataFrame(
        [
            {
                "Source IP": " 10.0.0.1 ",
                "Source Port": 70000,  # out of range -> nullified
                "Destination IP": "10.0.0.2",
                "Destination Port": -5,  # out of range -> nullified
                "Protocol": 6,
                "Timestamp": "2018-12-01 10:00:01.000000",
                "Flow Duration": 100,
                "Total Fwd Packets": 2,
                "Total Backward Packets": 0,
                "Total Length of Fwd Packets": 100.0,
                "Total Length of Bwd Packets": 0.0,
                "Label": " BENIGN ",
            },
            {
                "Source IP": "10.0.0.1",
                "Source Port": 1234,
                "Destination IP": "10.0.0.2",
                "Destination Port": 80,
                "Protocol": 6,
                "Timestamp": "not-a-timestamp",  # dropped
                "Flow Duration": 100,
                "Total Fwd Packets": 1,
                "Total Backward Packets": 0,
                "Total Length of Fwd Packets": np.inf,  # dropped
                "Total Length of Bwd Packets": 0.0,
                "Label": "BENIGN",
            },
        ]
    )
    cleaned, _ = clean_flow_dataframe(bad_flows)
    assert len(cleaned) == 1
    feats = extract_features_from_flows(cleaned, window_seconds=1.0)
    assert feats.iloc[0]["unique_destination_ports"] == 0.0
    assert np.isfinite(feats[FEATURE_COLUMNS].to_numpy()).all()

    empty_pkt = extract_features_from_packets(pd.DataFrame(columns=["timestamp", "packet_size", "src_ip", "dst_ip", "dst_port", "protocol"]))
    assert empty_pkt.empty
    assert list(empty_pkt.columns) == ["window_start", *FEATURE_COLUMNS]
