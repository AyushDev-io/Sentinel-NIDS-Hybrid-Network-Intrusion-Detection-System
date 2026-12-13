"""Common fixed-window feature extraction for Phase 1 packets.csv and CIC flow CSVs."""

from __future__ import annotations

from pathlib import Path

import numpy as np
import pandas as pd

DEFAULT_WINDOW_SECONDS = 1.0

# Exact feature columns consumed by preprocessing/ML in Phase 2 and Phase 3.
FEATURE_COLUMNS = [
    "packet_count",
    "total_bytes",
    "average_packet_size",
    "packets_per_second",
    "bytes_per_second",
    "tcp_packet_count",
    "udp_packet_count",
    "unique_source_ips",
    "unique_destination_ips",
    "unique_destination_ports",
    "tcp_ratio",
    "udp_ratio",
    "protocol_diversity",
]


def _empty_feature_frame(include_labels: bool = False) -> pd.DataFrame:
    cols = ["window_start", *FEATURE_COLUMNS]
    if include_labels:
        cols.extend(["is_attack", "attack_flow_count", "window_label"])
    return pd.DataFrame(columns=cols)


def _finalize_window_features(agg: pd.DataFrame, window_seconds: float) -> pd.DataFrame:
    """Compute derived ratios/rates and enforce column order, finite values, and dtypes."""
    out = agg.copy()
    pkt_cnt = out["packet_count"].astype(float)
    safe_pkt = pkt_cnt.replace(0.0, np.nan)

    out["average_packet_size"] = (out["total_bytes"] / safe_pkt).fillna(0.0)
    out["packets_per_second"] = pkt_cnt / float(window_seconds)
    out["bytes_per_second"] = out["total_bytes"] / float(window_seconds)
    out["tcp_ratio"] = (out["tcp_packet_count"] / safe_pkt).fillna(0.0)
    out["udp_ratio"] = (out["udp_packet_count"] / safe_pkt).fillna(0.0)

    for col in FEATURE_COLUMNS:
        out[col] = pd.to_numeric(out[col], errors="coerce").replace([np.inf, -np.inf], np.nan).fillna(0.0).astype(float)
    return out


def extract_features_from_packets(
    packets_df: pd.DataFrame,
    window_seconds: float = DEFAULT_WINDOW_SECONDS,
) -> pd.DataFrame:
    """Aggregate Phase 1 packet-level records (packets.csv) into fixed time windows."""
    if window_seconds <= 0:
        raise ValueError("window_seconds must be positive.")
    if packets_df.empty:
        return _empty_feature_frame(include_labels=False)

    ts_raw = pd.to_numeric(packets_df["timestamp"], errors="coerce")
    valid_mask = ts_raw.notna() & np.isfinite(ts_raw)
    if not valid_mask.any():
        return _empty_feature_frame(include_labels=False)

    ts_arr = ts_raw.loc[valid_mask].to_numpy(dtype=np.float64)
    window_arr = np.floor(ts_arr / window_seconds) * window_seconds
    pkt_bytes = (
        pd.to_numeric(packets_df.loc[valid_mask, "packet_size"], errors="coerce")
        .fillna(0.0)
        .clip(lower=0.0)
        .to_numpy(dtype=np.float64)
    )
    proto_norm = packets_df.loc[valid_mask, "protocol"].fillna("OTHER").astype(str).str.strip().str.upper()
    proto_arr = proto_norm.to_numpy()
    tcp_arr = (proto_arr == "TCP").astype(np.float64)
    udp_arr = (proto_arr == "UDP").astype(np.float64)

    # Vectorized window aggregation for packet/byte totals
    unique_windows, inv_idx, pkt_counts = np.unique(window_arr, return_inverse=True, return_counts=True)
    total_bytes = np.bincount(inv_idx, weights=pkt_bytes, minlength=len(unique_windows))
    tcp_counts = np.bincount(inv_idx, weights=tcp_arr, minlength=len(unique_windows))
    udp_counts = np.bincount(inv_idx, weights=udp_arr, minlength=len(unique_windows))

    dst_port = pd.to_numeric(packets_df.loc[valid_mask, "dst_port"], errors="coerce")
    dst_port_clean = dst_port.where((dst_port >= 0) & (dst_port <= 65535), np.nan)

    nunique_df = pd.DataFrame(
        {
            "win_idx": inv_idx,
            "src_ip": packets_df.loc[valid_mask, "src_ip"].fillna("").astype(str).str.strip().replace("", np.nan).to_numpy(),
            "dst_ip": packets_df.loc[valid_mask, "dst_ip"].fillna("").astype(str).str.strip().replace("", np.nan).to_numpy(),
            "dst_port": dst_port_clean.to_numpy(),
            "proto": proto_arr,
        }
    )
    grouped_uniq = nunique_df.groupby("win_idx", sort=False)

    agg = pd.DataFrame(
        {
            "window_start": unique_windows,
            "packet_count": pkt_counts.astype(np.float64),
            "total_bytes": total_bytes.astype(np.float64),
            "tcp_packet_count": tcp_counts.astype(np.float64),
            "udp_packet_count": udp_counts.astype(np.float64),
            "unique_source_ips": grouped_uniq["src_ip"].nunique(dropna=True).reindex(range(len(unique_windows)), fill_value=0).to_numpy(dtype=np.float64),
            "unique_destination_ips": grouped_uniq["dst_ip"].nunique(dropna=True).reindex(range(len(unique_windows)), fill_value=0).to_numpy(dtype=np.float64),
            "unique_destination_ports": grouped_uniq["dst_port"].nunique(dropna=True).reindex(range(len(unique_windows)), fill_value=0).to_numpy(dtype=np.float64),
            "protocol_diversity": grouped_uniq["proto"].nunique(dropna=True).reindex(range(len(unique_windows)), fill_value=0).to_numpy(dtype=np.float64),
        }
    )

    out = _finalize_window_features(agg, window_seconds)
    return out[["window_start", *FEATURE_COLUMNS]].reset_index(drop=True)


def extract_features_from_flows(
    flows_df: pd.DataFrame,
    window_seconds: float = DEFAULT_WINDOW_SECONDS,
) -> pd.DataFrame:
    """
    Adapter that aggregates CIC-DDoS2019 flow records into fixed time windows
    matching the Phase 1 packet-window feature schema.

    Note: Flow-level packet/byte totals are attributed to the flow's Timestamp bucket,
    and CICFlowMeter byte totals reflect payload bytes rather than wire frame bytes.
    """
    if window_seconds <= 0:
        raise ValueError("window_seconds must be positive.")
    if flows_df.empty:
        return _empty_feature_frame(include_labels=True)

    df = flows_df.copy()
    df.columns = [c.strip() for c in df.columns]

    ts = pd.to_datetime(df["Timestamp"], errors="coerce")
    df = df.loc[ts.notna()].copy()
    if df.empty:
        return _empty_feature_frame(include_labels=True)

    ts_sec = (ts.loc[df.index] - pd.Timestamp("1970-01-01")).dt.total_seconds()
    df["window_start"] = np.floor(ts_sec / window_seconds) * window_seconds

    fwd_pkts = pd.to_numeric(df["Total Fwd Packets"], errors="coerce").fillna(0.0).clip(lower=0.0)
    bwd_pkts = pd.to_numeric(df["Total Backward Packets"], errors="coerce").fillna(0.0).clip(lower=0.0)
    fwd_bytes = pd.to_numeric(df["Total Length of Fwd Packets"], errors="coerce").fillna(0.0).clip(lower=0.0)
    bwd_bytes = pd.to_numeric(df["Total Length of Bwd Packets"], errors="coerce").fillna(0.0).clip(lower=0.0)
    proto = pd.to_numeric(df["Protocol"], errors="coerce").fillna(-1).astype(int)

    df["flow_packets"] = fwd_pkts + bwd_pkts
    df["flow_bytes"] = fwd_bytes + bwd_bytes
    df["tcp_pkts"] = np.where(proto == 6, df["flow_packets"], 0.0)
    df["udp_pkts"] = np.where(proto == 17, df["flow_packets"], 0.0)
    df["proto_tag"] = np.where(
        proto == 6,
        "TCP",
        np.where(proto == 17, "UDP", "OTHER_" + proto.astype(str)),
    )

    df["src_ip_clean"] = df["Source IP"].fillna("").astype(str).str.strip().replace("", np.nan)
    df["dst_ip_clean"] = df["Destination IP"].fillna("").astype(str).str.strip().replace("", np.nan)
    dst_port = pd.to_numeric(df["Destination Port"], errors="coerce")
    df["dst_port_clean"] = dst_port.where((dst_port >= 0) & (dst_port <= 65535), np.nan)

    if "is_attack" in df.columns:
        df["_attack"] = pd.to_numeric(df["is_attack"], errors="coerce").fillna(0).astype(int)
    elif "Label" in df.columns:
        df["_attack"] = (df["Label"].astype(str).str.strip() != "BENIGN").astype(int)
    else:
        df["_attack"] = 0

    df["_label_str"] = df["Label"].astype(str).str.strip() if "Label" in df.columns else "BENIGN"

    grouped = df.groupby("window_start", sort=True)
    agg = pd.DataFrame(
        {
            "window_start": grouped.size().index,
            "packet_count": grouped["flow_packets"].sum().to_numpy(dtype=float),
            "total_bytes": grouped["flow_bytes"].sum().to_numpy(dtype=float),
            "tcp_packet_count": grouped["tcp_pkts"].sum().to_numpy(dtype=float),
            "udp_packet_count": grouped["udp_pkts"].sum().to_numpy(dtype=float),
            "unique_source_ips": grouped["src_ip_clean"].nunique(dropna=True).to_numpy(dtype=float),
            "unique_destination_ips": grouped["dst_ip_clean"].nunique(dropna=True).to_numpy(dtype=float),
            "unique_destination_ports": grouped["dst_port_clean"].nunique(dropna=True).to_numpy(dtype=float),
            "protocol_diversity": grouped["proto_tag"].nunique(dropna=True).to_numpy(dtype=float),
            "attack_flow_count": grouped["_attack"].sum().to_numpy(dtype=int),
            "is_attack": (grouped["_attack"].sum() > 0).to_numpy(dtype=int),
            "window_label": grouped["_label_str"].agg(
                lambda s: "BENIGN" if (s == "BENIGN").all() else ",".join(sorted(set(s) - {"BENIGN"}))
            ).to_numpy(),
        }
    )

    out = _finalize_window_features(agg, window_seconds)
    cols = ["window_start", *FEATURE_COLUMNS, "is_attack", "attack_flow_count", "window_label"]
    return out[cols].reset_index(drop=True)


def build_feature_datasets(processed_dir: Path, window_seconds: float = DEFAULT_WINDOW_SECONDS) -> dict[str, tuple[int, int]]:
    """Build train (Day 1 pure-benign), Day 1 attack, and test (Day 2 held-out) feature CSVs."""
    day1 = pd.read_csv(processed_dir / "clean_01_12_udplag.csv", low_memory=False)
    day2 = pd.read_csv(processed_dir / "clean_03_11_portmap.csv", low_memory=False)

    day1_win = extract_features_from_flows(day1, window_seconds=window_seconds)
    day2_win = extract_features_from_flows(day2, window_seconds=window_seconds)

    train_benign = day1_win.loc[day1_win["is_attack"] == 0].reset_index(drop=True)
    day1_attack = day1_win.loc[day1_win["is_attack"] == 1].reset_index(drop=True)

    train_benign.to_csv(processed_dir / "train_features.csv", index=False)
    day1_attack.to_csv(processed_dir / "day1_attack_features.csv", index=False)
    day2_win.to_csv(processed_dir / "test_features.csv", index=False)

    return {
        "train_features": (len(train_benign), int((train_benign["is_attack"] == 1).sum())),
        "day1_attack_features": (len(day1_attack), int((day1_attack["is_attack"] == 1).sum())),
        "test_features": (len(day2_win), int((day2_win["is_attack"] == 1).sum())),
    }


if __name__ == "__main__":
    root = Path(__file__).resolve().parent.parent
    summary = build_feature_datasets(root / "data" / "processed")
    for name, (total, atk) in summary.items():
        print(f"{name}: windows={total}, benign={total - atk}, attack={atk}")
