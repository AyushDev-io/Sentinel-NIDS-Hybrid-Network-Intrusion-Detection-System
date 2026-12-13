"""Phase 5 Versioned Feature Engineering (v2_common_window, v2_window_rich, v2_flow_rich).

Preserves the Phase 2 v1_window 13-feature schema intact while adding statistically
supported packet-size distribution, IAT, burst-velocity, TCP-flag, and temporal features.
"""

from __future__ import annotations

from pathlib import Path

import numpy as np
import pandas as pd

try:
    from python.feature_extraction import (
        DEFAULT_WINDOW_SECONDS,
        FEATURE_COLUMNS as V1_FEATURE_COLUMNS,
        extract_features_from_packets,
    )
except ModuleNotFoundError:
    from feature_extraction import (
        DEFAULT_WINDOW_SECONDS,
        FEATURE_COLUMNS as V1_FEATURE_COLUMNS,
        extract_features_from_packets,
    )

SCHEMA_VERSION_V1 = "v1_window"
SCHEMA_VERSION_V2_COMMON = "v2_common_window"
SCHEMA_VERSION_V2_WINDOW_RICH = "v2_window_rich"
SCHEMA_VERSION_V2_FLOW_RICH = "v2_flow_rich"

# 13 new features supported by BOTH Phase 1 packets.csv and CICFlowMeter flow CSVs.
V2_COMMON_EXTRA_COLUMNS: list[str] = [
    "min_packet_size",
    "max_packet_size",
    "packet_size_std",
    "mean_flow_duration_us",
    "min_flow_duration_us",
    "mean_flow_packets_per_sec",
    "max_flow_packets_per_sec",
    "iat_mean_us",
    "iat_std_us",
    "iat_min_us",
    "rolling_3w_packet_mean",
    "rolling_3w_pps_ratio",
    "rolling_3w_port_delta",
]

V2_COMMON_WINDOW_COLUMNS: list[str] = [*V1_FEATURE_COLUMNS, *V2_COMMON_EXTRA_COLUMNS]

# 9 additional CICFlowMeter L4 flag / direction aggregates for rich flow-window datasets.
V2_WINDOW_FLAG_COLUMNS: list[str] = [
    "syn_flag_count",
    "ack_flag_count",
    "rst_flag_count",
    "psh_flag_count",
    "fin_flag_count",
    "syn_to_ack_ratio",
    "down_up_ratio",
    "zero_std_flow_ratio",
    "flow_count_in_window",
]

V2_WINDOW_RICH_COLUMNS: list[str] = [*V2_COMMON_WINDOW_COLUMNS, *V2_WINDOW_FLAG_COLUMNS]

# 28 flow-level features common to BOTH CIC-DDoS2019 and CIC-IDS2017 (zero IP/Timestamp/Inbound leakage).
V2_FLOW_RICH_COLUMNS: list[str] = [
    "flow_duration_us",
    "flow_packets_per_sec",
    "flow_bytes_per_sec",
    "fwd_packets_per_sec",
    "bwd_packets_per_sec",
    "total_fwd_packets",
    "total_bwd_packets",
    "total_fwd_bytes",
    "total_bwd_bytes",
    "down_up_ratio",
    "bwd_fwd_pkt_ratio",
    "min_packet_length",
    "max_packet_length",
    "packet_length_mean",
    "packet_length_std",
    "avg_fwd_segment_size",
    "avg_bwd_segment_size",
    "zero_pkt_len_std_flag",
    "flow_iat_mean",
    "flow_iat_std",
    "flow_iat_max",
    "flow_iat_min",
    "fin_flag_count",
    "syn_flag_count",
    "rst_flag_count",
    "psh_flag_count",
    "ack_flag_count",
    "syn_to_ack_ratio",
]

FEATURE_SCHEMAS: dict[str, list[str]] = {
    SCHEMA_VERSION_V1: list(V1_FEATURE_COLUMNS),
    SCHEMA_VERSION_V2_COMMON: list(V2_COMMON_WINDOW_COLUMNS),
    SCHEMA_VERSION_V2_WINDOW_RICH: list(V2_WINDOW_RICH_COLUMNS),
    SCHEMA_VERSION_V2_FLOW_RICH: list(V2_FLOW_RICH_COLUMNS),
}

# Raw CICFlowMeter columns required to build v2_flow_rich and v2_window_rich without loading all 88 columns.
CIC_FLOW_RICH_USECOLS: tuple[str, ...] = (
    "Source IP",
    "Source Port",
    "Destination IP",
    "Destination Port",
    "Protocol",
    "Timestamp",
    "Flow Duration",
    "Total Fwd Packets",
    "Total Backward Packets",
    "Total Length of Fwd Packets",
    "Total Length of Bwd Packets",
    "Flow Bytes/s",
    "Flow Packets/s",
    "Fwd Packets/s",
    "Bwd Packets/s",
    "Flow IAT Mean",
    "Flow IAT Std",
    "Flow IAT Max",
    "Flow IAT Min",
    "Min Packet Length",
    "Max Packet Length",
    "Packet Length Mean",
    "Packet Length Std",
    "Avg Fwd Segment Size",
    "Avg Bwd Segment Size",
    "FIN Flag Count",
    "SYN Flag Count",
    "RST Flag Count",
    "PSH Flag Count",
    "ACK Flag Count",
    "Down/Up Ratio",
    "Label",
)


def get_schema_columns(schema_version: str) -> list[str]:
    """Return the canonical ordered feature list for a versioned schema."""
    if schema_version not in FEATURE_SCHEMAS:
        raise ValueError(f"Unknown feature schema '{schema_version}'; expected one of {sorted(FEATURE_SCHEMAS)}")
    return list(FEATURE_SCHEMAS[schema_version])


def _add_temporal_window_features(df: pd.DataFrame) -> pd.DataFrame:
    """Compute causal 3-window sliding behavioral context features on sorted windows."""
    out = df.sort_values("window_start").reset_index(drop=True)
    pkt = out["packet_count"].astype(float)
    ports = out["unique_destination_ports"].astype(float)

    roll_pkt = pkt.rolling(window=3, min_periods=1).mean()
    prev_port_mean = ports.shift(1).rolling(window=3, min_periods=1).mean().fillna(ports)

    out["rolling_3w_packet_mean"] = roll_pkt
    out["rolling_3w_pps_ratio"] = pkt / np.maximum(roll_pkt, 1.0)
    out["rolling_3w_port_delta"] = ports - prev_port_mean
    return out


def _sanitize_feature_columns(df: pd.DataFrame, columns: list[str]) -> pd.DataFrame:
    out = df.copy()
    for col in columns:
        out[col] = (
            pd.to_numeric(out[col], errors="coerce")
            .replace([np.inf, -np.inf], np.nan)
            .fillna(0.0)
            .astype(np.float64)
        )
    return out


def extract_v2_common_from_packets(
    packets_df: pd.DataFrame,
    window_seconds: float = DEFAULT_WINDOW_SECONDS,
) -> pd.DataFrame:
    """
    Extract v2_common_window (26 features) from Phase 1 packet-level records (packets.csv).

    Computes v1_window features plus packet size distribution, intra-window IATs,
    subflow burst velocity, and causal 3-window sliding behavioral context.
    """
    if window_seconds <= 0:
        raise ValueError("window_seconds must be positive.")

    v1_df = extract_features_from_packets(packets_df, window_seconds=window_seconds)
    if v1_df.empty:
        return pd.DataFrame(columns=["window_start", *V2_COMMON_WINDOW_COLUMNS])

    ts_raw = pd.to_numeric(packets_df["timestamp"], errors="coerce")
    valid = ts_raw.notna() & np.isfinite(ts_raw)
    work = pd.DataFrame(
        {
            "ts": ts_raw.loc[valid].to_numpy(dtype=np.float64),
            "size": pd.to_numeric(packets_df.loc[valid, "packet_size"], errors="coerce")
            .fillna(0.0)
            .clip(lower=0.0)
            .to_numpy(dtype=np.float64),
            "src_ip": packets_df.loc[valid, "src_ip"].fillna("").astype(str).str.strip().to_numpy(),
            "dst_ip": packets_df.loc[valid, "dst_ip"].fillna("").astype(str).str.strip().to_numpy(),
            "dst_port": pd.to_numeric(packets_df.loc[valid, "dst_port"], errors="coerce").fillna(-1).to_numpy(dtype=np.int32),
            "protocol": packets_df.loc[valid, "protocol"].fillna("OTHER").astype(str).str.strip().to_numpy(),
        }
    )
    work["window_start"] = np.floor(work["ts"] / window_seconds) * window_seconds
    work = work.sort_values(["window_start", "ts"], kind="mergesort").reset_index(drop=True)

    # Size stats per window
    grp = work.groupby("window_start", sort=True)
    size_stats = grp["size"].agg(["min", "max", "std"]).fillna(0.0)

    # Subflow duration & packet rate within each 1s window
    subflow_grp = work.groupby(["window_start", "src_ip", "dst_ip", "dst_port", "protocol"], sort=False)
    sf = subflow_grp["ts"].agg(cnt="size", t_min="min", t_max="max").reset_index()
    span_s = (sf["t_max"] - sf["t_min"]).to_numpy(dtype=np.float64)
    cnt_arr = sf["cnt"].to_numpy(dtype=np.float64)
    # Single-packet subflows have 0 duration; multi-packet subflows clip span at >= 1 us for rate stability.
    sf["dur_us"] = np.where(cnt_arr >= 2.0, np.maximum(span_s * 1e6, 1.0), 0.0)
    sf["flow_pps"] = np.where(cnt_arr >= 2.0, cnt_arr / np.maximum(span_s, 1e-6), 1.0)
    sf_agg = sf.groupby("window_start", sort=True).agg(
        mean_flow_duration_us=("dur_us", "mean"),
        min_flow_duration_us=("dur_us", "min"),
        mean_flow_packets_per_sec=("flow_pps", "mean"),
        max_flow_packets_per_sec=("flow_pps", "max"),
    )

    # Inter-arrival times (us) between consecutive packets in each window
    work["prev_ts"] = grp["ts"].shift(1)
    work["iat_us"] = (work["ts"] - work["prev_ts"]) * 1e6
    iat_valid = work.dropna(subset=["iat_us"])
    if iat_valid.empty:
        iat_agg = pd.DataFrame(index=size_stats.index, data={"iat_mean_us": 0.0, "iat_std_us": 0.0, "iat_min_us": 0.0})
    else:
        iat_agg = (
            iat_valid.groupby("window_start", sort=True)["iat_us"]
            .agg(iat_mean_us="mean", iat_std_us="std", iat_min_us="min")
            .reindex(size_stats.index, fill_value=0.0)
            .fillna(0.0)
        )

    out = v1_df.copy()
    out["min_packet_size"] = out["window_start"].map(size_stats["min"]).fillna(0.0)
    out["max_packet_size"] = out["window_start"].map(size_stats["max"]).fillna(0.0)
    out["packet_size_std"] = out["window_start"].map(size_stats["std"]).fillna(0.0)

    for col in ("mean_flow_duration_us", "min_flow_duration_us", "mean_flow_packets_per_sec", "max_flow_packets_per_sec"):
        out[col] = out["window_start"].map(sf_agg[col]).fillna(0.0)
    for col in ("iat_mean_us", "iat_std_us", "iat_min_us"):
        out[col] = out["window_start"].map(iat_agg[col]).fillna(0.0)

    out = _add_temporal_window_features(out)
    out = _sanitize_feature_columns(out, V2_COMMON_WINDOW_COLUMNS)
    return out[["window_start", *V2_COMMON_WINDOW_COLUMNS]]


def load_rich_cic_csv(csv_path: Path, max_rows: int | None = None) -> pd.DataFrame:
    """Load a raw CIC-DDoS2019 or CIC-IDS2017 CSV keeping only supported rich columns."""
    want = set(CIC_FLOW_RICH_USECOLS)
    df = pd.read_csv(
        csv_path,
        usecols=lambda c: c.strip() in want,
        nrows=max_rows,
        low_memory=False,
    )
    df.columns = [c.strip() for c in df.columns]
    # Handle duplicate header names if any (e.g. CIC-IDS2017 duplicate Fwd Header Length)
    df = df.loc[:, ~df.columns.duplicated()].copy()
    if "Label" in df.columns:
        df["Label"] = df["Label"].astype(str).str.strip()
        df["is_attack"] = (df["Label"] != "BENIGN").astype(int)
    return df


def _safe_num(df: pd.DataFrame, col: str, default: float = 0.0, clip_min: float | None = 0.0) -> pd.Series:
    if col not in df.columns:
        return pd.Series(default, index=df.index, dtype=np.float64)
    s = pd.to_numeric(df[col], errors="coerce").replace([np.inf, -np.inf], np.nan).fillna(default)
    if clip_min is not None:
        s = s.clip(lower=clip_min)
    return s.astype(np.float64)


def extract_v2_flow_rich_features(raw_df: pd.DataFrame) -> pd.DataFrame:
    """
    Extract schema v2_flow_rich (28 features) from CIC-DDoS2019 or CIC-IDS2017 flow records.

    Strictly excludes IP addresses, timestamps, source ports, and Inbound flags to prevent leakage.
    """
    if raw_df.empty:
        cols = [*V2_FLOW_RICH_COLUMNS]
        if "Label" in raw_df.columns or "is_attack" in raw_df.columns:
            cols.extend(["Label", "is_attack"])
        return pd.DataFrame(columns=cols)

    df = raw_df.copy()
    df.columns = [c.strip() for c in df.columns]
    df = df.loc[:, ~df.columns.duplicated()]

    fwd_pkts = _safe_num(df, "Total Fwd Packets")
    bwd_pkts = _safe_num(df, "Total Backward Packets")
    fwd_bytes = _safe_num(df, "Total Length of Fwd Packets")
    bwd_bytes = _safe_num(df, "Total Length of Bwd Packets")
    pkt_std = _safe_num(df, "Packet Length Std")
    syn = _safe_num(df, "SYN Flag Count")
    ack = _safe_num(df, "ACK Flag Count")

    out = pd.DataFrame(
        {
            "flow_duration_us": _safe_num(df, "Flow Duration"),
            "flow_packets_per_sec": _safe_num(df, "Flow Packets/s"),
            "flow_bytes_per_sec": _safe_num(df, "Flow Bytes/s"),
            "fwd_packets_per_sec": _safe_num(df, "Fwd Packets/s"),
            "bwd_packets_per_sec": _safe_num(df, "Bwd Packets/s"),
            "total_fwd_packets": fwd_pkts,
            "total_bwd_packets": bwd_pkts,
            "total_fwd_bytes": fwd_bytes,
            "total_bwd_bytes": bwd_bytes,
            "down_up_ratio": _safe_num(df, "Down/Up Ratio"),
            "bwd_fwd_pkt_ratio": bwd_pkts / np.maximum(fwd_pkts, 1.0),
            "min_packet_length": _safe_num(df, "Min Packet Length"),
            "max_packet_length": _safe_num(df, "Max Packet Length"),
            "packet_length_mean": _safe_num(df, "Packet Length Mean"),
            "packet_length_std": pkt_std,
            "avg_fwd_segment_size": _safe_num(df, "Avg Fwd Segment Size"),
            "avg_bwd_segment_size": _safe_num(df, "Avg Bwd Segment Size"),
            "zero_pkt_len_std_flag": (pkt_std == 0.0).astype(np.float64),
            "flow_iat_mean": _safe_num(df, "Flow IAT Mean"),
            "flow_iat_std": _safe_num(df, "Flow IAT Std"),
            "flow_iat_max": _safe_num(df, "Flow IAT Max"),
            "flow_iat_min": _safe_num(df, "Flow IAT Min"),
            "fin_flag_count": _safe_num(df, "FIN Flag Count"),
            "syn_flag_count": syn,
            "rst_flag_count": _safe_num(df, "RST Flag Count"),
            "psh_flag_count": _safe_num(df, "PSH Flag Count"),
            "ack_flag_count": ack,
            "syn_to_ack_ratio": syn / np.maximum(ack, 1.0),
        }
    )

    out = _sanitize_feature_columns(out, V2_FLOW_RICH_COLUMNS)
    if "Label" in df.columns:
        out["Label"] = df["Label"].astype(str).str.strip().values
        out["is_attack"] = (out["Label"] != "BENIGN").astype(int)
    elif "is_attack" in df.columns:
        out["is_attack"] = pd.to_numeric(df["is_attack"], errors="coerce").fillna(0).astype(int).values
    return out


def extract_v2_window_features_from_flows(
    raw_df: pd.DataFrame,
    window_seconds: float = DEFAULT_WINDOW_SECONDS,
    include_flags: bool = True,
) -> pd.DataFrame:
    """
    Aggregate timestamped CIC flow records into v2_common_window (26) or v2_window_rich (35) 1s windows.
    """
    if window_seconds <= 0:
        raise ValueError("window_seconds must be positive.")

    cols_out = V2_WINDOW_RICH_COLUMNS if include_flags else V2_COMMON_WINDOW_COLUMNS
    if raw_df.empty:
        return pd.DataFrame(columns=["window_start", *cols_out, "is_attack", "attack_flow_count", "window_label"])

    df = raw_df.copy()
    df.columns = [c.strip() for c in df.columns]
    df = df.loc[:, ~df.columns.duplicated()]

    ts = pd.to_datetime(df["Timestamp"], errors="coerce")
    df = df.loc[ts.notna()].copy()
    if df.empty:
        return pd.DataFrame(columns=["window_start", *cols_out, "is_attack", "attack_flow_count", "window_label"])

    ts_sec = (ts.loc[df.index] - pd.Timestamp("1970-01-01")).dt.total_seconds()
    df["window_start"] = np.floor(ts_sec / window_seconds) * window_seconds

    fwd_pkts = _safe_num(df, "Total Fwd Packets")
    bwd_pkts = _safe_num(df, "Total Backward Packets")
    fwd_bytes = _safe_num(df, "Total Length of Fwd Packets")
    bwd_bytes = _safe_num(df, "Total Length of Bwd Packets")
    df["_flow_pkts"] = fwd_pkts + bwd_pkts
    df["_flow_bytes"] = fwd_bytes + bwd_bytes
    df = df.loc[df["_flow_pkts"] > 0].copy()

    proto = _safe_num(df, "Protocol", default=-1.0, clip_min=None).astype(int)
    df["_tcp_pkts"] = np.where(proto == 6, df["_flow_pkts"], 0.0)
    df["_udp_pkts"] = np.where(proto == 17, df["_flow_pkts"], 0.0)
    df["_proto_tag"] = np.where(proto == 6, "TCP", np.where(proto == 17, "UDP", "OTHER_" + proto.astype(str)))

    df["_src_ip"] = df["Source IP"].fillna("").astype(str).str.strip().replace("", np.nan)
    df["_dst_ip"] = df["Destination IP"].fillna("").astype(str).str.strip().replace("", np.nan)
    dst_port = pd.to_numeric(df["Destination Port"], errors="coerce")
    df["_dst_port"] = dst_port.where((dst_port >= 0) & (dst_port <= 65535), np.nan)

    df["_min_len"] = _safe_num(df, "Min Packet Length")
    df["_max_len"] = _safe_num(df, "Max Packet Length")
    df["_std_len"] = _safe_num(df, "Packet Length Std")
    df["_dur"] = _safe_num(df, "Flow Duration")
    df["_flow_pps"] = _safe_num(df, "Flow Packets/s")
    df["_iat_mean"] = _safe_num(df, "Flow IAT Mean")
    df["_iat_std"] = _safe_num(df, "Flow IAT Std")
    df["_iat_min"] = _safe_num(df, "Flow IAT Min")

    df["_syn"] = _safe_num(df, "SYN Flag Count")
    df["_ack"] = _safe_num(df, "ACK Flag Count")
    df["_rst"] = _safe_num(df, "RST Flag Count")
    df["_psh"] = _safe_num(df, "PSH Flag Count")
    df["_fin"] = _safe_num(df, "FIN Flag Count")
    df["_down_up"] = _safe_num(df, "Down/Up Ratio")
    df["_zero_std"] = (df["_std_len"] == 0.0).astype(np.float64)

    if "Label" in df.columns:
        df["_label"] = df["Label"].astype(str).str.strip()
        df["_attack"] = (df["_label"] != "BENIGN").astype(int)
    elif "is_attack" in df.columns:
        df["_attack"] = pd.to_numeric(df["is_attack"], errors="coerce").fillna(0).astype(int)
        df["_label"] = np.where(df["_attack"] == 1, "ATTACK", "BENIGN")
    else:
        df["_attack"] = 0
        df["_label"] = "BENIGN"

    grouped = df.groupby("window_start", sort=True)
    pkt_cnt = grouped["_flow_pkts"].sum().to_numpy(dtype=np.float64)
    tot_bytes = grouped["_flow_bytes"].sum().to_numpy(dtype=np.float64)
    safe_pkt = np.where(pkt_cnt > 0.0, pkt_cnt, np.nan)

    agg_dict = {
        "window_start": grouped.size().index.to_numpy(dtype=np.float64),
        "packet_count": pkt_cnt,
        "total_bytes": tot_bytes,
        "average_packet_size": np.nan_to_num(tot_bytes / safe_pkt, nan=0.0),
        "packets_per_second": pkt_cnt / float(window_seconds),
        "bytes_per_second": tot_bytes / float(window_seconds),
        "tcp_packet_count": grouped["_tcp_pkts"].sum().to_numpy(dtype=np.float64),
        "udp_packet_count": grouped["_udp_pkts"].sum().to_numpy(dtype=np.float64),
        "unique_source_ips": grouped["_src_ip"].nunique(dropna=True).to_numpy(dtype=np.float64),
        "unique_destination_ips": grouped["_dst_ip"].nunique(dropna=True).to_numpy(dtype=np.float64),
        "unique_destination_ports": grouped["_dst_port"].nunique(dropna=True).to_numpy(dtype=np.float64),
        "tcp_ratio": np.nan_to_num(grouped["_tcp_pkts"].sum().to_numpy(dtype=np.float64) / safe_pkt, nan=0.0),
        "udp_ratio": np.nan_to_num(grouped["_udp_pkts"].sum().to_numpy(dtype=np.float64) / safe_pkt, nan=0.0),
        "protocol_diversity": grouped["_proto_tag"].nunique(dropna=True).to_numpy(dtype=np.float64),
        "min_packet_size": grouped["_min_len"].min().to_numpy(dtype=np.float64),
        "max_packet_size": grouped["_max_len"].max().to_numpy(dtype=np.float64),
        "packet_size_std": grouped["_std_len"].mean().to_numpy(dtype=np.float64),
        "mean_flow_duration_us": grouped["_dur"].mean().to_numpy(dtype=np.float64),
        "min_flow_duration_us": grouped["_dur"].min().to_numpy(dtype=np.float64),
        "mean_flow_packets_per_sec": grouped["_flow_pps"].mean().to_numpy(dtype=np.float64),
        "max_flow_packets_per_sec": grouped["_flow_pps"].max().to_numpy(dtype=np.float64),
        "iat_mean_us": grouped["_iat_mean"].mean().to_numpy(dtype=np.float64),
        "iat_std_us": grouped["_iat_std"].mean().to_numpy(dtype=np.float64),
        "iat_min_us": grouped["_iat_min"].min().to_numpy(dtype=np.float64),
        "attack_flow_count": grouped["_attack"].sum().to_numpy(dtype=int),
        "is_attack": (grouped["_attack"].sum() > 0).to_numpy(dtype=int),
        "window_label": grouped["_label"]
        .agg(lambda s: "BENIGN" if (s == "BENIGN").all() else ",".join(sorted(set(s) - {"BENIGN"})))
        .to_numpy(),
    }

    if include_flags:
        syn_sum = grouped["_syn"].sum().to_numpy(dtype=np.float64)
        ack_sum = grouped["_ack"].sum().to_numpy(dtype=np.float64)
        agg_dict.update(
            {
                "syn_flag_count": syn_sum,
                "ack_flag_count": ack_sum,
                "rst_flag_count": grouped["_rst"].sum().to_numpy(dtype=np.float64),
                "psh_flag_count": grouped["_psh"].sum().to_numpy(dtype=np.float64),
                "fin_flag_count": grouped["_fin"].sum().to_numpy(dtype=np.float64),
                "syn_to_ack_ratio": syn_sum / np.maximum(ack_sum, 1.0),
                "down_up_ratio": grouped["_down_up"].mean().to_numpy(dtype=np.float64),
                "zero_std_flow_ratio": grouped["_zero_std"].mean().to_numpy(dtype=np.float64),
                "flow_count_in_window": grouped.size().to_numpy(dtype=np.float64),
            }
        )

    out = pd.DataFrame(agg_dict)
    out = _add_temporal_window_features(out)
    out = _sanitize_feature_columns(out, cols_out)
    return out[["window_start", *cols_out, "is_attack", "attack_flow_count", "window_label"]]
