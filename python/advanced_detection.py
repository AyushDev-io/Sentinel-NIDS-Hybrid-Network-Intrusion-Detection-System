"""Phase 4 Hybrid Detection Engine: combines Isolation Forest ML scores with behavioral rules."""

from __future__ import annotations

from dataclasses import dataclass

import numpy as np
import pandas as pd

AUTH_SENSITIVE_PORTS = frozenset({21, 22, 23, 445, 1433, 3306, 3389, 5432, 5900})

SEVERITY_LEVELS = ("LOW", "MEDIUM", "HIGH", "CRITICAL")
DETECTION_TYPES = ("NORMAL", "PORT_SCAN", "BRUTE_FORCE", "DOS_FLOOD", "ANOMALOUS_BEHAVIOR")


@dataclass(frozen=True)
class DetectionConfig:
    """Configurable thresholds for behavioral detection and false-positive suppression."""

    # Port scan thresholds
    port_scan_min_ports_per_src: int = 10
    port_scan_min_unique_ports: int = 15
    port_scan_max_avg_pkt_bytes: float = 180.0

    # Brute-force thresholds
    brute_force_min_auth_pkts: int = 15
    brute_force_min_single_port_pkts: int = 35
    brute_force_max_avg_pkt_bytes: float = 220.0

    # DoS / flood thresholds
    dos_min_pps_flood: float = 1000.0
    dos_min_pps_unconditional: float = 2000.0
    dos_min_bps_flood: float = 1_500_000.0
    dos_min_udp_burst_pkts: float = 400.0

    # False-positive suppression for borderline ML-only hits
    borderline_ml_score_floor: float = -0.025


DEFAULT_CONFIG = DetectionConfig()


def extract_packet_window_context(packets_df: pd.DataFrame, window_seconds: float = 1.0) -> pd.DataFrame:
    """
    Extract per-window IP, port, and protocol behavioral context from packet-level records.

    Designed to run alongside feature extraction without modifying the 13-feature ML schema.
    """
    cols = [
        "window_start",
        "dominant_src_ip",
        "dominant_dst_ip",
        "dominant_protocol",
        "dominant_dst_port",
        "dominant_dst_port_packets",
        "max_src_ip_packets",
        "max_src_dst_ports",
        "auth_port_packets",
        "max_src_auth_packets",
    ]
    if packets_df.empty:
        return pd.DataFrame(columns=cols)

    ts_num = pd.to_numeric(packets_df["timestamp"], errors="coerce")
    valid = ts_num.notna() & np.isfinite(ts_num)
    if not valid.any():
        return pd.DataFrame(columns=cols)

    work = pd.DataFrame(
        {
            "window_start": np.floor(ts_num.loc[valid].to_numpy(dtype=float) / window_seconds) * window_seconds,
            "src_ip": packets_df.loc[valid, "src_ip"].fillna("").astype(str).str.strip(),
            "dst_ip": packets_df.loc[valid, "dst_ip"].fillna("").astype(str).str.strip(),
            "protocol": packets_df.loc[valid, "protocol"].fillna("OTHER").astype(str).str.strip().str.upper(),
            "dst_port": pd.to_numeric(packets_df.loc[valid, "dst_port"], errors="coerce"),
        }
    )
    valid_port = work["dst_port"].notna() & (work["dst_port"] >= 0) & (work["dst_port"] <= 65535)
    work["dst_port_int"] = np.where(valid_port, work["dst_port"].fillna(-1), -1).astype(np.int32)
    work["is_auth_port"] = work["dst_port_int"].isin(AUTH_SENSITIVE_PORTS)

    # Pre-aggregate fast vectorized counts instead of slow Python row loops per packet.
    win_proto = (
        work.groupby(["window_start", "protocol"], sort=False)
        .size()
        .reset_index(name="cnt")
        .sort_values(["window_start", "cnt", "protocol"], ascending=[True, False, True])
        .drop_duplicates("window_start")
        .set_index("window_start")["protocol"]
    )

    non_empty_src = work.loc[work["src_ip"] != ""]
    if non_empty_src.empty:
        dom_src = pd.Series(dtype=str)
        max_src_pkts = pd.Series(dtype=float)
    else:
        src_counts = non_empty_src.groupby(["window_start", "src_ip"], sort=False).size().reset_index(name="cnt")
        src_top = src_counts.sort_values(["window_start", "cnt", "src_ip"], ascending=[True, False, True]).drop_duplicates("window_start")
        dom_src = src_top.set_index("window_start")["src_ip"]
        max_src_pkts = src_top.set_index("window_start")["cnt"].astype(float)

    non_empty_dst = work.loc[work["dst_ip"] != ""]
    if non_empty_dst.empty:
        dom_dst = pd.Series(dtype=str)
    else:
        dst_counts = non_empty_dst.groupby(["window_start", "dst_ip"], sort=False).size().reset_index(name="cnt")
        dom_dst = (
            dst_counts.sort_values(["window_start", "cnt", "dst_ip"], ascending=[True, False, True])
            .drop_duplicates("window_start")
            .set_index("window_start")["dst_ip"]
        )

    valid_ports_df = work.loc[work["dst_port_int"] >= 0]
    if valid_ports_df.empty:
        dom_port = pd.Series(dtype=float)
        dom_port_pkts = pd.Series(dtype=float)
        max_src_ports = pd.Series(dtype=float)
    else:
        port_counts = (
            valid_ports_df.groupby(["window_start", "dst_port_int"], sort=False)
            .size()
            .reset_index(name="cnt")
            .sort_values(["window_start", "cnt", "dst_port_int"], ascending=[True, False, True])
            .drop_duplicates("window_start")
        )
        dom_port = port_counts.set_index("window_start")["dst_port_int"].astype(float)
        dom_port_pkts = port_counts.set_index("window_start")["cnt"].astype(float)

        src_valid = valid_ports_df.loc[valid_ports_df["src_ip"] != ""]
        if src_valid.empty:
            max_src_ports = pd.Series(dtype=float)
        else:
            max_src_ports = (
                src_valid.groupby(["window_start", "src_ip"], sort=False)["dst_port_int"]
                .nunique()
                .groupby(level=0)
                .max()
                .astype(float)
            )

    auth_df = work.loc[work["is_auth_port"]]
    if auth_df.empty:
        auth_pkts = pd.Series(dtype=float)
        max_src_auth = pd.Series(dtype=float)
    else:
        auth_pkts = auth_df.groupby("window_start", sort=False).size().astype(float)
        auth_src = auth_df.loc[auth_df["src_ip"] != ""]
        if auth_src.empty:
            max_src_auth = auth_pkts
        else:
            max_src_auth = (
                auth_src.groupby(["window_start", "src_ip", "dst_port_int"], sort=False)
                .size()
                .groupby(level=0)
                .max()
                .astype(float)
            )

    windows = np.sort(work["window_start"].unique())
    out = pd.DataFrame({"window_start": windows})
    out["dominant_src_ip"] = out["window_start"].map(dom_src).fillna("")
    out["dominant_dst_ip"] = out["window_start"].map(dom_dst).fillna("")
    out["dominant_protocol"] = out["window_start"].map(win_proto).fillna("OTHER")
    out["dominant_dst_port"] = out["window_start"].map(dom_port).fillna(-1.0)
    out["dominant_dst_port_packets"] = out["window_start"].map(dom_port_pkts).fillna(0.0)
    out["max_src_ip_packets"] = out["window_start"].map(max_src_pkts).fillna(0.0)
    out["max_src_dst_ports"] = out["window_start"].map(max_src_ports).fillna(0.0)
    out["auth_port_packets"] = out["window_start"].map(auth_pkts).fillna(0.0)
    out["max_src_auth_packets"] = out["window_start"].map(max_src_auth).fillna(0.0)
    return out


def assign_severity(
    detection_type: str,
    anomaly_score: float,
    packets_per_second: float,
    bytes_per_second: float,
    unique_destination_ports: float = 0.0,
) -> str:
    """Assign deterministic alert severity (LOW, MEDIUM, HIGH, CRITICAL) from type and risk."""
    if detection_type == "NORMAL":
        return "NONE"

    if detection_type == "DOS_FLOOD":
        if packets_per_second >= 1500.0 or bytes_per_second >= 1_000_000.0 or anomaly_score <= -0.10:
            return "CRITICAL"
        return "HIGH"

    if detection_type == "PORT_SCAN":
        if unique_destination_ports >= 50.0 or packets_per_second >= 200.0:
            return "HIGH"
        return "MEDIUM"

    if detection_type == "BRUTE_FORCE":
        if packets_per_second >= 100.0 or anomaly_score <= -0.08:
            return "HIGH"
        return "MEDIUM"

    # ANOMALOUS_BEHAVIOR (ML-driven or unusual traffic profile)
    if anomaly_score <= -0.12 or bytes_per_second >= 2_000_000.0:
        return "CRITICAL"
    if anomaly_score <= -0.07 or packets_per_second >= 500.0:
        return "HIGH"
    if anomaly_score <= -0.03:
        return "MEDIUM"
    return "LOW"


def _infer_protocol_from_row(tcp_ratio: float, udp_ratio: float, explicit_proto: str) -> str:
    if explicit_proto:
        return explicit_proto
    if tcp_ratio >= 0.5:
        return "TCP"
    if udp_ratio >= 0.5:
        return "UDP"
    return "OTHER"


def evaluate_window_rules(
    row: dict,
    threshold: float = 0.0,
    config: DetectionConfig = DEFAULT_CONFIG,
) -> tuple[str, str, str, bool]:
    """
    Evaluate hybrid detection rules + ML anomaly score for a single traffic window.

    Returns (detection_type, severity, reason, is_anomalous).
    """
    pkt_count = float(row.get("packet_count", 0.0))
    pps = float(row.get("packets_per_second", 0.0))
    bps = float(row.get("bytes_per_second", 0.0))
    avg_size = float(row.get("average_packet_size", 0.0))
    tcp_ratio = float(row.get("tcp_ratio", 0.0))
    udp_ratio = float(row.get("udp_ratio", 0.0))
    uniq_src = float(row.get("unique_source_ips", 0.0))
    uniq_dst = float(row.get("unique_destination_ips", 0.0))
    uniq_ports = float(row.get("unique_destination_ports", 0.0))
    score = float(row.get("anomaly_score", 0.0))

    dom_src = str(row.get("dominant_src_ip", "") or "")
    dom_port = int(float(row.get("dominant_dst_port", -1) or -1))
    dom_port_pkts = float(row.get("dominant_dst_port_packets", 0.0) or 0.0)
    max_src_ports = float(row.get("max_src_dst_ports", 0.0) or 0.0)
    max_src_auth = float(row.get("max_src_auth_packets", 0.0) or 0.0)
    auth_pkts = float(row.get("auth_port_packets", 0.0) or 0.0)

    src_desc = f" from {dom_src}" if dom_src else ""

    # 1. DoS / Flood Detection
    is_single_proto_flood = (
        pps >= config.dos_min_pps_flood
        and (udp_ratio >= 0.85 or (tcp_ratio >= 0.90 and uniq_dst <= 2.0) or avg_size <= 250.0)
    )
    is_udp_burst = pkt_count >= config.dos_min_udp_burst_pkts and udp_ratio >= 0.85 and uniq_dst <= 2.0
    is_extreme_volume = pps >= config.dos_min_pps_unconditional or bps >= config.dos_min_bps_flood

    if is_extreme_volume or is_single_proto_flood or is_udp_burst:
        proto_lbl = "UDP" if udp_ratio >= 0.85 else ("TCP" if tcp_ratio >= 0.85 else "MIXED")
        reason = (
            f"High-rate {proto_lbl} flood pattern{src_desc} "
            f"(pps={pps:.1f}, B/s={bps:.0f}, udp_ratio={udp_ratio:.2f}, tcp_ratio={tcp_ratio:.2f})"
        )
        sev = assign_severity("DOS_FLOOD", score, pps, bps, uniq_ports)
        return "DOS_FLOOD", sev, reason, True

    # 2. Port Scan Detection
    has_src_scan = max_src_ports >= config.port_scan_min_ports_per_src and avg_size <= config.port_scan_max_avg_pkt_bytes
    has_agg_scan = (uniq_ports >= config.port_scan_min_unique_ports and avg_size <= config.port_scan_max_avg_pkt_bytes) or (
        uniq_ports >= 25.0
    )
    if has_src_scan or has_agg_scan:
        port_metric = int(max(max_src_ports, uniq_ports))
        reason = (
            f"Port scan activity{src_desc}: {port_metric} distinct destination ports "
            f"probed (avg_pkt_size={avg_size:.1f}B, pps={pps:.1f})"
        )
        sev = assign_severity("PORT_SCAN", score, pps, bps, max(uniq_ports, max_src_ports))
        return "PORT_SCAN", sev, reason, True

    # 3. Brute-Force Attempt Detection
    has_auth_burst = max_src_auth >= config.brute_force_min_auth_pkts or auth_pkts >= (config.brute_force_min_auth_pkts * 1.5)
    has_single_port_tcp_burst = (
        dom_port >= 0
        and dom_port_pkts >= config.brute_force_min_single_port_pkts
        and uniq_ports <= 2.0
        and tcp_ratio >= 0.90
        and avg_size <= config.brute_force_max_avg_pkt_bytes
        and uniq_src <= 2.0
    )
    # Aggregate-only fallback requires an ML anomaly + tightly concentrated single-host TCP burst
    has_agg_bruteforce = (
        dom_port < 0
        and score < threshold
        and uniq_ports == 1.0
        and uniq_src == 1.0
        and uniq_dst == 1.0
        and tcp_ratio >= 0.95
        and pkt_count >= 100.0
        and avg_size <= 100.0
    )
    if has_auth_burst or has_single_port_tcp_burst or has_agg_bruteforce:
        port_info = f" on port {dom_port}" if dom_port >= 0 else ""
        attempts = int(max(max_src_auth, auth_pkts, dom_port_pkts, pkt_count))
        reason = (
            f"Brute-force / repeated connection burst{src_desc}{port_info} "
            f"({attempts} packets, avg_pkt_size={avg_size:.1f}B)"
        )
        sev = assign_severity("BRUTE_FORCE", score, pps, bps, uniq_ports)
        return "BRUTE_FORCE", sev, reason, True

    # 4. Isolation Forest ML Anomaly with False-Positive Suppression on Benign Multi-Host Web Traffic
    if score < threshold:
        is_borderline_web_like = (
            score >= config.borderline_ml_score_floor
            and uniq_dst >= 3.0
            and uniq_ports >= 3.0
            and pps < 1000.0
            and avg_size >= 60.0
            and tcp_ratio >= 0.50
        )
        if is_borderline_web_like:
            return (
                "NORMAL",
                "NONE",
                f"Suppressed borderline ML score ({score:.4f}) matching benign multi-destination TCP profile",
                False,
            )

        reason = (
            f"ML IsolationForest anomaly{src_desc} "
            f"(score={score:.4f} < {threshold:.4f}, pps={pps:.1f}, B/s={bps:.0f}, ports={int(uniq_ports)})"
        )
        sev = assign_severity("ANOMALOUS_BEHAVIOR", score, pps, bps, uniq_ports)
        return "ANOMALOUS_BEHAVIOR", sev, reason, True

    return "NORMAL", "NONE", "Traffic within normal baseline bounds", False


def apply_hybrid_detection(
    preds_df: pd.DataFrame,
    packet_context_df: pd.DataFrame | None = None,
    threshold: float = 0.0,
    config: DetectionConfig = DEFAULT_CONFIG,
) -> pd.DataFrame:
    """
    Enrich ML predictions with hybrid behavioral detection, severity, IPs, and reason.

    Accepts a DataFrame containing the 13 FEATURE_COLUMNS and `anomaly_score`.
    """
    out = preds_df.copy()
    if packet_context_df is not None and not packet_context_df.empty and "window_start" in out.columns:
        out = out.merge(packet_context_df, on="window_start", how="left")

    defaults = {
        "dominant_src_ip": "",
        "dominant_dst_ip": "",
        "dominant_protocol": "",
        "dominant_dst_port": -1.0,
        "dominant_dst_port_packets": 0.0,
        "max_src_ip_packets": 0.0,
        "max_src_dst_ports": 0.0,
        "auth_port_packets": 0.0,
        "max_src_auth_packets": 0.0,
    }
    for col, val in defaults.items():
        if col not in out.columns:
            out[col] = val
        else:
            out[col] = out[col].fillna(val)

    if out.empty:
        out["detection_type"] = pd.Series(dtype=str)
        out["severity"] = pd.Series(dtype=str)
        out["detection_reason"] = pd.Series(dtype=str)
        out["src_ip"] = pd.Series(dtype=str)
        out["dst_ip"] = pd.Series(dtype=str)
        out["protocol"] = pd.Series(dtype=str)
        return out

    det_types: list[str] = []
    severities: list[str] = []
    reasons: list[str] = []
    is_attack_flags: list[int] = []
    predictions: list[str] = []
    protocols: list[str] = []

    for row in out.to_dict(orient="records"):
        dtype, sev, reason, flagged = evaluate_window_rules(row, threshold=threshold, config=config)
        det_types.append(dtype)
        severities.append(sev)
        reasons.append(reason)
        is_attack_flags.append(1 if flagged else 0)
        predictions.append("ANOMALOUS" if flagged else "NORMAL")
        protocols.append(
            _infer_protocol_from_row(
                float(row.get("tcp_ratio", 0.0)),
                float(row.get("udp_ratio", 0.0)),
                str(row.get("dominant_protocol", "") or ""),
            )
        )

    out["detection_type"] = det_types
    out["severity"] = severities
    out["detection_reason"] = reasons
    out["predicted_is_attack"] = is_attack_flags
    out["prediction"] = predictions
    out["src_ip"] = out["dominant_src_ip"].astype(str)
    out["dst_ip"] = out["dominant_dst_ip"].astype(str)
    out["protocol"] = protocols
    return out
