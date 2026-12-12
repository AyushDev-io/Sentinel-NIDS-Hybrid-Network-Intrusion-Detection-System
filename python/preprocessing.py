"""Reproducible data preprocessing for raw CIC-DDoS2019 flow records and ML features."""

from __future__ import annotations

from pathlib import Path

import numpy as np
import pandas as pd

try:
    from python.data_loader import load_raw_flow_csv
except ModuleNotFoundError:  # Allow running directly as `python python/preprocessing.py`
    from data_loader import load_raw_flow_csv

NUMERIC_FLOW_COLS = [
    "Source Port",
    "Destination Port",
    "Protocol",
    "Flow Duration",
    "Total Fwd Packets",
    "Total Backward Packets",
    "Total Length of Fwd Packets",
    "Total Length of Bwd Packets",
]

FLOOD_LABELS = {"UDP-lag", "WebDDoS", "Portmap", "UDPLag", "Syn", "DrDoS_DNS", "DrDoS_NTP", "DrDoS_UDP"}


def clean_flow_dataframe(df: pd.DataFrame) -> tuple[pd.DataFrame, dict[str, int]]:
    """
    Clean raw CICFlowMeter flow records while keeping labels separated.

    Decisions:
    - Strip whitespace from column headers and string labels.
    - Replace +/-inf with NaN and coerce numeric columns safely.
    - Parse Timestamp and drop rows with invalid/missing timestamps.
    - Drop rows with missing or impossible (<0) packet/byte totals or <=0 total packets.
    - Set out-of-range ports (<0 or >65535) to NaN rather than dropping the whole flow.
    - Drop exact duplicate rows after cleaning.
    """
    stats = {"raw_rows": len(df)}
    out = df.copy()
    out.columns = [c.strip() for c in out.columns]

    out["Label"] = out["Label"].astype(str).str.strip()
    out["Source IP"] = out["Source IP"].fillna("").astype(str).str.strip()
    out["Destination IP"] = out["Destination IP"].fillna("").astype(str).str.strip()

    for col in NUMERIC_FLOW_COLS:
        out[col] = pd.to_numeric(out[col], errors="coerce")
        out[col] = out[col].replace([np.inf, -np.inf], np.nan)

    out["Timestamp"] = pd.to_datetime(out["Timestamp"], errors="coerce")
    out = out.dropna(
        subset=[
            "Timestamp",
            "Protocol",
            "Total Fwd Packets",
            "Total Backward Packets",
            "Total Length of Fwd Packets",
            "Total Length of Bwd Packets",
        ]
    )

    # Filter impossible negative values and zero-packet flows.
    valid_counts = (
        (out["Total Fwd Packets"] >= 0)
        & (out["Total Backward Packets"] >= 0)
        & (out["Total Length of Fwd Packets"] >= 0)
        & (out["Total Length of Bwd Packets"] >= 0)
        & ((out["Total Fwd Packets"] + out["Total Backward Packets"]) > 0)
    )
    if "Flow Duration" in out.columns:
        valid_counts &= out["Flow Duration"].isna() | (out["Flow Duration"] >= 0)
    out = out.loc[valid_counts].copy()

    # Clamp invalid port numbers to NaN so port diversity ignores corrupt port values.
    for port_col in ("Source Port", "Destination Port"):
        bad_port = (out[port_col] < 0) | (out[port_col] > 65535)
        out.loc[bad_port, port_col] = np.nan

    before_dedup = len(out)
    out = out.drop_duplicates().reset_index(drop=True)
    stats["duplicates_removed"] = before_dedup - len(out)

    # Create explicit binary ground-truth target (0=BENIGN, 1=flood attack) kept apart from features.
    out["is_attack"] = (out["Label"] != "BENIGN").astype(int)
    out = out.sort_values("Timestamp").reset_index(drop=True)

    stats["clean_rows"] = len(out)
    stats["benign_rows"] = int((out["is_attack"] == 0).sum())
    stats["attack_rows"] = int((out["is_attack"] == 1).sum())
    return out, stats


def prepare_intermediate_datasets(raw_dir: Path, processed_dir: Path) -> dict[str, dict[str, int]]:
    """Load raw Day 1 (train) and Day 2 (test) CSVs, clean them, and save intermediate CSVs."""
    processed_dir.mkdir(parents=True, exist_ok=True)
    jobs = {
        "train_day_udplag": ("01-12_UDPLag.csv", "clean_01_12_udplag.csv"),
        "test_day_portmap": ("03-11_Portmap.csv", "clean_03_11_portmap.csv"),
    }
    summary: dict[str, dict[str, int]] = {}
    for key, (src_name, dst_name) in jobs.items():
        raw_df = load_raw_flow_csv(raw_dir / src_name)
        clean_df, stats = clean_flow_dataframe(raw_df)
        clean_df.to_csv(processed_dir / dst_name, index=False)
        summary[key] = stats
    return summary


if __name__ == "__main__":
    root = Path(__file__).resolve().parent.parent
    report = prepare_intermediate_datasets(root / "data" / "raw", root / "data" / "processed")
    for name, st in report.items():
        print(f"{name}: {st}")
