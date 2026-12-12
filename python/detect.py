"""Minimal integration layer connecting Phase 1 packets.csv to Phase 2 ML inference."""

from __future__ import annotations

import sys
from datetime import datetime, timezone
from pathlib import Path

import numpy as np
import pandas as pd

try:
    from python.feature_extraction import extract_features_from_packets
    from python.predict import load_model_artifacts, predict_windows
except ModuleNotFoundError:
    from feature_extraction import extract_features_from_packets
    from predict import load_model_artifacts, predict_windows

REQUIRED_PACKET_COLUMNS = (
    "timestamp",
    "packet_size",
    "src_ip",
    "dst_ip",
    "dst_port",
    "protocol",
)


def format_utc_iso(epoch_seconds: float) -> str:
    """Format a Unix epoch timestamp as an explicit UTC ISO-8601 string."""
    return datetime.fromtimestamp(float(epoch_seconds), tz=timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def validate_and_load_packets_csv(packets_csv: Path) -> tuple[pd.DataFrame, int]:
    """Load packets.csv, validate schema, and filter malformed rows."""
    if not packets_csv.exists():
        raise FileNotFoundError(f"Input file not found: {packets_csv}")

    try:
        raw_df = pd.read_csv(packets_csv)
    except pd.errors.EmptyDataError:
        return pd.DataFrame(columns=REQUIRED_PACKET_COLUMNS), 0

    raw_df.columns = [c.strip() for c in raw_df.columns]
    missing = [c for c in REQUIRED_PACKET_COLUMNS if c not in raw_df.columns]
    if missing:
        raise ValueError(f"Invalid packets.csv schema; missing columns: {missing}")

    if raw_df.empty:
        return raw_df, 0

    ts_num = pd.to_numeric(raw_df["timestamp"], errors="coerce")
    pkt_size = pd.to_numeric(raw_df["packet_size"], errors="coerce")
    valid_mask = (
        ts_num.notna()
        & np.isfinite(ts_num)
        & pkt_size.notna()
        & np.isfinite(pkt_size)
        & (pkt_size >= 0)
    )
    skipped_rows = int((~valid_mask).sum())
    return raw_df.loc[valid_mask].copy().reset_index(drop=True), skipped_rows


def detect_from_packets_csv(packets_csv: Path, models_dir: Path) -> dict:
    """Run feature validation, window aggregation, and Isolation Forest inference on packets.csv."""
    preprocessor, model, metadata = load_model_artifacts(models_dir)
    expected_features = list(metadata["feature_columns"])
    window_seconds = float(metadata["window_seconds"])
    threshold = float(metadata["hyperparameters"]["anomaly_score_threshold"])

    valid_df, skipped_rows = validate_and_load_packets_csv(packets_csv)
    if valid_df.empty:
        empty_preds = pd.DataFrame(
            columns=[
                "window_start",
                "window_end",
                "window_start_utc",
                "window_end_utc",
                *expected_features,
                "anomaly_score",
                "predicted_is_attack",
                "prediction",
            ]
        )
        return {
            "predictions": empty_preds,
            "windows_processed": 0,
            "normal_count": 0,
            "anomalous_count": 0,
            "skipped_rows": skipped_rows,
            "threshold": threshold,
            "window_seconds": window_seconds,
        }

    features_df = extract_features_from_packets(valid_df, window_seconds=window_seconds)
    missing_feats = [c for c in expected_features if c not in features_df.columns]
    if missing_feats:
        raise ValueError(f"Extracted features missing expected model columns: {missing_feats}")

    ordered_df = features_df[["window_start", *expected_features]].copy()
    preds = predict_windows(ordered_df, preprocessor, model, threshold=threshold)
    preds["window_end"] = preds["window_start"] + window_seconds
    preds["window_start_utc"] = preds["window_start"].apply(format_utc_iso)
    preds["window_end_utc"] = preds["window_end"].apply(format_utc_iso)

    anomalous_count = int((preds["prediction"] == "ANOMALOUS").sum())
    normal_count = int((preds["prediction"] == "NORMAL").sum())
    return {
        "predictions": preds,
        "windows_processed": int(len(preds)),
        "normal_count": normal_count,
        "anomalous_count": anomalous_count,
        "skipped_rows": skipped_rows,
        "threshold": threshold,
        "window_seconds": window_seconds,
    }


def main(argv: list[str] | None = None) -> int:
    args = sys.argv[1:] if argv is None else argv
    if len(args) != 1:
        print("Usage: python python/detect.py <packets.csv>", file=sys.stderr)
        return 1

    root = Path(__file__).resolve().parent.parent
    packets_csv = Path(args[0])
    try:
        res = detect_from_packets_csv(packets_csv, root / "models")
    except Exception as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 1

    preds: pd.DataFrame = res["predictions"]
    print(
        f"Score convention: IsolationForest decision_function "
        f"(< {res['threshold']:.4f} => ANOMALOUS; raw decision score, not a probability)"
    )
    if preds.empty:
        print("No valid traffic windows found.")
    else:
        display_cols = [
            "window_start_utc",
            "prediction",
            "anomaly_score",
            "packet_count",
            "total_bytes",
            "packets_per_second",
            "bytes_per_second",
            "tcp_packet_count",
            "udp_packet_count",
        ]
        print(preds[display_cols].to_string(index=False))

    print(
        f"\nSummary: windows={res['windows_processed']}, "
        f"NORMAL={res['normal_count']}, "
        f"ANOMALOUS={res['anomalous_count']}, "
        f"skipped_rows={res['skipped_rows']}"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
