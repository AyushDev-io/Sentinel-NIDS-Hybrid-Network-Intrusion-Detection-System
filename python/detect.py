"""Integration layer connecting Phase 1 packets.csv to Phase 2 ML + Phase 4 hybrid detection."""

from __future__ import annotations

import sys
import time
from datetime import datetime, timezone
from pathlib import Path

import numpy as np
import pandas as pd

try:
    from python.adaptive_detection import AdaptiveConfig, apply_adaptive_detection
    from python.advanced_detection import apply_hybrid_detection, extract_packet_window_context
    from python.feature_extraction import extract_features_from_packets
    from python.predict import load_model_artifacts, predict_windows
except ModuleNotFoundError:
    from adaptive_detection import AdaptiveConfig, apply_adaptive_detection
    from advanced_detection import apply_hybrid_detection, extract_packet_window_context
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

DEFAULT_CHUNK_SIZE = 50_000


def format_utc_iso(epoch_seconds: float) -> str:
    """Format a Unix epoch timestamp as an explicit UTC ISO-8601 string."""
    return datetime.fromtimestamp(float(epoch_seconds), tz=timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _filter_valid_packet_rows(raw_df: pd.DataFrame) -> tuple[pd.DataFrame, int]:
    """Filter malformed rows from a packet DataFrame without copying unnecessary columns."""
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
    if skipped_rows == 0:
        return raw_df, 0
    return raw_df.loc[valid_mask].reset_index(drop=True), skipped_rows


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

    return _filter_valid_packet_rows(raw_df)


def _extract_batch_windows(
    batch_df: pd.DataFrame,
    expected_features: list[str],
    window_seconds: float,
    use_advanced: bool,
) -> pd.DataFrame:
    """Aggregate raw packets in a flushed batch into compact per-window features + context."""
    features_df = extract_features_from_packets(batch_df, window_seconds=window_seconds)
    missing_feats = [c for c in expected_features if c not in features_df.columns]
    if missing_feats:
        raise ValueError(f"Extracted features missing expected model columns: {missing_feats}")

    ordered_df = features_df[["window_start", *expected_features]]
    if use_advanced:
        ctx_df = extract_packet_window_context(batch_df, window_seconds=window_seconds)
        if not ctx_df.empty:
            ordered_df = ordered_df.merge(ctx_df, on="window_start", how="left")
    return ordered_df


def _score_aggregated_windows(
    windows_df: pd.DataFrame,
    preprocessor: object,
    model: object,
    window_seconds: float,
    threshold: float,
    use_advanced: bool,
    adaptive: bool = True,
) -> pd.DataFrame:
    """Run Isolation Forest and Phase 4/5 hybrid + adaptive classification on aggregated windows."""
    preds = predict_windows(windows_df, preprocessor, model, threshold=threshold)
    if use_advanced:
        preds = apply_hybrid_detection(preds, packet_context_df=None, threshold=threshold)
        if adaptive:
            preds = apply_adaptive_detection(
                preds,
                ml_probabilities=None,
                config=AdaptiveConfig(iforest_threshold=threshold),
            )
    else:
        preds["detection_type"] = np.where(preds["prediction"] == "ANOMALOUS", "ANOMALOUS_BEHAVIOR", "NORMAL")
        preds["severity"] = np.where(preds["prediction"] == "ANOMALOUS", "MEDIUM", "NONE")
        preds["detection_reason"] = np.where(
            preds["prediction"] == "ANOMALOUS",
            "ML IsolationForest anomaly",
            "Traffic within normal baseline bounds",
        )
        preds["src_ip"] = ""
        preds["dst_ip"] = ""
        preds["protocol"] = np.where(
            preds["tcp_ratio"] >= 0.5,
            "TCP",
            np.where(preds["udp_ratio"] >= 0.5, "UDP", "OTHER"),
        )
        preds["confidence"] = np.where(preds["prediction"] == "ANOMALOUS", 0.75, 0.0)
        preds["temporal_correlated"] = False
        preds["source_risk_score"] = 0.0

    preds["window_end"] = preds["window_start"] + window_seconds
    preds["window_start_utc"] = preds["window_start"].apply(format_utc_iso)
    preds["window_end_utc"] = preds["window_end"].apply(format_utc_iso)
    return preds


def _empty_predictions_frame(expected_features: list[str]) -> pd.DataFrame:
    return pd.DataFrame(
        columns=[
            "window_start",
            "window_end",
            "window_start_utc",
            "window_end_utc",
            *expected_features,
            "anomaly_score",
            "predicted_is_attack",
            "prediction",
            "detection_type",
            "severity",
            "detection_reason",
            "src_ip",
            "dst_ip",
            "protocol",
            "confidence",
            "temporal_correlated",
            "source_risk_score",
        ]
    )


def detect_from_packets_csv(
    packets_csv: Path,
    models_dir: Path,
    *,
    use_advanced: bool = True,
    adaptive: bool = True,
    chunk_size: int = DEFAULT_CHUNK_SIZE,
) -> dict:
    """
    Run schema validation, streaming chunked window aggregation, ML inference, and Phase 4 hybrid rules.

    Maintains backward compatibility with Phase 3 callers while bounding memory on large CSVs.
    """
    t0 = time.perf_counter()
    if not packets_csv.exists():
        raise FileNotFoundError(f"Input file not found: {packets_csv}")
    if chunk_size <= 0:
        raise ValueError("chunk_size must be positive.")

    preprocessor, model, metadata = load_model_artifacts(models_dir)
    expected_features = list(metadata["feature_columns"])
    window_seconds = float(metadata["window_seconds"])
    threshold = float(metadata["hyperparameters"]["anomaly_score_threshold"])

    try:
        header_df = pd.read_csv(packets_csv, nrows=0)
    except pd.errors.EmptyDataError:
        elapsed_ms = (time.perf_counter() - t0) * 1000.0
        return {
            "predictions": _empty_predictions_frame(expected_features),
            "windows_processed": 0,
            "normal_count": 0,
            "anomalous_count": 0,
            "skipped_rows": 0,
            "rows_read": 0,
            "threshold": threshold,
            "window_seconds": window_seconds,
            "elapsed_ms": elapsed_ms,
            "mode": "advanced" if use_advanced else "baseline",
        }

    header_cols = [c.strip() for c in header_df.columns]
    missing = [c for c in REQUIRED_PACKET_COLUMNS if c not in header_cols]
    if missing:
        raise ValueError(f"Invalid packets.csv schema; missing columns: {missing}")

    col_map = {orig: orig.strip() for orig in header_df.columns if orig.strip() in REQUIRED_PACKET_COLUMNS}
    use_cols = list(col_map.keys())

    total_rows_read = 0
    total_skipped_rows = 0
    carry_df = pd.DataFrame(columns=list(REQUIRED_PACKET_COLUMNS))
    window_batches: list[pd.DataFrame] = []
    last_flushed_win = -np.inf
    unsorted_detected = False

    reader = pd.read_csv(packets_csv, usecols=use_cols, chunksize=chunk_size)
    for raw_chunk in reader:
        raw_chunk = raw_chunk.rename(columns=col_map)
        total_rows_read += int(len(raw_chunk))
        valid_chunk, skipped = _filter_valid_packet_rows(raw_chunk)
        total_skipped_rows += skipped
        if valid_chunk.empty:
            continue

        combined = valid_chunk if carry_df.empty else pd.concat([carry_df, valid_chunk], ignore_index=True)
        win_starts = np.floor(pd.to_numeric(combined["timestamp"], errors="coerce").to_numpy(dtype=float) / window_seconds) * window_seconds

        if float(win_starts.min()) <= last_flushed_win:
            # Out-of-order packets spanning already-flushed windows: fall back safely to full-frame aggregation.
            unsorted_detected = True
            break

        max_win = float(win_starts.max())
        flush_mask = win_starts < max_win
        if flush_mask.any():
            flush_df = combined.loc[flush_mask].reset_index(drop=True)
            window_batches.append(
                _extract_batch_windows(flush_df, expected_features, window_seconds, use_advanced)
            )
            last_flushed_win = float(win_starts[flush_mask].max())
            carry_df = combined.loc[~flush_mask].reset_index(drop=True)
        else:
            carry_df = combined

    if unsorted_detected:
        valid_full, total_skipped_rows = validate_and_load_packets_csv(packets_csv)
        total_rows_read = int(len(valid_full) + total_skipped_rows)
        if valid_full.empty:
            preds = _empty_predictions_frame(expected_features)
        else:
            all_windows = _extract_batch_windows(valid_full, expected_features, window_seconds, use_advanced)
            preds = _score_aggregated_windows(
                all_windows, preprocessor, model, window_seconds, threshold, use_advanced, adaptive=adaptive
            )
    else:
        if not carry_df.empty:
            window_batches.append(
                _extract_batch_windows(carry_df, expected_features, window_seconds, use_advanced)
            )
        if window_batches:
            all_windows = pd.concat(window_batches, ignore_index=True)
            preds = _score_aggregated_windows(
                all_windows, preprocessor, model, window_seconds, threshold, use_advanced, adaptive=adaptive
            )
        else:
            preds = _empty_predictions_frame(expected_features)

    anomalous_count = int((preds["prediction"] == "ANOMALOUS").sum()) if not preds.empty else 0
    normal_count = int((preds["prediction"] == "NORMAL").sum()) if not preds.empty else 0
    elapsed_ms = (time.perf_counter() - t0) * 1000.0
    return {
        "predictions": preds,
        "windows_processed": int(len(preds)),
        "normal_count": normal_count,
        "anomalous_count": anomalous_count,
        "skipped_rows": total_skipped_rows,
        "rows_read": total_rows_read,
        "threshold": threshold,
        "window_seconds": window_seconds,
        "elapsed_ms": elapsed_ms,
        "mode": "advanced" if use_advanced else "baseline",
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
        f"(< {res['threshold']:.4f} => ANOMALOUS) + Phase 4 hybrid behavioral rules"
    )
    if preds.empty:
        print("No valid traffic windows found.")
    else:
        display_cols = [
            "window_start_utc",
            "prediction",
            "detection_type",
            "severity",
            "anomaly_score",
            "packet_count",
            "packets_per_second",
            "bytes_per_second",
            "src_ip",
            "dst_ip",
            "protocol",
        ]
        avail_cols = [c for c in display_cols if c in preds.columns]
        print(preds[avail_cols].to_string(index=False))

    print(
        f"\nSummary: windows={res['windows_processed']}, "
        f"NORMAL={res['normal_count']}, "
        f"ANOMALOUS={res['anomalous_count']}, "
        f"skipped_rows={res['skipped_rows']}, "
        f"elapsed_ms={res['elapsed_ms']:.2f}"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
