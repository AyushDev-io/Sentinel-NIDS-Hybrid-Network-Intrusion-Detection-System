"""Load trained preprocessor and Isolation Forest model to classify traffic windows."""

from __future__ import annotations

import json
import sys
from pathlib import Path

import joblib
import numpy as np
import pandas as pd

try:
    from python.common import sha256_file
    from python.feature_extraction import extract_features_from_packets
    from python.train import prepare_feature_matrix
except ModuleNotFoundError:
    from common import sha256_file
    from feature_extraction import extract_features_from_packets
    from train import prepare_feature_matrix

_ARTIFACT_CACHE: dict[tuple[str, int, int, int], tuple[object, object, dict]] = {}


def clear_artifact_cache() -> None:
    """Clear the in-process model/preprocessor artifact cache."""
    _ARTIFACT_CACHE.clear()


def verify_model_artifacts_integrity(models_dir: Path, metadata: dict) -> None:
    """Verify SHA-256 checksums of .joblib artifacts when recorded in metadata."""
    expected_hashes = metadata.get("artifacts_sha256")
    if not isinstance(expected_hashes, dict):
        return
    for key, filename in (("preprocessor", "feature_preprocessor.joblib"), ("model", "isolation_forest.joblib")):
        expected = expected_hashes.get(key)
        if expected:
            actual = sha256_file(models_dir / filename)
            if actual != expected:
                raise ValueError(
                    f"Model artifact integrity check failed for {filename}: {actual} != {expected}"
                )


def load_model_artifacts(models_dir: Path, use_cache: bool = True) -> tuple[object, object, dict]:
    """Load saved preprocessor, IsolationForest model, and metadata JSON (cached by mtime)."""
    meta_path = models_dir / "model_metadata.json"
    preproc_path = models_dir / "feature_preprocessor.joblib"
    model_path = models_dir / "isolation_forest.joblib"

    cache_key = (
        str(models_dir.resolve()),
        meta_path.stat().st_mtime_ns,
        preproc_path.stat().st_mtime_ns,
        model_path.stat().st_mtime_ns,
    )
    if use_cache and cache_key in _ARTIFACT_CACHE:
        return _ARTIFACT_CACHE[cache_key]

    metadata = json.loads(meta_path.read_text(encoding="utf-8"))
    verify_model_artifacts_integrity(models_dir, metadata)
    preprocessor = joblib.load(preproc_path)
    model = joblib.load(model_path)
    if use_cache:
        _ARTIFACT_CACHE[cache_key] = (preprocessor, model, metadata)
    return preprocessor, model, metadata


def predict_windows(
    features_df: pd.DataFrame,
    preprocessor: object,
    model: object,
    threshold: float = 0.0,
) -> pd.DataFrame:
    """Run preprocessor + IsolationForest on feature windows and return NORMAL / ANOMALOUS labels."""
    if features_df.empty:
        out = features_df.copy()
        out["anomaly_score"] = pd.Series(dtype=float)
        out["predicted_is_attack"] = pd.Series(dtype=int)
        out["prediction"] = pd.Series(dtype=str)
        return out

    x_raw = prepare_feature_matrix(features_df)
    x_scaled = preprocessor.transform(x_raw)
    scores = model.decision_function(x_scaled)
    is_anom = (scores < threshold).astype(int)

    out = features_df.copy()
    out["anomaly_score"] = scores
    out["predicted_is_attack"] = is_anom
    out["prediction"] = np.where(is_anom == 1, "ANOMALOUS", "NORMAL")
    return out


def predict_from_input_csv(csv_path: Path, models_dir: Path) -> pd.DataFrame:
    """Predict on either pre-extracted feature CSV or packet-level packets.csv."""
    df = pd.read_csv(csv_path)
    preprocessor, model, metadata = load_model_artifacts(models_dir)
    threshold = float(metadata["hyperparameters"]["anomaly_score_threshold"])

    if {"packet_index", "timestamp", "packet_size", "protocol"}.issubset(df.columns):
        df = extract_features_from_packets(df, window_seconds=float(metadata["window_seconds"]))

    return predict_windows(df, preprocessor, model, threshold=threshold)


if __name__ == "__main__":
    root = Path(__file__).resolve().parent.parent
    target = Path(sys.argv[1]) if len(sys.argv) > 1 else root / "data" / "output" / "packets.csv"
    preds = predict_from_input_csv(target, root / "models")
    cols = [c for c in ("window_start", "packet_count", "anomaly_score", "prediction") if c in preds.columns]
    print(preds[cols].to_string(index=False))
