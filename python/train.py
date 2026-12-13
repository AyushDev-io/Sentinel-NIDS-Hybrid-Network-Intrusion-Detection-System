"""Train the Isolation Forest model on benign traffic windows only."""

from __future__ import annotations

import json
from datetime import datetime, timezone
from pathlib import Path

import joblib
import numpy as np
import pandas as pd
from sklearn.ensemble import IsolationForest
from sklearn.impute import SimpleImputer
from sklearn.pipeline import Pipeline
from sklearn.preprocessing import StandardScaler

try:
    from python.common import sha256_file
    from python.feature_extraction import DEFAULT_WINDOW_SECONDS, FEATURE_COLUMNS
except ModuleNotFoundError:
    from common import sha256_file
    from feature_extraction import DEFAULT_WINDOW_SECONDS, FEATURE_COLUMNS

MODEL_HYPERPARAMS = {
    "algorithm": "IsolationForest",
    "n_estimators": 200,
    "max_samples": "auto",
    "contamination": 0.05,
    "max_features": 1.0,
    "random_state": 42,
    "anomaly_score_threshold": 0.0,
}


def build_preprocessor() -> Pipeline:
    """Create a reproducible numeric preprocessing pipeline for windowed features."""
    return Pipeline(
        steps=[
            ("imputer", SimpleImputer(strategy="median")),
            ("scaler", StandardScaler()),
        ]
    )


def prepare_feature_matrix(df: pd.DataFrame) -> pd.DataFrame:
    """Validate and extract strictly the model input feature columns in canonical order."""
    missing = [c for c in FEATURE_COLUMNS if c not in df.columns]
    if missing:
        raise ValueError(f"Missing required feature columns: {missing}")

    x = df[FEATURE_COLUMNS].copy()
    for col in FEATURE_COLUMNS:
        x[col] = pd.to_numeric(x[col], errors="coerce")
    return x.replace([np.inf, -np.inf], np.nan)


def train_isolation_forest(
    train_csv: Path,
    models_dir: Path,
    hyperparams: dict | None = None,
) -> dict:
    """Fit preprocessor and IsolationForest on benign-only feature windows and save artifacts."""
    params = dict(MODEL_HYPERPARAMS if hyperparams is None else hyperparams)
    df = pd.read_csv(train_csv)

    if "is_attack" in df.columns and (df["is_attack"] != 0).any():
        raise ValueError("Training aborted: train dataset contains non-benign samples.")
    if df.empty:
        raise ValueError("Training aborted: train dataset is empty.")

    x_raw = prepare_feature_matrix(df)

    preprocessor = build_preprocessor()
    x_scaled = preprocessor.fit_transform(x_raw)

    model = IsolationForest(
        n_estimators=params["n_estimators"],
        max_samples=params["max_samples"],
        contamination=params["contamination"],
        max_features=params["max_features"],
        random_state=params["random_state"],
    )
    model.fit(x_scaled)

    models_dir.mkdir(parents=True, exist_ok=True)
    preproc_path = models_dir / "feature_preprocessor.joblib"
    model_path = models_dir / "isolation_forest.joblib"
    meta_path = models_dir / "model_metadata.json"

    joblib.dump(preprocessor, preproc_path)
    joblib.dump(model, model_path)

    metadata = {
        "trained_at_utc": datetime.now(timezone.utc).isoformat(),
        "train_source": str(train_csv),
        "train_benign_windows": int(len(df)),
        "window_seconds": DEFAULT_WINDOW_SECONDS,
        "feature_columns": FEATURE_COLUMNS,
        "hyperparameters": params,
        "decision_rule": "ANOMALOUS if decision_function(X_scaled) < anomaly_score_threshold else NORMAL",
        "artifacts": {
            "preprocessor": preproc_path.name,
            "model": model_path.name,
        },
        "artifacts_sha256": {
            "preprocessor": sha256_file(preproc_path),
            "model": sha256_file(model_path),
        },
    }
    meta_path.write_text(json.dumps(metadata, indent=2), encoding="utf-8")
    return metadata


if __name__ == "__main__":
    root = Path(__file__).resolve().parent.parent
    meta = train_isolation_forest(
        root / "data" / "processed" / "train_features.csv",
        root / "models",
    )
    print(f"Trained IsolationForest on {meta['train_benign_windows']} benign windows.")
    print(f"Saved artifacts to: {root / 'models'}")
