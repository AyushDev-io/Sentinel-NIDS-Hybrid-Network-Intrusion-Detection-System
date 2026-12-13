"""Milestone 3: Reproducible model comparison under strict Day 1 -> Day 2 separation."""

from __future__ import annotations

import json
import time
from pathlib import Path

import joblib
import numpy as np
import pandas as pd
from sklearn.ensemble import (
    GradientBoostingClassifier,
    HistGradientBoostingClassifier,
    IsolationForest,
    RandomForestClassifier,
)
from sklearn.impute import SimpleImputer
from sklearn.pipeline import Pipeline
from sklearn.preprocessing import StandardScaler

try:
    from python.adaptive_detection import AdaptiveConfig, apply_adaptive_detection
    from python.advanced_detection import apply_hybrid_detection
    from python.evaluate import compute_classification_metrics
    from python.feature_engineering_v2 import (
        V2_COMMON_WINDOW_COLUMNS,
        V2_FLOW_RICH_COLUMNS,
        V2_WINDOW_RICH_COLUMNS,
        extract_v2_flow_rich_features,
        extract_v2_window_features_from_flows,
        load_rich_cic_csv,
    )
    from python.predict import load_model_artifacts, predict_windows
except ModuleNotFoundError:
    from adaptive_detection import AdaptiveConfig, apply_adaptive_detection
    from advanced_detection import apply_hybrid_detection
    from evaluate import compute_classification_metrics
    from feature_engineering_v2 import (
        V2_COMMON_WINDOW_COLUMNS,
        V2_FLOW_RICH_COLUMNS,
        V2_WINDOW_RICH_COLUMNS,
        extract_v2_flow_rich_features,
        extract_v2_window_features_from_flows,
        load_rich_cic_csv,
    )
    from predict import load_model_artifacts, predict_windows

RANDOM_STATE = 42


def _build_window_datasets(raw_dir: Path) -> tuple[pd.DataFrame, pd.DataFrame]:
    """Load Day 1 and Day 2 raw CIC CSVs and extract v2_window_rich (+ v2_common_window) windows."""
    d1_raw = load_rich_cic_csv(raw_dir / "01-12_UDPLag.csv")
    d2_raw = load_rich_cic_csv(raw_dir / "03-11_Portmap.csv")
    d1_win = extract_v2_window_features_from_flows(d1_raw, window_seconds=1.0, include_flags=True)
    d2_win = extract_v2_window_features_from_flows(d2_raw, window_seconds=1.0, include_flags=True)
    return d1_win, d2_win


def _build_flow_datasets(raw_dir: Path) -> tuple[pd.DataFrame, pd.DataFrame]:
    """Load Day 1 and Day 2 raw CIC CSVs and extract v2_flow_rich flow datasets."""
    d1_raw = load_rich_cic_csv(raw_dir / "01-12_UDPLag.csv")
    d2_raw = load_rich_cic_csv(raw_dir / "03-11_Portmap.csv")
    d1_flow = extract_v2_flow_rich_features(d1_raw)
    d2_flow = extract_v2_flow_rich_features(d2_raw)
    return d1_flow, d2_flow


def _fit_and_eval_supervised(
    name: str,
    clf: object,
    x_train: np.ndarray,
    y_train: np.ndarray,
    x_test: np.ndarray,
    y_test: pd.Series,
    prob_threshold: float = 0.5,
) -> tuple[dict, np.ndarray, object]:
    t0 = time.perf_counter()
    pipe = Pipeline([("imputer", SimpleImputer(strategy="median")), ("clf", clf)])
    pipe.fit(x_train, y_train)
    train_ms = (time.perf_counter() - t0) * 1000.0

    t1 = time.perf_counter()
    if hasattr(pipe, "predict_proba"):
        probs = pipe.predict_proba(x_test)[:, 1]
        y_pred = (probs >= prob_threshold).astype(int)
    else:
        y_pred = pipe.predict(x_test).astype(int)
        probs = y_pred.astype(float)
    infer_ms = (time.perf_counter() - t1) * 1000.0

    metrics = compute_classification_metrics(y_test, pd.Series(y_pred, index=y_test.index))
    metrics["model_name"] = name
    metrics["train_time_ms"] = round(train_ms, 2)
    metrics["infer_time_ms"] = round(infer_ms, 2)
    return metrics, probs, pipe


def _fit_and_eval_isoforest(
    name: str,
    x_benign_train: np.ndarray,
    x_test: np.ndarray,
    y_test: pd.Series,
    contamination: float = 0.05,
    n_estimators: int = 300,
    threshold: float = 0.0,
) -> tuple[dict, np.ndarray, object]:
    t0 = time.perf_counter()
    pipe = Pipeline(
        [
            ("imputer", SimpleImputer(strategy="median")),
            ("scaler", StandardScaler()),
            (
                "iforest",
                IsolationForest(
                    n_estimators=n_estimators,
                    contamination=contamination,
                    random_state=RANDOM_STATE,
                    n_jobs=-1,
                ),
            ),
        ]
    )
    pipe.fit(x_benign_train)
    train_ms = (time.perf_counter() - t0) * 1000.0

    t1 = time.perf_counter()
    x_scaled = pipe[:-1].transform(x_test)
    scores = pipe.named_steps["iforest"].decision_function(x_scaled)
    y_pred = (scores < threshold).astype(int)
    infer_ms = (time.perf_counter() - t1) * 1000.0

    metrics = compute_classification_metrics(y_test, pd.Series(y_pred, index=y_test.index))
    metrics["model_name"] = name
    metrics["train_time_ms"] = round(train_ms, 2)
    metrics["infer_time_ms"] = round(infer_ms, 2)
    return metrics, scores, pipe


def run_window_comparison(
    d1_win: pd.DataFrame,
    d2_win: pd.DataFrame,
    models_dir: Path,
) -> tuple[list[dict], dict]:
    """Compare all window-level models trained on Day 1 and tested on held-out Day 2 (929 windows)."""
    results: list[dict] = []

    # 1. Frozen Baseline Isolation Forest (v1_window, 13 features)
    pre, mod, meta = load_model_artifacts(models_dir)
    thr = float(meta["hyperparameters"]["anomaly_score_threshold"])
    base_pred = predict_windows(d2_win, pre, mod, threshold=thr)
    m_base = compute_classification_metrics(d2_win["is_attack"], base_pred["predicted_is_attack"])
    m_base["model_name"] = "Baseline IsolationForest (v1_window, 13f)"
    results.append(m_base)

    # 2. Hybrid Behavioral Rules (v1_window + behavioral rules + FP suppression)
    hyb_pred = apply_hybrid_detection(base_pred, threshold=thr)
    m_hyb = compute_classification_metrics(d2_win["is_attack"], hyb_pred["predicted_is_attack"])
    m_hyb["model_name"] = "Hybrid Behavioral Rules (v1_window + Rules)"
    results.append(m_hyb)

    d1_benign = d1_win.loc[d1_win["is_attack"] == 0]
    y_d1 = d1_win["is_attack"].to_numpy(dtype=int)
    y_d2 = d2_win["is_attack"].reset_index(drop=True)

    window_schemas = (
        ("v2c", "v2_common_window, 26f", V2_COMMON_WINDOW_COLUMNS),
        ("v2r", "v2_window_rich, 35f", V2_WINDOW_RICH_COLUMNS),
    )

    artifacts: dict[str, object] = {}
    for key, label, cols in window_schemas:
        x_ben = d1_benign[cols].to_numpy()
        x_tr = d1_win[cols].to_numpy()
        x_te = d2_win[cols].to_numpy()

        m_if, _, pipe_if = _fit_and_eval_isoforest(
            f"Improved IsolationForest ({label}, cont=0.05)",
            x_ben,
            x_te,
            y_d2,
            contamination=0.05,
            n_estimators=300,
        )
        results.append(m_if)
        artifacts[f"pipe_if_{key}"] = pipe_if

        m_rf, probs_rf, pipe_rf = _fit_and_eval_supervised(
            f"RandomForest ({label})",
            RandomForestClassifier(
                n_estimators=250,
                max_depth=12,
                min_samples_leaf=2,
                class_weight="balanced",
                random_state=RANDOM_STATE,
                n_jobs=-1,
            ),
            x_tr,
            y_d1,
            x_te,
            y_d2,
        )
        results.append(m_rf)
        artifacts[f"pipe_rf_{key}"] = pipe_rf
        artifacts[f"probs_rf_{key}"] = probs_rf

        if key == "v2c":
            m_gb, _, _ = _fit_and_eval_supervised(
                f"GradientBoosting ({label})",
                GradientBoostingClassifier(
                    n_estimators=150, max_depth=4, learning_rate=0.08, random_state=RANDOM_STATE
                ),
                x_tr,
                y_d1,
                x_te,
                y_d2,
            )
            results.append(m_gb)

        m_hgb, probs_hgb, pipe_hgb = _fit_and_eval_supervised(
            f"HistGradientBoosting ({label})",
            HistGradientBoostingClassifier(
                max_iter=200,
                max_depth=6,
                learning_rate=0.06,
                l2_regularization=1.0,
                class_weight="balanced",
                random_state=RANDOM_STATE,
            ),
            x_tr,
            y_d1,
            x_te,
            y_d2,
        )
        results.append(m_hgb)
        artifacts[f"pipe_hgb_{key}"] = pipe_hgb
        artifacts[f"probs_hgb_{key}"] = probs_hgb

    # Adaptive Hybrid Ensemble (RF + HGB + Behavioral Rules + Temporal Correlation, calibrated on Day 1 CV)
    for key, label, _ in window_schemas:
        ens_probs = 0.5 * artifacts[f"probs_rf_{key}"] + 0.5 * artifacts[f"probs_hgb_{key}"]  # type: ignore[operator]
        adapt_pred = apply_adaptive_detection(d2_win, ml_probabilities=ens_probs, config=AdaptiveConfig())
        m_adapt = compute_classification_metrics(y_d2, adapt_pred["predicted_is_attack"].reset_index(drop=True))
        m_adapt["model_name"] = f"Adaptive Hybrid Ensemble ({label})"
        results.append(m_adapt)

    return results, artifacts


def run_flow_comparison(d1_flow: pd.DataFrame, d2_flow: pd.DataFrame) -> tuple[list[dict], dict]:
    """Compare flow-level models trained on Day 1 flows and tested on all 191,694 Day 2 flows."""
    results: list[dict] = []

    # Subsample Day 1 attack flows reproducibly to keep benign:attack ~ 1:10 during training (all 3,705 benign retained)
    d1_ben = d1_flow.loc[d1_flow["is_attack"] == 0]
    d1_atk = d1_flow.loc[d1_flow["is_attack"] == 1]
    d1_atk_sample = d1_atk.sample(n=min(len(d1_atk), 37_050), random_state=RANDOM_STATE)
    d1_train = pd.concat([d1_ben, d1_atk_sample], ignore_index=True).sample(frac=1.0, random_state=RANDOM_STATE)

    x_tr = d1_train[V2_FLOW_RICH_COLUMNS].to_numpy()
    y_tr = d1_train["is_attack"].to_numpy(dtype=int)
    x_te = d2_flow[V2_FLOW_RICH_COLUMNS].to_numpy()
    y_te = d2_flow["is_attack"].reset_index(drop=True)

    m_if_flow, _, pipe_if_flow = _fit_and_eval_isoforest(
        "IsolationForest (v2_flow_rich, 28f, benign-only)",
        d1_ben[V2_FLOW_RICH_COLUMNS].to_numpy(),
        x_te,
        y_te,
        contamination=0.05,
        n_estimators=200,
    )
    results.append(m_if_flow)

    m_rf_flow, _, pipe_rf_flow = _fit_and_eval_supervised(
        "RandomForest (v2_flow_rich, 28f)",
        RandomForestClassifier(
            n_estimators=150,
            max_depth=14,
            min_samples_leaf=2,
            class_weight="balanced",
            random_state=RANDOM_STATE,
            n_jobs=-1,
        ),
        x_tr,
        y_tr,
        x_te,
        y_te,
    )
    results.append(m_rf_flow)

    m_hgb_flow, _, pipe_hgb_flow = _fit_and_eval_supervised(
        "HistGradientBoosting (v2_flow_rich, 28f)",
        HistGradientBoostingClassifier(
            max_iter=150,
            max_depth=6,
            learning_rate=0.08,
            l2_regularization=1.0,
            class_weight="balanced",
            random_state=RANDOM_STATE,
        ),
        x_tr,
        y_tr,
        x_te,
        y_te,
    )
    results.append(m_hgb_flow)

    return results, {
        "pipe_if_flow": pipe_if_flow,
        "pipe_rf_flow": pipe_rf_flow,
        "pipe_hgb_flow": pipe_hgb_flow,
    }


def main() -> int:
    root = Path(__file__).resolve().parent.parent
    raw_dir = root / "data" / "raw"
    models_dir = root / "models"
    reports_dir = root / "reports"

    d1_win, d2_win = _build_window_datasets(raw_dir)
    win_results, win_artifacts = run_window_comparison(d1_win, d2_win, models_dir)

    d1_flow, d2_flow = _build_flow_datasets(raw_dir)
    flow_results, flow_artifacts = run_flow_comparison(d1_flow, d2_flow)

    print("=== WINDOW-LEVEL COMPARISON (Train Day 1 -> Held-out Day 2: 929 windows) ===")
    for r in win_results:
        print(
            f"{r['model_name']:58s} | Acc={r['accuracy']:.4f} Prec={r['precision']:.4f} "
            f"Rec={r['recall']:.4f} F1={r['f1_score']:.4f} FPR={r['false_positive_rate']:.4f} "
            f"TP={r['true_positives']} FP={r['false_positives']} FN={r['false_negatives']}"
        )

    print("\n=== FLOW-LEVEL COMPARISON (Train Day 1 -> Held-out Day 2: 191,694 flows) ===")
    for r in flow_results:
        print(
            f"{r['model_name']:58s} | Acc={r['accuracy']:.4f} Prec={r['precision']:.4f} "
            f"Rec={r['recall']:.4f} F1={r['f1_score']:.4f} FPR={r['false_positive_rate']:.4f} "
            f"TP={r['true_positives']} FP={r['false_positives']} FN={r['false_negatives']}"
        )

    summary = {
        "xgboost_available": False,
        "window_comparison_day1_to_day2": win_results,
        "flow_comparison_day1_to_day2": flow_results,
    }
    reports_dir.mkdir(parents=True, exist_ok=True)
    (reports_dir / "model_comparison_results.json").write_text(json.dumps(summary, indent=2), encoding="utf-8")

    # Save versioned v2 candidate artifacts separately from frozen v1 models
    v2_dir = models_dir / "v2_candidates"
    v2_dir.mkdir(parents=True, exist_ok=True)
    joblib.dump(win_artifacts["pipe_rf_v2c"], v2_dir / "rf_v2_common_window.joblib")
    joblib.dump(win_artifacts["pipe_hgb_v2c"], v2_dir / "hgb_v2_common_window.joblib")
    joblib.dump(win_artifacts["pipe_rf_v2r"], v2_dir / "rf_v2_window_rich.joblib")
    joblib.dump(win_artifacts["pipe_hgb_v2r"], v2_dir / "hgb_v2_window_rich.joblib")
    joblib.dump(flow_artifacts["pipe_rf_flow"], v2_dir / "rf_v2_flow_rich.joblib")
    joblib.dump(flow_artifacts["pipe_hgb_flow"], v2_dir / "hgb_v2_flow_rich.joblib")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
