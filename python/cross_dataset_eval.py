"""Milestone 5: Cross-dataset validation across CIC-DDoS2019 and CIC-IDS2017."""

from __future__ import annotations

import json
from pathlib import Path

import numpy as np
import pandas as pd
from sklearn.ensemble import HistGradientBoostingClassifier, IsolationForest
from sklearn.impute import SimpleImputer
from sklearn.pipeline import Pipeline
from sklearn.preprocessing import StandardScaler

try:
    from python.adaptive_detection import AdaptiveConfig, apply_adaptive_detection
    from python.data_loader import acquire_cicids2017, sha256_file
    from python.evaluate import compute_classification_metrics
    from python.feature_engineering_v2 import (
        V2_FLOW_RICH_COLUMNS,
        V2_WINDOW_RICH_COLUMNS,
        extract_v2_flow_rich_features,
        extract_v2_window_features_from_flows,
        load_rich_cic_csv,
    )
    from python.model_comparison import RANDOM_STATE
except ModuleNotFoundError:
    from adaptive_detection import AdaptiveConfig, apply_adaptive_detection
    from data_loader import acquire_cicids2017, sha256_file
    from evaluate import compute_classification_metrics
    from feature_engineering_v2 import (
        V2_FLOW_RICH_COLUMNS,
        V2_WINDOW_RICH_COLUMNS,
        extract_v2_flow_rich_features,
        extract_v2_window_features_from_flows,
        load_rich_cic_csv,
    )
    from model_comparison import RANDOM_STATE


def _fit_hgb_flow(df_train: pd.DataFrame, max_attack_samples: int = 50_000) -> Pipeline:
    ben = df_train.loc[df_train["is_attack"] == 0]
    atk = df_train.loc[df_train["is_attack"] == 1]
    if len(atk) > max_attack_samples:
        atk = atk.sample(n=max_attack_samples, random_state=RANDOM_STATE)
    sub = pd.concat([ben, atk], ignore_index=True).sample(frac=1.0, random_state=RANDOM_STATE)
    pipe = Pipeline(
        [
            ("imp", SimpleImputer(strategy="median")),
            (
                "clf",
                HistGradientBoostingClassifier(
                    max_iter=150,
                    max_depth=6,
                    learning_rate=0.08,
                    l2_regularization=1.0,
                    class_weight="balanced",
                    random_state=RANDOM_STATE,
                ),
            ),
        ]
    )
    pipe.fit(sub[V2_FLOW_RICH_COLUMNS].to_numpy(), sub["is_attack"].to_numpy(dtype=int))
    return pipe


def _fit_if_flow(df_benign_only: pd.DataFrame, contamination: float = 0.05) -> Pipeline:
    ben = df_benign_only.loc[df_benign_only["is_attack"] == 0]
    if len(ben) > 50_000:
        ben = ben.sample(n=50_000, random_state=RANDOM_STATE)
    pipe = Pipeline(
        [
            ("imp", SimpleImputer(strategy="median")),
            ("scaler", StandardScaler()),
            (
                "iforest",
                IsolationForest(
                    n_estimators=200,
                    contamination=contamination,
                    random_state=RANDOM_STATE,
                    n_jobs=-1,
                ),
            ),
        ]
    )
    pipe.fit(ben[V2_FLOW_RICH_COLUMNS].to_numpy())
    return pipe


def _eval_flow_pipe(pipe: Pipeline, df_eval: pd.DataFrame, is_iforest: bool = False) -> tuple[dict, np.ndarray]:
    x = df_eval[V2_FLOW_RICH_COLUMNS].to_numpy()
    if is_iforest:
        x_scaled = pipe[:-1].transform(x)
        scores = pipe.named_steps["iforest"].decision_function(x_scaled)
        pred = (scores < 0.0).astype(int)
    else:
        pred = pipe.predict(x).astype(int)
    metrics = compute_classification_metrics(df_eval["is_attack"].reset_index(drop=True), pd.Series(pred))
    return metrics, pred


def run_cross_dataset_validation(root_dir: Path) -> dict:
    raw_dir = root_dir / "data" / "raw"
    cic17_paths = acquire_cicids2017(raw_dir)

    # Load CIC-DDoS2019 Day 1 and Day 2
    d1_raw = load_rich_cic_csv(raw_dir / "01-12_UDPLag.csv")
    d2_raw = load_rich_cic_csv(raw_dir / "03-11_Portmap.csv")
    d1_flow = extract_v2_flow_rich_features(d1_raw)
    d2_flow = extract_v2_flow_rich_features(d2_raw)
    d2_flow["Protocol"] = pd.to_numeric(d2_raw["Protocol"], errors="coerce").fillna(-1).astype(int).values

    # Load CIC-IDS2017 Friday DDoS and Friday PortScan
    id17_ddos_raw = load_rich_cic_csv(cic17_paths["friday_ddos"])
    id17_scan_raw = load_rich_cic_csv(cic17_paths["friday_portscan"])
    id17_ddos = extract_v2_flow_rich_features(id17_ddos_raw)
    id17_scan = extract_v2_flow_rich_features(id17_scan_raw)

    # 1. Train on CIC-DDoS2019 (Day 1 + Day 2) -> Test on CIC-IDS2017
    ddos19_train = pd.concat([d1_flow, d2_flow[d1_flow.columns]], ignore_index=True)
    hgb_19 = _fit_hgb_flow(ddos19_train)
    if_19 = _fit_if_flow(ddos19_train)

    m_hgb_19_on_17_ddos, _ = _eval_flow_pipe(hgb_19, id17_ddos)
    m_hgb_19_on_17_scan, _ = _eval_flow_pipe(hgb_19, id17_scan)
    m_if_19_on_17_ddos, _ = _eval_flow_pipe(if_19, id17_ddos, is_iforest=True)
    m_if_19_on_17_scan, _ = _eval_flow_pipe(if_19, id17_scan, is_iforest=True)

    # 2. Reverse: Train on CIC-IDS2017 (Friday DDoS + PortScan) -> Test on CIC-DDoS2019 (Day 1 & Day 2)
    id17_train = pd.concat([id17_ddos, id17_scan], ignore_index=True)
    hgb_17 = _fit_hgb_flow(id17_train)
    if_17 = _fit_if_flow(id17_train)

    m_hgb_17_on_d2, pred_17_on_d2 = _eval_flow_pipe(hgb_17, d2_flow)
    m_hgb_17_on_d1, pred_17_on_d1 = _eval_flow_pipe(hgb_17, d1_flow)
    m_if_17_on_d2, _ = _eval_flow_pipe(if_17, d2_flow, is_iforest=True)
    m_if_17_on_d1, _ = _eval_flow_pipe(if_17, d1_flow, is_iforest=True)

    # 3. Protocol-specific and Low-Rate attack breakdown on CIC-DDoS2019 (Day 1 -> Day 2 HGB & Window Adaptive)
    hgb_d1_only = _fit_hgb_flow(d1_flow)
    _, pred_d1_on_d2 = _eval_flow_pipe(hgb_d1_only, d2_flow)
    d2_eval = d2_flow.copy()
    d2_eval["pred"] = pred_d1_on_d2
    protocol_breakdown_day2 = {}
    for proto_num, p_name in [(6, "TCP"), (17, "UDP"), (0, "Proto_0")]:
        sub = d2_eval[d2_eval["Protocol"] == proto_num]
        atk_sub = sub[sub["is_attack"] == 1]
        ben_sub = sub[sub["is_attack"] == 0]
        protocol_breakdown_day2[p_name] = {
            "total_flows": int(len(sub)),
            "attack_flows": int(len(atk_sub)),
            "attack_recall": float(atk_sub["pred"].mean()) if not atk_sub.empty else None,
            "benign_flows": int(len(ben_sub)),
            "benign_fpr": float(ben_sub["pred"].mean()) if not ben_sub.empty else None,
        }

    # Window-level low-rate vs high-rate breakdown on Day 2 using Phase 5 Adaptive Hybrid (v2_window_rich)
    import joblib

    p5_dir = root_dir / "models" / "phase5"
    d2_win = extract_v2_window_features_from_flows(d2_raw, window_seconds=1.0, include_flags=True)
    rf_w = joblib.load(p5_dir / "rf_v2_window_rich.joblib")
    hgb_w = joblib.load(p5_dir / "hgb_v2_window_rich.joblib")
    probs_w = 0.5 * rf_w.predict_proba(d2_win[V2_WINDOW_RICH_COLUMNS].to_numpy())[:, 1] + 0.5 * hgb_w.predict_proba(
        d2_win[V2_WINDOW_RICH_COLUMNS].to_numpy()
    )[:, 1]
    adapt_w = apply_adaptive_detection(d2_win, ml_probabilities=probs_w, config=AdaptiveConfig())
    low_rate_atk = adapt_w[(adapt_w["is_attack"] == 1) & (adapt_w["packet_count"] <= 20)]
    high_rate_atk = adapt_w[(adapt_w["is_attack"] == 1) & (adapt_w["packet_count"] > 20)]

    # 4. Benign-only summary across datasets
    id17_combined = pd.concat([id17_ddos, id17_scan], ignore_index=True)
    id17_ben_mask = id17_combined["is_attack"] == 0
    _, pred_19_on_17_all = _eval_flow_pipe(hgb_19, id17_combined)
    _, pred_if19_on_17_all = _eval_flow_pipe(if_19, id17_combined, is_iforest=True)

    report = {
        "cicids2017_files": {
            k: {
                "path": str(p),
                "size": p.stat().st_size,
                "sha256": sha256_file(p),
                "rows": int(len(id17_ddos) if k == "friday_ddos" else len(id17_scan)),
                "labels": (id17_ddos if k == "friday_ddos" else id17_scan)["Label"].value_counts().to_dict(),
            }
            for k, p in cic17_paths.items()
        },
        "train_cicddos2019_test_cicids2017": {
            "HistGradientBoosting_on_Friday_DDoS": m_hgb_19_on_17_ddos,
            "HistGradientBoosting_on_Friday_PortScan": m_hgb_19_on_17_scan,
            "IsolationForest_on_Friday_DDoS": m_if_19_on_17_ddos,
            "IsolationForest_on_Friday_PortScan": m_if_19_on_17_scan,
        },
        "train_cicids2017_test_cicddos2019": {
            "HistGradientBoosting_on_Day2_Portmap": m_hgb_17_on_d2,
            "HistGradientBoosting_on_Day1_UDPLag": m_hgb_17_on_d1,
            "IsolationForest_on_Day2_Portmap": m_if_17_on_d2,
            "IsolationForest_on_Day1_UDPLag": m_if_17_on_d1,
        },
        "protocol_specific_day2_portmap_flow": protocol_breakdown_day2,
        "low_rate_window_evaluation_day2": {
            "low_rate_windows_le_20_pkts": int(len(low_rate_atk)),
            "low_rate_detected": int(low_rate_atk["predicted_is_attack"].sum()),
            "low_rate_recall": float(low_rate_atk["predicted_is_attack"].mean()) if not low_rate_atk.empty else 0.0,
            "high_rate_windows_gt_20_pkts": int(len(high_rate_atk)),
            "high_rate_detected": int(high_rate_atk["predicted_is_attack"].sum()),
            "high_rate_recall": float(high_rate_atk["predicted_is_attack"].mean()) if not high_rate_atk.empty else 0.0,
        },
        "benign_traffic_evaluation": {
            "cicids2017_total_benign_flows": int(id17_ben_mask.sum()),
            "cicddos2019_hgb_fpr_on_cicids2017_benign": float(pred_19_on_17_all[id17_ben_mask].mean()),
            "cicddos2019_iforest_fpr_on_cicids2017_benign": float(pred_if19_on_17_all[id17_ben_mask].mean()),
        },
        "reverse_cicids2017_hgb_by_cicddos2019_day1_label": {
            str(lbl): {
                "flows": int(len(grp)),
                "recall": float(pred_17_on_d1[grp.index].mean()),
            }
            for lbl, grp in d1_flow.groupby("Label")
        },
    }

    out_path = root_dir / "reports" / "phase5_cross_dataset_data.json"
    out_path.write_text(json.dumps(report, indent=2), encoding="utf-8")
    return report


if __name__ == "__main__":
    root = Path(__file__).resolve().parent.parent
    rep = run_cross_dataset_validation(root)
    print(json.dumps(rep, indent=2))
