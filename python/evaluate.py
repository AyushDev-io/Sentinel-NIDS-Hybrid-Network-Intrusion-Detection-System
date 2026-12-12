"""Evaluate the saved Isolation Forest model on held-out Day 2 and unseen Day 1 attacks."""

from __future__ import annotations

import json
from pathlib import Path

import pandas as pd
from sklearn.metrics import confusion_matrix, f1_score, precision_score, recall_score

try:
    from python.predict import load_model_artifacts, predict_windows
except ModuleNotFoundError:
    from predict import load_model_artifacts, predict_windows


def compute_classification_metrics(y_true: pd.Series, y_pred: pd.Series) -> dict:
    """Compute binary anomaly evaluation metrics and confusion matrix."""
    tn, fp, fn, tp = confusion_matrix(y_true, y_pred, labels=[0, 1]).ravel()
    fpr = float(fp / (fp + tn)) if (fp + tn) > 0 else 0.0
    return {
        "total_samples": int(len(y_true)),
        "normal_samples": int((y_true == 0).sum()),
        "attack_samples": int((y_true == 1).sum()),
        "true_positives": int(tp),
        "true_negatives": int(tn),
        "false_positives": int(fp),
        "false_negatives": int(fn),
        "precision": float(precision_score(y_true, y_pred, zero_division=0)),
        "recall": float(recall_score(y_true, y_pred, zero_division=0)),
        "f1_score": float(f1_score(y_true, y_pred, zero_division=0)),
        "false_positive_rate": fpr,
        "confusion_matrix": [[int(tn), int(fp)], [int(fn), int(tp)]],
    }


def summarize_errors(df_pred: pd.DataFrame, max_examples: int = 5) -> dict:
    """Summarize false positives and false negatives for honest diagnostic analysis."""
    fps = df_pred[(df_pred["is_attack"] == 0) & (df_pred["predicted_is_attack"] == 1)]
    fns = df_pred[(df_pred["is_attack"] == 1) & (df_pred["predicted_is_attack"] == 0)]

    cols = [
        "window_start",
        "packet_count",
        "total_bytes",
        "unique_destination_ports",
        "tcp_ratio",
        "udp_ratio",
        "attack_flow_count",
        "window_label",
        "anomaly_score",
    ]
    return {
        "fp_summary": {
            "count": int(len(fps)),
            "median_packet_count": float(fps["packet_count"].median()) if not fps.empty else None,
            "max_packet_count": float(fps["packet_count"].max()) if not fps.empty else None,
            "examples": fps[cols].head(max_examples).to_dict(orient="records"),
        },
        "fn_summary": {
            "count": int(len(fns)),
            "median_packet_count": float(fns["packet_count"].median()) if not fns.empty else None,
            "median_attack_flow_count": float(fns["attack_flow_count"].median()) if not fns.empty else None,
            "examples": fns[cols].head(max_examples).to_dict(orient="records"),
        },
    }


def evaluate_model(processed_dir: Path, models_dir: Path, reports_dir: Path) -> dict:
    """Run held-out Day 2 evaluation and cross-attack Day 1 recall analysis."""
    preprocessor, model, metadata = load_model_artifacts(models_dir)
    threshold = float(metadata["hyperparameters"]["anomaly_score_threshold"])

    # Primary held-out evaluation: completely unseen Day 2 (03-11_Portmap)
    day2_df = pd.read_csv(processed_dir / "test_features.csv")
    day2_pred = predict_windows(day2_df, preprocessor, model, threshold=threshold)
    day2_metrics = compute_classification_metrics(day2_pred["is_attack"], day2_pred["predicted_is_attack"])
    day2_errors = summarize_errors(day2_pred)

    # Secondary check: unseen Day 1 attack windows (UDP-lag, WebDDoS)
    day1_atk_df = pd.read_csv(processed_dir / "day1_attack_features.csv")
    day1_atk_pred = predict_windows(day1_atk_df, preprocessor, model, threshold=threshold)
    by_attack_label = {}
    for label, grp in day1_atk_pred.groupby("window_label"):
        detected = int(grp["predicted_is_attack"].sum())
        total = int(len(grp))
        by_attack_label[str(label)] = {
            "total_windows": total,
            "detected_windows": detected,
            "missed_windows": total - detected,
            "recall": float(detected / total) if total > 0 else 0.0,
        }

    report = {
        "model_metadata": {
            "train_benign_windows": metadata["train_benign_windows"],
            "window_seconds": metadata["window_seconds"],
            "hyperparameters": metadata["hyperparameters"],
        },
        "held_out_day2_portmap": day2_metrics,
        "held_out_day2_error_analysis": day2_errors,
        "day1_unseen_attacks": {
            "total_attack_windows": int(len(day1_atk_pred)),
            "detected_windows": int(day1_atk_pred["predicted_is_attack"].sum()),
            "missed_windows": int((day1_atk_pred["predicted_is_attack"] == 0).sum()),
            "overall_recall": float(day1_atk_pred["predicted_is_attack"].mean()) if not day1_atk_pred.empty else 0.0,
            "by_window_label": by_attack_label,
        },
    }

    reports_dir.mkdir(parents=True, exist_ok=True)
    (reports_dir / "evaluation_report.json").write_text(json.dumps(report, indent=2), encoding="utf-8")

    md_lines = [
        "# Phase 2 Evaluation Report",
        "",
        "## Held-Out Day 2 Evaluation (`03-11_Portmap`, 1s windows)",
        f"- Total test samples: `{day2_metrics['total_samples']}` (`{day2_metrics['normal_samples']}` benign, `{day2_metrics['attack_samples']}` attack)",
        f"- True Positives (TP): `{day2_metrics['true_positives']}`",
        f"- True Negatives (TN): `{day2_metrics['true_negatives']}`",
        f"- False Positives (FP): `{day2_metrics['false_positives']}`",
        f"- False Negatives (FN): `{day2_metrics['false_negatives']}`",
        f"- Precision: `{day2_metrics['precision']:.4f}`",
        f"- Recall: `{day2_metrics['recall']:.4f}`",
        f"- F1-score: `{day2_metrics['f1_score']:.4f}`",
        f"- False Positive Rate (FPR): `{day2_metrics['false_positive_rate']:.4f}`",
        "",
        "### Confusion Matrix (`rows=actual [BENIGN, ATTACK]`, `cols=pred [NORMAL, ANOMALOUS]`)",
        f"- `[[{day2_metrics['confusion_matrix'][0][0]}, {day2_metrics['confusion_matrix'][0][1]}], [{day2_metrics['confusion_matrix'][1][0]}, {day2_metrics['confusion_matrix'][1][1]}]]`",
        "",
        "## Unseen Day 1 Attack Recall (`01-12_UDPLag`, attack windows only)",
        f"- Total attack windows: `{report['day1_unseen_attacks']['total_attack_windows']}`",
        f"- Detected: `{report['day1_unseen_attacks']['detected_windows']}` | Missed: `{report['day1_unseen_attacks']['missed_windows']}` | Recall: `{report['day1_unseen_attacks']['overall_recall']:.4f}`",
        "",
        "### Breakdown by Day 1 Window Attack Label",
    ]
    for lbl, st in by_attack_label.items():
        md_lines.append(
            f"- `{lbl}`: detected `{st['detected_windows']}/{st['total_windows']}` (recall=`{st['recall']:.4f}`)"
        )
    (reports_dir / "evaluation_summary.md").write_text("\n".join(md_lines) + "\n", encoding="utf-8")
    return report


if __name__ == "__main__":
    root = Path(__file__).resolve().parent.parent
    rep = evaluate_model(root / "data" / "processed", root / "models", root / "reports")
    print(json.dumps(rep, indent=2))
