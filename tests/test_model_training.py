from pathlib import Path

import pandas as pd
import pytest

from python.feature_extraction import FEATURE_COLUMNS
from python.predict import load_model_artifacts, predict_from_input_csv, predict_windows
from python.train import train_isolation_forest

ROOT_DIR = Path(__file__).resolve().parent.parent


def test_train_rejects_attack_rows(tmp_path: Path) -> None:
    bad_train = tmp_path / "bad_train.csv"
    row = {c: 1.0 for c in FEATURE_COLUMNS}
    row["window_start"] = 1000.0
    row["is_attack"] = 1
    pd.DataFrame([row]).to_csv(bad_train, index=False)

    with pytest.raises(ValueError, match="non-benign"):
        train_isolation_forest(bad_train, tmp_path / "models")


def test_model_save_reload_and_predict_unseen(tmp_path: Path) -> None:
    # Train on a clean synthetic benign baseline, save, reload, and score unseen normal vs burst.
    train_csv = tmp_path / "train.csv"
    rows = []
    for i in range(40):
        rows.append(
            {
                "window_start": float(1000 + i),
                "packet_count": 10.0 + (i % 3),
                "total_bytes": 1200.0 + (i % 5) * 40.0,
                "average_packet_size": 120.0,
                "packets_per_second": 10.0 + (i % 3),
                "bytes_per_second": 1200.0 + (i % 5) * 40.0,
                "tcp_packet_count": 8.0,
                "udp_packet_count": 2.0,
                "unique_source_ips": 2.0,
                "unique_destination_ips": 2.0,
                "unique_destination_ports": 2.0,
                "tcp_ratio": 0.8,
                "udp_ratio": 0.2,
                "protocol_diversity": 2.0,
                "is_attack": 0,
            }
        )
    pd.DataFrame(rows).to_csv(train_csv, index=False)

    models_dir = tmp_path / "models"
    meta = train_isolation_forest(train_csv, models_dir)
    assert meta["train_benign_windows"] == 40
    assert (models_dir / "isolation_forest.joblib").exists()
    assert (models_dir / "feature_preprocessor.joblib").exists()
    assert (models_dir / "model_metadata.json").exists()

    preproc, model, loaded_meta = load_model_artifacts(models_dir)
    threshold = float(loaded_meta["hyperparameters"]["anomaly_score_threshold"])

    unseen = pd.DataFrame(
        [
            rows[0],  # Normal-like sample
            {
                **rows[0],
                "packet_count": 50000.0,
                "total_bytes": 25000000.0,
                "packets_per_second": 50000.0,
                "bytes_per_second": 25000000.0,
                "udp_packet_count": 50000.0,
                "tcp_packet_count": 0.0,
                "tcp_ratio": 0.0,
                "udp_ratio": 1.0,
            },
        ]
    )
    preds = predict_windows(unseen, preproc, model, threshold=threshold)
    assert list(preds["prediction"]) == ["NORMAL", "ANOMALOUS"]


def test_saved_model_runs_on_sample_packets_csv() -> None:
    models_dir = ROOT_DIR / "models"
    if not (models_dir / "isolation_forest.joblib").exists():
        pytest.skip("Saved model not trained yet.")
    preds = predict_from_input_csv(ROOT_DIR / "data" / "output" / "packets.csv", models_dir)
    assert len(preds) == 5
    assert set(preds["prediction"]).issubset({"NORMAL", "ANOMALOUS"})
