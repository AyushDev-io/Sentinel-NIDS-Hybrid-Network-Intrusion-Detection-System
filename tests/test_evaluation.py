import pandas as pd
import pytest

from python.evaluate import compute_classification_metrics


def test_compute_classification_metrics() -> None:
    y_true = pd.Series([0, 0, 0, 1, 1, 1])
    y_pred = pd.Series([0, 1, 0, 1, 1, 0])

    m = compute_classification_metrics(y_true, y_pred)
    assert m["total_samples"] == 6
    assert m["normal_samples"] == 3
    assert m["attack_samples"] == 3
    assert m["true_negatives"] == 2
    assert m["false_positives"] == 1
    assert m["true_positives"] == 2
    assert m["false_negatives"] == 1
    assert m["accuracy"] == pytest.approx(4 / 6)
    assert m["precision"] == pytest.approx(2 / 3)
    assert m["recall"] == pytest.approx(2 / 3)
    assert m["detection_rate"] == pytest.approx(2 / 3)
    assert m["f1_score"] == pytest.approx(2 / 3)
    assert m["false_positive_rate"] == pytest.approx(1 / 3)
    assert m["confusion_matrix"] == [[2, 1], [1, 2]]
