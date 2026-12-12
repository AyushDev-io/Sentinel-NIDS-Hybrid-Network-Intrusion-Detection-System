from pathlib import Path

import pytest

from python.alert_storage import get_recent_alerts, init_alerts_db, save_alert


def _sample_alert(window_start: str = "2026-01-01T00:00:00Z", source: str = "sample.csv") -> dict:
    return {
        "timestamp": "2026-01-01T00:00:02Z",
        "window_start": window_start,
        "window_end": "2026-01-01T00:00:01Z",
        "prediction": "ANOMALOUS",
        "anomaly_score": -0.145,
        "packet_count": 2500,
        "total_bytes": 150000,
        "packets_per_second": 2500.0,
        "bytes_per_second": 150000.0,
        "tcp_packet_count": 0,
        "udp_packet_count": 2500,
        "source": source,
    }


def test_rejects_normal_prediction_storage(tmp_path: Path) -> None:
    db_path = tmp_path / "alerts.db"
    normal_alert = _sample_alert()
    normal_alert["prediction"] = "NORMAL"

    with pytest.raises(ValueError, match="Only ANOMALOUS"):
        save_alert(normal_alert, db_path=db_path)


def test_save_persist_across_connections_and_retrieve(tmp_path: Path) -> None:
    db_path = tmp_path / "alerts.db"
    init_alerts_db(db_path)
    assert get_recent_alerts(limit=10, db_path=db_path) == []

    assert save_alert(_sample_alert("2026-01-01T00:00:00Z", "run1.csv"), db_path=db_path) is True
    assert save_alert(_sample_alert("2026-01-01T00:00:05Z", "run2.csv"), db_path=db_path) is True

    # Separate retrieval call opens a fresh SQLite connection and reads newest first.
    rows = get_recent_alerts(limit=10, db_path=db_path)
    assert len(rows) == 2
    assert rows[0]["source"] == "run2.csv"
    assert rows[1]["source"] == "run1.csv"
    assert rows[0]["prediction"] == "ANOMALOUS"

    limited = get_recent_alerts(limit=1, db_path=db_path)
    assert len(limited) == 1
    assert limited[0]["source"] == "run2.csv"


def test_duplicate_alert_handling(tmp_path: Path) -> None:
    db_path = tmp_path / "alerts.db"
    alert = _sample_alert("2026-01-01T00:00:10Z", "dup.csv")

    assert save_alert(alert, db_path=db_path) is True
    assert save_alert(alert, db_path=db_path) is False
    assert len(get_recent_alerts(limit=10, db_path=db_path)) == 1
