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


def test_phase4_enriched_fields_filtering_and_cooldown_dedup(tmp_path: Path) -> None:
    db_path = tmp_path / "enriched.db"
    a1 = {
        **_sample_alert("2026-01-01T00:00:00Z", "s1.csv"),
        "window_end": "2026-01-01T00:00:01Z",
        "severity": "CRITICAL",
        "detection_type": "DOS_FLOOD",
        "src_ip": "192.168.1.50",
        "dst_ip": "10.0.0.99",
        "protocol": "UDP",
        "reason": "UDP flood 1500 pkt/s",
    }
    a2 = {
        **_sample_alert("2026-01-01T00:00:05Z", "s2.csv"),
        "window_end": "2026-01-01T00:00:06Z",
        "severity": "CRITICAL",
        "detection_type": "DOS_FLOOD",
        "src_ip": "192.168.1.50",
        "dst_ip": "10.0.0.99",
        "protocol": "UDP",
        "reason": "Repeated UDP flood within cooldown",
    }
    a3 = {
        **_sample_alert("2026-01-01T00:01:00Z", "s3.csv"),
        "window_end": "2026-01-01T00:01:01Z",
        "severity": "HIGH",
        "detection_type": "PORT_SCAN",
        "src_ip": "192.168.1.90",
        "dst_ip": "10.0.0.50",
        "protocol": "TCP",
        "reason": "Port scan 55 ports",
    }

    assert save_alert(a1, db_path=db_path, dedup_cooldown_seconds=30) is True
    # Suppressed because same (DOS_FLOOD, src_ip, dst_ip) within 30s cooldown
    assert save_alert(a2, db_path=db_path, dedup_cooldown_seconds=30) is False
    assert save_alert(a3, db_path=db_path, dedup_cooldown_seconds=30) is True

    crit = get_recent_alerts(limit=10, db_path=db_path, severity="CRITICAL")
    assert len(crit) == 1
    assert crit[0]["src_ip"] == "192.168.1.50"
    assert crit[0]["protocol"] == "UDP"
    assert crit[0]["reason"] == "UDP flood 1500 pkt/s"

    scans = get_recent_alerts(limit=10, db_path=db_path, detection_type="PORT_SCAN")
    assert len(scans) == 1
    assert scans[0]["severity"] == "HIGH"


def test_phase3_to_phase4_sqlite_schema_migration(tmp_path: Path) -> None:
    import sqlite3

    db_path = tmp_path / "legacy_phase3.db"
    with sqlite3.connect(db_path) as conn:
        conn.execute(
            """
            CREATE TABLE alerts (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                timestamp TEXT NOT NULL,
                window_start TEXT NOT NULL,
                window_end TEXT NOT NULL,
                prediction TEXT NOT NULL CHECK (prediction = 'ANOMALOUS'),
                anomaly_score REAL NOT NULL,
                packet_count INTEGER NOT NULL,
                total_bytes INTEGER NOT NULL,
                packets_per_second REAL NOT NULL,
                bytes_per_second REAL NOT NULL,
                tcp_packet_count INTEGER NOT NULL,
                udp_packet_count INTEGER NOT NULL,
                source TEXT NOT NULL,
                UNIQUE (source, window_start, window_end)
            );
            """
        )
        conn.execute(
            """
            INSERT INTO alerts (
                timestamp, window_start, window_end, prediction, anomaly_score,
                packet_count, total_bytes, packets_per_second, bytes_per_second,
                tcp_packet_count, udp_packet_count, source
            ) VALUES (
                '2026-01-01T00:00:02Z', '2026-01-01T00:00:00Z', '2026-01-01T00:00:01Z',
                'ANOMALOUS', -0.1, 100, 5000, 100.0, 5000.0, 100, 0, 'legacy.csv'
            );
            """
        )

    init_alerts_db(db_path)
    enriched = {
        **_sample_alert("2026-01-02T00:00:00Z", "new.csv"),
        "severity": "HIGH",
        "detection_type": "BRUTE_FORCE",
        "src_ip": "10.1.1.2",
        "dst_ip": "10.1.1.1",
        "protocol": "TCP",
        "reason": "SSH brute-force",
    }
    assert save_alert(enriched, db_path=db_path) is True
    rows = get_recent_alerts(limit=10, db_path=db_path)
    assert len(rows) == 2
    assert rows[0]["detection_type"] == "BRUTE_FORCE"
    assert rows[1]["severity"] == "MEDIUM"


def test_invalid_alert_filters_rejected(tmp_path: Path) -> None:
    db_path = tmp_path / "invalid.db"
    with pytest.raises(ValueError, match="Invalid alert severity"):
        save_alert({**_sample_alert(), "severity": "EXTREME"}, db_path=db_path)
    with pytest.raises(ValueError, match="Invalid severity filter"):
        get_recent_alerts(limit=10, db_path=db_path, severity="EXTREME")
    with pytest.raises(ValueError, match="positive integer"):
        get_recent_alerts(limit=0, db_path=db_path)
