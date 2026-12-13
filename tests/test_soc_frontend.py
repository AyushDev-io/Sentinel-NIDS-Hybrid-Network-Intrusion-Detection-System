"""Streamlit SOC frontend startup, integration, edge cases, and non-blocking replay tests."""

from __future__ import annotations

import shutil
import time
from pathlib import Path

import pytest
from streamlit.testing.v1 import AppTest

from python.alert_storage import init_alerts_db, save_alert
from python.ui_service import (
    CaptureSessionManager,
    NidsPaths,
    check_models_status,
    generate_controlled_demo_pcap,
    get_default_paths,
    get_system_inventory,
    load_analytics_data,
    load_overview_telemetry,
    query_alerts_dataframe,
)

ROOT_DIR = Path(__file__).resolve().parent.parent


def _temp_paths(tmp_path: Path, *, with_models: bool = True, with_db: bool = True) -> NidsPaths:
    base = get_default_paths(ROOT_DIR)
    models_dir = tmp_path / "models"
    if with_models:
        shutil.copytree(base.models_dir, models_dir)
    else:
        models_dir.mkdir(parents=True, exist_ok=True)

    db_path = tmp_path / "alerts.db"
    if with_db:
        init_alerts_db(db_path)

    return NidsPaths(
        root_dir=ROOT_DIR,
        db_path=db_path,
        models_dir=models_dir,
        stats_path=tmp_path / "monitoring_stats.json",
        status_path=tmp_path / "live_status.json",
        log_path=tmp_path / "nids.log",
        pcap_bin_path=base.pcap_bin_path,
        model_report_path=base.model_report_path,
        traffic_summary_path=base.traffic_summary_path,
        sample_pcap_path=base.sample_pcap_path,
        sample_csv_path=base.sample_csv_path,
    )


def test_missing_database_and_missing_models_handled_gracefully(tmp_path: Path) -> None:
    paths = _temp_paths(tmp_path, with_models=False, with_db=False)

    df, meta = query_alerts_dataframe(paths.db_path)
    assert df.empty
    assert meta["db_exists"] is False
    assert meta["status"] == "missing_database"
    assert not paths.db_path.exists()

    model_status = check_models_status(paths.models_dir)
    assert model_status["models_available"] is False
    assert model_status["error"] is not None

    overview = load_overview_telemetry(paths, include_capabilities=False)
    assert overview["operational_status"] == "DEGRADED (MISSING MODELS)"
    assert overview["total_alerts"] == 0

    analytics = load_analytics_data(paths)
    assert analytics["alerts_df"].empty

    inv = get_system_inventory(paths)
    assert inv["database"]["exists"] is False
    assert inv["model_info"]["models_available"] is False


def test_database_integration_and_alert_filtering(tmp_path: Path) -> None:
    paths = _temp_paths(tmp_path, with_models=True, with_db=True)
    save_alert(
        {
            "timestamp": "2026-12-13T10:00:00Z",
            "window_start": "2026-12-13T10:00:00Z",
            "window_end": "2026-12-13T10:00:01Z",
            "prediction": "ANOMALOUS",
            "anomaly_score": -0.18,
            "packet_count": 1500,
            "total_bytes": 750000,
            "packets_per_second": 1500.0,
            "bytes_per_second": 750000.0,
            "tcp_packet_count": 0,
            "udp_packet_count": 1500,
            "source": "demo_pcap",
            "severity": "CRITICAL",
            "detection_type": "DOS_FLOOD",
            "src_ip": "192.168.1.50",
            "dst_ip": "10.0.0.99",
            "protocol": "UDP",
            "reason": "UDP flood burst",
        },
        db_path=paths.db_path,
    )
    save_alert(
        {
            "timestamp": "2026-12-13T10:00:05Z",
            "window_start": "2026-12-13T10:00:05Z",
            "window_end": "2026-12-13T10:00:06Z",
            "prediction": "ANOMALOUS",
            "anomaly_score": -0.09,
            "packet_count": 30,
            "total_bytes": 1800,
            "packets_per_second": 30.0,
            "bytes_per_second": 1800.0,
            "tcp_packet_count": 30,
            "udp_packet_count": 0,
            "source": "demo_pcap",
            "severity": "MEDIUM",
            "detection_type": "PORT_SCAN",
            "src_ip": "192.168.1.90",
            "dst_ip": "10.0.0.50",
            "protocol": "TCP",
            "reason": "Multi-port SYN probe",
        },
        db_path=paths.db_path,
    )

    all_df, meta = query_alerts_dataframe(paths.db_path)
    assert meta["total_matching"] == 2
    assert len(all_df) == 2

    crit_df, _ = query_alerts_dataframe(paths.db_path, severity="CRITICAL", protocol="UDP")
    assert len(crit_df) == 1
    assert crit_df.iloc[0]["detection_type"] == "DOS_FLOOD"

    search_df, _ = query_alerts_dataframe(paths.db_path, search_text="192.168.1.90")
    assert len(search_df) == 1
    assert search_df.iloc[0]["detection_type"] == "PORT_SCAN"


def test_invalid_configuration_rejected(tmp_path: Path) -> None:
    paths = _temp_paths(tmp_path)
    mgr = CaptureSessionManager(paths)

    with pytest.raises(ValueError, match="positive"):
        query_alerts_dataframe(paths.db_path, limit=0)

    with pytest.raises(ValueError, match="Invalid severity"):
        query_alerts_dataframe(paths.db_path, severity="EXTREME")

    with pytest.raises(ValueError, match="window_seconds"):
        mgr.start_session(mode="demo_pcap_replay", pcap_path=paths.sample_pcap_path, window_seconds=0.0)

    with pytest.raises(ValueError, match="max_seconds"):
        mgr.start_session(mode="demo_pcap_replay", pcap_path=paths.sample_pcap_path, max_seconds=-5.0)

    with pytest.raises(ValueError, match="dedup_cooldown"):
        mgr.start_session(mode="demo_pcap_replay", pcap_path=paths.sample_pcap_path, dedup_cooldown=-1)

    with pytest.raises(FileNotFoundError):
        mgr.start_session(mode="demo_pcap_replay", pcap_path=tmp_path / "missing.pcap")


def test_nonblocking_demo_replay_and_offline_csv_integration(tmp_path: Path) -> None:
    paths = _temp_paths(tmp_path)
    mgr = CaptureSessionManager(paths)

    demo_pcap = tmp_path / "demo_attacks.pcap"
    generate_controlled_demo_pcap(demo_pcap)
    assert demo_pcap.exists()

    launch = mgr.start_session(
        mode="demo_pcap_replay",
        pcap_path=demo_pcap,
        max_seconds=20.0,
        window_seconds=1.0,
        dedup_cooldown=0,
        realtime_pacing=False,
    )
    assert launch["started"] is True
    assert launch["is_demo_data"] is True

    # Wait briefly for unpaced replay thread to finish cleanly
    deadline = time.time() + 10.0
    while mgr.is_running() and time.time() < deadline:
        time.sleep(0.1)

    state = mgr.get_state()
    assert state["running"] is False
    assert state["last_error"] is None
    assert state["last_result"] is not None
    assert state["last_result"]["windows_processed"] >= 5
    assert state["last_result"]["alerts_saved"] >= 1

    # Verify offline CSV integration reuses run_detection_and_alerting cleanly
    off_res = mgr.run_offline_csv(paths.sample_csv_path)
    assert off_res["windows_processed"] >= 1


def test_live_capture_honest_capability_guard_and_frontend_renders_all_pages(tmp_path: Path) -> None:
    paths = _temp_paths(tmp_path)
    mgr = CaptureSessionManager(paths)
    # Without Npcap or elevated raw socket, live NIC mode must raise rather than fabricate capture
    with pytest.raises(RuntimeError, match="Live NIC capture is unavailable"):
        mgr.start_session(mode="live_nic")

    app_path = str(ROOT_DIR / "frontend" / "app.py")
    at = AppTest.from_file(app_path, default_timeout=20)
    at.run()
    assert not at.exception

    for slug in ["dashboard", "live", "alerts", "analytics"]:
        at.button(key=f"nav_{slug}").click().run()
        assert not at.exception, f"Streamlit AppTest raised exception on page '{slug}': {at.exception}"
