"""Streamlit SOC frontend startup, integration, edge cases, telemetry bounds, and AppTest suites."""

from __future__ import annotations

import json
import shutil
import time
from pathlib import Path

import pytest
from streamlit.testing.v1 import AppTest

from python.alert_storage import init_alerts_db, save_alert
from python.common import build_eth_ipv4_icmp, build_eth_ipv4_tcp, build_eth_ipv4_udp, write_pcap
from python.live_capture import PcapReplayStreamSource
from python.streaming_pipeline import StreamingDetectionRunner
from python.ui_service import (
    CaptureSessionManager,
    NidsPaths,
    check_models_status,
    compute_time_bounds,
    evaluate_detection_engine_status,
    generate_controlled_demo_pcap,
    get_alert_severity_counts,
    get_alerts_watermark,
    get_default_paths,
    get_system_inventory,
    load_analytics_data,
    load_overview_telemetry,
    load_recent_log_events,
    parse_detection_layers,
    query_alerts_dataframe,
    query_alerts_incremental,
    read_live_status_safe,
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
    assert overview["engine_health"]["overall_label"] == "DEGRADED"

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
            "reason": "[L1_FLOW+L2_WINDOW] UDP flood burst",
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
            "reason": "[L3_CORRELATION] Multi-port SYN probe",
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

    deadline = time.time() + 10.0
    while mgr.is_running() and time.time() < deadline:
        time.sleep(0.1)

    state = mgr.get_state()
    assert state["running"] is False
    assert state["last_error"] is None
    assert state["last_result"] is not None
    assert state["last_result"]["windows_processed"] >= 5
    assert state["last_result"]["alerts_saved"] >= 1
    assert len(state["live_status"].get("recent_windows", [])) >= 5
    assert len(state["live_status"].get("recent_flows", [])) >= 1
    assert state["live_status"].get("protocol_counts")

    off_res = mgr.run_offline_csv(paths.sample_csv_path)
    assert off_res["windows_processed"] >= 1


def test_bounded_telemetry_caps_and_no_raw_payloads(tmp_path: Path) -> None:
    paths = _temp_paths(tmp_path)
    pcap_path = tmp_path / "many_windows.pcap"
    base_ts = 1700500000
    records: list[tuple[int, int, bytes]] = []
    # 130 distinct 1s windows, final window has 35 distinct flows
    for s in range(130):
        ts = base_ts + s
        if s < 129:
            records.append((ts, 1000, build_eth_ipv4_tcp("192.168.1.10", "10.0.0.5", 41000, 443, payload=64)))
            records.append((ts, 2000, build_eth_ipv4_udp("192.168.1.11", "8.8.8.8", 53000, 53, payload=48)))
            records.append((ts, 3000, build_eth_ipv4_icmp("192.168.1.12", "10.0.0.1")))
        else:
            for j in range(35):
                records.append((ts, j * 1000, build_eth_ipv4_tcp(f"192.168.2.{10 + j}", "10.0.0.5", 42000 + j, 80 + j, payload=40)))
    write_pcap(pcap_path, records)

    runner = StreamingDetectionRunner(
        models_dir=paths.models_dir,
        db_path=paths.db_path,
        status_path=paths.status_path,
        stats_path=paths.stats_path,
        log_path=paths.log_path,
        dedup_cooldown_seconds=30,
    )
    src = PcapReplayStreamSource(pcap_path, realtime_pacing=False, max_queue_size=4096)
    runner.run_source(src, source_label="cap_test", stop_on_eof=True)

    live, meta = read_live_status_safe(paths.status_path)
    assert meta["status"] == "ok"
    assert len(live["recent_windows"]) == 120
    assert len(live["recent_flows"]) == 25
    assert live["protocol_counts"]["TCP"] == 129 + 35
    assert live["protocol_counts"]["UDP"] == 129
    assert live["protocol_counts"]["ICMP"] == 129
    for w in live["recent_windows"]:
        assert "raw_bytes" not in w and "payload" not in w
    for fl in live["recent_flows"]:
        assert "raw_bytes" not in fl and "payload" not in fl


def test_malformed_telemetry_and_layer_parsing_resilience(tmp_path: Path) -> None:
    paths = _temp_paths(tmp_path)
    paths.status_path.write_text("{corrupt json", encoding="utf-8")
    paths.log_path.write_text(
        '{"timestamp_utc":"2026-12-18T10:00:00Z","level":"ERROR","event_type":"test_err","message":"sample err"}\n'
        'not-json-line\n',
        encoding="utf-8",
    )

    live, meta = read_live_status_safe(paths.status_path)
    assert meta["status"] == "malformed"
    assert live["recent_windows"] == []
    assert live["recent_flows"] == []
    assert live["protocol_counts"] == {}

    overview = load_overview_telemetry(paths, include_capabilities=False)
    assert overview["telemetry_meta"]["status"] == "malformed"
    assert overview["engine_health"]["overall_label"] == "DEGRADED"

    events, log_sum = load_recent_log_events(paths.log_path, limit=50)
    assert log_sum["error_count"] == 1
    assert log_sum["malformed_lines"] == 1
    assert len(events) == 1

    assert parse_detection_layers("[L1_FLOW+L2_WINDOW] High-rate UDP flood") == ["L1 Flow", "L2 Window ML"]
    assert parse_detection_layers("[L3_CORRELATION] Slow scan") == ["L3 Temporal"]
    assert parse_detection_layers("ML IsolationForest anomaly") == ["L2 Window ML"]

    eng = evaluate_detection_engine_status(
        model_info=overview["model_info"],
        live_status=live,
        telemetry_meta=meta,
        caps={},
        is_session_running=False,
    )
    assert [c["name"] for c in eng["components"]] == [
        "L1 Flow Rules",
        "L2 Window ML",
        "L3 Temporal Correlation",
        "Packet Capture",
    ]


def test_live_capture_honest_capability_guard_and_frontend_renders_all_pages(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    paths = _temp_paths(tmp_path)
    mgr = CaptureSessionManager(paths)
    with pytest.raises(RuntimeError, match="Live NIC capture is unavailable"):
        mgr.start_session(mode="live_nic")

    # Populate temp DB & live_status.json so populated charts, tables, and detail inspector are tested too
    save_alert(
        {
            "timestamp": "2026-12-18T12:00:00Z",
            "window_start": "2026-12-18T12:00:00Z",
            "window_end": "2026-12-18T12:00:01Z",
            "prediction": "ANOMALOUS",
            "anomaly_score": -0.175,
            "packet_count": 1400,
            "total_bytes": 700000,
            "packets_per_second": 1400.0,
            "bytes_per_second": 700000.0,
            "tcp_packet_count": 0,
            "udp_packet_count": 1400,
            "source": "demo_replay",
            "severity": "CRITICAL",
            "detection_type": "DOS_FLOOD",
            "src_ip": "192.168.1.50",
            "dst_ip": "10.0.0.99",
            "protocol": "UDP",
            "reason": "[L1_FLOW+L2_WINDOW] High-rate UDP flood pattern",
        },
        db_path=paths.db_path,
    )
    paths.status_path.write_text(
        json.dumps(
            {
                "updated_at_utc": "2026-12-18T12:00:01Z",
                "capture_status": "stopped",
                "capture": {"mode": "fallback_pcap_stream", "running": False, "packets_captured": 1420, "packets_dropped": 0, "capture_errors": 0},
                "buffer": {"late_packets_dropped": 0, "windows_evicted_by_cap": 0},
                "windows_processed": 4,
                "normal_windows": 3,
                "anomalous_windows": 1,
                "alerts_saved": 1,
                "throughput_pps": 1400.0,
                "throughput_bps": 700000.0,
                "active_flows": 2,
                "avg_latency_ms": 1.8,
                "peak_latency_ms": 3.2,
                "protocol_counts": {"TCP": 18, "UDP": 1400, "ICMP": 2},
                "recent_windows": [
                    {"window_start_utc": f"2026-12-18T11:59:5{i}Z", "packet_count": 10 + i, "packets_per_second": 10.0 + i, "bytes_per_second": 1000.0, "tcp_packets": 8, "udp_packets": 2, "icmp_packets": 0, "other_packets": 0, "packets_in": 0, "packets_out": 0, "active_flows": 2, "prediction": "NORMAL", "detection_type": "NORMAL", "severity": "NONE", "anomaly_score": 0.05, "active_layers": [], "detection_latency_ms": 1.2}
                    for i in range(4)
                ],
                "recent_flows": [
                    {"window_start_utc": "2026-12-18T12:00:00Z", "src_ip": "192.168.1.50", "dst_ip": "10.0.0.99", "dst_port": 53, "protocol": "UDP", "packets": 1400, "bytes": 700000, "packets_per_sec": 1400.0, "duration_ms": 800.0, "syn_flag_count": 0, "ack_flag_count": 0, "rst_flag_count": 0, "fin_flag_count": 0, "window_prediction": "ANOMALOUS"}
                ],
            }
        ),
        encoding="utf-8",
    )
    monkeypatch.setattr("python.ui_service.get_default_paths", lambda root_dir=None: paths)

    app_path = str(ROOT_DIR / "frontend" / "app.py")
    at = AppTest.from_file(app_path, default_timeout=25)
    at.run()
    assert not at.exception

    for slug in ["overview", "live", "alerts", "threat_analysis", "system_health", "settings", "about"]:
        at.button(key=f"nav_{slug}").click().run()
        assert not at.exception, f"Streamlit AppTest raised exception on page '{slug}': {at.exception}"

    # Verify interactive filter on Security Alerts and View All shortcut on Overview
    at.button(key="nav_alerts").click().run()
    assert not at.exception
    at.selectbox(key="alerts_filter_severity").set_value("CRITICAL").run()
    assert not at.exception

    at.button(key="nav_overview").click().run()
    assert not at.exception
    # Assert populated DB & live telemetry actually rendered into Overview
    md_text = "\n".join(m.value for m in at.markdown)
    assert "1,420" in md_text or "1,400" in md_text
    assert "DOS_FLOOD" in md_text

    at.button(key="overview_view_all_alerts").click().run()
    assert not at.exception
    assert at.session_state["active_page"] == "alerts"

    # Verify Inspect Alert shortcut sets selected_alert_id cleanly
    at.button(key="nav_overview").click().run()
    assert not at.exception
    at.button(key="overview_inspect_alert_btn").click().run()
    assert not at.exception
    assert at.session_state["active_page"] == "alerts"
    assert at.session_state["selected_alert_id"] == 1


def test_incremental_alerts_query_filters_time_layer_and_corrupt_db(tmp_path: Path) -> None:
    paths = _temp_paths(tmp_path, with_models=False, with_db=True)
    save_alert(
        {
            "timestamp": "2026-12-19T01:00:00Z",
            "window_start": "2026-12-19T01:00:00Z",
            "window_end": "2026-12-19T01:00:01Z",
            "prediction": "ANOMALOUS",
            "anomaly_score": -0.21,
            "packet_count": 1800,
            "total_bytes": 900000,
            "packets_per_second": 1800.0,
            "bytes_per_second": 900000.0,
            "tcp_packet_count": 0,
            "udp_packet_count": 1800,
            "source": "demo_pcap",
            "severity": "CRITICAL",
            "detection_type": "DOS_FLOOD",
            "src_ip": "192.168.1.50",
            "dst_ip": "10.0.0.99",
            "protocol": "UDP",
            "reason": "[L1_FLOW+L2_WINDOW] High-rate UDP flood",
        },
        db_path=paths.db_path,
    )
    save_alert(
        {
            "timestamp": "2026-12-19T02:15:00Z",
            "window_start": "2026-12-19T02:15:00Z",
            "window_end": "2026-12-19T02:15:01Z",
            "prediction": "ANOMALOUS",
            "anomaly_score": 0.12,
            "packet_count": 12,
            "total_bytes": 768,
            "packets_per_second": 12.0,
            "bytes_per_second": 768.0,
            "tcp_packet_count": 12,
            "udp_packet_count": 0,
            "source": "demo_pcap",
            "severity": "LOW",
            "detection_type": "PORT_SCAN",
            "src_ip": "172.16.0.42",
            "dst_ip": "10.0.0.60",
            "protocol": "TCP",
            "reason": "[L3_CORRELATION] Slow port scan",
        },
        db_path=paths.db_path,
    )

    sev_counts = get_alert_severity_counts(paths.db_path)
    assert sev_counts["status"] == "ok"
    assert sev_counts["total"] == 2
    assert sev_counts["by_severity"]["CRITICAL"] == 1
    assert sev_counts["by_severity"]["LOW"] == 1

    # Filter by src_ip, dst_ip, layer, and time range
    l1_df, _ = query_alerts_dataframe(paths.db_path, layer="L1 Flow")
    assert len(l1_df) == 1 and l1_df.iloc[0]["src_ip"] == "192.168.1.50"

    l3_df, _ = query_alerts_dataframe(paths.db_path, layer="L3 Temporal", dst_ip="10.0.0.60")
    assert len(l3_df) == 1 and l3_df.iloc[0]["src_ip"] == "172.16.0.42"

    t_from, t_to = compute_time_bounds("Last 1 hour", reference_utc="2026-12-19T02:30:00Z")
    recent_df, _ = query_alerts_dataframe(paths.db_path, time_from=t_from, time_to=t_to)
    assert len(recent_df) == 1 and recent_df.iloc[0]["detection_type"] == "PORT_SCAN"

    # Incremental sync lifecycle: full -> cached -> incremental -> deduplicated
    df1, meta1, info1 = query_alerts_incremental(paths.db_path, limit=50)
    assert info1["mode"] == "full" and len(df1) == 2

    df2, meta2, info2 = query_alerts_incremental(
        paths.db_path,
        cached_df=df1,
        last_seen_id=int(info1["watermark"]["max_id"]),
        cached_total_rows=int(info1["watermark"]["total_count"]),
        cached_total_matching=int(meta1["total_matching"]),
        cached_filter_sig=info1["filter_sig"],
        limit=50,
    )
    assert info2["mode"] == "cached" and len(df2) == 2

    save_alert(
        {
            "timestamp": "2026-12-19T02:20:00Z",
            "window_start": "2026-12-19T02:20:00Z",
            "window_end": "2026-12-19T02:20:01Z",
            "prediction": "ANOMALOUS",
            "anomaly_score": -0.14,
            "packet_count": 300,
            "total_bytes": 18000,
            "packets_per_second": 300.0,
            "bytes_per_second": 18000.0,
            "tcp_packet_count": 300,
            "udp_packet_count": 0,
            "source": "demo_pcap",
            "severity": "HIGH",
            "detection_type": "BRUTE_FORCE",
            "src_ip": "192.168.1.77",
            "dst_ip": "10.0.0.15",
            "protocol": "TCP",
            "reason": "[L2_WINDOW] SSH brute force",
        },
        db_path=paths.db_path,
    )

    df3, meta3, info3 = query_alerts_incremental(
        paths.db_path,
        cached_df=df2,
        last_seen_id=int(info2["watermark"]["max_id"]),
        cached_total_rows=int(info2["watermark"]["total_count"]),
        cached_total_matching=int(meta2["total_matching"]),
        cached_filter_sig=info2["filter_sig"],
        limit=50,
    )
    assert info3["mode"] == "incremental"
    assert info3["new_ids"] == [3]
    assert list(df3["id"]) == [3, 2, 1]
    assert meta3["total_matching"] == 3

    # Corrupt SQLite DB handled gracefully without raising
    paths.db_path.write_text("NOT A SQLITE DATABASE", encoding="utf-8")
    wm_err = get_alerts_watermark(paths.db_path)
    assert wm_err["status"] == "db_error"
    cnt_err = get_alert_severity_counts(paths.db_path)
    assert cnt_err["status"] == "db_error"
    err_df, err_meta, err_info = query_alerts_incremental(paths.db_path, limit=50)
    assert err_df.empty and err_meta["status"] == "db_error" and err_info["mode"] == "error"


def test_live_security_alerts_page_end_to_end_and_error_states(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    paths = _temp_paths(tmp_path, with_models=True, with_db=False)
    monkeypatch.setattr("python.ui_service.get_default_paths", lambda root_dir=None: paths)

    app_path = str(ROOT_DIR / "frontend" / "app.py")
    # 1. Empty / missing DB state
    at_empty = AppTest.from_file(app_path, default_timeout=25)
    at_empty.run()
    at_empty.button(key="nav_alerts").click().run()
    assert not at_empty.exception
    empty_md = "\n".join(m.value for m in at_empty.markdown)
    assert "Alerts Database Not Initialized" in empty_md

    # 2. Populate DB with all 4 severities and verify header counts, filters, clear, and investigation panel
    init_alerts_db(paths.db_path)
    sample_rows = [
        ("2026-12-19T02:00:00Z", "CRITICAL", "DOS_FLOOD", "192.168.1.50", "10.0.0.99", "UDP", -0.22, "[L1_FLOW+L2_WINDOW] High-rate UDP flood"),
        ("2026-12-19T02:01:00Z", "HIGH", "BRUTE_FORCE", "192.168.1.77", "10.0.0.15", "TCP", -0.09, "[L2_WINDOW] Auth port 22 burst"),
        ("2026-12-19T02:02:00Z", "MEDIUM", "PORT_SCAN", "192.168.1.90", "10.0.0.50", "TCP", 0.04, "[L3_CORRELATION] Multi-port probe"),
        ("2026-12-19T02:03:00Z", "LOW", "ANOMALOUS_BEHAVIOR", "10.1.1.8", "10.0.0.12", "TCP", -0.01, "ML IsolationForest anomaly"),
    ]
    for idx, (ts, sev, dtype, src, dst, proto, score, reason) in enumerate(sample_rows, start=1):
        save_alert(
            {
                "timestamp": ts,
                "window_start": ts,
                "window_end": f"2026-12-19T02:0{idx - 1}:01Z",
                "prediction": "ANOMALOUS",
                "anomaly_score": score,
                "packet_count": 100 * idx,
                "total_bytes": 5000 * idx,
                "packets_per_second": 100.0 * idx,
                "bytes_per_second": 5000.0 * idx,
                "tcp_packet_count": 100 * idx if proto == "TCP" else 0,
                "udp_packet_count": 100 * idx if proto == "UDP" else 0,
                "source": "demo_pcap",
                "severity": sev,
                "detection_type": dtype,
                "src_ip": src,
                "dst_ip": dst,
                "protocol": proto,
                "reason": reason,
            },
            db_path=paths.db_path,
        )

    at = AppTest.from_file(app_path, default_timeout=25)
    at.run()
    at.button(key="nav_alerts").click().run()
    assert not at.exception

    alerts_md = "\n".join(m.value for m in at.markdown)
    assert "Stored Database Fields (data/alerts.db)" in alerts_md
    assert "Derived Presentation Fields" in alerts_md
    assert "10.1.1.8" in alerts_md

    # Test Source IP + Layer filter + Clear Filters
    at.text_input(key="alerts_filter_src_ip").set_value("192.168.1.50").run()
    assert not at.exception
    filtered_md = "\n".join(m.value for m in at.markdown)
    assert "192.168.1.50" in filtered_md
    assert "DOS_FLOOD" in filtered_md

    at.button(key="alerts_clear_filters_btn").click().run()
    assert not at.exception
    assert at.text_input(key="alerts_filter_src_ip").value == ""

    # 3. Live incremental arrival: insert alert #5 externally and refresh cleanly
    save_alert(
        {
            "timestamp": "2026-12-19T02:05:00Z",
            "window_start": "2026-12-19T02:05:00Z",
            "window_end": "2026-12-19T02:05:01Z",
            "prediction": "ANOMALOUS",
            "anomaly_score": -0.25,
            "packet_count": 2200,
            "total_bytes": 1100000,
            "packets_per_second": 2200.0,
            "bytes_per_second": 1100000.0,
            "tcp_packet_count": 2200,
            "udp_packet_count": 0,
            "source": "live_test",
            "severity": "CRITICAL",
            "detection_type": "DOS_FLOOD",
            "src_ip": "203.0.113.77",
            "dst_ip": "10.0.0.200",
            "protocol": "TCP",
            "reason": "[L1_FLOW] Live SYN flood arrived",
        },
        db_path=paths.db_path,
    )
    at.run()
    assert not at.exception
    live_md = "\n".join(m.value for m in at.markdown)
    assert "203.0.113.77" in live_md
    assert "NEW" in live_md
    assert "+1 new in session" in live_md

    at.button(key="alerts_mark_seen_btn").click().run()
    assert not at.exception
    assert len(at.session_state["alerts_new_ids"]) == 0

    # 4. Corrupt SQLite DB error state renders gracefully without uncaught exception
    paths.db_path.write_text("CORRUPT DB", encoding="utf-8")
    at.button(key="alerts_manual_refresh_btn").click().run()
    assert not at.exception
    assert len(at.error) >= 1


def test_cloud_isolation_seeding_and_upload_validation(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Verify public-cloud detection, seed initialization, session sandboxing, and PCAP upload validation."""
    from pathlib import Path as _Path
    from python import ui_service as _ui

    root = _Path(__file__).resolve().parents[1]
    monkeypatch.setenv("NIDS_PUBLIC_DEMO", "1")
    assert _ui.is_public_cloud_env() is True

    monkeypatch.setenv("NIDS_PUBLIC_DEMO", "0")
    monkeypatch.setenv("STREAMLIT_SHARING_MODE", "1")
    assert _ui.is_public_cloud_env() is False

    base_paths = _ui.get_default_paths(root)
    seed_dir = tmp_path / "seed"
    seed_paths = _ui.build_isolated_paths(base_paths, seed_dir)
    demo_pcap = root / "data" / "input" / "sample.pcap"
    seed_res = _ui.ensure_demo_workspace_seeded(seed_paths, root_dir=root, demo_pcap=demo_pcap)
    assert seed_res["seeded"] is True
    assert seed_paths.db_path.exists()
    assert seed_paths.status_path.exists()

    sess_root = tmp_path / "sessions"
    sess_a = _ui.build_isolated_paths(base_paths, sess_root / "a", seed_paths=seed_paths)
    sess_b = _ui.build_isolated_paths(base_paths, sess_root / "b", seed_paths=seed_paths)
    assert sess_a.db_path != sess_b.db_path
    assert sess_a.db_path.exists()
    assert sess_b.status_path.exists()

    mgr = _ui.CaptureSessionManager(sess_a)
    with pytest.raises(ValueError, match="too small"):
        mgr.save_uploaded_pcap(b"short")
    with pytest.raises(ValueError, match="PCAPNG"):
        mgr.save_uploaded_pcap(b"\x0a\x0d\x0d\x0a" + b"\x00" * 32)
    with pytest.raises(ValueError, match="exceeds"):
        mgr.save_uploaded_pcap(b"\xd4\xc3\xb2\xa1" + b"\x00" * 100, max_bytes=64)

    saved = mgr.save_uploaded_pcap(demo_pcap.read_bytes(), filename="sample test.pcap")
    assert saved.exists()
    assert saved.parent.name == "uploads"

    removed = _ui.cleanup_stale_session_workspaces(sess_root, max_age_seconds=3600, keep_latest=1)
    assert removed == 1


def test_posix_resource_usage_fallback(monkeypatch: pytest.MonkeyPatch) -> None:
    """Verify POSIX RSS calculation helper works cleanly without Windows ctypes."""
    import builtins
    import io
    from python import reliability as _rel

    real_open = builtins.open

    def _fake_open(file, *args, **kwargs):
        if str(file) == "/proc/self/status":
            return io.StringIO("Name:\tpython\nVmRSS:\t  131072 kB\n")
        return real_open(file, *args, **kwargs)

    monkeypatch.setattr(builtins, "open", _fake_open)
    assert _rel._read_posix_rss_mib() == 128.0


def test_public_cloud_apptest_boot_renders_isolated_session(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Verify AppTest boots cleanly in NIDS_PUBLIC_DEMO=1 with an isolated seeded sandbox."""
    import tempfile
    from pathlib import Path as _Path
    from streamlit.testing.v1 import AppTest

    root = _Path(__file__).resolve().parents[1]
    monkeypatch.setenv("NIDS_PUBLIC_DEMO", "1")
    monkeypatch.setattr(tempfile, "tempdir", str(tmp_path))

    at = AppTest.from_file(str(root / "frontend" / "app.py"), default_timeout=25)
    at.run()
    assert not at.exception
    assert at.session_state["nids_public_cloud_mode"] is True
    assert at.session_state["nids_cloud_session_id"]

    # Public cloud Live Network hides Live NIC Capture and locks to PCAP Replay Stream (Demo)
    at.button(key="nav_live").click().run()
    assert not at.exception
    mode_box = at.selectbox(key="live_mode_select")
    assert list(mode_box.options) == ["PCAP Replay Stream (Demo)"]
    assert mode_box.disabled is True
    assert mode_box.value == "PCAP Replay Stream (Demo)"

    # Even if host reports Npcap capability, public cloud mode keeps Live NIC Capture disabled
    monkeypatch.setattr(
        "python.ui_service.probe_capture_capabilities",
        lambda: {"npcap_installed": True, "raw_socket_available": True, "recommended_mode": "npcap_live"},
    )
    at.run()
    assert not at.exception
    assert list(at.selectbox(key="live_mode_select").options) == ["PCAP Replay Stream (Demo)"]

    # Local capable host (NIDS_PUBLIC_DEMO=0 + Npcap/raw socket available) exposes Live NIC Capture
    monkeypatch.setenv("NIDS_PUBLIC_DEMO", "0")
    at_local = AppTest.from_file(str(root / "frontend" / "app.py"), default_timeout=25)
    at_local.run()
    at_local.button(key="nav_live").click().run()
    assert not at_local.exception
    local_box = at_local.selectbox(key="live_mode_select")
    assert list(local_box.options) == ["PCAP Replay Stream (Demo)", "Live NIC Capture"]
    assert local_box.disabled is False


def test_cloud_isolation_seeding_and_upload_validation(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Verify public-cloud detection, seed initialization, session sandboxing, and PCAP upload validation."""
    from pathlib import Path as _Path
    from python import ui_service as _ui

    root = _Path(__file__).resolve().parents[1]
    monkeypatch.setenv("NIDS_PUBLIC_DEMO", "1")
    assert _ui.is_public_cloud_env() is True

    monkeypatch.setenv("NIDS_PUBLIC_DEMO", "0")
    monkeypatch.setenv("STREAMLIT_SHARING_MODE", "1")
    assert _ui.is_public_cloud_env() is False

    base_paths = _ui.get_default_paths(root)
    seed_dir = tmp_path / "seed"
    seed_paths = _ui.build_isolated_paths(base_paths, seed_dir)
    demo_pcap = root / "data" / "input" / "sample.pcap"
    seed_res = _ui.ensure_demo_workspace_seeded(seed_paths, root_dir=root, demo_pcap=demo_pcap)
    assert seed_res["seeded"] is True
    assert seed_paths.db_path.exists()
    assert seed_paths.status_path.exists()

    sess_root = tmp_path / "sessions"
    sess_a = _ui.build_isolated_paths(base_paths, sess_root / "a", seed_paths=seed_paths)
    sess_b = _ui.build_isolated_paths(base_paths, sess_root / "b", seed_paths=seed_paths)
    assert sess_a.db_path != sess_b.db_path
    assert sess_a.db_path.exists()
    assert sess_b.status_path.exists()

    mgr = _ui.CaptureSessionManager(sess_a)
    with pytest.raises(ValueError, match="too small"):
        mgr.save_uploaded_pcap(b"short")
    with pytest.raises(ValueError, match="PCAPNG"):
        mgr.save_uploaded_pcap(b"\x0a\x0d\x0d\x0a" + b"\x00" * 32)
    with pytest.raises(ValueError, match="exceeds"):
        mgr.save_uploaded_pcap(b"\xd4\xc3\xb2\xa1" + b"\x00" * 100, max_bytes=64)

    saved = mgr.save_uploaded_pcap(demo_pcap.read_bytes(), filename="sample test.pcap")
    assert saved.exists()
    assert saved.parent.name == "uploads"

    removed = _ui.cleanup_stale_session_workspaces(sess_root, max_age_seconds=3600, keep_latest=1)
    assert removed == 1


def test_posix_resource_usage_fallback(monkeypatch: pytest.MonkeyPatch) -> None:
    """Verify POSIX RSS calculation helper works cleanly without Windows ctypes."""
    import builtins
    import io
    from python import reliability as _rel

    real_open = builtins.open

    def _fake_open(file, *args, **kwargs):
        if str(file) == "/proc/self/status":
            return io.StringIO("Name:\tpython\nVmRSS:\t  131072 kB\n")
        return real_open(file, *args, **kwargs)

    monkeypatch.setattr(builtins, "open", _fake_open)
    assert _rel._read_posix_rss_mib() == 128.0


def test_public_cloud_apptest_boot_renders_isolated_session(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Verify AppTest boots cleanly in NIDS_PUBLIC_DEMO=1 with an isolated seeded sandbox."""
    import tempfile
    from pathlib import Path as _Path
    from streamlit.testing.v1 import AppTest

    root = _Path(__file__).resolve().parents[1]
    monkeypatch.setenv("NIDS_PUBLIC_DEMO", "1")
    monkeypatch.setattr(tempfile, "tempdir", str(tmp_path))

    at = AppTest.from_file(str(root / "frontend" / "app.py"), default_timeout=25)
    at.run()
    assert not at.exception
    assert at.session_state["nids_public_cloud_mode"] is True
    assert at.session_state["nids_cloud_session_id"]
