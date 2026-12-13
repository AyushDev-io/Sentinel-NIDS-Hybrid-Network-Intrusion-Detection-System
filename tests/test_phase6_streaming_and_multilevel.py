import json
import socket
import struct
import threading
import urllib.request
from pathlib import Path

import pytest

from python.alert_storage import get_recent_alerts
from python.dashboard import create_dashboard_server
from python.live_capture import (
    CapturedPacket,
    PcapReplayStreamSource,
    parse_raw_packet,
    probe_capture_capabilities,
    select_capture_source,
)
from python.main import main as cli_main
from python.multilevel_detector import (
    FlowLevelDetector,
    MultiLevelDetector,
    TemporalSourceCorrelator,
    WindowLevelDetector,
)
from python.reliability import (
    PASSIVE_MODE_ONLY,
    AlertSuppressionCache,
    SourceReputationTracker,
    get_system_resource_usage,
)
from python.streaming_pipeline import StreamingDetectionRunner, StreamingWindowBuffer

ROOT_DIR = Path(__file__).resolve().parent.parent
MODELS_DIR = ROOT_DIR / "models"


def _write_test_pcap(path: Path, pkts: list[tuple[int, int, bytes]]) -> Path:
    with path.open("wb") as f:
        f.write(struct.pack("<IHHIIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 1))
        for ts_sec, ts_sub, frame in pkts:
            f.write(struct.pack("<IIII", ts_sec, ts_sub, len(frame), len(frame)))
            f.write(frame)
    return path


def _eth_ipv4_tcp(src: str, dst: str, sport: int, dport: int, flags: int = 0x10, payload: int = 20) -> bytes:
    eth = b"\x00" * 12 + struct.pack("!H", 0x0800)
    tcp = struct.pack("!HHIIHHHH", sport, dport, 1, 0, (5 << 12) | flags, 65535, 0, 0) + (b"X" * payload)
    ip = struct.pack("!BBHHHBBH4s4s", 0x45, 0, 20 + len(tcp), 1, 0, 64, 6, 0, socket.inet_aton(src), socket.inet_aton(dst))
    return eth + ip + tcp


def _eth_ipv4_udp(src: str, dst: str, sport: int, dport: int, payload: int = 500) -> bytes:
    eth = b"\x00" * 12 + struct.pack("!H", 0x0800)
    udp = struct.pack("!HHHH", sport, dport, 8 + payload, 0) + (b"U" * payload)
    ip = struct.pack("!BBHHHBBH4s4s", 0x45, 0, 20 + len(udp), 1, 0, 64, 17, 0, socket.inet_aton(src), socket.inet_aton(dst))
    return eth + ip + udp


def test_live_capture_probe_queue_cap_and_interruption_recovery(tmp_path: Path) -> None:
    caps = probe_capture_capabilities()
    assert "npcap_installed" in caps
    assert "recommended_mode" in caps
    assert len(caps["interfaces"]) >= 1

    # Bounded queue drops oldest packets rather than growing unbounded
    frame = _eth_ipv4_tcp("192.168.1.10", "10.0.0.5", 40000, 443, flags=0x02)
    parsed = parse_raw_packet(frame, 1700000000.5)
    assert parsed.protocol == "TCP" and parsed.syn_flag == 1 and parsed.ack_flag == 0

    pcap_path = _write_test_pcap(tmp_path / "burst.pcap", [(1700000000, i * 100, frame) for i in range(50)])
    src = PcapReplayStreamSource(pcap_path, max_queue_size=10, simulate_transient_error_once=True)
    src.start()
    src.stop(join_timeout=3.0)
    # Wait/run until EOF in bounded source
    src2 = PcapReplayStreamSource(pcap_path, max_queue_size=10, simulate_transient_error_once=True)
    src2.start()
    import time
    deadline = time.perf_counter() + 3.0
    while src2.is_running() and time.perf_counter() < deadline:
        time.sleep(0.02)
    st = src2.stats()
    src2.stop()
    assert st["capture_errors"] >= 1
    assert st["recoveries"] >= 1
    assert st["packets_captured"] == 50
    assert st["queue_size"] <= 10
    assert st["packets_dropped"] >= 40

    if not caps["npcap_installed"] and not caps["raw_socket_available"]:
        with pytest.raises(RuntimeError, match="Live capture unavailable"):
            select_capture_source(fallback_pcap=None)


def test_streaming_buffer_sliding_ooo_incomplete_and_cap() -> None:
    # 1. Sliding windows (window=2.0s, slide=1.0s)
    buf = StreamingWindowBuffer(window_seconds=2.0, slide_seconds=1.0, lateness_watermark_seconds=0.5, max_open_windows=8)
    assert buf.ingest_packet(CapturedPacket(timestamp=10.5, packet_size=64, captured_size=64, src_ip="1.1.1.1", dst_ip="2.2.2.2", protocol="TCP")) == []
    # Out-of-order within watermark (10.2 < 10.5) lands in [9,11) & [10,12)
    assert buf.ingest_packet(CapturedPacket(timestamp=10.2, packet_size=100, captured_size=100, src_ip="1.1.1.1", dst_ip="2.2.2.2", protocol="TCP")) == []
    # Advance to 11.6 -> cutoff is 11.1 -> flushes [9, 11) with both packets!
    flushed = buf.ingest_packet(CapturedPacket(timestamp=11.6, packet_size=80, captured_size=80, src_ip="1.1.1.1", dst_ip="2.2.2.2", protocol="TCP"))
    assert len(flushed) == 1
    assert flushed[0]["window_start"] == 9.0 and flushed[0]["window_end"] == 11.0
    assert flushed[0]["packet_count"] == 2.0 and flushed[0]["incomplete_window"] is False

    # Late packet targeting already closed [9, 11) (t=9.2) gets counted as late_packets_dropped
    buf.ingest_packet(CapturedPacket(timestamp=9.2, packet_size=64, captured_size=64))
    assert buf.late_packets_dropped == 1

    # Shutdown flushes remaining incomplete windows cleanly
    rem = buf.flush_ready(force=True)
    assert len(rem) >= 1
    assert any(w["incomplete_window"] is True for w in rem)

    # Open window cap prevents unbounded growth
    cap_buf = StreamingWindowBuffer(window_seconds=1.0, lateness_watermark_seconds=1000.0, max_open_windows=3)
    evicted = 0
    for sec in range(10):
        evicted += len(cap_buf.ingest_packet(CapturedPacket(timestamp=float(sec), packet_size=64, captured_size=64)))
    assert cap_buf.open_window_count() <= 3
    assert cap_buf.windows_evicted_by_cap > 0 and evicted > 0


def test_three_detection_layers_independently_and_combined() -> None:
    assert PASSIVE_MODE_ONLY is True

    # Layer 1 independent: SYN flood without ACK + Xmas scan flags
    l1 = FlowLevelDetector()
    syn_res = l1.analyze_flow({"src_ip": "10.1.1.5", "dst_ip": "10.0.0.1", "protocol": "TCP", "packets": 25, "syn_flag_count": 20, "ack_flag_count": 0})
    assert syn_res["flagged"] and syn_res["detection_type"] == "DOS_FLOOD"
    xmas_res = l1.analyze_flow({"src_ip": "10.1.1.6", "dst_ip": "10.0.0.1", "protocol": "TCP", "packets": 1, "fin_flag_count": 1, "psh_flag_count": 1, "urg_flag_count": 1})
    assert xmas_res["flagged"] and xmas_res["detection_type"] == "PORT_SCAN"

    # Layer 2 independent: high-rate UDP flood window
    l2 = WindowLevelDetector(MODELS_DIR)
    dos_win = {
        "window_start": 100.0,
        "packet_count": 1500.0,
        "total_bytes": 800000.0,
        "average_packet_size": 533.3,
        "packets_per_second": 1500.0,
        "bytes_per_second": 800000.0,
        "tcp_packet_count": 0.0,
        "udp_packet_count": 1500.0,
        "unique_source_ips": 1.0,
        "unique_destination_ips": 1.0,
        "unique_destination_ports": 1.0,
        "tcp_ratio": 0.0,
        "udp_ratio": 1.0,
        "protocol_diversity": 1.0,
        "dominant_src_ip": "192.168.1.50",
    }
    l2_res = l2.analyze_window(dos_win)
    assert l2_res["flagged"] and l2_res["detection_type"] == "DOS_FLOOD"

    # Layer 3 independent: slow port scan (4 ports/sec over 4 windows -> missed by L2 single-window, caught by L3!)
    l3 = TemporalSourceCorrelator(horizon_windows=5, slow_scan_port_threshold=12)
    l3_hits = []
    for sec in range(4):
        w = {"window_start": float(200 + sec), "dominant_src_ip": "172.16.0.9", "src_ports_detail": {"172.16.0.9": 4}}
        l3_hits.append(l3.correlate(w, {"flagged": False}, {"flagged": False})["flagged"])
    assert l3_hits == [False, False, True, True]

    # Combined MultiLevelDetector across a streaming slow-scan sequence
    ml = MultiLevelDetector(MODELS_DIR)
    buf = StreamingWindowBuffer(window_seconds=1.0, lateness_watermark_seconds=0.0)
    combined_flags = []
    for sec in range(4):
        for p in range(4):
            pkt = CapturedPacket(
                timestamp=300.0 + sec + p * 0.1,
                packet_size=64,
                captured_size=64,
                src_ip="10.9.9.9",
                dst_ip="10.0.0.2",
                src_port=50000 + p,
                dst_port=100 + sec * 4 + p,
                protocol="TCP",
                syn_flag=1,
            )
            for win in buf.ingest_packet(pkt):
                combined_flags.append(ml.process_window(win))
    for win in buf.flush_ready(force=True):
        combined_flags.append(ml.process_window(win))

    assert any("L3_CORRELATION" in r["active_layers"] and r["detection_type"] == "PORT_SCAN" for r in combined_flags)


def test_reliability_reputation_and_suppression() -> None:
    rep = SourceReputationTracker(max_sources=2, benign_decay=0.5)
    s1 = rep.update("1.1.1.1", flagged=True, severity="HIGH", detection_type="PORT_SCAN", timestamp=10.0)
    assert s1 == pytest.approx(0.30)
    s2 = rep.update("1.1.1.1", flagged=False, severity="NONE", detection_type="NORMAL", timestamp=11.0)
    assert s2 == pytest.approx(0.15)
    rep.update("2.2.2.2", flagged=True, severity="CRITICAL", detection_type="DOS_FLOOD", timestamp=12.0)
    rep.update("3.3.3.3", flagged=True, severity="LOW", detection_type="ANOMALOUS_BEHAVIOR", timestamp=13.0)
    # Cap=2 evicted oldest ("1.1.1.1")
    assert rep.get_score("1.1.1.1") == 0.0
    assert len(rep.top_suspicious_sources(limit=5)) == 2

    sup = AlertSuppressionCache(cooldown_seconds=30.0)
    assert sup.should_emit("DOS_FLOOD", "1.1.1.1", "2.2.2.2", 100.0) is True
    assert sup.should_emit("DOS_FLOOD", "1.1.1.1", "2.2.2.2", 110.0) is False
    assert sup.should_emit("DOS_FLOOD", "1.1.1.1", "2.2.2.2", 131.0) is True
    assert sup.total_suppressed == 1

    res = get_system_resource_usage()
    assert res["process_rss_mib"] > 0.0
    assert res["process_cpu_seconds"] >= 0.0


def test_streaming_runner_dashboard_and_cli_live_fallback(tmp_path: Path) -> None:
    # Build synthetic attack + benign pcap
    pcap_path = tmp_path / "stream_demo.pcap"
    pkts = [(1700001000, 1000, _eth_ipv4_tcp("192.168.1.10", "10.0.0.5", 45000, 443, flags=0x10))]
    flood = _eth_ipv4_udp("192.168.1.50", "10.0.0.99", 12345, 53, payload=500)
    pkts.extend((1700001002, i * 400, flood) for i in range(1500))
    _write_test_pcap(pcap_path, pkts)

    db_path = tmp_path / "alerts.db"
    log_path = tmp_path / "nids.log"
    stats_path = tmp_path / "stats.json"
    status_path = tmp_path / "live_status.json"

    rc_probe = cli_main(["--probe-capture"])
    assert rc_probe == 0

    rc_live = cli_main(
        [
            "--live",
            "--fallback-pcap",
            str(pcap_path),
            "--db",
            str(db_path),
            "--log-file",
            str(log_path),
            "--stats-file",
            str(stats_path),
            "--status-file",
            str(status_path),
        ]
    )
    assert rc_live == 0
    alerts = get_recent_alerts(limit=10, db_path=db_path)
    assert len(alerts) == 1
    assert alerts[0]["detection_type"] == "DOS_FLOOD" and alerts[0]["severity"] == "CRITICAL"

    # Verify HTTP Dashboard consumes real SQLite + live_status + monitoring_stats
    server = create_dashboard_server(port=0, db_path=db_path, stats_path=stats_path, status_path=status_path)
    port = server.server_address[1]
    t = threading.Thread(target=server.serve_forever, daemon=True)
    t.start()
    try:
        with urllib.request.urlopen(f"http://127.0.0.1:{port}/", timeout=5) as r:
            assert r.status == 200
            assert b"AI-Driven NIDS" in r.read()
        with urllib.request.urlopen(f"http://127.0.0.1:{port}/api/status", timeout=5) as r:
            st = json.loads(r.read().decode("utf-8"))
            assert st["passive_mode_only"] is True
            assert st["db_summary"]["total_alerts"] == 1
            assert st["live_status"]["alerts_saved"] == 1
        with urllib.request.urlopen(f"http://127.0.0.1:{port}/api/alerts?limit=5", timeout=5) as r:
            al = json.loads(r.read().decode("utf-8"))
            assert al["count"] == 1 and al["alerts"][0]["detection_type"] == "DOS_FLOOD"
    finally:
        server.shutdown()
        server.server_close()
        t.join(timeout=2.0)
