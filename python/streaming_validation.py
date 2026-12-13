"""Streaming Validation Harness (Controlled Attacks, Benign FP, Stability)."""

from __future__ import annotations

import json
import tempfile
import time
import tracemalloc
from pathlib import Path
from typing import Any

import numpy as np

try:
    from python.common import (
        build_eth_ipv4_icmp as _eth_ipv4_icmp,
        build_eth_ipv4_tcp as _eth_ipv4_tcp,
        build_eth_ipv4_udp as _eth_ipv4_udp,
        write_pcap as _write_pcap,
    )
    from python.live_capture import PcapReplayStreamSource
    from python.reliability import get_system_resource_usage
    from python.streaming_pipeline import StreamingDetectionRunner
except ModuleNotFoundError:
    from common import (
        build_eth_ipv4_icmp as _eth_ipv4_icmp,
        build_eth_ipv4_tcp as _eth_ipv4_tcp,
        build_eth_ipv4_udp as _eth_ipv4_udp,
        write_pcap as _write_pcap,
    )
    from live_capture import PcapReplayStreamSource
    from reliability import get_system_resource_usage
    from streaming_pipeline import StreamingDetectionRunner


def run_controlled_attack_validation(root_dir: Path) -> dict[str, Any]:
    """Milestone 3: Controlled isolated multi-attack PCAP streaming validation."""
    models_dir = root_dir / "models"
    with tempfile.TemporaryDirectory() as tmp:
        tmp_dir = Path(tmp)
        pcap_path = tmp_dir / "controlled_attacks.pcap"
        db_path = tmp_dir / "attacks.db"

        base_ts = 1700100000
        records: list[tuple[int, int, bytes]] = []
        expected_by_win: dict[float, str] = {}

        # 0..9s: BENIGN baseline (HTTP/DNS/ICMP across 3 clients)
        for s in range(10):
            ts = base_ts + s
            expected_by_win[float(ts)] = "BENIGN"
            for i in range(6):
                records.append((ts, i * 20000, _eth_ipv4_tcp(f"192.168.1.{10 + (i % 3)}", f"10.0.0.{20 + (i % 3)}", 42000 + i, 443, flags=0x18, payload=180)))
                records.append((ts, i * 20000 + 5000, _eth_ipv4_udp(f"192.168.1.{10 + (i % 3)}", "8.8.8.8", 53000 + i, 53, payload=48)))

        # 10..19s: SYN_FLOOD (150 SYN-only packets/s, ACK=0)
        for s in range(10, 20):
            ts = base_ts + s
            expected_by_win[float(ts)] = "SYN_FLOOD"
            for i in range(150):
                records.append((ts, i * 3000, _eth_ipv4_tcp("192.168.1.88", "10.0.0.10", 50000 + i, 80, flags=0x02, payload=0)))

        # 20..29s: UDP_FLOOD (1500 UDP packets/s to port 53)
        udp_pkt = _eth_ipv4_udp("192.168.1.50", "10.0.0.99", 12345, 53, payload=500)
        for s in range(20, 30):
            ts = base_ts + s
            expected_by_win[float(ts)] = "UDP_FLOOD"
            for i in range(1500):
                records.append((ts, i * 500, udp_pkt))

        # 30..39s: PORT_SCAN (25 distinct ports/s from one source)
        for s in range(30, 40):
            ts = base_ts + s
            expected_by_win[float(ts)] = "PORT_SCAN"
            for p in range(25):
                records.append((ts, p * 5000, _eth_ipv4_tcp("192.168.1.90", "10.0.0.50", 55000 + p, 1000 + p, flags=0x02, payload=0)))

        # 40..49s: SLOW_SCAN (4 distinct ports/s for 10s = 40 cumulative ports; tests Layer 3)
        for s in range(40, 50):
            ts = base_ts + s
            expected_by_win[float(ts)] = "SLOW_SCAN"
            for p in range(4):
                records.append((ts, p * 20000, _eth_ipv4_tcp("192.168.1.99", "10.0.0.60", 57000 + p, 2000 + (s - 40) * 4 + p, flags=0x02, payload=0)))

        _write_pcap(pcap_path, records)

        src = PcapReplayStreamSource(pcap_path, realtime_pacing=False, max_queue_size=65536)
        runner = StreamingDetectionRunner(
            models_dir=models_dir,
            db_path=db_path,
            window_seconds=1.0,
            lateness_watermark_seconds=0.5,
            dedup_cooldown_seconds=0,
        )
        rep = runner.run_source(src, source_label="controlled_attack_validation")

        by_scenario: dict[str, list[dict[str, Any]]] = {}
        for wres in rep["window_results"]:
            scen = expected_by_win.get(float(wres["window_start"]), "UNKNOWN")
            by_scenario.setdefault(scen, []).append(wres)

        summary: dict[str, Any] = {}
        for scen, items in by_scenario.items():
            flagged = [x for x in items if x["prediction"] == "ANOMALOUS"]
            lats = [float(x["detection_latency_ms"]) for x in items]
            confs = [float(x.get("confidence", 0.0)) for x in items]
            layer_counts: dict[str, int] = {}
            type_counts: dict[str, int] = {}
            sev_counts: dict[str, int] = {}
            for x in items:
                for lyr in x.get("active_layers", []):
                    layer_counts[lyr] = layer_counts.get(lyr, 0) + 1
                dt = str(x["detection_type"])
                type_counts[dt] = type_counts.get(dt, 0) + 1
                sv = str(x["severity"])
                sev_counts[sv] = sev_counts.get(sv, 0) + 1

            expected_atk = scen != "BENIGN"
            fn = len(items) - len(flagged) if expected_atk else 0
            fp = len(flagged) if not expected_atk else 0
            summary[scen] = {
                "windows": len(items),
                "detected_anomalous": len(flagged),
                "false_negatives": fn,
                "false_positives": fp,
                "detection_rate": round(len(flagged) / len(items), 4) if items else 0.0,
                "avg_latency_ms": round(float(np.mean(lats)), 3),
                "peak_latency_ms": round(float(np.max(lats)), 3),
                "avg_confidence": round(float(np.mean(confs)), 4),
                "min_confidence": round(float(np.min(confs)), 4),
                "max_confidence": round(float(np.max(confs)), 4),
                "layer_activations": layer_counts,
                "detection_types": type_counts,
                "severities": sev_counts,
            }

        out = {
            "total_packets": len(records),
            "windows_processed": rep["windows_processed"],
            "alerts_saved": rep["alerts_saved"],
            "capture_packets_dropped": rep["capture_stats"]["packets_dropped"],
            "by_scenario": summary,
        }
    (root_dir / "reports" / "streaming_attack_validation_data.json").write_text(json.dumps(out, indent=2), encoding="utf-8")
    return out


def run_benign_fp_evaluation(root_dir: Path) -> dict[str, Any]:
    """Milestone 4: Controlled benign traffic stress profiles + real benign dataset summary."""
    models_dir = root_dir / "models"
    with tempfile.TemporaryDirectory() as tmp:
        tmp_dir = Path(tmp)
        scenarios: dict[str, list[tuple[int, int, bytes]]] = {
            "normal_tcp": [],
            "normal_udp": [],
            "dns_requests": [],
            "http_traffic": [],
            "short_lived_connections": [],
            "bursty_legitimate_traffic": [],
            "low_volume_background": [],
        }
        base_ts = 1700200000

        # 1. Normal TCP connections (10s, ~12 pkt/s across 3 clients, ACK/PSH)
        for s in range(10):
            ts = base_ts + s
            for i in range(6):
                scenarios["normal_tcp"].append((ts, i * 10000, _eth_ipv4_tcp(f"192.168.1.{10 + (i % 3)}", f"10.0.0.{10 + (i % 3)}", 41000 + i, 443, flags=0x18, payload=200)))
                scenarios["normal_tcp"].append((ts, i * 10000 + 2000, _eth_ipv4_tcp(f"10.0.0.{10 + (i % 3)}", f"192.168.1.{10 + (i % 3)}", 443, 41000 + i, flags=0x18, payload=500)))

        # 2. Normal UDP traffic (10s, ~10 pkt/s bidirectional QUIC/NTP)
        for s in range(10):
            ts = base_ts + 20 + s
            for i in range(5):
                scenarios["normal_udp"].append((ts, i * 15000, _eth_ipv4_udp(f"192.168.1.{20 + (i % 2)}", f"172.16.1.{5 + (i % 2)}", 50000 + i, 443, payload=160)))
                scenarios["normal_udp"].append((ts, i * 15000 + 3000, _eth_ipv4_udp(f"172.16.1.{5 + (i % 2)}", f"192.168.1.{20 + (i % 2)}", 443, 50000 + i, payload=300)))

        # 3. DNS requests (10s, 8 pkt/s query + reply)
        for s in range(10):
            ts = base_ts + 40 + s
            for i in range(4):
                scenarios["dns_requests"].append((ts, i * 20000, _eth_ipv4_udp(f"192.168.1.{30 + i}", "8.8.8.8", 54000 + i, 53, payload=42)))
                scenarios["dns_requests"].append((ts, i * 20000 + 4000, _eth_ipv4_udp("8.8.8.8", f"192.168.1.{30 + i}", 53, 54000 + i, payload=110)))

        # 4. HTTP traffic (10s, 40 pkt/s across 3 servers, port 80/443, 800 B avg)
        for s in range(10):
            ts = base_ts + 60 + s
            for i in range(20):
                scenarios["http_traffic"].append((ts, i * 8000, _eth_ipv4_tcp(f"192.168.1.{40 + (i % 3)}", f"93.184.216.{30 + (i % 3)}", 45000 + i, 80 if i % 2 == 0 else 443, flags=0x18, payload=220)))
                scenarios["http_traffic"].append((ts, i * 8000 + 1500, _eth_ipv4_tcp(f"93.184.216.{30 + (i % 3)}", f"192.168.1.{40 + (i % 3)}", 80 if i % 2 == 0 else 443, 45000 + i, flags=0x18, payload=1100)))

        # 5. Short-lived connections (10s, 6 short 3-packet SYN/SYN+ACK/FIN flows per second)
        for s in range(10):
            ts = base_ts + 80 + s
            for i in range(6):
                cli = f"192.168.1.{50 + (i % 3)}"
                srv = f"10.10.0.{10 + (i % 3)}"
                sp = 46000 + s * 10 + i
                scenarios["short_lived_connections"].append((ts, i * 12000, _eth_ipv4_tcp(cli, srv, sp, 443, flags=0x02, payload=0)))
                scenarios["short_lived_connections"].append((ts, i * 12000 + 1000, _eth_ipv4_tcp(srv, cli, 443, sp, flags=0x12, payload=0)))
                scenarios["short_lived_connections"].append((ts, i * 12000 + 2000, _eth_ipv4_tcp(cli, srv, sp, 443, flags=0x11, payload=40)))

        # 6. Bursty legitimate traffic (10s, 650 pkt/s multi-host TCP file/web transfer across 4 dst IPs & 4 ports)
        for s in range(10):
            ts = base_ts + 100 + s
            for i in range(650):
                scenarios["bursty_legitimate_traffic"].append(
                    (
                        ts,
                        i * 1200,
                        _eth_ipv4_tcp(
                            f"192.168.1.{60 + (i % 3)}",
                            f"151.101.1.{10 + (i % 4)}",
                            48000 + (i % 20),
                            [443, 80, 8443, 8080][i % 4],
                            flags=0x18,
                            payload=900,
                        ),
                    )
                )

        # 7. Low-volume background traffic (10s, 2 ICMP + 1 TCP keepalive/s)
        for s in range(10):
            ts = base_ts + 120 + s
            scenarios["low_volume_background"].append((ts, 1000, _eth_ipv4_icmp("192.168.1.70", "192.168.1.1")))
            scenarios["low_volume_background"].append((ts, 50000, _eth_ipv4_tcp("192.168.1.71", "10.0.0.5", 49000, 443, flags=0x10, payload=0)))

        per_profile: dict[str, Any] = {}
        total_w = 0
        total_fp = 0

        for name, recs in scenarios.items():
            p_path = _write_pcap(tmp_dir / f"{name}.pcap", recs)
            runner = StreamingDetectionRunner(
                models_dir=models_dir,
                db_path=tmp_dir / f"{name}.db",
                window_seconds=1.0,
                lateness_watermark_seconds=0.5,
                dedup_cooldown_seconds=0,
            )
            src = PcapReplayStreamSource(p_path, realtime_pacing=False, max_queue_size=16384)
            rep = runner.run_source(src, source_label=name)
            w_cnt = rep["windows_processed"]
            fp_cnt = rep["anomalous_windows"]
            total_w += w_cnt
            total_fp += fp_cnt
            fp_reasons = [
                {
                    "window_start": r["window_start"],
                    "detection_type": r["detection_type"],
                    "severity": r["severity"],
                    "confidence": r.get("confidence", 0.0),
                    "reason": r["detection_reason"],
                }
                for r in rep["window_results"]
                if r["prediction"] == "ANOMALOUS"
            ]
            per_profile[name] = {
                "packets": len(recs),
                "windows": w_cnt,
                "false_positives": fp_cnt,
                "fpr": round(fp_cnt / w_cnt, 4) if w_cnt else 0.0,
                "fp_examples": fp_reasons[:3],
            }

    # Include real-world benign FPR measurements from offline evaluation artifacts when available
    hybrid_path = root_dir / "reports" / "hybrid_evaluation_data.json"
    cross_path = root_dir / "reports" / "cross_dataset_evaluation_data.json"
    hybrid_data = json.loads(hybrid_path.read_text(encoding="utf-8")) if hybrid_path.exists() else {}
    cross_data = json.loads(cross_path.read_text(encoding="utf-8")) if cross_path.exists() else {}
    hyb_day2 = hybrid_data.get("cic_ddos2019_held_out_day2_portmap", {}).get("hybrid_detector", {})
    cross_ben = cross_data.get("benign_traffic_evaluation", {})
    out = {
        "synthetic_benign_summary": {
            "total_windows": total_w,
            "total_false_positives": total_fp,
            "overall_fpr": round(total_fp / total_w, 4) if total_w else 0.0,
            "by_profile": per_profile,
        },
        "real_dataset_benign_reference": {
            "cic_ddos2019_day2_benign_windows": hyb_day2.get("normal_samples"),
            "cic_ddos2019_day2_hybrid_fpr": hyb_day2.get("false_positive_rate"),
            "cic_ids2017_benign_flows": cross_ben.get("cicids2017_total_benign_flows"),
            "cic_ids2017_iforest_cross_fpr": cross_ben.get("cicddos2019_iforest_fpr_on_cicids2017_benign"),
        },
    }
    (root_dir / "reports" / "streaming_benign_fp_data.json").write_text(json.dumps(out, indent=2), encoding="utf-8")
    return out


def run_stability_and_performance_audit(root_dir: Path) -> dict[str, Any]:
    """Milestone 5: Long-running streaming stability, SQLite reliability, and dashboard latency audit."""
    import threading
    import urllib.request

    try:
        from python.alert_storage import get_recent_alerts
        from python.dashboard import create_dashboard_server
    except ModuleNotFoundError:
        from alert_storage import get_recent_alerts
        from dashboard import create_dashboard_server

    models_dir = root_dir / "models"
    with tempfile.TemporaryDirectory() as tmp:
        tmp_dir = Path(tmp)
        pcap_path = tmp_dir / "stability_200w.pcap"
        db_path = tmp_dir / "stability.db"
        stats_path = tmp_dir / "stats.json"
        status_path = tmp_dir / "status.json"

        # 200-second sustained stream (100,000 packets: 190 benign/medium + 10 burst windows)
        benign_pkt = _eth_ipv4_tcp("192.168.1.10", "10.0.0.5", 45000, 443, flags=0x18, payload=120)
        flood_pkt = _eth_ipv4_udp("192.168.1.50", "10.0.0.99", 12345, 53, payload=500)
        records: list[tuple[int, int, bytes]] = []
        for s in range(200):
            ts = 1700300000 + s
            if s % 20 == 19:
                for i in range(500):
                    records.append((ts, i * 1000, flood_pkt))
            else:
                for i in range(500):
                    records.append((ts, i * 1000, benign_pkt))
        _write_pcap(pcap_path, records)

        # Pass 1: Timing & Throughput (no tracemalloc hook)
        runner = StreamingDetectionRunner(
            models_dir=models_dir,
            db_path=db_path,
            window_seconds=1.0,
            lateness_watermark_seconds=0.5,
            stats_path=stats_path,
            status_path=status_path,
            dedup_cooldown_seconds=0,
        )
        src = PcapReplayStreamSource(pcap_path, realtime_pacing=False, max_queue_size=131072)
        rss_before = get_system_resource_usage()["process_rss_mib"]
        cpu_before = get_system_resource_usage()["process_cpu_seconds"]
        rep = runner.run_source(src, source_label="streaming_stability_100k")
        rss_after = get_system_resource_usage()["process_rss_mib"]
        cpu_after = get_system_resource_usage()["process_cpu_seconds"]

        # Pass 2: Memory check with tracemalloc
        mem_runner = StreamingDetectionRunner(
            models_dir=models_dir,
            db_path=tmp_dir / "mem.db",
            window_seconds=1.0,
            lateness_watermark_seconds=0.5,
            dedup_cooldown_seconds=0,
        )
        mem_src = PcapReplayStreamSource(pcap_path, realtime_pacing=False, max_queue_size=131072)
        tracemalloc.start()
        mem_runner.run_source(mem_src, source_label="streaming_stability_mem")
        mem_cur, mem_peak = tracemalloc.get_traced_memory()
        tracemalloc.stop()

        # Verify SQLite persistence and Dashboard HTTP responsiveness
        stored_alerts = get_recent_alerts(limit=500, db_path=db_path)
        srv = create_dashboard_server(port=0, db_path=db_path, stats_path=stats_path, status_path=status_path)
        port = srv.server_address[1]
        t = threading.Thread(target=srv.serve_forever, daemon=True)
        t.start()
        dash_lats: list[float] = []
        try:
            for endpoint in ("/", "/api/status", "/api/alerts?limit=20"):
                t0 = time.perf_counter()
                with urllib.request.urlopen(f"http://127.0.0.1:{port}{endpoint}", timeout=5) as r:
                    assert r.status == 200
                    _ = r.read()
                dash_lats.append((time.perf_counter() - t0) * 1000.0)
        finally:
            srv.shutdown()
            srv.server_close()
            t.join(timeout=2.0)

        lats = list(runner.latencies_ms)
        out = {
            "total_packets": len(records),
            "windows_processed": rep["windows_processed"],
            "elapsed_ms": rep["elapsed_ms"],
            "throughput_packets_per_sec": round(len(records) / max(rep["elapsed_ms"] / 1000.0, 1e-6), 1),
            "avg_window_latency_ms": round(float(np.mean(lats)), 3) if lats else 0.0,
            "p95_window_latency_ms": round(float(np.percentile(lats, 95)), 3) if lats else 0.0,
            "peak_window_latency_ms": round(float(np.max(lats)), 3) if lats else 0.0,
            "capture_packets_dropped": rep["capture_stats"]["packets_dropped"],
            "traced_end_mib": round(mem_cur / (1024.0 * 1024.0), 2),
            "traced_peak_mib": round(mem_peak / (1024.0 * 1024.0), 2),
            "process_rss_before_mib": rss_before,
            "process_rss_after_mib": rss_after,
            "process_cpu_delta_s": round(cpu_after - cpu_before, 3),
            "sqlite_alerts_persisted": len(stored_alerts),
            "dashboard_avg_response_ms": round(float(np.mean(dash_lats)), 3),
            "dashboard_max_response_ms": round(float(np.max(dash_lats)), 3),
        }

    (root_dir / "reports" / "streaming_validation_performance_data.json").write_text(json.dumps(out, indent=2), encoding="utf-8")
    return out


if __name__ == "__main__":
    import sys

    root = Path(__file__).resolve().parent.parent
    mode = sys.argv[1] if len(sys.argv) > 1 else "--all"
    res: dict[str, Any] = {}
    if mode in ("--attacks", "--all"):
        res["attacks"] = run_controlled_attack_validation(root)
    if mode in ("--benign", "--all"):
        res["benign"] = run_benign_fp_evaluation(root)
    if mode in ("--perf", "--all"):
        res["perf"] = run_stability_and_performance_audit(root)
    print(json.dumps(res, indent=2))
