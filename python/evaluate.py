"""Evaluate Phase 2 baseline and Phase 4 hybrid detection + performance benchmarks."""

from __future__ import annotations

import json
import socket
import struct
import subprocess
import tempfile
import time
import tracemalloc
from pathlib import Path

import pandas as pd
from sklearn.metrics import accuracy_score, confusion_matrix, f1_score, precision_score, recall_score

try:
    from python.advanced_detection import apply_hybrid_detection
    from python.detect import detect_from_packets_csv
    from python.predict import clear_artifact_cache, load_model_artifacts, predict_windows
except ModuleNotFoundError:
    from advanced_detection import apply_hybrid_detection
    from detect import detect_from_packets_csv
    from predict import clear_artifact_cache, load_model_artifacts, predict_windows


def compute_classification_metrics(y_true: pd.Series, y_pred: pd.Series) -> dict:
    """Compute binary anomaly evaluation metrics and confusion matrix."""
    tn, fp, fn, tp = confusion_matrix(y_true, y_pred, labels=[0, 1]).ravel()
    fpr = float(fp / (fp + tn)) if (fp + tn) > 0 else 0.0
    rec = float(recall_score(y_true, y_pred, zero_division=0))
    return {
        "total_samples": int(len(y_true)),
        "normal_samples": int((y_true == 0).sum()),
        "attack_samples": int((y_true == 1).sum()),
        "true_positives": int(tp),
        "true_negatives": int(tn),
        "false_positives": int(fp),
        "false_negatives": int(fn),
        "accuracy": float(accuracy_score(y_true, y_pred)) if len(y_true) > 0 else 0.0,
        "precision": float(precision_score(y_true, y_pred, zero_division=0)),
        "recall": rec,
        "detection_rate": rec,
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
        f"- Accuracy: `{day2_metrics['accuracy']:.4f}`",
        f"- Precision: `{day2_metrics['precision']:.4f}`",
        f"- Recall (Detection Rate): `{day2_metrics['recall']:.4f}`",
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


def _build_eth_ipv4_packet(proto: int, src: str, dst: str, sport: int, dport: int, payload_len: int) -> bytes:
    eth = b"\x00" * 12 + struct.pack("!H", 0x0800)
    if proto == 6:
        l4 = struct.pack("!HHIIHHHH", sport, dport, 1, 0, 0x5010, 65535, 0, 0) + (b"T" * payload_len)
    else:
        l4 = struct.pack("!HHHH", sport, dport, 8 + payload_len, 0) + (b"U" * payload_len)
    ip = struct.pack(
        "!BBHHHBBH4s4s",
        0x45,
        0,
        20 + len(l4),
        1,
        0,
        64,
        proto,
        0,
        socket.inet_aton(src),
        socket.inet_aton(dst),
    )
    return eth + ip + l4


def run_synthetic_pcap_benchmark(analyzer_exe: Path, models_dir: Path) -> dict:
    """Build a 40-second multi-scenario .pcap, parse via C++ analyzer, and score Phase 4 rules."""
    if not analyzer_exe.exists():
        return {"skipped": True, "reason": f"Missing binary {analyzer_exe}"}

    with tempfile.TemporaryDirectory() as tmp:
        tmp_dir = Path(tmp)
        pcap_path = tmp_dir / "phase4_benchmark.pcap"
        out_dir = tmp_dir / "cpp_out"

        base_ts = 1700001000
        window_labels: dict[int, str] = {}

        with pcap_path.open("wb") as f:
            f.write(struct.pack("<IHHIIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 1))

            # 0..9s: BENIGN mixed HTTP/HTTPS/DNS normal traffic (6 pkt/s across 3 hosts)
            for s in range(10):
                ts = base_ts + s
                window_labels[ts] = "BENIGN"
                for i in range(6):
                    pkt = _build_eth_ipv4_packet(
                        6 if i % 2 == 0 else 17,
                        f"192.168.1.{10 + (i % 3)}",
                        f"10.0.0.{20 + (i % 3)}",
                        40000 + i,
                        443 if i % 2 == 0 else 53,
                        120,
                    )
                    f.write(struct.pack("<IIII", ts, i * 10000, len(pkt), len(pkt)))
                    f.write(pkt)

            # 10..19s: PORT_SCAN (1 source probing 25 sequential ports per second)
            for s in range(10, 20):
                ts = base_ts + s
                window_labels[ts] = "PORT_SCAN"
                for p in range(25):
                    pkt = _build_eth_ipv4_packet(6, "192.168.1.90", "10.0.0.50", 55000 + p, 1000 + p, 0)
                    f.write(struct.pack("<IIII", ts, p * 5000, len(pkt), len(pkt)))
                    f.write(pkt)

            # 20..29s: BRUTE_FORCE (1 source sending 30 TCP packets/s to SSH port 22)
            for s in range(20, 30):
                ts = base_ts + s
                window_labels[ts] = "BRUTE_FORCE"
                for i in range(30):
                    pkt = _build_eth_ipv4_packet(6, "192.168.1.77", "10.0.0.10", 51000 + i, 22, 16)
                    f.write(struct.pack("<IIII", ts, i * 5000, len(pkt), len(pkt)))
                    f.write(pkt)

            # 30..39s: DOS_FLOOD (1500 UDP packets/s to port 53)
            flood_pkt = _build_eth_ipv4_packet(17, "192.168.1.50", "10.0.0.99", 12345, 53, 500)
            for s in range(30, 40):
                ts = base_ts + s
                window_labels[ts] = "DOS_FLOOD"
                for i in range(1500):
                    f.write(struct.pack("<IIII", ts, i * 500, len(flood_pkt), len(flood_pkt)))
                    f.write(flood_pkt)

        proc = subprocess.run([str(analyzer_exe), str(pcap_path), str(out_dir)], capture_output=True, text=True, check=False)
        if proc.returncode != 0:
            raise RuntimeError(f"pcap_analyzer failed during benchmark: {proc.stderr}")

        res = detect_from_packets_csv(out_dir / "packets.csv", models_dir, use_advanced=True)
        preds = res["predictions"].copy()
        preds["scenario"] = preds["window_start"].astype(int).map(window_labels)
        preds["actual_is_attack"] = (preds["scenario"] != "BENIGN").astype(int)

        metrics = compute_classification_metrics(preds["actual_is_attack"], preds["predicted_is_attack"])
        by_scenario = {}
        for scen, grp in preds.groupby("scenario"):
            by_scenario[str(scen)] = {
                "windows": int(len(grp)),
                "flagged_anomalous": int(grp["predicted_is_attack"].sum()),
                "detection_types": {str(k): int(v) for k, v in grp["detection_type"].value_counts().items()},
                "severities": {str(k): int(v) for k, v in grp["severity"].value_counts().items()},
            }

        return {
            "skipped": False,
            "metrics": metrics,
            "by_scenario": by_scenario,
        }


def run_performance_benchmark(models_dir: Path, n_rows: int = 150_000, n_windows: int = 300) -> dict:
    """Measure real cold/warm artifact load times and full vs chunked CSV detection speed/memory."""
    clear_artifact_cache()
    t0 = time.perf_counter()
    load_model_artifacts(models_dir, use_cache=False)
    cold_ms = (time.perf_counter() - t0) * 1000.0

    load_model_artifacts(models_dir, use_cache=True)
    t1 = time.perf_counter()
    load_model_artifacts(models_dir, use_cache=True)
    warm_ms = (time.perf_counter() - t1) * 1000.0

    with tempfile.TemporaryDirectory() as tmp:
        csv_path = Path(tmp) / "perf_packets.csv"
        rows_per_win = n_rows // n_windows
        ts_vals = [1700000000.0 + (i // rows_per_win) + (i % rows_per_win) * 0.001 for i in range(n_rows)]
        df = pd.DataFrame(
            {
                "packet_index": range(1, n_rows + 1),
                "timestamp": ts_vals,
                "packet_size": [64 + (i % 512) for i in range(n_rows)],
                "captured_size": [64 + (i % 512) for i in range(n_rows)],
                "src_ip": [f"192.168.1.{(i % 20) + 1}" for i in range(n_rows)],
                "dst_ip": [f"10.0.0.{(i % 10) + 1}" for i in range(n_rows)],
                "src_port": [40000 + (i % 1000) for i in range(n_rows)],
                "dst_port": [443 if i % 3 else 53 for i in range(n_rows)],
                "protocol": ["TCP" if i % 3 else "UDP" for i in range(n_rows)],
                "truncated": ["false"] * n_rows,
            }
        )
        df.to_csv(csv_path, index=False)
        csv_mb = csv_path.stat().st_size / (1024.0 * 1024.0)

        # Full single-shot load
        tracemalloc.start()
        t_full = time.perf_counter()
        res_full = detect_from_packets_csv(csv_path, models_dir, use_advanced=True, chunk_size=n_rows + 100)
        full_ms = (time.perf_counter() - t_full) * 1000.0
        _, full_peak = tracemalloc.get_traced_memory()
        tracemalloc.stop()

        # Chunked streaming load
        tracemalloc.start()
        t_chunk = time.perf_counter()
        res_chunk = detect_from_packets_csv(csv_path, models_dir, use_advanced=True, chunk_size=25_000)
        chunk_ms = (time.perf_counter() - t_chunk) * 1000.0
        _, chunk_peak = tracemalloc.get_traced_memory()
        tracemalloc.stop()

        assert res_full["windows_processed"] == res_chunk["windows_processed"] == n_windows

    return {
        "cold_artifact_load_ms": round(cold_ms, 3),
        "warm_cached_load_ms": round(warm_ms, 4),
        "benchmark_rows": n_rows,
        "benchmark_csv_mb": round(csv_mb, 2),
        "windows_processed": n_windows,
        "full_load_elapsed_ms": round(full_ms, 2),
        "full_load_peak_traced_mib": round(full_peak / (1024.0 * 1024.0), 2),
        "chunked_elapsed_ms": round(chunk_ms, 2),
        "chunked_peak_traced_mib": round(chunk_peak / (1024.0 * 1024.0), 2),
        "chunked_throughput_rows_per_sec": round(n_rows / (chunk_ms / 1000.0), 1),
    }


def evaluate_phase4(root_dir: Path) -> dict:
    """Run all Phase 4 detection, synthetic PCAP replay, and performance benchmarks."""
    processed_dir = root_dir / "data" / "processed"
    models_dir = root_dir / "models"
    reports_dir = root_dir / "reports"
    analyzer_exe = root_dir / "build" / "pcap_analyzer.exe"

    preprocessor, model, metadata = load_model_artifacts(models_dir)
    threshold = float(metadata["hyperparameters"]["anomaly_score_threshold"])

    # 1. Held-out Day 2 (03-11_Portmap)
    day2_df = pd.read_csv(processed_dir / "test_features.csv")
    day2_base = predict_windows(day2_df, preprocessor, model, threshold=threshold)
    day2_hybrid = apply_hybrid_detection(day2_base, threshold=threshold)

    day2_base_metrics = compute_classification_metrics(day2_base["is_attack"], day2_base["predicted_is_attack"])
    day2_hybrid_metrics = compute_classification_metrics(day2_hybrid["is_attack"], day2_hybrid["predicted_is_attack"])

    # 2. Unseen Day 1 attacks (01-12_UDPLag)
    day1_df = pd.read_csv(processed_dir / "day1_attack_features.csv")
    day1_base = predict_windows(day1_df, preprocessor, model, threshold=threshold)
    day1_hybrid = apply_hybrid_detection(day1_base, threshold=threshold)

    day1_by_label = {}
    for label, grp in day1_hybrid.groupby("window_label"):
        base_grp = day1_base.loc[grp.index]
        total = int(len(grp))
        base_det = int(base_grp["predicted_is_attack"].sum())
        hyb_det = int(grp["predicted_is_attack"].sum())
        day1_by_label[str(label)] = {
            "total_windows": total,
            "baseline_detected": base_det,
            "baseline_recall": float(base_det / total) if total > 0 else 0.0,
            "phase4_detected": hyb_det,
            "phase4_recall": float(hyb_det / total) if total > 0 else 0.0,
            "detection_types": {str(k): int(v) for k, v in grp["detection_type"].value_counts().items()},
        }

    # 3. End-to-end synthetic PCAP replay
    pcap_bench = run_synthetic_pcap_benchmark(analyzer_exe, models_dir)

    # 4. Performance & memory benchmark
    perf_bench = run_performance_benchmark(models_dir)

    results = {
        "cic_ddos2019_held_out_day2_portmap": {
            "baseline_isolation_forest": day2_base_metrics,
            "phase4_hybrid_detector": day2_hybrid_metrics,
            "phase4_detection_types": {str(k): int(v) for k, v in day2_hybrid["detection_type"].value_counts().items()},
            "phase4_severities": {str(k): int(v) for k, v in day2_hybrid["severity"].value_counts().items()},
        },
        "cic_ddos2019_unseen_day1_attacks": {
            "total_attack_windows": int(len(day1_hybrid)),
            "baseline_detected": int(day1_base["predicted_is_attack"].sum()),
            "baseline_recall": float(day1_base["predicted_is_attack"].mean()) if not day1_base.empty else 0.0,
            "phase4_detected": int(day1_hybrid["predicted_is_attack"].sum()),
            "phase4_recall": float(day1_hybrid["predicted_is_attack"].mean()) if not day1_hybrid.empty else 0.0,
            "by_window_label": day1_by_label,
        },
        "synthetic_local_pcap_replay_benchmark": pcap_bench,
        "performance_benchmark": perf_bench,
    }

    reports_dir.mkdir(parents=True, exist_ok=True)
    (reports_dir / "phase4_evaluation_data.json").write_text(json.dumps(results, indent=2), encoding="utf-8")
    evaluate_model(processed_dir, models_dir, reports_dir)
    return results


def run_phase5_performance_benchmark(root_dir: Path, n_rows: int = 150_000, n_windows: int = 300) -> dict:
    """Measure Phase 5 CPU latency and peak traced memory across adaptive packet and v2 model paths."""
    import joblib

    try:
        from python.adaptive_detection import AdaptiveConfig, apply_adaptive_detection
        from python.feature_engineering_v2 import (
            V2_WINDOW_RICH_COLUMNS,
            extract_v2_common_from_packets,
            extract_v2_window_features_from_flows,
            load_rich_cic_csv,
        )
    except ModuleNotFoundError:
        from adaptive_detection import AdaptiveConfig, apply_adaptive_detection
        from feature_engineering_v2 import (
            V2_WINDOW_RICH_COLUMNS,
            extract_v2_common_from_packets,
            extract_v2_window_features_from_flows,
            load_rich_cic_csv,
        )

    models_dir = root_dir / "models"
    p5_dir = models_dir / "phase5"
    load_model_artifacts(models_dir, use_cache=True)

    with tempfile.TemporaryDirectory() as tmp:
        csv_path = Path(tmp) / "perf_p5.csv"
        rows_per_win = n_rows // n_windows
        ts_vals = [1700000000.0 + (i // rows_per_win) + (i % rows_per_win) * 0.001 for i in range(n_rows)]
        df = pd.DataFrame(
            {
                "packet_index": range(1, n_rows + 1),
                "timestamp": ts_vals,
                "packet_size": [64 + (i % 512) for i in range(n_rows)],
                "captured_size": [64 + (i % 512) for i in range(n_rows)],
                "src_ip": [f"192.168.1.{(i % 20) + 1}" for i in range(n_rows)],
                "dst_ip": [f"10.0.0.{(i % 10) + 1}" for i in range(n_rows)],
                "src_port": [40000 + (i % 1000) for i in range(n_rows)],
                "dst_port": [443 if i % 3 else 53 for i in range(n_rows)],
                "protocol": ["TCP" if i % 3 else "UDP" for i in range(n_rows)],
                "truncated": ["false"] * n_rows,
            }
        )
        df.to_csv(csv_path, index=False)

        # 1. Phase 4 baseline chunked (adaptive=False)
        tracemalloc.start()
        t0 = time.perf_counter()
        detect_from_packets_csv(csv_path, models_dir, use_advanced=True, adaptive=False, chunk_size=25_000)
        p4_ms = (time.perf_counter() - t0) * 1000.0
        _, p4_peak = tracemalloc.get_traced_memory()
        tracemalloc.stop()

        # 2. Phase 5 adaptive chunked (adaptive=True)
        tracemalloc.start()
        t1 = time.perf_counter()
        detect_from_packets_csv(csv_path, models_dir, use_advanced=True, adaptive=True, chunk_size=25_000)
        p5_ms = (time.perf_counter() - t1) * 1000.0
        _, p5_peak = tracemalloc.get_traced_memory()
        tracemalloc.stop()

        # 3. v2_common_window packet extraction benchmark (26 features on 150k packets)
        tracemalloc.start()
        t2 = time.perf_counter()
        v2_pkt = extract_v2_common_from_packets(df)
        v2_extract_ms = (time.perf_counter() - t2) * 1000.0
        _, v2_extract_peak = tracemalloc.get_traced_memory()
        tracemalloc.stop()
        assert len(v2_pkt) == n_windows

    # 4. Phase 5 v2_window_rich ensemble scoring latency on Day 2 (929 windows)
    d2_raw = load_rich_cic_csv(root_dir / "data" / "raw" / "03-11_Portmap.csv")
    d2_win = extract_v2_window_features_from_flows(d2_raw, include_flags=True)
    rf_w = joblib.load(p5_dir / "rf_v2_window_rich.joblib")
    hgb_w = joblib.load(p5_dir / "hgb_v2_window_rich.joblib")

    x_d2 = d2_win[V2_WINDOW_RICH_COLUMNS].to_numpy()
    tracemalloc.start()
    t3 = time.perf_counter()
    probs = 0.5 * rf_w.predict_proba(x_d2)[:, 1] + 0.5 * hgb_w.predict_proba(x_d2)[:, 1]
    apply_adaptive_detection(d2_win, ml_probabilities=probs, config=AdaptiveConfig())
    ens_ms = (time.perf_counter() - t3) * 1000.0
    _, ens_peak = tracemalloc.get_traced_memory()
    tracemalloc.stop()

    perf = {
        "benchmark_rows": n_rows,
        "benchmark_windows": n_windows,
        "phase4_chunked_ms": round(p4_ms, 2),
        "phase4_chunked_peak_mib": round(p4_peak / (1024.0 * 1024.0), 2),
        "phase5_adaptive_chunked_ms": round(p5_ms, 2),
        "phase5_adaptive_chunked_peak_mib": round(p5_peak / (1024.0 * 1024.0), 2),
        "phase5_adaptive_overhead_ms": round(p5_ms - p4_ms, 2),
        "phase5_adaptive_throughput_rows_per_sec": round(n_rows / (p5_ms / 1000.0), 1),
        "v2_common_packet_extract_150k_ms": round(v2_extract_ms, 2),
        "v2_common_packet_extract_peak_mib": round(v2_extract_peak / (1024.0 * 1024.0), 2),
        "v2_window_rich_ensemble_929w_ms": round(ens_ms, 2),
        "v2_window_rich_ensemble_per_window_ms": round(ens_ms / len(d2_win), 4),
        "v2_window_rich_ensemble_peak_mib": round(ens_peak / (1024.0 * 1024.0), 2),
    }
    reports_dir = root_dir / "reports"
    reports_dir.mkdir(parents=True, exist_ok=True)
    (reports_dir / "phase5_performance_data.json").write_text(json.dumps(perf, indent=2), encoding="utf-8")
    return perf


def run_phase6_streaming_benchmark(root_dir: Path, n_windows: int = 100, pkts_per_window: int = 500) -> dict:
    """Measure Phase 6 sustained streaming latency, bounded memory, and 3-layer detection."""
    import numpy as np

    try:
        from python.live_capture import CapturedPacket, PcapReplayStreamSource
        from python.reliability import get_system_resource_usage
        from python.streaming_pipeline import StreamingDetectionRunner
    except ModuleNotFoundError:
        from live_capture import CapturedPacket, PcapReplayStreamSource
        from reliability import get_system_resource_usage
        from streaming_pipeline import StreamingDetectionRunner

    models_dir = root_dir / "models"
    load_model_artifacts(models_dir, use_cache=True)

    with tempfile.TemporaryDirectory() as tmp:
        tmp_dir = Path(tmp)
        pcap_path = tmp_dir / "sustained_stream.pcap"
        db_path = tmp_dir / "stream.db"

        # 1. Sustained 50,000-packet stream (100s) measuring latency & bounded memory
        frame = _build_eth_ipv4_packet(6, "192.168.1.10", "10.0.0.5", 45000, 443, 120)
        with pcap_path.open("wb") as f:
            f.write(struct.pack("<IHHIIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 1))
            for sec in range(n_windows):
                ts = 1700002000 + sec
                for i in range(pkts_per_window):
                    f.write(struct.pack("<IIII", ts, i * 1000, len(frame), len(frame)))
                    f.write(frame)

        # 1a. Sustained 50,000-packet stream (100s) timing & latency pass (no tracemalloc hook)
        runner = StreamingDetectionRunner(
            models_dir=models_dir,
            db_path=db_path,
            window_seconds=1.0,
            lateness_watermark_seconds=0.5,
            dedup_cooldown_seconds=0,
        )
        src = PcapReplayStreamSource(pcap_path, realtime_pacing=False, max_queue_size=65536)
        rss_before = get_system_resource_usage()["process_rss_mib"]
        rep = runner.run_source(src, source_label="sustained_stream_bench")
        rss_after = get_system_resource_usage()["process_rss_mib"]

        # 1b. Dedicated tracemalloc memory pass on identical 50,000-packet stream
        mem_runner = StreamingDetectionRunner(
            models_dir=models_dir,
            db_path=tmp_dir / "stream_mem.db",
            window_seconds=1.0,
            lateness_watermark_seconds=0.5,
            dedup_cooldown_seconds=0,
        )
        mem_src = PcapReplayStreamSource(pcap_path, realtime_pacing=False, max_queue_size=65536)
        tracemalloc.start()
        mem_runner.run_source(mem_src, source_label="sustained_stream_mem")
        cur_mem, peak_mem = tracemalloc.get_traced_memory()
        tracemalloc.stop()

        lats = list(runner.latencies_ms)
        sustained = {
            "total_packets": n_windows * pkts_per_window,
            "windows_processed": rep["windows_processed"],
            "elapsed_ms": rep["elapsed_ms"],
            "throughput_packets_per_sec": round((n_windows * pkts_per_window) / max(rep["elapsed_ms"] / 1000.0, 1e-6), 1),
            "avg_window_latency_ms": round(float(np.mean(lats)), 3) if lats else 0.0,
            "p95_window_latency_ms": round(float(np.percentile(lats, 95)), 3) if lats else 0.0,
            "peak_window_latency_ms": round(float(np.max(lats)), 3) if lats else 0.0,
            "traced_current_end_mib": round(cur_mem / (1024.0 * 1024.0), 2),
            "traced_peak_mib": round(peak_mem / (1024.0 * 1024.0), 2),
            "process_rss_before_mib": rss_before,
            "process_rss_after_mib": rss_after,
            "capture_packets_dropped": rep["capture_stats"]["packets_dropped"],
        }

        # 2. Simulated 3-Layer Verification Stream (L1 SYN flood, L2 DoS/BruteForce, L3 Slow Scan, Benign)
        ml_runner = StreamingDetectionRunner(
            models_dir=models_dir,
            db_path=tmp_dir / "layers.db",
            window_seconds=1.0,
            lateness_watermark_seconds=0.0,
            dedup_cooldown_seconds=0,
        )
        layer_results: list[dict] = []
        base_ts = 1700005000.0
        expected_map: dict[float, str] = {}
        # 0..3s: Benign normal packets
        for s in range(4):
            expected_map[base_ts + s] = "BENIGN"
            for i in range(5):
                pkt = CapturedPacket(base_ts + s + i * 0.05, 150, 150, "192.168.1.10", "10.0.0.5", 40000 + i, 443, "TCP", ack_flag=1)
                for w in ml_runner.buffer.ingest_packet(pkt):
                    layer_results.append({"expected": expected_map.get(w["window_start"], "UNKNOWN"), **ml_runner._handle_window(w, "sim_layers")})
        # 4s: L1 SYN-without-ACK flood (20 SYN packets, 0 ACK)
        expected_map[base_ts + 4.0] = "L1_SYN_FLOOD"
        for i in range(20):
            pkt = CapturedPacket(base_ts + 4.0 + i * 0.01, 64, 64, "192.168.1.88", "10.0.0.10", 50000, 80, "TCP", syn_flag=1, ack_flag=0)
            for w in ml_runner.buffer.ingest_packet(pkt):
                layer_results.append({"expected": expected_map.get(w["window_start"], "UNKNOWN"), **ml_runner._handle_window(w, "sim_layers")})
        # 5..8s: L3 Slow Port Scan (4 ports/sec for 4s)
        for s in range(5, 9):
            expected_map[base_ts + s] = "L3_SLOW_SCAN"
            for p in range(4):
                pkt = CapturedPacket(base_ts + s + p * 0.1, 64, 64, "192.168.1.99", "10.0.0.50", 52000 + p, 1000 + s * 10 + p, "TCP", syn_flag=1)
                for w in ml_runner.buffer.ingest_packet(pkt):
                    layer_results.append({"expected": expected_map.get(w["window_start"], "UNKNOWN"), **ml_runner._handle_window(w, "sim_layers")})
        # 9s: L2 UDP Flood (1500 packets)
        expected_map[base_ts + 9.0] = "L2_DOS_FLOOD"
        for i in range(1500):
            pkt = CapturedPacket(base_ts + 9.0 + i * 0.0004, 542, 542, "192.168.1.50", "10.0.0.99", 12345, 53, "UDP")
            for w in ml_runner.buffer.ingest_packet(pkt):
                layer_results.append({"expected": expected_map.get(w["window_start"], "UNKNOWN"), **ml_runner._handle_window(w, "sim_layers")})
        for w in ml_runner.buffer.flush_ready(force=True):
            layer_results.append({"expected": expected_map.get(w["window_start"], "UNKNOWN"), **ml_runner._handle_window(w, "sim_layers")})

        layer_summary = [
            {
                "window_start": r["window_start"],
                "expected": r["expected"],
                "prediction": r["prediction"],
                "detection_type": r["detection_type"],
                "severity": r["severity"],
                "confidence": r.get("confidence", 0.0),
                "active_layers": r.get("active_layers", []),
            }
            for r in layer_results
        ]

    out = {"sustained_streaming_benchmark": sustained, "three_layer_simulated_stream": layer_summary}
    reports_dir = root_dir / "reports"
    reports_dir.mkdir(parents=True, exist_ok=True)
    (reports_dir / "phase6_performance_data.json").write_text(json.dumps(out, indent=2), encoding="utf-8")
    return out


if __name__ == "__main__":
    import sys

    root = Path(__file__).resolve().parent.parent
    if "--phase5-perf" in sys.argv:
        rep = run_phase5_performance_benchmark(root)
    elif "--phase6-perf" in sys.argv:
        rep = run_phase6_streaming_benchmark(root)
    else:
        rep = evaluate_phase4(root)
    print(json.dumps(rep, indent=2))
