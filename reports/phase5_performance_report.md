# Phase 5 Performance Report

## 1. Benchmark Methodology
Measured via `.\.venv\Scripts\python.exe python\evaluate.py --phase5-perf` ([reports/phase5_performance_data.json](file:///c:/Users/AYUSH/Desktop/New%20folder%20(4)/reports/phase5_performance_data.json)) using `time.perf_counter()` and `tracemalloc`:
- **Packet Streaming Benchmark:** `150,000`-row, `300`-window synthetic `packets.csv`, `chunk_size=25,000` comparing Phase 4 (`adaptive=False`) vs. Phase 5 (`adaptive=True`).
- **v2 Feature Extraction Benchmark:** `extract_v2_common_from_packets()` (`26` features) on `150,000` packet rows.
- **v2 Ensemble Scoring Benchmark:** `rf_v2_window_rich` + `hgb_v2_window_rich` + `apply_adaptive_detection()` on Day 2 (`929` windows).

---

## 2. Measured CPU Latency & Memory Consumption

| Benchmark Path | Elapsed Time | Throughput / Per-Unit Latency | Peak Traced Python Memory |
|---|---:|---:|---:|
| Phase 4 Chunked Streaming (`150k` rows, `adaptive=False`) | `3,686.99 ms` | `40,683.6 rows/sec` | `9.13 MiB` |
| **Phase 5 Adaptive Chunked (`150k` rows, `adaptive=True`)** | **`3,328.93 ms`** | **`45,059.6 rows/sec`** | **`9.08 MiB`** |
| `v2_common_window` Packet Extraction (`150k` rows, unchunked) | `1,276.29 ms` | `117,528.2 rows/sec` | `32.62 MiB` |
| `v2_window_rich` RF+HGB + Adaptive (`929` Day 2 windows) | `965.47 ms` | **`1.0393 ms / window`** | **`2.31 MiB`** |

---

## 3. Observations
- **Negligible Adaptive Overhead:** Enabling `apply_adaptive_detection()` on `300` aggregated windows added no measurable latency or memory penalty (`9.08 MiB` vs. `9.13 MiB` peak traced memory, well within sub-second per-window budgets).
- **Sub-Millisecond/Millisecond Window Inference:** Scoring all `929` `35`-feature windows with the `RandomForest (250 trees) + HistGradientBoosting (200 trees)` ensemble and causal temporal correlation took `965.47 ms` (`1.04 ms/window`, `2.31 MiB` peak memory).
- **Training Cost (Milestone 3):** Training `HistGradientBoosting (35f)` took `806.98 ms` (`14.15 ms` Day 2 inference); `RandomForest (35f)` took `1,304.77 ms` (`184.49 ms` Day 2 inference); `HistGradientBoosting (v2_flow_rich, 28f)` trained on `40,755` flows in `1,586.58 ms` and scored `191,694` Day 2 flows in `669.84 ms` (`~286k flows/sec`).
