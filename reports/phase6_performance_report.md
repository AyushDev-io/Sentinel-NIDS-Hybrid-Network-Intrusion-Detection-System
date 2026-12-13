# Phase 6 Performance Report

## 1. Sustained Streaming Benchmark Methodology
Measured via `.\.venv\Scripts\python.exe python\evaluate.py --phase6-perf` ([reports/phase6_performance_data.json](file:///c:/Users/AYUSH/Desktop/New%20folder%20(4)/reports/phase6_performance_data.json)) on a `50,000`-packet, `100`-second simulated `.pcap` stream (`500 pkt/s`) processed through `PcapReplayStreamSource` -> `StreamingWindowBuffer` -> `MultiLevelDetector` (L1+L2+L3) -> SQLite persistence:
- Timing/latency pass ran without `tracemalloc` hook overhead; memory pass ran identically under `tracemalloc` + Windows `K32GetProcessMemoryInfo`.

---

## 2. Measured Latency, Throughput & Memory Stability

| Metric | Observed Value |
|---|---:|
| Total Packets Streamed | `50,000` (`100` `1.0s` windows) |
| Capture Queue Drops | **`0`** (`max_queue_size=65,536`) |
| Total Wall Time | `10,560.33 ms` (`10.56s` for `100s` of traffic) |
| End-to-End Streaming Throughput | **`4,734.7 packets/sec`** |
| **Average Window Detection Latency** | **`64.726 ms`** |
| **P95 Window Detection Latency** | **`80.337 ms`** |
| **Peak Window Detection Latency** | **`582.743 ms`** |
| Traced Python Memory at Stream End | **`0.63 MiB`** |
| Traced Python Peak Memory | **`13.57 MiB`** |
| Process RSS Before -> After Stream | `161.25 MiB` -> `178.09 MiB` |

---

## 3. Optimization Impact
Replacing per-window Pandas DataFrame construction and per-alert SQLite `PRAGMA table_info` schema checks with a direct `1x13` NumPy scaling path in `WindowLevelDetector` and one-time `init_alerts_db()` in `StreamingDetectionRunner` reduced average per-window detection latency from `456.426 ms` to **`64.726 ms`** (`~7.05x` faster) and eliminated capture queue drops (`44,409 -> 0`).
