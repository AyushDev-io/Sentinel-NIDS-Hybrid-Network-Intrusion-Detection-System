# AI-Driven Network Intrusion Detection System (NIDS)

A modular, explainable, passive Network Intrusion Detection System built in six sequential phases:
- **Phase 1 (Complete):** C++17 `.pcap` parser, traffic statistics, and `packets.csv` / `traffic_summary.json` export.
- **Phase 2 (Complete):** Public dataset acquisition, fixed-window common feature extraction (`v1_window` 13f), benign-only Isolation Forest training, and held-out evaluation.
- **Phase 3 (Complete):** C++/Python detection integration, schema validation, anomaly alerting, and persistent SQLite alert storage (`data/alerts.db`).
- **Phase 4 (Complete):** Hybrid behavioral + ML detection (`PORT_SCAN`, `BRUTE_FORCE`, `DOS_FLOOD`, `ANOMALOUS_BEHAVIOR`), chunked streaming & artifact caching, severity prioritization (`LOW`/`MEDIUM`/`HIGH`/`CRITICAL`), and structured JSON logging/monitoring.
- **Phase 5 (Complete):** False-negative investigation, versioned `v2` features (`v2_common_window` 26f, `v2_window_rich` 35f, `v2_flow_rich` 28f), multi-model comparison (`IsolationForest`, `RandomForest`, `GradientBoosting`, `HistGradientBoosting`, Adaptive Hybrid Ensemble), temporal correlation, and bidirectional `CIC-DDoS2019 <-> CIC-IDS2017` validation.
- **Phase 6 (Complete):** Live packet capture abstraction (Npcap `ctypes` + Windows raw socket + `.pcap` fallback stream), bounded sliding-window streaming pipeline, 3-layer detection (`Flow`, `Window`, `Temporal/Source`), C++ `--schema v2` TCP flags/direction export, reliability/reputation controls, and a real-data HTTP monitoring dashboard (`http://127.0.0.1:8080`).

> **Passive-Only Scope:** Through Phase 6, the NIDS is strictly **passive** (`PASSIVE_MODE_ONLY = True`): it never injects packets, modifies firewall rules, or blocks network traffic.

---

## 1. Architecture & Project Structure

```text
.
├── cpp/
│   ├── include/
│   │   ├── pcap_reader.hpp
│   │   └── traffic_analyzer.hpp
│   └── src/
│       ├── main.cpp                  # CLI + --schema v1|v2 + --probe-npcap
│       ├── pcap_reader.cpp           # PCAP parser + TCP flags (SYN/ACK/RST/FIN/PSH/URG)
│       └── traffic_analyzer.cpp      # v1 (10-col) & v2 (18-col + direction) CSV export
├── python/
│   ├── data_loader.py                # Download/verify CIC-DDoS2019 & CIC-IDS2017 CSVs
│   ├── preprocessing.py              # Clean raw flows & separate ground-truth labels
│   ├── feature_extraction.py         # v1_window (13f) vectorized 1s window extractor
│   ├── feature_engineering_v2.py     # Versioned v2 schemas (26f/35f window, 28f flow)
│   ├── train.py                      # Fit StandardScaler + IsolationForest on benign only
│   ├── predict.py                    # Mtime-cached artifacts -> NORMAL / ANOMALOUS
│   ├── advanced_detection.py         # Hybrid behavioral rules & severity ranking
│   ├── adaptive_detection.py         # Confidence scoring & temporal correlation
│   ├── live_capture.py               # Npcap ctypes, Windows SIO_RCVALL, PCAP fallback
│   ├── streaming_pipeline.py         # Bounded sliding-window & OOO watermark pipeline
│   ├── multilevel_detector.py        # 3-layer detection (L1 Flow, L2 Window, L3 Temporal)
│   ├── reliability.py                # Reputation tracking, cooldown suppression, telemetry
│   ├── dashboard.py                  # Stdlib HTTP monitoring dashboard (/api/status, /api/alerts)
│   ├── model_comparison.py           # Day 1 -> Day 2 multi-model comparison
│   ├── cross_dataset_eval.py         # CIC-DDoS2019 <-> CIC-IDS2017 validation
│   ├── evaluate.py                   # Phase 2/4/5/6 evaluation & streaming benchmarks
│   ├── detect.py                     # Chunked streaming packets.csv reader
│   ├── alert_storage.py              # Parameterized SQLite storage + schema migration
│   ├── monitoring.py                 # Rotating JSON-lines logging & cumulative stats
│   └── main.py                       # Unified offline, --live, --alerts, --stats, --dashboard CLI
├── data/                             # input/, raw/, processed/, output/, alerts.db
├── logs/                             # Structured JSON-lines logs (logs/nids.log)
├── models/                           # Frozen Phase 2 v1 artifacts + models/phase5/
├── reports/                          # Phase 2–6 reports & benchmark JSON data
├── tests/                            # Automated pytest suite (53 tests, Phases 1–6)
└── README.md
```

---

## 2. Installation & Configuration (Windows 11)

- **C++ Toolchain:** `g++ 16.1.0` (MinGW-W64), `CMake 4.3.3`, `Ninja 1.13.2`
- **Python Environment:** `Python 3.14.6`

```powershell
python -m venv .venv
.\.venv\Scripts\Activate.ps1
python -m pip install --upgrade pip
pip install -r requirements.txt

cmake -S . -B build -G Ninja
cmake --build build
```

### Live Capture Setup (Optional)
- **Recommended for live NIC sniffing:** Install **Npcap** (with WinPcap API-compatible mode enabled, providing `C:\Windows\System32\Npcap\wpcap.dll`). Verify with:
  ```powershell
  .\build\pcap_analyzer.exe --probe-npcap
  .\.venv\Scripts\python.exe python\main.py --probe-capture
  ```
- **Alternative without Npcap:** Run an elevated Administrator PowerShell to use Windows `SIO_RCVALL` IPv4 raw sockets.
- **Fallback without Npcap or Admin:** Use `--live --fallback-pcap <file.pcap>` to stream any `.pcap` through the identical bounded capture queue and 3-layer pipeline.

---

## 3. Execution Guide

### Phase 1–5 Offline PCAP & CSV Pipeline
```powershell
# C++ PCAP parsing (default v1 10-column packets.csv, or --schema v2 for TCP flags & direction)
.\build\pcap_analyzer.exe data\input\sample.pcap data\output
.\build\pcap_analyzer.exe data\input\sample.pcap data\output_v2 --schema v2

# Offline detection + SQLite persistence + monitoring
.\.venv\Scripts\python.exe python\main.py data\output\packets.csv
.\.venv\Scripts\python.exe python\detect.py data\output\packets.csv

# Query alerts & monitoring statistics
.\.venv\Scripts\python.exe python\main.py --alerts 20 --severity CRITICAL
.\.venv\Scripts\python.exe python\main.py --stats
```

### Phase 6 Live / Streaming Detection & Dashboard
```powershell
# Live capture (auto-selects Npcap -> raw socket -> fallback PCAP)
.\.venv\Scripts\python.exe python\main.py --live --fallback-pcap data\input\sample.pcap
.\.venv\Scripts\python.exe python\main.py --live --interface "Wi-Fi" --window-seconds 2.0 --slide-seconds 1.0 --max-seconds 60

# Launch real-data monitoring dashboard (http://127.0.0.1:8080)
.\.venv\Scripts\python.exe python\main.py --dashboard --port 8080
```

### Verification & Benchmarks
```powershell
.\.venv\Scripts\pytest.exe -v
.\.venv\Scripts\python.exe python\evaluate.py --phase6-perf
```

---

## 4. Troubleshooting
- **`Live capture unavailable: Npcap (wpcap.dll) is not installed...`:** Install Npcap (`https://npcap.com/`) or pass `--fallback-pcap <file.pcap>` for offline streaming.
- **`PermissionError(10013)` on raw socket capture:** Windows `SIO_RCVALL` requires an Administrator PowerShell (or use Npcap).
- **`PCAPNG is not supported`:** Convert `.pcapng` recordings to classic `.pcap` (e.g., via `editcap -F pcap in.pcapng out.pcap`).
- **Dashboard shows `capture_status: idle`:** Start `--live` in another terminal writing to the shared `data/alerts.db` and `reports/live_status.json`.

---

## 5. Phase 6 Reports Index
- [phase6_architecture_report.md](file:///c:/Users/AYUSH/Desktop/New%20folder%20(4)/reports/phase6_architecture_report.md)
- [phase6_live_capture_report.md](file:///c:/Users/AYUSH/Desktop/New%20folder%20(4)/reports/phase6_live_capture_report.md)
- [phase6_streaming_detection_report.md](file:///c:/Users/AYUSH/Desktop/New%20folder%20(4)/reports/phase6_streaming_detection_report.md)
- [phase6_detection_reliability_report.md](file:///c:/Users/AYUSH/Desktop/New%20folder%20(4)/reports/phase6_detection_reliability_report.md)
- [phase6_performance_report.md](file:///c:/Users/AYUSH/Desktop/New%20folder%20(4)/reports/phase6_performance_report.md)
- [phase6_compatibility_report.md](file:///c:/Users/AYUSH/Desktop/New%20folder%20(4)/reports/phase6_compatibility_report.md)
