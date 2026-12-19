# Sentinel NIDS

A **strictly passive** hybrid Network Intrusion Detection System combining a **C++17 PCAP parser**, a **three-layer Python ML & behavioral detection engine**, **SQLite alert persistence**, and a dark SOC **Streamlit + Plotly dashboard**.

> **Passive Contract (`PASSIVE_MODE_ONLY = True`):** Monitors traffic, logs structured JSON events, and persists alerts without injecting packets, resetting connections, or altering firewall rules.

---

## Architecture

```mermaid
flowchart LR
    subgraph Ingestion
        A["PCAP / Live NIC (Npcap, Raw Socket, Replay)"] --> B["pcap_analyzer.exe (C++17) or live_capture.py"]
        B --> C["Window & Flow Builder (v1 13f | v2 28f/35f)"]
    end

    subgraph Detection["Three-Layer Detection Engine"]
        C --> L1["L1: FlowLevelDetector (Flags & Flow Floods)"]
        C --> L2["L2: WindowLevelDetector (IsolationForest + Rules)"]
        C --> L3["L3: TemporalSourceCorrelator (Slow Scans & Risk Decay)"]
        L1 --> P["Severity & Cooldown Prioritization"]
        L2 --> P
        L3 --> P
    end

    subgraph StorageUI["Persistence & SOC UI"]
        P --> DB["SQLite Alerts (data/alerts.db)"]
        P --> LOG["JSON Telemetry (nids.log & stats JSON)"]
        DB --> UI["ui_service.py -> Streamlit SOC & Stdlib Dashboard"]
        LOG --> UI
    end
```

### Detection Pipeline

```mermaid
flowchart LR
    S["1. Ingest (8192 Queue or 50k CSV Chunks)"] --> F["2. Extract Features (1s Windows, 0.5s Watermark)"]
    F --> D["3. Score & Correlate (L1 Flags + L2 IForest + L3 History)"]
    D -->|NORMAL| N["Drop (Never stored in DB)"]
    D -->|ANOMALOUS| A["4. Deduplicate & Persist (SQLite + JSON Log)"]
```

---

## Core Capabilities

| Component | Implementation | Purpose |
|---|---|---|
| **Packet Parser** | `cpp/` (`pcap_analyzer.exe`) | Decodes Ethernet II / VLAN / IPv4 / IPv6 / TCP / UDP / ICMP into CSV (`v1` or `--schema v2`) & JSON summary |
| **Layer 1 (Flow)** | `FlowLevelDetector` | Flags malformed TCP flags (`SYN+FIN`, Xmas), SYN-only floods, high-rate flows, and micro-bursts |
| **Layer 2 (Window + ML)** | `WindowLevelDetector` | Scores `1s` windows via `IsolationForest` (`v1_window`, 13f) with behavioral overrides & FP suppression |
| **Layer 3 (Temporal)** | `TemporalSourceCorrelator` | Tracks cross-window destination-port unions and decaying per-source reputation to catch slow scans |
| **Live & Fallback Capture** | `python/live_capture.py` | Probes Npcap (`wpcap.dll`) and Windows raw sockets (`SIO_RCVALL`); falls back cleanly to PCAP replay |
| **SOC Dashboard** | `frontend/app.py` | Multi-page dark Streamlit + Plotly SOC console (Overview, Live Network, Live Security Alerts with incremental SQLite polling & investigation panel, Threat Analysis, System Health, Settings & About) |
| **UI Telemetry Facade** | `python/ui_service.py` | Read-only SQLite alert queries, bounded live telemetry aggregation, and non-blocking replay/capture session control |
| **Stdlib HTTP API** | `python/dashboard.py` | Lightweight loopback HTTP JSON endpoints (`/api/status`, `/api/alerts`) and minimal status page |
| **Hardening** | `predict.py`, `alert_storage.py`, `dashboard.py` | SHA-256 `.joblib` verification, parameterized SQLite queries, loopback binding (`127.0.0.1`), XSS escaping |

### Supported Attack Categories

| Detection Type | Severity | Trigger Summary |
|---|---|---|
| `DOS_FLOOD` | `HIGH` – `CRITICAL` | High packet/byte rate (`>=1000 pkt/s` / `>=2000 pkt/s` / `>=1.5 MB/s`), UDP flood dominance, or L1 flow flood |
| `PORT_SCAN` | `MEDIUM` – `HIGH` | `>=10` dst ports/src in window, invalid TCP flags (`SYN+FIN`, Xmas), or L3 cross-window slow scan (`>=12` ports) |
| `BRUTE_FORCE` | `HIGH` | Repeated small-packet bursts targeting auth ports (`21, 22, 23, 445, 1433, 3306, 3389, 5432, 5900`) |
| `ANOMALOUS_BEHAVIOR` | `LOW` – `HIGH` | `IsolationForest` outlier score below threshold, micro-bursts, or persistent multi-window suspicion |

---

## Dashboard Screenshots

> Captured on Windows against real SQLite detections (`data/alerts.db`) and bounded streaming telemetry (`reports/live_status.json`) produced by PCAP replay (`ui_demo_replay.pcap`). Because Npcap and elevated raw-socket privileges are absent on the capture host, hardware NIC capture is reported as standby/replay-only rather than fabricated.

| Overview Dashboard | Live Network Telemetry |
|---|---|
| ![Overview Dashboard](docs/screenshots/overview.png) | ![Live Network](docs/screenshots/live-network.png) |

| Security Alerts Explorer | Threat Analysis & Trends |
|---|---|
| ![Security Alerts Explorer](docs/screenshots/security-alerts.png) | ![Threat Analysis](docs/screenshots/threat-analysis.png) |

| System Health & Diagnostics | |
|---|---|
| ![System Health](docs/screenshots/system-health.png) | |

---

## Benchmarks & Validation

- **Training / Evaluation Datasets:** CIC-DDoS2019 (`01-12_UDPLag.csv` Day 1 train, `03-11_Portmap.csv` Day 2 held-out test; see [dataset_provenance.md](docs/dataset_provenance.md)) and CIC-IDS2017 (`Friday_DDos`, `Friday_PortScan`). Raw benchmark metrics are saved in [model_comparison_results.json](reports/model_comparison_results.json).

| Model / Strategy | Dataset Unit | Accuracy | Precision | Recall | F1 | FPR |
|---|---|---:|---:|---:|---:|---:|
| **Baseline `IsolationForest`** (`v1_window`, 13f) | 929 windows (381 FN) | 0.5490 | 0.6449 | 0.1533 | 0.2478 | 0.0793 |
| **Hybrid Behavioral Rules** (`v1_window` + Rules) | 929 windows (381 FN) | 0.5565 | 0.6900 | 0.1533 | 0.2509 | 0.0647 |
| **Adaptive Hybrid Ensemble** (`v2_window_rich`, 35f) | 929 windows (137 FN, -64.0% FN) | 0.8170 | 0.9046 | 0.6956 | 0.7864 | 0.0689 |
| **Supervised `HistGradientBoosting`** (`v2_flow_rich`, 28f) | 191,694 flows (9/4,734 FPs) | 0.9287 | 0.9999 | 0.9269 | 0.9620 | 0.0019 |
| **Zero-Shot Cross-Dataset** (`CIC-IDS2017 -> Portmap`) | 191,694 flows (`IsolationForest`) | 0.8268 | 0.9992 | 0.8231 | 0.9026 | 0.0251 |

- **Streaming Replay Validation (`50` windows, `16,910` pkts):** `SYN_FLOOD 10/10`, `UDP_FLOOD 10/10`, `PORT_SCAN 10/10`, `SLOW_SCAN 8/10` (2 warm-up windows), `BENIGN 0/10` FPs.
- **Benign Stress Profiles (`70` windows):** `0.0000` FPR across 6 standard profiles (`normal_tcp`, `normal_udp`, `dns_requests`, `http_traffic`, `short_lived_connections`, `low_volume_background`); `10/10` FP on synthetic `650 pkt/s` bursty flow (`0.1429` overall FPR).
- **Sustained Throughput (`100,000` pkts / `200` windows):** `4,839.4 pkt/s`, `0` drops, `58.493 ms` avg latency (`80.570 ms` P95), `1.26 MiB` traced heap (`209.93 MiB` peak RSS).

---

## Quick Start

### 1. Setup (PowerShell)

Prerequisites: **Python 3.11+** (verified on `3.14.6`) and optional C++17 toolchain (`cmake` / MinGW) if rebuilding `build/pcap_analyzer.exe`.

```powershell
python -m venv .venv
.\.venv\Scripts\Activate.ps1
pip install -r requirements.txt

# Optional C++17 rebuild
cmake -S . -B build -G "MinGW Makefiles" -DCMAKE_BUILD_TYPE=Release
cmake --build build --config Release
```

### 2. Launch the SOC Dashboard & Telemetry Server

```powershell
# Sentinel NIDS Streamlit SOC Console (http://127.0.0.1:8501)
.\.venv\Scripts\python.exe -m streamlit run frontend\app.py --server.address 127.0.0.1 --server.port 8501

# Preview isolated public-cloud sandbox mode locally (auto-seeded from ui_demo_replay.pcap)
$env:NIDS_PUBLIC_DEMO="1"; .\.venv\Scripts\python.exe -m streamlit run frontend\app.py

# Lightweight stdlib HTTP monitoring server (http://127.0.0.1:8080)
.\.venv\Scripts\python.exe python\main.py --dashboard --port 8080
```

### 3. Streamlit Community Cloud Deployment

Sentinel NIDS supports zero-config deployment on **Streamlit Community Cloud** as an interactive PCAP Replay & Forensics demo:
- **Entrypoint:** `frontend/app.py` (select **Python `3.14`** under **Advanced settings** to match `scikit-learn==1.10.0` in [requirements.txt](requirements.txt)).
- **Container Startup & Isolation:** When cloud runtime markers are detected (or `NIDS_PUBLIC_DEMO=1`), `app.py` seeds one baseline workspace once per container boot from [data/input/ui_demo_replay.pcap](data/input/ui_demo_replay.pcap) (`2,715` packets -> `3` alerts across `MEDIUM`/`HIGH`/`CRITICAL`) and gives each browser session an isolated temp SQLite/JSON sandbox with `<= 5 MiB` custom classic `.pcap` upload validation and Linux RSS telemetry fallback (`/proc/self/status`).
- **Model Artifacts Tracked:** Production `v1` artifacts (`models/isolation_forest.joblib` and `models/feature_preprocessor.joblib`) are tracked in Git via [.gitignore](.gitignore) exceptions while `models/v2_candidates/` stays ignored.

### 4. CLI Workflows

```powershell
# Extract packets from .pcap (v1 default or --schema v2)
.\build\pcap_analyzer.exe data\input\sample.pcap data\output

# Offline detection on packets.csv (supports --dedup-cooldown, --baseline, --no-adaptive)
.\.venv\Scripts\python.exe python\main.py data\output\packets.csv --dedup-cooldown 30

# Query alerts & cumulative stats
.\.venv\Scripts\python.exe python\main.py --alerts 20 --severity CRITICAL --type DOS_FLOOD
.\.venv\Scripts\python.exe python\main.py --stats

# Probe capture drivers (requires Npcap wpcap.dll or Admin PowerShell for live NIC)
.\build\pcap_analyzer.exe --probe-npcap
.\.venv\Scripts\python.exe python\main.py --probe-capture

# Streaming detection (live NIC or fallback PCAP replay)
.\.venv\Scripts\python.exe python\main.py --live --fallback-pcap data\input\sample.pcap --max-seconds 15 --window-seconds 1.0
```

### 5. Configuration & Tests

- **UI Server & Theme:** [.streamlit/config.toml](.streamlit/config.toml) (dark SOC theme, headless, XSRF protection, `10 MiB` upload cap, cloud-portable bind/port).
- **Thresholds & Paths:** `DetectionConfig` (`python/advanced_detection.py`), `FlowRuleConfig` (`python/multilevel_detector.py`), `models/model_metadata.json`, and CLI flags (`--db`, `--log-file`, `--stats-file`, `--status-file`).
- **Run Automated Tests (`66` tests):**

```powershell
.\.venv\Scripts\python.exe -m pytest -v
```

---

## Project Layout

```text
.
├── .streamlit/config.toml          # Dark SOC theme & Streamlit Cloud compatible server settings
├── cpp/
│   ├── include/                    # pcap_reader.hpp, traffic_analyzer.hpp
│   └── src/                        # main.cpp, pcap_reader.cpp, traffic_analyzer.cpp
├── docs/
│   ├── dataset_provenance.md       # CIC-DDoS2019 provenance & checksums
│   └── screenshots/                # SOC UI screenshots across all dashboard pages
├── frontend/
│   ├── app.py                      # Streamlit entrypoint & session routing
│   ├── theme.py                    # Centralized dark SOC design tokens & Plotly theme
│   ├── icons.py                    # Inline monochrome SVG icon set & Sentinel crest
│   ├── components.py               # Reusable KPI cards, headers, charts & status bar
│   └── pages/                      # overview, live_network, security_alerts, threat_analysis, system_health, settings_about
├── models/
│   ├── isolation_forest.joblib     # Active v1 IsolationForest model & preprocessor (tracked)
│   ├── feature_preprocessor.joblib # Fitted SimpleImputer + StandardScaler pipeline (tracked)
│   ├── model_metadata.json         # Feature order & hyperparameters
│   └── v2_candidates/              # RandomForest & HistGradientBoosting v2 artifacts (gitignored)
├── python/
│   ├── main.py                     # Unified offline & streaming CLI
│   ├── ui_service.py               # Frontend backend facade & CaptureSessionManager
│   ├── detect.py                   # Chunked CSV ingestion + hybrid inference
│   ├── predict.py                  # Cached model loader & SHA-256 verification
│   ├── feature_extraction.py       # v1 13-feature window extractor
│   ├── feature_engineering_v2.py   # v2_flow_rich (28f) & v2_window_rich (35f) schemas
│   ├── advanced_detection.py       # Behavioral rules & severity scoring
│   ├── adaptive_detection.py       # Adaptive confidence & temporal correlation
│   ├── multilevel_detector.py      # Layer 1 (Flow), Layer 2 (Window), Layer 3 (Temporal)
│   ├── streaming_pipeline.py       # Bounded sliding-window buffer & runner
│   ├── live_capture.py             # Npcap ctypes, SIO_RCVALL raw socket & PCAP replay
│   ├── alert_storage.py            # Parameterized SQLite persistence (data/alerts.db)
│   ├── dashboard.py                # Stdlib HTTP monitoring UI (port 8080)
│   ├── monitoring.py               # Rotating JSON-lines logger & stats
│   ├── reliability.py              # Passive contract, RSS/CPU telemetry, reputation & dedup
│   ├── train.py / evaluate.py      # IsolationForest training & benchmark evaluation
│   └── streaming_validation.py     # Attack, benign FP & stability replay harness
├── reports/model_comparison_results.json
├── tests/                          # 11 pytest suites (66 tests)
├── CMakeLists.txt
└── requirements.txt
```

---

## Tech Stack & Known Limitations

- **Stack:** C++17 (CMake), Python `3.14.6` (`numpy 2.5.5`, `pandas 3.1.2`, `scikit-learn 1.10.0`, `scipy 1.18.1`, `joblib 1.6.0`), `streamlit 1.68.0`, `plotly 7.2.0`, `sqlite3`, `pytest 9.2.0`.
- **Hardware Capture:** Live NIC capture requires Npcap (`C:\Windows\System32\Npcap\wpcap.dll`) or an elevated Administrator shell (`SIO_RCVALL`); otherwise hardware capture reports unavailable and uses PCAP fallback replay.
- **Scope & Calibration:** Metadata-only inspection (no DPI); stdlib HTTP API binds strictly to `127.0.0.1` while Streamlit supports isolated per-session cloud sandboxing (`NIDS_PUBLIC_DEMO=1`) without multi-user auth/RBAC; uncalibrated `v1_window` flags `650 pkt/s` synthetic bursty benign downloads (`10/10` FP) due to wire-length vs payload-length shift; `SLOW_SCAN` misses the initial `2/10` warm-up windows; `data/alerts.db` stores `anomaly_score` rather than a dedicated `confidence` column.
