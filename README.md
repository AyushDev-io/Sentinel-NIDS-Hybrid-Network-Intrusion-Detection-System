# AI-Driven Network Intrusion Detection System (NIDS)

A minimal, explainable, portfolio-ready Network Intrusion Detection System built in sequential phases:
- **Phase 1 (Complete):** C++17 offline `.pcap` parser, traffic statistics, and `packets.csv` / `traffic_summary.json` export.
- **Phase 2 (Complete):** Public dataset acquisition, fixed-window common feature extraction, benign-only Isolation Forest training, and honest held-out evaluation.
- **Phase 3 (Complete):** C++/Python detection integration, schema validation, anomaly alerting, and persistent SQLite alert storage (`data/alerts.db`).

> **Scope Boundary:** Through Phase 3, there is **no** live packet capture, dashboard, web interface, or automatic blocking.

---

## 1. Architecture & Project Structure

```text
.
├── cpp/
│   ├── include/
│   │   ├── pcap_reader.hpp
│   │   └── traffic_analyzer.hpp
│   └── src/
│       ├── main.cpp
│       ├── pcap_reader.cpp
│       └── traffic_analyzer.cpp
├── python/
│   ├── data_loader.py          # Download/verify raw CIC-DDoS2019 CSVs (SHA-256)
│   ├── preprocessing.py        # Clean raw flows & separate ground-truth labels
│   ├── feature_extraction.py   # 1s fixed-window extractor (packets.csv & flows)
│   ├── train.py                # Fit StandardScaler + IsolationForest on benign only
│   ├── predict.py              # Load saved artifacts -> NORMAL / ANOMALOUS
│   ├── evaluate.py             # Held-out Day 2 & cross-attack evaluation
│   ├── detect.py               # Validate packets.csv & run 1s window inference
│   ├── alert_storage.py        # Parameterized SQLite storage for ANOMALOUS alerts
│   └── main.py                 # End-to-end detection + alerting + --alerts CLI
├── data/
│   ├── input/                  # Input .pcap recordings (sample.pcap)
│   ├── raw/                    # Unmodified downloaded dataset CSVs (gitignored)
│   ├── processed/              # Cleaned intermediate & windowed CSVs (gitignored)
│   └── output/                 # Phase 1 packets.csv & traffic_summary.json
├── models/                     # Saved .joblib pipeline, model & model_metadata.json
├── reports/                    # evaluation_report.json & evaluation_summary.md
├── tests/                      # Automated pytest suite (Phase 1 + Phase 2)
├── docs/
│   └── dataset_provenance.md   # Dataset source, citation, hashes & label counts
├── CMakeLists.txt
├── pyproject.toml
├── requirements.txt
├── .gitignore
└── README.md
```

---

## 2. Environment & Dependency Setup (Windows 11)

- **C++ Toolchain:** `g++ 16.1.0` (MinGW-W64), `CMake 4.3.3`, `Ninja 1.13.2`
- **Python Environment:** `Python 3.14.6`

```powershell
python -m venv .venv
.\.venv\Scripts\Activate.ps1
python -m pip install --upgrade pip
pip install -r requirements.txt
```

`requirements.txt`: `pytest>=9.0.0`, `numpy>=2.5.0`, `pandas>=3.0.0`, `scikit-learn>=1.9.0`, `joblib>=1.5.0`.

---

## 3. Phase 1: C++ PCAP Analyzer

### Build & Run
```powershell
cmake -S . -B build -G Ninja
cmake --build build
.\build\pcap_analyzer.exe data\input\sample.pcap data\output
```

### Phase 1 Input & Outputs
- **Input:** Classic libpcap `.pcap` (v2.4, little/big-endian, microsecond/nanosecond timestamps; Ethernet II + single `802.1Q` VLAN or Raw IP). `.pcapng` is explicitly rejected.
- **`data/output/packets.csv`:** `packet_index, timestamp, packet_size, captured_size, src_ip, dst_ip, src_port, dst_port, protocol, truncated`
- **`data/output/traffic_summary.json`:** Packet/byte totals, average packet size, TCP/UDP/ICMP/Other counts, unique source/destination IP counts, duration, and packets/sec.

---

## 4. Phase 2: Machine Learning Pipeline (Benign-Only Anomaly Detection)

### Dataset Acquisition & Provenance
Because the official UNB/CIC portal (`cicresearch.ca`) gates directory browsing behind a web registration form, two cross-day CSV files from **CIC-DDoS2019** were downloaded from a public Hugging Face mirror (`baalajimaestro/CICDDoS2019`) with SHA-256 verification (see [docs/dataset_provenance.md](file:///c:/Users/AYUSH/Desktop/New%20folder%20(4)/docs/dataset_provenance.md)):
- **Day 1 (`01-12_UDPLag.csv`, 158.0 MB):** `370,605` flows (`BENIGN`: `3,705`, `UDP-lag`: `366,461`, `WebDDoS`: `439`) -> yields `153` pure-benign `1s` windows for training and `1,011` attack windows kept separate.
- **Day 2 (`03-11_Portmap.csv`, 78.6 MB):** `191,694` flows (`BENIGN`: `4,734`, `Portmap`: `186,960`) -> yields `929` completely held-out `1s` windows (`479` benign, `450` attack).

### Common 13-Feature Schema (`1s` Fixed Window)
Both `extract_features_from_packets()` (Phase 1 `packets.csv`) and `extract_features_from_flows()` (CIC flow adapter) output:
1. `packet_count`
2. `total_bytes`
3. `average_packet_size`
4. `packets_per_second`
5. `bytes_per_second`
6. `tcp_packet_count`
7. `udp_packet_count`
8. `unique_source_ips`
9. `unique_destination_ips`
10. `unique_destination_ports`
11. `tcp_ratio`
12. `udp_ratio`
13. `protocol_diversity`

### Model & Hyperparameters
- **Preprocessing:** `SimpleImputer(strategy="median")` + `StandardScaler()` fitted on Day 1 benign windows only (`models/feature_preprocessor.joblib`).
- **Model:** `IsolationForest(n_estimators=200, max_samples="auto", contamination=0.05, max_features=1.0, random_state=42)` fitted on Day 1 benign windows only (`models/isolation_forest.joblib`).
- **Decision Rule:** `ANOMALOUS` if `decision_function(X_scaled) < 0.0` else `NORMAL`.

### Reproduce Phase 2 Pipeline
```powershell
.\.venv\Scripts\python.exe python\data_loader.py
.\.venv\Scripts\python.exe python\preprocessing.py
.\.venv\Scripts\python.exe python\feature_extraction.py
.\.venv\Scripts\python.exe python\train.py
.\.venv\Scripts\python.exe python\evaluate.py
.\.venv\Scripts\python.exe python\predict.py data\output\packets.csv
.\.venv\Scripts\pytest.exe -v
```

### Actual Evaluation Results (Held-Out Day 2: `03-11_Portmap`)
- **Total test windows:** `929` (`479` benign, `450` attack)
- **Confusion Matrix** (`rows = actual [BENIGN, ATTACK]`, `cols = predicted [NORMAL, ANOMALOUS]`): `[[441, 38], [381, 69]]`
- **Precision:** `0.6449` | **Recall:** `0.1533` | **F1-score:** `0.2478` | **FPR:** `0.0793`
- **Unseen Day 1 Attacks (Recall only):** `508 / 1,011` (`0.5025` overall; `UDP-lag`: `0.5691`, `UDP-lag,WebDDoS`: `0.4178`, `WebDDoS`: `0.0241`)

---

## 5. Phase 3: Detection Integration & SQLite Alerting

### Run Detection Only (No Alert Persistence)
```powershell
.\.venv\Scripts\python.exe python\detect.py data\output\packets.csv
```

### Run Detection + SQLite Alert Persistence (`data/alerts.db`)
```powershell
.\.venv\Scripts\python.exe python\main.py data\output\packets.csv
```

### Retrieve Stored Alerts
```powershell
.\.venv\Scripts\python.exe python\main.py --alerts
.\.venv\Scripts\python.exe python\main.py --alerts 20
```

- Only `ANOMALOUS` windows (`decision_function < 0.0`) are printed as `[ALERT] ANOMALOUS TRAFFIC — requires investigation` and persisted to `alerts` in `data/alerts.db` with UTC ISO-8601 timestamps and duplicate suppression on `(source, window_start, window_end)`.
- See [reports/phase3_compatibility_report.md](file:///c:/Users/AYUSH/Desktop/New%20folder%20(4)/reports/phase3_compatibility_report.md) and [reports/phase3_completion_report.md](file:///c:/Users/AYUSH/Desktop/New%20folder%20(4)/reports/phase3_completion_report.md) for compatibility findings, SQLite schema, and test results.

---

## 6. Known Limitations
- **Phase 1 PCAP reader:** Classic `.pcap` only (no `.pcapng`), offline files only, single `802.1Q` VLAN tag, no IPv6 extension header walking.
- **Packet vs. flow domain shift:** CICFlowMeter assigns a flow's full packet/byte total to its start `Timestamp` bucket and counts payload bytes, whereas Phase 1 `packets.csv` records per-packet arrival times and wire frame bytes.
- **Anomaly detection limits:** As measured on Day 2, low-rate attack windows (`median_packet_count = 8.0`) blend into normal traffic (`381` false negatives), and legitimate high-rate TCP bursts (`median_packet_count = 849.0`) trigger false alarms (`38` false positives). An anomaly score indicates unusual volume/protocol behavior, not proof of malicious intent.
