# Phase 3 Completion Report

## 1. What Was Implemented
- [python/detect.py](file:///c:/Users/AYUSH/Desktop/New%20folder%20(4)/python/detect.py) — Minimal integration layer (`validate_and_load_packets_csv()`, `detect_from_packets_csv()`) reusing `extract_features_from_packets()`, `load_model_artifacts()`, and `predict_windows()`. Validates required `packets.csv` columns, handles empty CSVs and malformed rows gracefully, enforces exact feature column ordering from `model_metadata.json`, and outputs UTC window timestamps, labels (`NORMAL` / `ANOMALOUS`), raw decision scores, and traffic stats.
- [python/alert_storage.py](file:///c:/Users/AYUSH/Desktop/New%20folder%20(4)/python/alert_storage.py) — Parameterized SQLite persistence (`init_alerts_db()`, `save_alert()`, `get_recent_alerts()`) writing to `data/alerts.db`. Stores only `ANOMALOUS` windows with UTC ISO-8601 timestamps and transparent duplicate suppression on `(source, window_start, window_end)`.
- [python/main.py](file:///c:/Users/AYUSH/Desktop/New%20folder%20(4)/python/main.py) — Unified CLI (`python/main.py <packets.csv>` for detection + alert logging; `python/main.py --alerts [LIMIT]` to inspect stored alerts).
- Tests: [tests/test_detection.py](file:///c:/Users/AYUSH/Desktop/New%20folder%20(4)/tests/test_detection.py) and [tests/test_alert_storage.py](file:///c:/Users/AYUSH/Desktop/New%20folder%20(4)/tests/test_alert_storage.py).
- Compatibility audit: [reports/phase3_compatibility_report.md](file:///c:/Users/AYUSH/Desktop/New%20folder%20(4)/reports/phase3_compatibility_report.md).

---

## 2. Architecture and Data Flow
```text
[.pcap file]
   │
   ▼  (Phase 1: C++17 pcap_analyzer.exe)
[packets.csv]
   │
   ▼  (Phase 3: python/detect.py -> validate schema & filter malformed rows)
[1.0s feature windows (13 FEATURE_COLUMNS)]  <-- python/feature_extraction.py
   │
   ▼  (Phase 2 frozen artifacts: feature_preprocessor.joblib + isolation_forest.joblib)
[NORMAL / ANOMALOUS + decision_function score]
   │
   ├── NORMAL ────> Ignored by alert storage
   └── ANOMALOUS ─> Printed in terminal + saved to SQLite (data/alerts.db) via python/alert_storage.py
```

---

## 3. Feature Compatibility Verdict
- **Verdict:** **`PARTIALLY COMPATIBLE`** (documented in [reports/phase3_compatibility_report.md](file:///c:/Users/AYUSH/Desktop/New%20folder%20(4)/reports/phase3_compatibility_report.md)).
- Structural schema, `1.0s` windowing, feature order (`13` `float64` features), and artifact loading match 100%.
- Semantic measurement differences remain across sources: wire frame bytes (Phase 1) vs. L4 payload bytes (Phase 2 CICFlowMeter, `26.5%` zero-byte benign flows, median `12.833` B), per-packet timestamps vs. flow-start bucketing, and port `0` counting on `Protocol=0` flows in CIC-DDoS2019.

---

## 4. Corrections Made and Why
- **No model retraining or Phase 2 modification was performed** (per STOP GATE 1 approval of Option A). Preserved the frozen Phase 2 evaluation baseline (`Precision = 0.6449`, `Recall = 0.1533`, `F1 = 0.2478`, `FPR = 0.0793`).
- Added explicit schema validation (`REQUIRED_PACKET_COLUMNS`), malformed-row skipping/counting, and UTC timestamp formatting in `python/detect.py`.
- Added transparent `UNIQUE (source, window_start, window_end)` duplicate suppression with `INSERT OR IGNORE` in `python/alert_storage.py` so re-running the CLI on the same `packets.csv` does not create duplicate alerts.

---

## 5. Commands to Run Detection
```powershell
# Step 1 (optional): generate packets.csv from a .pcap recording
.\build\pcap_analyzer.exe data\input\sample.pcap data\output

# Step 2a: inference-only smoke check
.\.venv\Scripts\python.exe python\detect.py data\output\packets.csv

# Step 2b: inference + SQLite alert persistence
.\.venv\Scripts\python.exe python\main.py data\output\packets.csv
```

---

## 6. Commands to Retrieve Alerts
```powershell
.\.venv\Scripts\python.exe python\main.py --alerts
.\.venv\Scripts\python.exe python\main.py --alerts 20
```

---

## 7. SQLite Schema (`data/alerts.db`)
Table `alerts`:
- `id INTEGER PRIMARY KEY AUTOINCREMENT`
- `timestamp TEXT NOT NULL` (UTC ISO-8601 `%Y-%m-%dT%H:%M:%SZ`)
- `window_start TEXT NOT NULL` (UTC ISO-8601)
- `window_end TEXT NOT NULL` (UTC ISO-8601)
- `prediction TEXT NOT NULL CHECK (prediction = 'ANOMALOUS')`
- `anomaly_score REAL NOT NULL`
- `packet_count INTEGER NOT NULL`
- `total_bytes INTEGER NOT NULL`
- `packets_per_second REAL NOT NULL`
- `bytes_per_second REAL NOT NULL`
- `tcp_packet_count INTEGER NOT NULL`
- `udp_packet_count INTEGER NOT NULL`
- `source TEXT NOT NULL`
- Constraint: `UNIQUE (source, window_start, window_end)`

---

## 8. Test Results
Executed `.\.venv\Scripts\pytest.exe -v` across the full Phase 1 + Phase 2 + Phase 3 test suite:
- **24 passed, 0 failed (`11.57s`)**:
  - `tests/test_alert_storage.py` (3 tests): rejects `NORMAL` storage, persistence across connections + retrieval + limits, duplicate suppression.
  - `tests/test_detection.py` (6 tests): artifact loading & feature order, Phase 1 `packets.csv` smoke test, empty/malformed CSV handling, missing-column schema rejection, end-to-end local synthetic PCAP replay (`pcap_analyzer.exe` -> `main.py` -> SQLite), CLI `--alerts` retrieval.
  - `tests/test_evaluation.py` (1 test), `tests/test_feature_extraction.py` (3 tests), `tests/test_model_training.py` (3 tests), `tests/test_pcap_analyzer.py` (8 tests).

---

## 9. Example Terminal Output

### Smoke Test on Existing Phase 1 Sample (`data/output/packets.csv`)
```text
Summary: windows=5, NORMAL=5, ANOMALOUS=0, alerts_saved=0, duplicates_skipped=0, skipped_rows=0
```

### Synthetic Local Burst Sample (Temporary Test Output)
```text
[ALERT] ANOMALOUS TRAFFIC — requires investigation
Timestamp: 2023-11-14T22:15:05Z -> 2023-11-14T22:15:06Z
Packets/sec: 1500.00
Bytes/sec: 804000.00
Anomaly score: -0.140925
Alert saved to database.

Summary: windows=2, NORMAL=1, ANOMALOUS=1, alerts_saved=1, duplicates_skipped=0, skipped_rows=0
```
And `python/main.py --alerts 20` on that temporary DB:
```text
Showing 1 most recent alert(s) from ...demo_alerts.db:
#1 | logged_utc=2026-12-12T16:10:14Z | window=2023-11-14T22:15:05Z..2023-11-14T22:15:06Z | score=-0.140925 | pkt/s=1500.00 | B/s=804000.00 | source=...synthetic_burst.csv | status=ANOMALOUS TRAFFIC — requires investigation
```

---

## 10. Known Limitations
1. **Frozen Phase 2 detection accuracy:** On held-out Day 2 (`03-11_Portmap`), the model achieved `Precision = 0.6449`, `Recall = 0.1533`, `F1 = 0.2478`, `FPR = 0.0793` (`69` of `450` attack windows detected). It is **not** a reliable production detector.
2. **Packet vs. flow domain shift:** The model was trained on CICFlowMeter payload-byte flows (`153` Day 1 benign windows), whereas Phase 1 supplies wire-byte packet windows.
3. **Anomaly score semantics:** `decision_function` values are uncalibrated tree-depth anomaly scores (`< 0.0` -> `ANOMALOUS`), not attack probabilities or proof of malicious intent.
4. **Offline batch mode only:** Requires a pre-recorded `.pcap` converted to `packets.csv`; no live capture or streaming windowing.

---

## 11. What Is Still Needed Before a Credible End-to-End Demo
1. **PCAP-native benign baseline & realistic flood PCAP test set:** Train and calibrate on real PCAP-derived benign traffic (using `pcap_analyzer.exe` -> `packets.csv`) and evaluate on multi-minute recorded `.pcap` benchmarks (e.g., CIC-IDS2017/CIC-DDoS2019 raw PCAPs) to eliminate the wire-vs-payload domain shift and expand the `153`-window training baseline.
2. **One-command wrapper script (optional):** A small runner script invoking `pcap_analyzer.exe` followed directly by `python/main.py` for single-step `.pcap` -> SQLite replay.
3. **Phase 4 evaluation & documentation polish:** Honest end-to-end PCAP replay evaluation and interview-ready system metrics.
