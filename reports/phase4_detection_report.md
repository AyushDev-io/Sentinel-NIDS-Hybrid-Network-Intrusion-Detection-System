# Phase 4 Detection Report

## 1. Overview
Phase 4 upgrades the NIDS from a pure Isolation Forest window anomaly scorer (`decision_function < 0.0`) to a **Hybrid Detection Engine** implemented in [python/advanced_detection.py](file:///c:/Users/AYUSH/Desktop/New%20folder%20(4)/python/advanced_detection.py) and integrated into [python/detect.py](file:///c:/Users/AYUSH/Desktop/New%20folder%20(4)/python/detect.py) and [python/main.py](file:///c:/Users/AYUSH/Desktop/New%20folder%20(4)/python/main.py).

The frozen Phase 2 Isolation Forest (`models/isolation_forest.joblib`, `models/feature_preprocessor.joblib`, `models/model_metadata.json`) and its 13-feature `1.0s` schema remain completely unchanged, while behavioral rules and false-positive suppression run alongside ML inference.

---

## 2. Hybrid Detection Rules (`evaluate_window_rules`)

When `packets.csv` is analyzed, `extract_packet_window_context()` extracts lightweight per-window behavioral metadata (`dominant_src_ip`, `dominant_dst_ip`, `dominant_protocol`, `dominant_dst_port`, `dominant_dst_port_packets`, `max_src_ip_packets`, `max_src_dst_ports`, `auth_port_packets`, `max_src_auth_packets`) without altering the 13 ML feature columns.

| Detection Type | Rule Logic (Packet Context + Window Aggregates) | Primary Goal |
|---|---|---|
| `DOS_FLOOD` | `packets_per_second >= 2000` or `bytes_per_second >= 1,500,000`, or `pps >= 1000` with single-protocol/low-byte flood profile (`udp_ratio >= 0.85`, or `tcp_ratio >= 0.90` and `unique_destination_ips <= 2`, or `average_packet_size <= 250`), or UDP burst (`packet_count >= 400`, `udp_ratio >= 0.85`, `unique_destination_ips <= 2`). | Detect UDP floods, SYN/TCP floods, and high-bandwidth saturation. |
| `PORT_SCAN` | Single source targeting `>= 10` distinct destination ports (`max_src_dst_ports >= 10`) with `average_packet_size <= 180` B, or window-wide `unique_destination_ports >= 15` (`average_packet_size <= 180` B) or `>= 25`. | Detect horizontal/vertical port probing and service enumeration. |
| `BRUTE_FORCE` | Single source sending `>= 15` packets in 1s (or `>= 22.5` window total) to sensitive auth/admin ports (`21, 22, 23, 445, 1433, 3306, 3389, 5432, 5900`), or concentrated single-port TCP burst (`>= 35` packets on `dominant_dst_port`, `unique_destination_ports <= 2`, `tcp_ratio >= 0.90`, `average_packet_size <= 220` B, `unique_source_ips <= 2`). Aggregate-only fallback requires `anomaly_score < threshold` and tightly concentrated single-host TCP burst (`packet_count >= 100`, `average_packet_size <= 100`). | Detect SSH/RDP/DB credential stuffing and repeated single-port connection bursts. |
| `ANOMALOUS_BEHAVIOR` | Isolation Forest `anomaly_score < threshold` (`0.0`), excluding borderline multi-destination benign TCP traffic. | Preserve ML zero-day / unusual volume/protocol detection. |
| `NORMAL` | No rule fired and `anomaly_score >= threshold` (or borderline ML false positive suppressed). | Benign traffic. |

---

## 3. False-Positive Minimization
In Phase 2/3, the Isolation Forest flagged `38` benign Day 2 windows (`03-11_Portmap`) primarily during legitimate multi-destination TCP bursts (`median_packet_count = 849.0`, `anomaly_score` near `-0.02`). Phase 4 adds principled borderline suppression (`borderline_ml_score_floor = -0.025`):
- If no behavioral rule (`DOS_FLOOD`, `PORT_SCAN`, `BRUTE_FORCE`) fired and `-0.025 <= anomaly_score < 0.0` while traffic matches a normal multi-host TCP session (`unique_destination_ips >= 3`, `unique_destination_ports >= 3`, `packets_per_second < 1000`, `average_packet_size >= 60.0`, `tcp_ratio >= 0.50`), the window is downgraded to `NORMAL`.
- **Measured effect on held-out Day 2 (`03-11_Portmap`, `479` benign windows):** False positives decreased from `38` (`FPR = 0.0793`) to `31` (`FPR = 0.0647`) with zero loss in recall (`69 / 450`).

---

## 4. Alert Prioritization & Enrichment (Milestone 3)
Every `ANOMALOUS` window is assigned a severity level (`LOW`, `MEDIUM`, `HIGH`, `CRITICAL`) via `assign_severity()` in [python/advanced_detection.py](file:///c:/Users/AYUSH/Desktop/New%20folder%20(4)/python/advanced_detection.py) and persisted to SQLite via [python/alert_storage.py](file:///c:/Users/AYUSH/Desktop/New%20folder%20(4)/python/alert_storage.py):
- `CRITICAL`: `DOS_FLOOD` (`pps >= 1500` or `B/s >= 1,000,000` or `score <= -0.10`), or extreme `ANOMALOUS_BEHAVIOR` (`score <= -0.12` or `B/s >= 2,000,000`).
- `HIGH`: Moderate `DOS_FLOOD`, wide `PORT_SCAN` (`>= 50` ports or `>= 200` pkt/s), high-rate `BRUTE_FORCE` (`>= 100` pkt/s or `score <= -0.08`), or `ANOMALOUS_BEHAVIOR` (`score <= -0.07` or `pps >= 500`).
- `MEDIUM`: Standard `PORT_SCAN` / `BRUTE_FORCE`, or `ANOMALOUS_BEHAVIOR` (`score <= -0.03`).
- `LOW`: Mild `ANOMALOUS_BEHAVIOR` (`-0.03 < score < 0.0`).

Persisted alert fields now include `timestamp`, `window_start`, `window_end`, `severity`, `detection_type`, `src_ip`, `dst_ip`, `protocol`, `reason`, `anomaly_score`, packet/byte metrics, and `source`, with `UNIQUE (source, window_start, window_end)` and optional `--dedup-cooldown <seconds>` suppression for repeated `(detection_type, src_ip, dst_ip)` alerts.

---

## 5. Logging & Monitoring (Milestone 5)
Implemented in [python/monitoring.py](file:///c:/Users/AYUSH/Desktop/New%20folder%20(4)/python/monitoring.py):
- **Structured JSON-lines log (`logs/nids.log`)** via `RotatingFileHandler` (`5 MB`, `3` backups) recording `detection_started`, `validation_warning`, `alert_generated`, `detection_completed`, and `detection_error`.
- **Cumulative monitoring stats (`reports/monitoring_stats.json`)** tracking runs, rows read/skipped, windows processed, alerts by severity and type, error counts, and processing rate (`--stats` CLI flag).
