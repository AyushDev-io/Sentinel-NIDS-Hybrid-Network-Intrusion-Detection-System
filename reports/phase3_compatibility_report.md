# Phase 3 — Milestone 1: Feature Compatibility Audit Report

**Audit Date:** 2026-12-12  
**Verdict:** **PARTIALLY COMPATIBLE**

---

## 1. Executive Summary

The Phase 1 packet analyzer (`cpp/src/pcap_reader.cpp`, `cpp/src/traffic_analyzer.cpp`) and the Phase 2 ML pipeline (`python/feature_extraction.py`, `python/train.py`, `python/predict.py`) share an **identical 13-column `1.0s` time-window schema** and load cleanly with zero structural or runtime errors.

However, matching column names and shapes does **not** guarantee semantic equivalence. Auditing actual feature distributions and source implementations reveals **three genuine measurement differences** between Phase 1 packet-level `.pcap` windows and Phase 2 CIC-DDoS2019 CICFlowMeter flow-level windows (most notably **wire bytes vs. L4 payload bytes** and **per-packet timestamps vs. flow-start bucketing**).

---

## 2. Model & Preprocessing Artifact Loading Check

Verified by loading `models/feature_preprocessor.joblib`, `models/isolation_forest.joblib`, and `models/model_metadata.json`:
- **Model loaded:** `IsolationForest` (`n_features_in_ = 13`, `n_estimators = 200`, `contamination = 0.05`, `anomaly_score_threshold = 0.0`)
- **Preprocessor loaded:** `Pipeline(steps=[("imputer", SimpleImputer(strategy="median")), ("scaler", StandardScaler())])`
- **Expected feature order (`model_metadata.json["feature_columns"]` == `FEATURE_COLUMNS`):**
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

### Fitted Training Baseline (`153` Day 1 Benign Windows)
| Feature | Median | Mean | Std |
|---|---:|---:|---:|
| `packet_count` | 24.000 | 110.307 | 247.744 |
| `total_bytes` | 308.000 | 27,396.431 | 72,119.797 |
| `average_packet_size` | 12.833 | 89.958 | 156.904 |
| `packets_per_second` | 24.000 | 110.307 | 247.744 |
| `bytes_per_second` | 308.000 | 27,396.431 | 72,119.797 |
| `tcp_packet_count` | 15.000 | 96.373 | 227.787 |
| `udp_packet_count` | 0.000 | 11.582 | 26.948 |
| `unique_source_ips` | 2.000 | 2.137 | 1.414 |
| `unique_destination_ips` | 2.000 | 3.092 | 2.511 |
| `unique_destination_ports` | 2.000 | 2.758 | 1.861 |
| `tcp_ratio` | 1.000 | 0.802 | 0.351 |
| `udp_ratio` | 0.000 | 0.118 | 0.262 |
| `protocol_diversity` | 1.000 | 1.275 | 0.461 |

---

## 3. Feature-by-Feature Comparison

| Feature | Phase 1 (`packets.csv` -> `extract_features_from_packets`) | Phase 2 (`CIC-DDoS2019` -> `extract_features_from_flows`) | Compatibility |
|---|---|---|---|
| `packet_count` | Exact count of packets arriving in `[t, t+1s)`. | Sum of `Total Fwd Packets + Total Backward Packets` for flows whose `Timestamp` starts in `[t, t+1s)`. | **Partial** (flow-start lumping vs. packet arrival) |
| `total_bytes` | Sum of `orig_len` **wire frame bytes** (includes L2 Ethernet + L3 IP + L4 TCP/UDP headers). | Sum of `Total Length of Fwd/Bwd Packets` (**L4 payload bytes only**, excluding headers; 26.5% of inspected Day 1 benign flows have `0` payload bytes). | **Partial** (wire bytes vs. payload bytes) |
| `average_packet_size` | `total_bytes / packet_count` (typically `>= 34–60` B for Ethernet frames). | `total_bytes / packet_count` (Day 1 benign median = `12.83` B; can be `0.0` B). | **Partial** (systematic header-size offset) |
| `packets_per_second` | `packet_count / 1.0` | `packet_count / 1.0` (collinear with `packet_count` at `1s`). | **Partial** (inherits flow-start lumping) |
| `bytes_per_second` | `total_bytes / 1.0` | `total_bytes / 1.0` (collinear with `total_bytes` at `1s`). | **Partial** (inherits wire vs. payload offset) |
| `tcp_packet_count` | Count of packets with `protocol == "TCP"`. | Sum of flow packets where `Protocol == 6`. | **Partial** (matches protocol; inherits flow-start lumping) |
| `udp_packet_count` | Count of packets with `protocol == "UDP"`. | Sum of flow packets where `Protocol == 17`. | **Partial** (matches protocol; inherits flow-start lumping) |
| `unique_source_ips` | `nunique` of non-empty `src_ip` (`0` for ARP-only windows). | `nunique` of non-empty `Source IP`. | **Compatible** (both ignore empty strings) |
| `unique_destination_ips` | `nunique` of non-empty `dst_ip` (`0` for ARP-only windows). | `nunique` of non-empty `Destination IP`. | **Compatible** |
| `unique_destination_ports` | `nunique` of valid `dst_port` (`0..65535`); empty/missing for ICMP, ARP, or truncated headers. | `nunique` of `Destination Port` (`0..65535`); however CICFlowMeter logs `0` on `Protocol == 0` flows, which counts as `1` port. | **Partial** (port `0` counted on `Protocol=0` flows vs. empty in Phase 1) |
| `tcp_ratio` | `tcp_packet_count / packet_count` | `tcp_packet_count / packet_count` | **Compatible** |
| `udp_ratio` | `udp_packet_count / packet_count` | `udp_packet_count / packet_count` | **Compatible** |
| `protocol_diversity` | Distinct values of `protocol` (`TCP`, `UDP`, `ICMP`, `ARP`, `OTHER`). | Distinct values of `TCP`, `UDP`, `OTHER_<code>`. | **Compatible** (minor label-grouping difference for non-TCP/UDP) |

---

## 4. Actual Sample Feature Vectors

### Phase 1 (`data/output/packets.csv` -> `extract_features_from_packets`)
| `window_start` | `packet_count` | `total_bytes` | `average_packet_size` | `tcp_packet_count` | `udp_packet_count` | `unique_source_ips` | `unique_destination_ports` | `tcp_ratio` | `udp_ratio` | `protocol_diversity` |
|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| 1700000000.0 | 1.0 | 54.0 | 54.0 | 1.0 | 0.0 | 1.0 | 1.0 | 1.0 | 0.0 | 1.0 |
| 1700000001.0 | 1.0 | 42.0 | 42.0 | 0.0 | 1.0 | 1.0 | 1.0 | 0.0 | 1.0 | 1.0 |
| 1700000002.0 | 1.0 | 42.0 | 42.0 | 0.0 | 0.0 | 1.0 | 0.0 | 0.0 | 0.0 | 1.0 |
| 1700000003.0 | 1.0 | 42.0 | 42.0 | 0.0 | 0.0 | 0.0 | 0.0 | 0.0 | 0.0 | 1.0 |
| 1700000004.0 | 1.0 | 36.0 | 36.0 | 1.0 | 0.0 | 1.0 | 0.0 | 1.0 | 0.0 | 1.0 |

### Phase 2 (`data/processed/train_features.csv` benign & `test_features.csv` Portmap attack)
| Source | `window_start` | `packet_count` | `total_bytes` | `average_packet_size` | `tcp_packet_count` | `udp_packet_count` | `unique_source_ips` | `unique_destination_ports` | `tcp_ratio` | `udp_ratio` | `protocol_diversity` |
|---|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| Day 1 Benign | 1543669553.0 | 635.0 | 205200.0 | 323.15 | 623.0 | 12.0 | 2.0 | 5.0 | 0.981 | 0.019 | 2.0 |
| Day 1 Benign | 1543669570.0 | 8.0 | 516.0 | 64.50 | 0.0 | 8.0 | 1.0 | 1.0 | 0.000 | 1.000 | 1.0 |
| Day 1 Benign | 1543669617.0 | 10.0 | 111.0 | 11.10 | 10.0 | 0.0 | 2.0 | 2.0 | 1.000 | 0.000 | 1.0 |
| Day 2 Portmap | 1541236699.0 | 80.0 | 0.0 | 0.00 | 0.0 | 0.0 | 1.0 | 1.0 | 0.000 | 0.000 | 1.0 |
| Day 2 Portmap | 1541236711.0 | 6.0 | 36.0 | 6.00 | 6.0 | 0.0 | 1.0 | 1.0 | 1.000 | 0.000 | 1.0 |

---

## 5. Identified Compatibility Issues & Recommended Minimal Action

1. **Issue 1 — Wire Bytes vs. Payload Bytes (No code bug, cross-source domain shift):** Phase 1 records Ethernet/IP/L4 headers in `packet_size`, while CIC-DDoS2019 records L4 payload bytes only. True resolution would require training on raw PCAPs rather than CICFlowMeter CSVs (or adding an approximate header offset to flow bytes, which is heuristic and imperfect).
2. **Issue 2 — Flow-Start Time Bucketing:** Long-lived flows in CICFlowMeter dump all packet/byte counts into a single `1s` bucket (`Timestamp`), whereas `packets.csv` distributes packets across actual arrival seconds.
3. **Issue 3 — Port `0` on `Protocol == 0` Flows:** In `extract_features_from_flows()`, `Destination Port == 0` on non-TCP/UDP flows (`Protocol == 0`) was counted as `unique_destination_ports = 1.0`, whereas Phase 1 leaves ports empty for ICMP/ARP (`0.0`).
4. **Issue 4 — Collinear Pairs at `window_seconds = 1.0`:** `packets_per_second == packet_count` and `bytes_per_second == total_bytes`.

### Recommendation
- **Option A (Recommended — Preserve Frozen Phase 2 Baseline):** Keep the existing trained model and `13`-feature pipeline untouched so the frozen Phase 2 evaluation baseline (`Precision = 0.6449`, `Recall = 0.1533`, `F1 = 0.2478`, `FPR = 0.0793`) remains intact, proceed to Milestone 2–7, and document the wire-vs-payload and flow-bucketing differences honestly as Phase 3 limitations.
- **Option B (If retraining is desired):** Fix Issue 3 in `extract_features_from_flows()` (ignore `Destination Port == 0` when `Protocol` is not `6` or `17`) and/or adjust byte/feature definitions, then retrain and re-evaluate Phase 2 before proceeding.
