# Phase 5 — Milestone 2: Feature Engineering Report

## 1. Versioned Schema Architecture
To improve detection of microsecond bursts, uniform-size probes, and low-rate attacks while keeping the frozen Phase 2 `v1_window` (`13`-feature) artifacts intact, [python/feature_engineering_v2.py](file:///c:/Users/AYUSH/Desktop/New%20folder%20(4)/python/feature_engineering_v2.py) defines explicit versioned schemas (`get_schema_columns(schema_version)`):

| Schema Version | Feature Count | Supported Data Sources | Purpose |
|---|---:|---|---|
| `v1_window` | `13` | Phase 1 `packets.csv` + CIC-DDoS2019 | Frozen Phase 2/3/4 baseline compatibility |
| `v2_common_window` | `26` | Phase 1 `packets.csv` + CIC-DDoS2019 | Cross-source `1.0s` window features (packet sizes, IATs, subflow rates, 3-window rolling context) |
| `v2_window_rich` | `35` | CIC-DDoS2019 (flow CSVs with L4 flags) | `v2_common_window` + TCP flag counts/ratios, directional ratio, zero-variance flow ratio |
| `v2_flow_rich` | `28` | CIC-DDoS2019 + CIC-IDS2017 (`MachineLearningCVE`) | Flow-level cross-dataset evaluation (zero IP, Timestamp, Source Port, or `Inbound` leakage) |

---

## 2. Features Added & Data Support Justification

### A. `v2_common_window` (`13` new features added to `v1_window`)
Supported by **both** Phase 1 `packets.csv` (using packet `timestamp`, `packet_size`, and `(src_ip, dst_ip, dst_port, protocol)` subflow spans) **and** CICFlowMeter flow CSVs:
- **Packet size distribution:** `min_packet_size`, `max_packet_size`, `packet_size_std`. Captures uniform-size flood/probe packets (`packet_size_std == 0.0` vs. benign `~14–16 B`).
- **Flow/Subflow duration & burst velocity:** `mean_flow_duration_us`, `min_flow_duration_us`, `mean_flow_packets_per_sec`, `max_flow_packets_per_sec`. Preserves microsecond burst speeds (`11,905–2,000,000 pkt/s`) previously lost in `1.0s` totals.
- **Inter-arrival time (IAT) statistics:** `iat_mean_us`, `iat_std_us`, `iat_min_us`. Captures sub-millisecond automated bursts vs. human/normal interactive spacing.
- **Causal multi-window temporal context (`3`-window sliding window):** `rolling_3w_packet_mean`, `rolling_3w_pps_ratio`, `rolling_3w_port_delta`. Captures multi-second escalations and port-scan ramps.

### B. `v2_window_rich` (`9` additional features for flow CSVs with TCP flags)
Added only when CICFlowMeter flag columns are present (Phase 1 `pcap_analyzer.exe` does not export TCP flags, so `v2_common_window` handles `packets.csv` without modifying Phase 1 C++ output):
- `syn_flag_count`, `ack_flag_count`, `rst_flag_count`, `psh_flag_count`, `fin_flag_count`, `syn_to_ack_ratio`, `down_up_ratio`, `zero_std_flow_ratio`, `flow_count_in_window`.

### C. `v2_flow_rich` (`28` features for CIC-DDoS2019 <-> CIC-IDS2017)
- Includes flow duration, forward/backward packet & byte totals/rates, `down_up_ratio`, `bwd_fwd_pkt_ratio`, packet length min/max/mean/std, `zero_pkt_len_std_flag`, `flow_iat_{mean,std,max,min}`, and `FIN/SYN/RST/PSH/ACK` counts + `syn_to_ack_ratio`.
- **Leakage prevention:** Strictly excludes `Source IP`, `Destination IP`, `Timestamp`, `Source Port`, `Destination Port`, and `Inbound`.

---

## 3. Measured Impact of Feature Engineering Alone
Holding the unsupervised `IsolationForest` paradigm fixed (`Day 1 benign -> Day 2`), expanding from `v1_window` (`13f`) to `v2_common_window` (`26f`) increased Day 2 recall from **`0.1533` (`69/450`) to `0.2578` (`116/450`)** (`F1: 0.2478 -> 0.3760`), and moving to `v2_flow_rich` (`28f`) increased unsupervised `IsolationForest` recall on Day 2 (`191,694` flows) to **`0.7570`** (`F1 = 0.8610`, `FPR = 0.0566`).
