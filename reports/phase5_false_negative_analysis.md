# Phase 5 — Milestone 1: False Negative Investigation

## 1. Executive Summary
Across Phase 2–4 evaluations, the `13`-feature `1.0s`-window Isolation Forest (and Phase 4 hybrid rules built on top of those window totals) achieved strong precision (`0.6900` on Day 2) and low false-positive rate (`0.0647`), but suffered severe false-negative rates on real CIC-DDoS2019 captures:
- **Held-out Day 2 (`03-11_Portmap`, `450` attack windows):** `381` false negatives (**`84.67%` FN rate**, `Recall = 0.1533`).
- **Unseen Day 1 `WebDDoS` (`83` attack windows):** `81` false negatives (**`97.59%` FN rate**, `Recall = 0.0241`).
- **Unseen Day 1 `UDP-lag` (`782` attack windows):** `346` false negatives (**`44.25%` FN rate**, `Recall = 0.5575`).
- **Unseen Day 1 mixed `UDP-lag,WebDDoS` (`146` attack windows):** `89` false negatives (**`60.96%` FN rate**, `Recall = 0.3904`).

Root-cause investigation of both the `1.0s` window CSVs and the underlying `88`-column raw CICFlowMeter records reveals **four structural causes** for these misses.

---

## 2. Quantitative Comparison: Missed Attacks vs. Benign Traffic

### A. Day 2 (`03-11_Portmap`) `1.0s` Window Medians
| Cohort | Count | `packet_count` | `total_bytes` | `average_packet_size` | `unique_destination_ports` | `tcp_ratio` | `udp_ratio` | `attack_flow_count` | `anomaly_score` |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| `BENIGN` (True Negatives) | `448` | `22.0` | `339.0` | `18.96` | `2.0` | `1.000` | `0.000` | `0` | `+0.1841` |
| `BENIGN` (False Positives) | `31` | `958.0` | `359,182.0` | `338.99` | `4.0` | `0.910` | `0.085` | `0` | `-0.0652` |
| `Portmap` (True Positives) | `69` | `518.0` | `23,104.0` | `435.48` | `7.0` | `0.000` | `1.000` | `10` | `-0.0312` |
| **`Portmap` (False Negatives)** | **`381`** | **`8.0`** | **`196.0`** | **`14.86`** | **`1.0`** | **`1.000`** | **`0.000`** | **`1`** | **`+0.1674`** |

### B. Day 2 False-Negative Breakdown (`381` missed windows)
- **By protocol:** `215` pure TCP (`tcp_ratio == 1.0`), `81` pure UDP (`udp_ratio == 1.0`), `85` mixed/other.
- **By rate/density:** `280` (`73.5%`) have `packet_count <= 20`, and `304` (`79.8%`) contain `attack_flow_count <= 2`.

### C. Day 1 (`01-12_UDPLag`) False-Negative `1.0s` Window Medians
| Attack Label | Total | TP | FN | FN `packet_count` | FN `total_bytes` | FN `avg_pkt_size` | FN `tcp_ratio` | FN `udp_ratio` | FN `attack_flow_count` | FN `anomaly_score` |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| `UDP-lag` | `782` | `436` | `346` | `16.0` | `5,632.0` | `288.46` | `0.646` | `0.286` | `2` | `+0.0790` |
| `UDP-lag,WebDDoS` | `146` | `57` | `89` | `30.0` | `7,198.0` | `292.16` | `0.765` | `0.229` | `4` | `+0.1191` |
| `WebDDoS` | `83` | `2` | `81` | `12.0` | `0.0` | `0.00` | `1.000` | `0.000` | `2` | `+0.2474` |

---

## 3. Underlying Flow-Level Evidence (Raw 88-Column CICFlowMeter Inspection)

Inspecting raw `01-12_UDPLag.csv` (`370,605` flows) and `03-11_Portmap.csv` (`191,694` flows) exposes why the missed attacks look invisible in `v1_window` (`13` features) yet are sharply separable when intra-flow timing, size distribution, and flags are retained:

| Cohort (Raw Flows) | Flows | Median `Flow Duration` (µs) | Median `Flow Packets/s` | Median `Flow IAT Mean` (µs) | Median `Packet Length Mean` (B) | Median `Packet Length Std` (B) | Median `ACK Flag Count` | Median `Down/Up Ratio` |
|---|---:|---:|---:|---:|---:|---:|---:|---:|
| Day 1 `BENIGN` | `3,705` | `20,685.0` | `193.5` | `6,888.7` | `46.2` | `16.01` | `0.0` | `1.0` |
| Day 2 `BENIGN` | `4,734` | `21,008.5` | `190.8` | `6,975.3` | `43.2` | `14.43` | `0.0` | `1.0` |
| Day 2 `Portmap` (TCP) | `534` | **`210.5`** | **`17,133.3`** | **`99.5`** | `6.0` | **`0.00`** | **`1.0`** | `1.0` |
| Day 2 `Portmap` (UDP) | `186,405` | **`1.0`** | **`2,000,000.0`** | **`1.0`** | `229.0` | **`0.00`** | `0.0` | **`0.0`** |
| Day 1 `WebDDoS` (TCP) | `439` | **`173.0`** | **`11,904.8`** | **`166.0`** | `0.0` | **`0.00`** | `0.0` | `1.0` |
| Day 1 `UDP-lag` | `366,461` | **`1.0`** | **`2,000,000.0`** | **`1.0`** | `0.0` | **`0.00`** | **`1.0`** | **`0.0`** |

---

## 4. Root Causes of False Negatives

1. **Microsecond Burst Dilution by `1.0s` Window Averaging:**
   - Individual `Portmap` TCP flows (`534` flows) and `WebDDoS` flows (`439` flows) last `173–211 µs` and transmit at `11,905–17,133 pkt/s`, which is **60–90x faster** than benign flows (`~191 pkt/s`).
   - When only `1–2` such flows land inside a `1.0s` window and `v1_window` divides `packet_count / 1.0`, the apparent rate collapses to `6–12 pkt/s`, completely erasing the burst velocity.
2. **Discarded Intra-Flow & Packet-Distribution Signals:**
   - Phase 2 `FLOW_USECOLS` only loaded `12` of `88` columns, dropping `Flow IAT Mean/Std/Min/Max`, `Packet Length Min/Max/Mean/Std`, `Flow Packets/s`, `Down/Up Ratio`, and TCP flag counts (`SYN`, `ACK`, `RST`, `PSH`, `FIN`).
   - Every attack class exhibits near-zero packet size variance (`median Packet Length Std = 0.0` vs. benign `14.4–16.0 B`) and distinct flag/direction ratios (`ACK=1.0` or `Down/Up=0.0`).
3. **Dataset Window Composition (`186,405` UDP flows concentrated in `69` dense seconds vs. `534` TCP / low-rate flows spread over `381` quiet seconds):**
   - In `03-11_Portmap.csv`, `99.7%` of attack flows (`186,405` UDP flows) arrive in a short ~`70s` burst (already detected), whereas the remaining `~381` attack windows contain sparse background/control flows (`Portmap` TCP or isolated single-flow UDP probes) that resemble normal `1.0s` totals.
   - Similarly, `81` of `381` Day 2 FNs are low-rate pure-UDP windows (`attack_flow_count <= 2`), and `346` Day 1 `UDP-lag` FNs occur where mixed benign/low-rate attack flows lower `1.0s` packet counts (`median = 16.0`).
4. **Limitations of Benign-Only Unsupervised Isolation Forest (`153` training windows):**
   - Training an unsupervised `IsolationForest` solely on `153` Day 1 benign windows detects extreme high-volume outliers (`packet_count >= 500`), while low-count attack windows sit inside the dense central region of the benign tree distribution (`anomaly_score = +0.079` to `+0.247`), and lowering the anomaly threshold indiscriminately would inflate benign false positives (`31` already occur on legitimate high-rate benign TCP bursts).

---

## 5. Actionable Recommendations for Milestones 2–4
1. **Versioned `v2` Feature Schemas (`Milestone 2`):** Add packet-size distribution (`min/max/std`), inter-arrival time (`IAT mean/std/min`), burst velocity (`mean/max flow_packets_per_sec`, `flow_duration`), temporal `3`-window rolling ratios, and (for flow-rich datasets) TCP flag & direction ratios—while preserving `v1_window` (`13` features) intact.
2. **Supervised & Hybrid Ensemble Comparison (`Milestone 3`):** Evaluate tuned Isolation Forest, Random Forest, Gradient Boosting (`HistGradientBoostingClassifier`), behavioral rules, and a hybrid ensemble under strict cross-day (`Day 1 -> Day 2`) and cross-dataset (`CIC-DDoS2019 <-> CIC-IDS2017`) splits with zero IP/Timestamp/Inbound leakage.
3. **Adaptive Thresholding & Temporal Correlation (`Milestone 4`):** Combine ML confidence scores with attack-specific thresholds and sliding-window behavioral correlation so repeated micro-bursts are caught without triggering single-window benign spikes.
