# Phase 5 — Milestone 5: Cross-Dataset Validation Report

## 1. Datasets & Schema Compatibility
Executed via [python/cross_dataset_eval.py](file:///c:/Users/AYUSH/Desktop/New%20folder%20(4)/python/cross_dataset_eval.py) ([reports/phase5_cross_dataset_data.json](file:///c:/Users/AYUSH/Desktop/New%20folder%20(4)/reports/phase5_cross_dataset_data.json)):

1. **CIC-DDoS2019 (Day 1 `01-12_UDPLag.csv` + Day 2 `03-11_Portmap.csv`):** Full `88`-column flow records including `Timestamp`, `Source IP`, `Destination IP`, `Protocol`.
2. **CIC-IDS2017 (`c01dsnap/CIC-IDS2017` Hugging Face mirror):**
   - [CICIDS2017_Friday_DDos.csv](file:///c:/Users/AYUSH/Desktop/New%20folder%20(4)/data/raw/CICIDS2017_Friday_DDos.csv): `77,123,859` bytes, `225,745` flows (`DDoS`: `128,027`, `BENIGN`: `97,718`), SHA-256 `6ff1580f5f81c0ae28a26f7631721018577f5f7c5e0feac28b795fcfe7b411ee`.
   - [CICIDS2017_Friday_PortScan.csv](file:///c:/Users/AYUSH/Desktop/New%20folder%20(4)/data/raw/CICIDS2017_Friday_PortScan.csv): `76,906,168` bytes, `286,467` flows (`PortScan`: `158,930`, `BENIGN`: `127,537`), SHA-256 `ca1824c51bfbb7b3c72290a11be04366ba8815878c6a1cc5c44cb1cee269e99b`.

### Compatibility Limitation
The public `MachineLearningCVE` edition of **CIC-IDS2017** omits `Timestamp`, `Source IP`, `Destination IP`, and `Protocol`. Therefore, cross-dataset experiments between CIC-DDoS2019 and CIC-IDS2017 were evaluated strictly on the **`v2_flow_rich` (`28`-feature)** flow schema shared identically across both datasets, while `1.0s` window and protocol breakdowns were evaluated on CIC-DDoS2019.

---

## 2. Cross-Dataset Results (`v2_flow_rich`, `28` Features)

### A. Train on CIC-DDoS2019 (`Day 1 + Day 2`) -> Test on Unseen CIC-IDS2017
| Model | CIC-IDS2017 Target | Accuracy | Precision | Recall | F1-score | FPR |
|---|---|---:|---:|---:|---:|---:|
| `HistGradientBoosting` (supervised) | `Friday_DDoS` (`225,745` flows) | `0.5434` | `0.7377` | `0.3025` | `0.4291` | `0.1409` |
| `IsolationForest` (benign-only) | `Friday_DDoS` (`225,745` flows) | **`0.6955`** | **`0.7862`** | **`0.6361`** | **`0.7032`** | `0.2266` |
| `HistGradientBoosting` (supervised) | `Friday_PortScan` (`286,467` flows) | `0.3447` | `0.0002` | `0.0000` | `0.0001` | `0.2258` |
| `IsolationForest` (benign-only) | `Friday_PortScan` (`286,467` flows) | `0.4171` | `0.0148` | `0.0008` | `0.0015` | `0.0641` |

### B. Reverse: Train on CIC-IDS2017 (`Friday_DDoS + PortScan`) -> Test on Unseen CIC-DDoS2019
| Model | CIC-DDoS2019 Target | Accuracy | Precision | Recall | F1-score | FPR |
|---|---|---:|---:|---:|---:|---:|
| `HistGradientBoosting` (supervised) | `Day 2 Portmap` (`191,694` flows) | `0.0247` | `0.4167` | `0.0000` | `0.0001` | `0.0015` |
| `IsolationForest` (benign-only) | `Day 2 Portmap` (`191,694` flows) | **`0.8268`** | **`0.9992`** | **`0.8231`** | **`0.9026`** | **`0.0251`** |
| `HistGradientBoosting` (supervised) | `Day 1 UDPLag` (`370,605` flows) | `0.0100` | `0.0000` | `0.0000` | `0.0000` | `0.0003` |
| `IsolationForest` (benign-only) | `Day 1 UDPLag` (`370,605` flows) | `0.0790` | `0.9964` | `0.0699` | `0.1307` | `0.0251` |

---

## 3. Protocol, Low-Rate, and Benign Traffic Evaluations (CIC-DDoS2019)

- **Protocol-Specific Breakdown (`Day 1 -> Day 2 Portmap`, `HistGradientBoosting v2_flow_rich`):**
  - `TCP` (`534` low-rate attack flows, `2,823` benign): **`Attack Recall = 0.5824`**, **`Benign FPR = 0.0046`**.
  - `UDP` (`186,405` attack flows, `1,848` benign): **`Attack Recall = 0.8756`**, **`Benign FPR = 0.0011`**.
  - `Proto_0` (`21` attack flows, `63` benign): `Attack Recall = 0.0000`, `Benign FPR = 0.0000`.
- **Low-Rate Window Evaluation (`Phase 5 Adaptive Hybrid v2_window_rich` on Day 2):**
  - Low-rate windows (`packet_count <= 20`, `300` windows): **`203 / 300` detected (`0.6767` recall)**.
  - High-rate windows (`packet_count > 20`, `150` windows): **`110 / 150` detected (`0.7333` recall)**.
- **Pure Benign Cross-Dataset Evaluation (`225,255` CIC-IDS2017 benign flows):**
  - CIC-DDoS2019-trained `HistGradientBoosting`: `FPR = 0.1890`.
  - CIC-DDoS2019-trained `IsolationForest` (benign-only): `FPR = 0.1346`.

---

## 4. Key Scientific Takeaways
1. **Supervised models struggle across radically different dataset traffic regimes:** CIC-IDS2017 `DDoS` (multi-second TCP/HTTP LOIC flows) and `PortScan` differ fundamentally from CIC-DDoS2019 microsecond UDP/ACK reflection floods, causing supervised `HistGradientBoosting` cross-dataset recall to drop (`0.3025` forward, `0.0000` reverse).
2. **Benign-only `IsolationForest` on rich `v2_flow_rich` features generalizes strongly when trained on a rich benign baseline:** Trained on `50,000` CIC-IDS2017 benign flows, it detected **`82.31%` (`153,880 / 186,960`)** of CIC-DDoS2019 `Portmap` at **`2.51%` FPR** (`119 / 4,734`).
3. **Single-flow features cannot detect `PortScan` (`0.0008` recall):** Each `SYN` probe looks harmless individually; `PortScan` requires multi-flow / window-level aggregation (`unique_destination_ports` per `src_ip` in Phase 4/5 behavioral rules), validating the hybrid multi-layer design.
