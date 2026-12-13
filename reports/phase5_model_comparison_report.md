# Phase 5 — Milestone 3 & 4: Model Comparison & Adaptive Detection Report

## 1. Experimental Setup & Anti-Leakage Protocol
All models were evaluated under strict cross-day separation using reproducible `random_state=42`:
- **Training Set:** Day 1 (`01-12_UDPLag.csv`: `153` benign + `1,011` attack windows; or `3,705` benign + `37,050` sampled attack flows for flow models).
- **Held-Out Test Set:** Day 2 (`03-11_Portmap.csv`: `929` windows [`479` benign, `450` attack]; `191,694` flows [`4,734` benign, `186,960` attack]). `Portmap` is an **unseen attack family** not present in Day 1.
- **Adaptive Threshold Calibration:** The `Phase 5 Adaptive Hybrid Ensemble` threshold (`ml_prob_threshold = 0.80`, `ml_soft_floor = 0.68`, `temporal_boost = 0.14`) was calibrated strictly on **Day 1 5-fold Stratified OOF CV** (`v2_window_rich` OOF `FPR = 0.0327`, `Recall = 0.9258`, `F1 = 0.9590`) with zero Day 2 tuning.
- **Library Availability Note:** `xgboost` and `lightgbm` are not installed in `.venv` (`Python 3.14.6`); `scikit-learn` `HistGradientBoostingClassifier` and `GradientBoostingClassifier` were evaluated as the gradient-boosted tree baselines.

Raw output archive: [reports/phase5_model_comparison_raw.json](file:///c:/Users/AYUSH/Desktop/New%20folder%20(4)/reports/phase5_model_comparison_raw.json).

---

## 2. Window-Level Model Comparison (Day 1 -> Held-Out Day 2, `929` Windows)

| Model / Detector | Accuracy | Precision | Recall / Det. Rate | F1-score | FPR | TP | FP | FN |
|---|---:|---:|---:|---:|---:|---:|---:|---:|
| Phase 2 Baseline IsolationForest (`v1_window`, `13f`) | `0.5490` | `0.6449` | `0.1533` | `0.2478` | `0.0793` | `69` | `38` | `381` |
| Phase 4 Hybrid (`v1_window` + Rules) | `0.5565` | `0.6900` | `0.1533` | `0.2509` | `0.0647` | `69` | `31` | `381` |
| Improved IsolationForest (`v2_common_window`, `26f`) | `0.5856` | `0.6946` | `0.2578` | `0.3760` | `0.1065` | `116` | `51` | `334` |
| Improved IsolationForest (`v2_window_rich`, `35f`) | `0.5501` | `0.6250` | `0.1778` | `0.2768` | `0.1002` | `80` | `48` | `370` |
| RandomForest (`v2_common_window`, `26f`) | `0.7815` | `0.8402` | `0.6778` | `0.7503` | `0.1211` | `305` | `58` | `145` |
| GradientBoosting (`v2_common_window`, `26f`) | `0.7664` | `0.7678` | `0.7422` | `0.7548` | `0.2109` | `334` | `101` | `116` |
| HistGradientBoosting (`v2_common_window`, `26f`) | `0.7847` | `0.8173` | `0.7156` | `0.7630` | `0.1503` | `322` | `72` | `128` |
| RandomForest (`v2_window_rich`, `35f`) | `0.8450` | `0.8509` | `0.8244` | `0.8375` | `0.1357` | `371` | `65` | `79` |
| HistGradientBoosting (`v2_window_rich`, `35f`) | `0.8450` | `0.8462` | `0.8311` | `0.8386` | `0.1420` | `374` | `68` | `76` |
| Phase 5 Adaptive Hybrid Ensemble (`v2_common_window`, `26f`) | `0.7707` | `0.8692` | `0.6200` | `0.7237` | `0.0877` | `279` | `42` | `171` |
| **Phase 5 Adaptive Hybrid Ensemble (`v2_window_rich`, `35f`)** | **`0.8170`** | **`0.9046`** | **`0.6956`** | **`0.7864`** | **`0.0689`** | **`313`** | **`33`** | **`137`** |

### Selection Rationale
- Standalone `HistGradientBoosting (35f)` hits the highest raw recall (`0.8311`, `76` FNs), **but** at `prob=0.50` doubles the benign false-positive rate (`FPR = 0.1420`, `68` FPs vs. Phase 4's `31` FPs).
- **Phase 5 Adaptive Hybrid Ensemble (`v2_window_rich`, `35f`)** delivers the best operational trade-off:
  - **False negatives reduced by `64.0%`** (`381 -> 137`).
  - **Recall increased `4.54x`** (`0.1533 -> 0.6956`, `+54.23` percentage points).
  - **Precision jumped from `0.6900` to `0.9046`** (`+21.46` percentage points) and **F1 from `0.2509` to `0.7864`**.
  - **FPR held at `0.0689` (`33/479` FPs)** — virtually identical to Phase 4 (`0.0647`) and **lower** than Phase 2 (`0.0793`).
- On `packet_count <= 20` low-rate Day 2 attack windows (`300` windows), Phase 5 Adaptive Hybrid detected **`203 / 300` (`0.6767` recall)**.

---

## 3. Flow-Level Model Comparison (Day 1 -> Held-Out Day 2, `191,694` Flows)

| Model (`v2_flow_rich`, `28f`) | Accuracy | Precision | Recall | F1-score | FPR | TP | FP | FN |
|---|---:|---:|---:|---:|---:|---:|---:|---:|
| IsolationForest (`benign-only`) | `0.7616` | `0.9981` | `0.7570` | `0.8610` | `0.0566` | `141,528` | `268` | `45,432` |
| RandomForest | `0.0365` | `0.9939` | `0.0122` | `0.0241` | `0.0030` | `2,279` | `14` | `184,681` |
| **HistGradientBoosting** | **`0.9287`** | **`0.9999`** | **`0.9269`** | **`0.9620`** | **`0.0019`** | **`173,294`** | **`9`** | **`13,666`** |

- **Why RandomForest failed on Day 2 flows (`0.0122` recall) while HistGradientBoosting achieved `0.9269`:** Day 1 `UDP-lag` flows had median `Packet Length Mean = 0.0 B`, whereas Day 2 `Portmap` UDP flows had `Packet Length Mean = 229.0 B`. RandomForest over-relied on `packet_length_mean == 0` splits, whereas `HistGradientBoosting` generalized via `flow_duration_us`, `flow_packets_per_sec`, `packet_length_std == 0`, and `down_up_ratio` with only **`9` false positives out of `4,734` benign flows (`FPR = 0.0019`)**.
