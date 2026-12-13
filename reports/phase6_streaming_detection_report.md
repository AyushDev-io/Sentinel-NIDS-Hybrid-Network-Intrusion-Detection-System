# Phase 6 Streaming Detection & Multi-Layer Report

## 1. Streaming Window Pipeline (`python/streaming_pipeline.py`)
`StreamingWindowBuffer` ingests `CapturedPacket` events incrementally:
- **Sliding & Tumbling Windows:** Supports configurable `window_seconds` and `slide_seconds` (`slide_seconds <= window_seconds`). Every packet is assigned to all open `[w, w + window_seconds)` buckets covering `pkt.timestamp`.
- **Out-of-Order Handling:** `lateness_watermark_seconds` (default `0.5s`) keeps recent buckets open so slightly out-of-order packets land in their true time window and are sorted before IAT calculation. Packets arriving after a window closes are counted in `late_packets_dropped` rather than corrupting finalized windows.
- **Incomplete Window Management:** On shutdown (`flush_ready(force=True)`), any partial open buckets are flushed with `incomplete_window=True`.
- **Bounded Memory:** `max_open_windows` (default `256`) and `max_subflows` (`2048` per bucket) evict oldest open buckets under adversarial timestamp skew.

---

## 2. Three-Layer Detection Architecture (`python/multilevel_detector.py`)

| Layer | Class | Detection Scope |
|---|---|---|
| **Layer 1 (Flow)** | `FlowLevelDetector` | Individual subflow abnormal flags (`SYN+FIN`, Xmas `FIN+PSH+URG`), SYN-without-ACK floods (`SYN >= 15, ACK == 0`), high-rate single-flow floods (`pkts >= 100, pps >= 1000`), and uniform zero-variance micro-bursts. |
| **Layer 2 (Window)** | `WindowLevelDetector` | `1.0s` / configurable window scoring using frozen Phase 2 `IsolationForest` (fast `1x13` NumPy path) + Phase 4/5 behavioral rules (`DOS_FLOOD`, `PORT_SCAN`, `BRUTE_FORCE`, `ANOMALOUS_BEHAVIOR`). |
| **Layer 3 (Temporal/Source)** | `TemporalSourceCorrelator` | Multi-window slow port scans (`>= 12` cumulative ports across `<= 5` windows), repeated auth-port bursts (`>= 20` packets), and persistent suspicious sources (`flagged_in_win` + `>= 2` flagged windows). |

### Observed Three-Layer Verification (`evaluate.py --phase6-perf`)
Results on a simulated 10-second `.pcap` stream (`reports/phase6_performance_data.json`):
- `1700005000..5003` (`BENIGN`, 4 windows): `4 / 4` classified `NORMAL` (`active_layers: []`).
- `1700005004` (`L1_SYN_FLOOD`, 20 SYN-only packets): caught by **`["L1_FLOW"]`** -> `DOS_FLOOD` (`CRITICAL`, `confidence=0.93`).
- `1700005005..5008` (`L3_SLOW_SCAN`, 4 ports/sec for 4s): first 2 windows `NORMAL`, windows 3 & 4 caught by **`["L3_CORRELATION"]`** -> `PORT_SCAN` (`MEDIUM`, `confidence=0.88`).
- `1700005009` (`L2_DOS_FLOOD`, 1,500 UDP packets): caught by **`["L1_FLOW", "L2_WINDOW"]`** consensus -> `DOS_FLOOD` (`CRITICAL`, `confidence=0.96`).
