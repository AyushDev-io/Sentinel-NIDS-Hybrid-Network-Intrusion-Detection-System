# Phase 6 Detection Reliability & Dashboard Report

## 1. Reliability Controls (`python/reliability.py`)
- **Passive-Only Guarantee:** `PASSIVE_MODE_ONLY = True` is enforced across `StreamingDetectionRunner`, `MultiLevelDetector`, and `dashboard.py`; the system performs zero packet injection or firewall blocking.
- **Confidence Calibration (`calibrate_confidence()`):** Combines primary layer score/margin with multi-layer consensus bonuses (`+0.06` per corroborating layer) and elevated source reputation (`+0.15 * risk`, capped at `0.99`).
- **Source Reputation Tracking (`SourceReputationTracker`):** Bounded LRU (`max_sources=4096`) increments risk by severity (`LOW +0.12`, `MEDIUM +0.20`, `HIGH +0.30`, `CRITICAL +0.40`) and decays risk exponentially (`* 0.85`) during benign windows so transient false alarms recover naturally.
- **Duplicate Alert Suppression (`AlertSuppressionCache`):** Bounded `(detection_type, src_ip, dst_ip)` cooldown cache prevents repeated alert flooding during sustained attacks while maintaining SQLite `UNIQUE (source, window_start, window_end)` integrity.
- **Weak Single-Layer FP Guard:** Isolated low-confidence Layer 2 ML anomalies (`conf < 0.60`) from low-reputation sources (`rep < 0.25`) are suppressed to `NORMAL`.
- **Capture Interruption Recovery:** Verified in `test_live_capture_probe_queue_cap_and_interruption_recovery` where an injected capture `OSError` triggered `capture_errors >= 1`, `recoveries >= 1`, and completed all `50` packets.

---

## 2. Real-Data Monitoring Dashboard (`python/dashboard.py`)
Implemented using Python stdlib `ThreadingHTTPServer` (`python python/main.py --dashboard --port 8080`):
- **Endpoints:** `GET /` (auto-refreshing HTML UI), `GET /api/status`, `GET /api/alerts?limit=20`.
- **Actual Data Sources (zero fabricated metrics):**
  - `data/alerts.db` (alert totals, severity & category counts, top source IPs, recent rows)
  - `reports/live_status.json` (capture state, packet/byte throughput, model confidence, suspicious sources)
  - `reports/monitoring_stats.json` (cumulative runs, rows, errors)
  - Windows `kernel32.K32GetProcessMemoryInfo` & `time.process_time()` (real RSS MiB and CPU seconds).
