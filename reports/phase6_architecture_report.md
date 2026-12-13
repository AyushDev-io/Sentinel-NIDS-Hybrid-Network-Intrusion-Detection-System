# Phase 6 Architecture Report

## 1. System Architecture Overview
Phase 6 extends the offline NIDS (Phases 1–5) into a modular, real-time-capable passive streaming architecture while keeping all Phase 1–5 offline CLI, SQLite, and `v1_window` / `v2` ML paths intact.

```text
[Packet Capture Abstraction: python/live_capture.py]
   ├── NpcapCaptureSource (ctypes dynamic load of C:\Windows\System32\Npcap\wpcap.dll)
   ├── WindowsRawSocketCaptureSource (AF_INET/SOCK_RAW + SIO_RCVALL when elevated)
   └── PcapReplayStreamSource (Fallback bounded stream from classic .pcap)
          │
          ▼  (Bounded queue.Queue, drop-oldest on overflow — zero unbounded buffering)
[Incremental Streaming Pipeline: python/streaming_pipeline.py]
   ├── StreamingWindowBuffer (configurable window_seconds & slide_seconds)
   ├── Out-of-order watermark (lateness_watermark_seconds) + open-window cap
   └── Graceful shutdown flush (flushes remaining incomplete windows)
          │
          ▼
[Three-Layer Detection Architecture: python/multilevel_detector.py]
   ├── Layer 1 (FlowLevelDetector): per-flow TCP flag combos, SYN floods, micro-bursts
   ├── Layer 2 (WindowLevelDetector): Phase 2 IsolationForest + Phase 4/5 behavioral rules
   └── Layer 3 (TemporalSourceCorrelator): cross-window slow port scans & persistent sources
          │
          ▼
[Reliability & Telemetry Layer: python/reliability.py]
   ├── PASSIVE_MODE_ONLY = True (strictly passive; no traffic blocking)
   ├── calibrate_confidence(), SourceReputationTracker (LRU + decay), AlertSuppressionCache
   └── write_live_status_snapshot() -> reports/live_status.json + Windows ctypes RSS/CPU
          │
          ├──▶ [SQLite Alert Persistence: python/alert_storage.py -> data/alerts.db]
          ├──▶ [Structured JSON Logs & Stats: python/monitoring.py -> logs/nids.log]
          └──▶ [Monitoring Dashboard: python/dashboard.py -> http://127.0.0.1:8080]
```

---

## 2. C++ Packet Analyzer Enhancements (`cpp/`)
- [cpp/src/pcap_reader.cpp](file:///c:/Users/AYUSH/Desktop/New%20folder%20(4)/cpp/src/pcap_reader.cpp) now extracts TCP control flags (`FIN`, `SYN`, `RST`, `PSH`, `ACK`, `URG`) when the TCP header length is `>= 14` bytes.
- [cpp/src/traffic_analyzer.cpp](file:///c:/Users/AYUSH/Desktop/New%20folder%20(4)/cpp/src/traffic_analyzer.cpp) preserves the default 10-column `v1` `packets.csv` and adds `--schema v2` (`18` columns including `tcp_flags`, individual flag bits, and `fwd`/`bwd`/`unknown` flow direction).
- [cpp/src/main.cpp](file:///c:/Users/AYUSH/Desktop/New%20folder%20(4)/cpp/src/main.cpp) adds `--probe-npcap` via runtime `LoadLibraryA("wpcap.dll")`.
