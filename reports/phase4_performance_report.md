# Phase 4 Performance & Optimization Report

## 1. Optimization Summary
To improve scalability and reduce redundant processing and peak memory consumption without modifying the Phase 2 model behavior, the following optimizations were implemented in Milestone 2:

1. **Mtime-Keyed Model & Preprocessor Caching ([python/predict.py](file:///c:/Users/AYUSH/Desktop/New%20folder%20(4)/python/predict.py)):**
   - `load_model_artifacts()` caches the `SimpleImputer + StandardScaler` pipeline, 200-tree `IsolationForest` (`2.32 MB`), and `model_metadata.json` keyed by `(resolved_path, st_mtime_ns...)`.
   - Avoids repeated `joblib.load()` deserialization across consecutive calls while automatically invalidating if artifacts are retrained.
2. **Vectorized Packet Window Feature Extraction ([python/feature_extraction.py](file:///c:/Users/AYUSH/Desktop/New%20folder%20(4)/python/feature_extraction.py)):**
   - Replaced full-DataFrame `.copy()` and multiple `groupby().sum()` passes with column-projected NumPy arrays (`np.unique(..., return_inverse=True, return_counts=True)` + `np.bincount`) for `packet_count`, `total_bytes`, `tcp_packet_count`, and `udp_packet_count`.
   - Avoids copying unused `packets.csv` columns (`packet_index`, `captured_size`, `src_port`, `truncated`).
3. **Chunked Streaming CSV Reader & Column Projection ([python/detect.py](file:///c:/Users/AYUSH/Desktop/New%20folder%20(4)/python/detect.py)):**
   - `detect_from_packets_csv()` validates the CSV header (`nrows=0`), reads strictly `REQUIRED_PACKET_COLUMNS` (`usecols`), and streams in `chunk_size` batches (default `50,000` rows).
   - Chronological boundary windows are carried across chunk boundaries so aggregated `1.0s` windows are 100% exact, raw packet chunks are released immediately after per-window feature/context extraction, and `IsolationForest.decision_function()` runs once on the compact aggregated windows.
   - If out-of-order rows span already-flushed windows across chunks, an automatic fallback runs full-frame aggregation to preserve exactness.
4. **Fast Tuple Iteration in Alert Persistence ([python/main.py](file:///c:/Users/AYUSH/Desktop/New%20folder%20(4)/python/main.py)):**
   - Replaced Pandas `iterrows()` with `itertuples(index=False)` when persisting `ANOMALOUS` alerts.

---

## 2. Measured Benchmark Results
Collected via `.\.venv\Scripts\python.exe python\evaluate.py` (`run_performance_benchmark()`) using `time.perf_counter()` and `tracemalloc` on a `150,000`-row (`10.2 MiB`), `300`-window (`300s`) synthetic `packets.csv`:

| Measurement | Unoptimized / Cold | Optimized / Warm / Chunked | Observed Improvement |
|---|---:|---:|---|
| Artifact Load (`load_model_artifacts`) | `247.958 ms` (cold) | `0.7841 ms` (warm cache) | **~316x faster** on warm calls |
| Peak Traced Python Memory (`150,000` rows) | `44.80 MiB` (`chunk_size=150,100` full load) | `9.08 MiB` (`chunk_size=25,000` streaming) | **79.7% memory reduction (~4.9x lower)** |
| End-to-End Detection Latency (`150,000` rows) | `1,881.21 ms` (full load) | `2,535.61 ms` (chunked `25,000`) | Slight chunking overhead (`+654 ms`) traded for 4.9x lower memory |
| Chunked Streaming Throughput | — | `59,157.4 rows/sec` | Processes `300s` (`5 min`) of `500 pkt/s` traffic in `2.54s` (**~118x faster than real-time**) |

All raw benchmark figures are stored in [reports/phase4_evaluation_data.json](file:///c:/Users/AYUSH/Desktop/New%20folder%20(4)/reports/phase4_evaluation_data.json).

---

## 3. Scalability Notes & Trade-offs
- **Memory vs. Chunk Overhead:** With `chunk_size=25,000`, streaming keeps peak Python traced memory near `9.1 MiB` even as input files grow beyond `150,000` rows, at a modest CSV chunk-concatenation overhead (`~0.65s` on `150k` rows). Default `chunk_size=50,000` keeps single-chunk speed for medium files while bounding memory on multi-million-row PCAP exports.
- **Per-Window `nunique` Cost:** `unique_source_ips`, `unique_destination_ips`, `unique_destination_ports`, and `max_src_dst_ports` still use Pandas `groupby().nunique()`, which dominates per-window CPU cost on large captures.
