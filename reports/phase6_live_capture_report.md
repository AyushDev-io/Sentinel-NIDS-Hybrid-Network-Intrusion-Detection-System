# Phase 6 Live Capture Report

## 1. Environment & Driver Probe Results
Inspected directly on the Windows 11 host via `probe_capture_capabilities()` in [python/live_capture.py](file:///c:/Users/AYUSH/Desktop/New%20folder%20(4)/python/live_capture.py) and `.\build\pcap_analyzer.exe --probe-npcap`:
- **Active NIC:** `Wi-Fi` (`Realtek RTL8822CE 802.11ac PCIe Adapter`, IPv4 `192.168.1.35`).
- **Npcap Driver (`wpcap.dll`):** **Not installed** (`npcap_installed: false`; `pcap_analyzer.exe --probe-npcap` exited `2` with `Npcap runtime (wpcap.dll): NOT AVAILABLE`).
- **Administrator Privileges (`IsUserAnAdmin`):** **`False`** (`SIO_RCVALL` raw socket attempt returned `PermissionError(10013)`).
- **Selected Mode on Host:** `fallback_pcap_stream` (`PcapReplayStreamSource`).

> **Honest Scope Statement:** Live NIC sniffing (`npcap_live` / `raw_socket_live`) is implemented and dynamically probed, **but could not be executed against live NIC traffic in this environment** because Npcap is not installed and the shell lacks Administrator elevation. Live-mode packet parsing, bounded queueing, and transient-error recovery were verified via unit/integration tests and fallback `.pcap` streaming.

---

## 2. Capture Backends & Safeguards (`python/live_capture.py`)
1. **`NpcapCaptureSource`:** Uses Python `ctypes` bindings (`pcap_findalldevs`, `pcap_open_live`, `pcap_next_ex`, `pcap_datalink`, `pcap_breakloop`, `pcap_close`) against `C:\Windows\System32\Npcap\wpcap.dll`, requiring no compile-time SDK headers.
2. **`WindowsRawSocketCaptureSource`:** Uses `socket.AF_INET`, `socket.SOCK_RAW`, `socket.IPPROTO_IP` with `SIO_RCVALL` when running elevated as Administrator.
3. **`PcapReplayStreamSource` (Fallback):** Streams classic `.pcap` recordings packet-by-packet through the identical bounded `queue.Queue(maxsize=8192)` consumer interface.
4. **Bounded Queue & Recovery:**
   - On queue saturation, `_enqueue()` drops the oldest queued packet (`packets_dropped += 1`) rather than allowing unbounded RAM growth.
   - Capture loop errors increment `capture_errors` and `recoveries` and retry with exponential backoff until `stop()` is signaled.
   - Graceful shutdown sets `threading.Event` and calls `pcap_breakloop` / `socket.close()` + `join()`.
