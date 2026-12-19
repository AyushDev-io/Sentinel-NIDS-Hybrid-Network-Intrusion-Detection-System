"""Milestone 2: Bounded incremental sliding-window streaming detection pipeline."""

from __future__ import annotations

import math
import socket
import threading
import time
from collections import defaultdict, deque
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Callable

import numpy as np

try:
    from python.advanced_detection import AUTH_SENSITIVE_PORTS
    from python.alert_storage import VALID_SEVERITIES, init_alerts_db, save_alert
    from python.common import format_utc_iso, utc_now_iso
    from python.live_capture import BaseCaptureSource, CapturedPacket
    from python.monitoring import log_event, record_run_stats
    from python.multilevel_detector import MultiLevelDetector
    from python.reliability import AlertSuppressionCache, write_live_status_snapshot
except ModuleNotFoundError:
    from advanced_detection import AUTH_SENSITIVE_PORTS
    from alert_storage import VALID_SEVERITIES, init_alerts_db, save_alert
    from common import format_utc_iso, utc_now_iso
    from live_capture import BaseCaptureSource, CapturedPacket
    from monitoring import log_event, record_run_stats
    from multilevel_detector import MultiLevelDetector
    from reliability import AlertSuppressionCache, write_live_status_snapshot


def _discover_local_ips() -> frozenset[str]:
    """Return local host IPv4 addresses plus loopback for honest ingress/egress telemetry."""
    ips: set[str] = {"127.0.0.1", "::1"}
    try:
        for info in socket.getaddrinfo(socket.gethostname(), None, socket.AF_INET):
            ip = str(info[4][0])
            if ip:
                ips.add(ip)
    except OSError:
        pass
    return frozenset(ips)
def _sample_std(count: int, sum_x: float, sum_x_sq: float) -> float:
    """Compute sample standard deviation (ddof=1) from running sum and sum-of-squares."""
    if count <= 1:
        return 0.0
    n = float(count)
    mean_x = sum_x / n
    var_x = max(0.0, (sum_x_sq / (n - 1.0)) - (n / (n - 1.0)) * (mean_x * mean_x))
    return math.sqrt(var_x)


@dataclass
class _SubflowAccum:
    """Lightweight incremental per-(src, dst, dport, proto) accumulator within a window."""

    packets: int = 0
    bytes_total: int = 0
    min_ts: float = math.inf
    max_ts: float = -math.inf
    min_len: int = 10**9
    max_len: int = 0
    sum_len: float = 0.0
    sum_len_sq: float = 0.0
    syn_count: int = 0
    ack_count: int = 0
    rst_count: int = 0
    fin_count: int = 0
    psh_count: int = 0
    urg_count: int = 0
    invalid_flag_packets: int = 0
    src_ip: str = ""
    dst_ip: str = ""
    dst_port: int | None = None
    protocol: str = "OTHER"

    def add(self, pkt: CapturedPacket) -> None:
        self.packets += 1
        sz = max(0, int(pkt.packet_size))
        self.bytes_total += sz
        if pkt.timestamp < self.min_ts:
            self.min_ts = pkt.timestamp
        if pkt.timestamp > self.max_ts:
            self.max_ts = pkt.timestamp
        if sz < self.min_len:
            self.min_len = sz
        if sz > self.max_len:
            self.max_len = sz
        self.sum_len += float(sz)
        self.sum_len_sq += float(sz) * float(sz)
        self.syn_count += int(pkt.syn_flag)
        self.ack_count += int(pkt.ack_flag)
        self.rst_count += int(pkt.rst_flag)
        self.fin_count += int(pkt.fin_flag)
        self.psh_count += int(pkt.psh_flag)
        self.urg_count += int(pkt.urg_flag)
        if pkt.protocol == "TCP" and (
            (pkt.syn_flag and pkt.fin_flag) or (pkt.fin_flag and pkt.psh_flag and pkt.urg_flag)
        ):
            self.invalid_flag_packets += 1


@dataclass
class _WindowBucket:
    """Incremental packet aggregator for a single [window_start, window_end) time bucket."""

    window_start: float
    window_end: float
    packet_count: int = 0
    total_bytes: int = 0
    tcp_packets: int = 0
    udp_packets: int = 0
    syn_count: int = 0
    ack_count: int = 0
    rst_count: int = 0
    fin_count: int = 0
    psh_count: int = 0
    urg_count: int = 0
    min_size: int = 10**9
    max_size: int = 0
    sum_size: float = 0.0
    sum_size_sq: float = 0.0
    timestamps: list[float] = field(default_factory=list)
    proto_counts: dict[str, int] = field(default_factory=lambda: defaultdict(int))
    src_counts: dict[str, int] = field(default_factory=lambda: defaultdict(int))
    dst_counts: dict[str, int] = field(default_factory=lambda: defaultdict(int))
    port_counts: dict[int, int] = field(default_factory=lambda: defaultdict(int))
    src_ports_map: dict[str, set[int]] = field(default_factory=lambda: defaultdict(set))
    src_probe_ports_map: dict[str, set[int]] = field(default_factory=lambda: defaultdict(set))
    auth_port_packets: int = 0
    src_auth_counts: dict[tuple[str, int], int] = field(default_factory=lambda: defaultdict(int))
    subflows: dict[tuple[str, str, int | None, str], _SubflowAccum] = field(default_factory=dict)

    def add(self, pkt: CapturedPacket, max_subflows: int = 2048) -> None:
        self.packet_count += 1
        sz = max(0, int(pkt.packet_size))
        self.total_bytes += sz
        if sz < self.min_size:
            self.min_size = sz
        if sz > self.max_size:
            self.max_size = sz
        self.sum_size += float(sz)
        self.sum_size_sq += float(sz) * float(sz)
        self.timestamps.append(pkt.timestamp)

        proto = (pkt.protocol or "OTHER").strip().upper()
        self.proto_counts[proto] += 1
        if proto == "TCP":
            self.tcp_packets += 1
        elif proto == "UDP":
            self.udp_packets += 1

        self.syn_count += int(pkt.syn_flag)
        self.ack_count += int(pkt.ack_flag)
        self.rst_count += int(pkt.rst_flag)
        self.fin_count += int(pkt.fin_flag)
        self.psh_count += int(pkt.psh_flag)
        self.urg_count += int(pkt.urg_flag)

        src = (pkt.src_ip or "").strip()
        dst = (pkt.dst_ip or "").strip()
        if src:
            self.src_counts[src] += 1
        if dst:
            self.dst_counts[dst] += 1

        dport = pkt.dst_port
        sport = pkt.src_port
        if dport is not None and 0 <= int(dport) <= 65535:
            dp = int(dport)
            self.port_counts[dp] += 1
            if src:
                self.src_ports_map[src].add(dp)
                # Exclude well-known service replies (src_port < 1024 -> ephemeral dp >= 1024) & pure ACK data packets
                is_service_reply = sport is not None and int(sport) < 1024 and dp >= 1024
                is_tcp_ack_data = proto == "TCP" and pkt.ack_flag == 1 and pkt.syn_flag == 0
                if not is_service_reply and not is_tcp_ack_data:
                    self.src_probe_ports_map[src].add(dp)
            if dp in AUTH_SENSITIVE_PORTS:
                self.auth_port_packets += 1
                if src:
                    self.src_auth_counts[(src, dp)] += 1

        sf_key = (src, dst, dport, proto)
        sf = self.subflows.get(sf_key)
        if sf is None and len(self.subflows) < max_subflows:
            sf = _SubflowAccum(src_ip=src, dst_ip=dst, dst_port=dport, protocol=proto)
            self.subflows[sf_key] = sf
        if sf is not None:
            sf.add(pkt)


class StreamingWindowBuffer:
    """
    Incremental sliding/tumbling window buffer with out-of-order watermark & bounded memory.
    """

    def __init__(
        self,
        window_seconds: float = 1.0,
        slide_seconds: float | None = None,
        lateness_watermark_seconds: float = 0.5,
        max_open_windows: int = 256,
    ) -> None:
        if window_seconds <= 0:
            raise ValueError("window_seconds must be positive.")
        self.window_seconds = float(window_seconds)
        self.slide_seconds = float(window_seconds if slide_seconds is None else slide_seconds)
        if self.slide_seconds <= 0 or self.slide_seconds > self.window_seconds:
            raise ValueError("slide_seconds must be > 0 and <= window_seconds.")
        if lateness_watermark_seconds < 0:
            raise ValueError("lateness_watermark_seconds must be non-negative.")
        if max_open_windows <= 0:
            raise ValueError("max_open_windows must be positive.")

        self.lateness_watermark_seconds = float(lateness_watermark_seconds)
        self.max_open_windows = int(max_open_windows)

        self._buckets: dict[float, _WindowBucket] = {}
        self._max_seen_ts: float = -math.inf
        self._closed_before_end: float = -math.inf
        self._rolling_pkts: deque[float] = deque(maxlen=3)
        self._rolling_ports: deque[float] = deque(maxlen=3)
        self._local_ips: frozenset[str] = _discover_local_ips()

        self.packets_ingested = 0
        self.late_packets_dropped = 0
        self.windows_evicted_by_cap = 0

    def _window_starts_for_ts(self, ts: float) -> list[float]:
        w = self.window_seconds
        s = self.slide_seconds
        k_max = math.floor(ts / s)
        k_min = math.floor((ts - w) / s) + 1
        return [round(k * s, 6) for k in range(k_min, k_max + 1)]

    def ingest_packet(self, pkt: CapturedPacket) -> list[dict[str, Any]]:
        """Ingest one packet and return any completed window feature dicts."""
        if not math.isfinite(pkt.timestamp) or pkt.packet_size < 0:
            return []

        self.packets_ingested += 1
        if pkt.timestamp > self._max_seen_ts:
            self._max_seen_ts = pkt.timestamp

        target_starts = self._window_starts_for_ts(pkt.timestamp)
        added_any = False
        for ws in target_starts:
            we = round(ws + self.window_seconds, 6)
            if we <= self._closed_before_end:
                continue
            bucket = self._buckets.get(ws)
            if bucket is None:
                bucket = _WindowBucket(window_start=ws, window_end=we)
                self._buckets[ws] = bucket
            bucket.add(pkt)
            added_any = True

        if not added_any:
            self.late_packets_dropped += 1

        return self.flush_ready(force=False)

    def _finalize_bucket(self, bucket: _WindowBucket, incomplete: bool) -> dict[str, Any]:
        n = float(bucket.packet_count)
        tot_b = float(bucket.total_bytes)
        w_sec = self.window_seconds

        avg_sz = tot_b / n if n > 0 else 0.0
        pps = n / w_sec
        bps = tot_b / w_sec
        tcp_r = float(bucket.tcp_packets) / n if n > 0 else 0.0
        udp_r = float(bucket.udp_packets) / n if n > 0 else 0.0

        std_sz = _sample_std(bucket.packet_count, bucket.sum_size, bucket.sum_size_sq)
        min_sz = float(bucket.min_size) if bucket.packet_count > 0 else 0.0
        max_sz = float(bucket.max_size) if bucket.packet_count > 0 else 0.0

        # Sorted IAT stats (handles out-of-order packets inside the window)
        if len(bucket.timestamps) >= 2:
            ts_arr = np.sort(np.asarray(bucket.timestamps, dtype=np.float64))
            iats_us = np.diff(ts_arr) * 1e6
            iat_mean = float(np.mean(iats_us))
            iat_std = float(np.std(iats_us, ddof=1)) if len(iats_us) > 1 else 0.0
            iat_min = float(np.min(iats_us))
        else:
            iat_mean = iat_std = iat_min = 0.0

        # Subflow duration & packet velocity + flow summaries for Layer 1
        sf_durs: list[float] = []
        sf_pps_list: list[float] = []
        flow_records: list[dict[str, Any]] = []
        packets_in = 0
        packets_out = 0
        for sf in bucket.subflows.values():
            span_s = max(0.0, sf.max_ts - sf.min_ts)
            dur_us = max(span_s * 1e6, 1.0) if sf.packets >= 2 else 0.0
            fpps = float(sf.packets) / max(span_s, 1e-6) if sf.packets >= 2 else 1.0
            sf_durs.append(dur_us)
            sf_pps_list.append(fpps)
            sf_mean_len = sf.sum_len / sf.packets if sf.packets > 0 else 0.0
            sf_std_len = _sample_std(sf.packets, sf.sum_len, sf.sum_len_sq)
            if sf.dst_ip in self._local_ips and sf.src_ip not in self._local_ips:
                packets_in += sf.packets
            elif sf.src_ip in self._local_ips and sf.dst_ip not in self._local_ips:
                packets_out += sf.packets
            flow_records.append(
                {
                    "src_ip": sf.src_ip,
                    "dst_ip": sf.dst_ip,
                    "dst_port": sf.dst_port,
                    "protocol": sf.protocol,
                    "packets": sf.packets,
                    "bytes": sf.bytes_total,
                    "flow_duration_us": dur_us,
                    "flow_packets_per_sec": fpps,
                    "flow_bytes_per_sec": float(sf.bytes_total) / max(span_s, 1e-6) if sf.packets >= 2 else float(sf.bytes_total),
                    "min_packet_length": float(sf.min_len) if sf.packets > 0 else 0.0,
                    "max_packet_length": float(sf.max_len) if sf.packets > 0 else 0.0,
                    "packet_length_mean": sf_mean_len,
                    "packet_length_std": sf_std_len,
                    "syn_flag_count": sf.syn_count,
                    "ack_flag_count": sf.ack_count,
                    "rst_flag_count": sf.rst_count,
                    "fin_flag_count": sf.fin_count,
                    "psh_flag_count": sf.psh_count,
                    "urg_flag_count": sf.urg_count,
                    "invalid_flag_packets": sf.invalid_flag_packets,
                }
            )

        mean_dur = (sum(sf_durs) / len(sf_durs)) if sf_durs else 0.0
        min_dur = min(sf_durs) if sf_durs else 0.0
        mean_fpps = (sum(sf_pps_list) / len(sf_pps_list)) if sf_pps_list else 0.0
        max_fpps = max(sf_pps_list) if sf_pps_list else 0.0

        # Causal 3-window rolling context
        prev_port_mean = (sum(self._rolling_ports) / len(self._rolling_ports)) if self._rolling_ports else float(len(bucket.port_counts))
        self._rolling_pkts.append(n)
        self._rolling_ports.append(float(len(bucket.port_counts)))
        roll_pkt_mean = sum(self._rolling_pkts) / len(self._rolling_pkts)
        roll_pps_ratio = n / max(roll_pkt_mean, 1.0)
        roll_port_delta = float(len(bucket.port_counts)) - prev_port_mean

        dom_src = max(bucket.src_counts.items(), key=lambda kv: (kv[1], kv[0]))[0] if bucket.src_counts else ""
        dom_dst = max(bucket.dst_counts.items(), key=lambda kv: (kv[1], kv[0]))[0] if bucket.dst_counts else ""
        dom_proto = max(bucket.proto_counts.items(), key=lambda kv: (kv[1], kv[0]))[0] if bucket.proto_counts else "OTHER"
        if bucket.port_counts:
            dom_port, dom_port_pkts = max(bucket.port_counts.items(), key=lambda kv: (kv[1], -kv[0]))
        else:
            dom_port, dom_port_pkts = -1, 0

        max_src_pkts = max(bucket.src_counts.values()) if bucket.src_counts else 0
        max_src_ports = max((len(ps) for ps in bucket.src_probe_ports_map.values()), default=0)
        max_src_auth = max(bucket.src_auth_counts.values()) if bucket.src_auth_counts else 0

        return {
            "window_start": bucket.window_start,
            "window_end": bucket.window_end,
            "incomplete_window": incomplete,
            # v1_window 13 features
            "packet_count": n,
            "total_bytes": tot_b,
            "average_packet_size": avg_sz,
            "packets_per_second": pps,
            "bytes_per_second": bps,
            "tcp_packet_count": float(bucket.tcp_packets),
            "udp_packet_count": float(bucket.udp_packets),
            "unique_source_ips": float(len(bucket.src_counts)),
            "unique_destination_ips": float(len(bucket.dst_counts)),
            "unique_destination_ports": float(len(bucket.port_counts)),
            "tcp_ratio": tcp_r,
            "udp_ratio": udp_r,
            "protocol_diversity": float(len(bucket.proto_counts)),
            # v2_common_window extra 13 features
            "min_packet_size": min_sz,
            "max_packet_size": max_sz,
            "packet_size_std": std_sz,
            "mean_flow_duration_us": mean_dur,
            "min_flow_duration_us": min_dur,
            "mean_flow_packets_per_sec": mean_fpps,
            "max_flow_packets_per_sec": max_fpps,
            "iat_mean_us": iat_mean,
            "iat_std_us": iat_std,
            "iat_min_us": iat_min,
            "rolling_3w_packet_mean": roll_pkt_mean,
            "rolling_3w_pps_ratio": roll_pps_ratio,
            "rolling_3w_port_delta": roll_port_delta,
            # TCP flags & behavioral context
            "syn_flag_count": float(bucket.syn_count),
            "ack_flag_count": float(bucket.ack_count),
            "rst_flag_count": float(bucket.rst_count),
            "fin_flag_count": float(bucket.fin_count),
            "psh_flag_count": float(bucket.psh_count),
            "urg_flag_count": float(bucket.urg_count),
            "dominant_src_ip": dom_src,
            "dominant_dst_ip": dom_dst,
            "dominant_protocol": dom_proto,
            "dominant_dst_port": float(dom_port),
            "dominant_dst_port_packets": float(dom_port_pkts),
            "max_src_ip_packets": float(max_src_pkts),
            "max_src_dst_ports": float(max_src_ports),
            "auth_port_packets": float(bucket.auth_port_packets),
            "max_src_auth_packets": float(max_src_auth),
            "src_ports_detail": {k: len(v) for k, v in bucket.src_probe_ports_map.items()},
            "src_ports_set_detail": {k: set(v) for k, v in bucket.src_probe_ports_map.items()},
            "src_auth_detail": {f"{s}:{p}": c for (s, p), c in bucket.src_auth_counts.items()},
            "flow_records": flow_records,
            "protocol_counts": dict(bucket.proto_counts),
            "packets_in": packets_in,
            "packets_out": packets_out,
        }

    def flush_ready(self, force: bool = False) -> list[dict[str, Any]]:
        """Flush closed windows (or oldest buckets if open count exceeds cap, or all if force=True)."""
        if not self._buckets:
            return []

        ordered_starts = sorted(self._buckets.keys())
        to_flush: list[tuple[float, bool]] = []

        if force:
            for ws in ordered_starts:
                is_inc = (self._buckets[ws].window_end > self._max_seen_ts) if math.isfinite(self._max_seen_ts) else True
                to_flush.append((ws, is_inc))
        else:
            cutoff = self._max_seen_ts - self.lateness_watermark_seconds
            for ws in ordered_starts:
                bucket = self._buckets[ws]
                if bucket.window_end <= cutoff:
                    to_flush.append((ws, False))
            # Enforce bounded open-window memory cap
            remaining = len(ordered_starts) - len(to_flush)
            if remaining > self.max_open_windows:
                excess = remaining - self.max_open_windows
                already = {ws for ws, _ in to_flush}
                for ws in ordered_starts:
                    if ws not in already and excess > 0:
                        to_flush.append((ws, True))
                        self.windows_evicted_by_cap += 1
                        excess -= 1
                to_flush.sort(key=lambda pair: pair[0])

        out: list[dict[str, Any]] = []
        for ws, inc in to_flush:
            bucket = self._buckets.pop(ws)
            if bucket.window_end > self._closed_before_end:
                self._closed_before_end = bucket.window_end
            out.append(self._finalize_bucket(bucket, incomplete=inc))
        return out

    def open_window_count(self) -> int:
        return len(self._buckets)

    def stats(self) -> dict[str, Any]:
        return {
            "window_seconds": self.window_seconds,
            "slide_seconds": self.slide_seconds,
            "lateness_watermark_seconds": self.lateness_watermark_seconds,
            "packets_ingested": self.packets_ingested,
            "late_packets_dropped": self.late_packets_dropped,
            "windows_evicted_by_cap": self.windows_evicted_by_cap,
            "open_windows": len(self._buckets),
        }


class StreamingDetectionRunner:
    """
    Continuous Packet Capture -> Parsing -> Windowing -> Detection -> Alerting runner.
    """

    def __init__(
        self,
        models_dir: Path,
        db_path: Path,
        *,
        window_seconds: float = 1.0,
        slide_seconds: float | None = None,
        lateness_watermark_seconds: float = 0.5,
        detector_fn: Callable[[dict[str, Any]], dict[str, Any]] | None = None,
        log_path: Path | None = None,
        stats_path: Path | None = None,
        status_path: Path | None = None,
        dedup_cooldown_seconds: int = 30,
    ) -> None:
        self.models_dir = Path(models_dir)
        self.db_path = Path(db_path)
        self.log_path = log_path
        self.stats_path = stats_path
        self.status_path = status_path
        self.dedup_cooldown_seconds = dedup_cooldown_seconds

        self.multilevel = MultiLevelDetector(self.models_dir)
        self.preprocessor = self.multilevel.layer2.preprocessor
        self.model = self.multilevel.layer2.model
        self.metadata = self.multilevel.layer2.metadata
        self.threshold = self.multilevel.layer2.threshold
        self.buffer = StreamingWindowBuffer(
            window_seconds=window_seconds,
            slide_seconds=slide_seconds,
            lateness_watermark_seconds=lateness_watermark_seconds,
        )
        self.suppression = AlertSuppressionCache(cooldown_seconds=float(dedup_cooldown_seconds))
        self._detector_fn = detector_fn
        init_alerts_db(self.db_path)

        self.windows_processed = 0
        self.normal_windows = 0
        self.anomalous_windows = 0
        self.alerts_saved = 0
        self.duplicates_skipped = 0
        self.severity_counts = {sev: 0 for sev in VALID_SEVERITIES}
        self.type_counts: dict[str, int] = defaultdict(int)
        self.last_throughput_pps = 0.0
        self.last_throughput_bps = 0.0
        self.last_confidence = 0.0
        self.last_active_flows = 0
        self.latencies_ms: deque[float] = deque(maxlen=1000)

        # Bounded telemetry additions (max 120 windows, cumulative protocol counts, max 25 flows)
        self._telemetry_lock = threading.Lock()
        self.recent_windows: deque[dict[str, Any]] = deque(maxlen=120)
        self.protocol_counts: dict[str, int] = defaultdict(int)
        self.recent_flows: deque[dict[str, Any]] = deque(maxlen=25)
        self._last_status_emit_mono = 0.0
        self._status_emit_interval_s = 0.25

    def _default_score_window(self, win: dict[str, Any]) -> dict[str, Any]:
        return self.multilevel.process_window(win)

    def _record_window_telemetry(
        self,
        win: dict[str, Any],
        scored: dict[str, Any],
        elapsed_ms: float,
    ) -> None:
        win_start = float(win.get("window_start", 0.0))
        win_end = float(win.get("window_end", win_start + self.buffer.window_seconds))
        win_start_iso = format_utc_iso(win_start)
        win_end_iso = format_utc_iso(win_end)
        proto_map = win.get("protocol_counts")
        tcp_pkts = int(win.get("tcp_packet_count", 0))
        udp_pkts = int(win.get("udp_packet_count", 0))
        total_pkts = int(win.get("packet_count", 0))

        if isinstance(proto_map, dict) and proto_map:
            icmp_pkts = int(proto_map.get("ICMP", 0))
            other_pkts = sum(
                int(cnt) for p, cnt in proto_map.items() if str(p).upper() not in {"TCP", "UDP", "ICMP"}
            )
        else:
            icmp_pkts = 0
            other_pkts = max(0, total_pkts - tcp_pkts - udp_pkts)
            proto_map = {}
            if tcp_pkts > 0:
                proto_map["TCP"] = tcp_pkts
            if udp_pkts > 0:
                proto_map["UDP"] = udp_pkts
            if other_pkts > 0:
                proto_map["OTHER"] = other_pkts

        flow_recs = win.get("flow_records") or []
        if len(flow_recs) > 25:
            top_flows = sorted(flow_recs, key=lambda f: int(f.get("packets", 0)), reverse=True)[:25]
        else:
            top_flows = list(flow_recs)

        win_entry = {
            "window_start": win_start,
            "window_end": win_end,
            "window_start_utc": win_start_iso,
            "window_end_utc": win_end_iso,
            "packet_count": total_pkts,
            "total_bytes": int(win.get("total_bytes", 0)),
            "packets_per_second": round(float(win.get("packets_per_second", 0.0)), 2),
            "bytes_per_second": round(float(win.get("bytes_per_second", 0.0)), 2),
            "packets_in": int(win.get("packets_in", 0)),
            "packets_out": int(win.get("packets_out", 0)),
            "tcp_packets": tcp_pkts,
            "udp_packets": udp_pkts,
            "icmp_packets": icmp_pkts,
            "other_packets": other_pkts,
            "active_flows": len(flow_recs),
            "unique_source_ips": int(win.get("unique_source_ips", 0)),
            "unique_destination_ips": int(win.get("unique_destination_ips", 0)),
            "unique_destination_ports": int(win.get("unique_destination_ports", 0)),
            "prediction": str(scored.get("prediction", "NORMAL")),
            "detection_type": str(scored.get("detection_type", "NORMAL")),
            "severity": str(scored.get("severity", "NONE")),
            "anomaly_score": round(float(scored.get("anomaly_score", 0.0)), 6),
            "active_layers": [str(lyr) for lyr in (scored.get("active_layers") or [])],
            "detection_latency_ms": round(elapsed_ms, 3),
        }

        flow_entries = [
            {
                "window_start_utc": win_start_iso,
                "src_ip": str(f.get("src_ip", "") or ""),
                "dst_ip": str(f.get("dst_ip", "") or ""),
                "dst_port": f.get("dst_port"),
                "protocol": str(f.get("protocol", "OTHER") or "OTHER"),
                "packets": int(f.get("packets", 0)),
                "bytes": int(f.get("bytes", 0)),
                "packets_per_sec": round(float(f.get("flow_packets_per_sec", 0.0)), 2),
                "bytes_per_sec": round(float(f.get("flow_bytes_per_sec", 0.0)), 2),
                "duration_ms": round(float(f.get("flow_duration_us", 0.0)) / 1000.0, 3),
                "syn_flag_count": int(f.get("syn_flag_count", 0)),
                "ack_flag_count": int(f.get("ack_flag_count", 0)),
                "rst_flag_count": int(f.get("rst_flag_count", 0)),
                "fin_flag_count": int(f.get("fin_flag_count", 0)),
                "window_prediction": str(scored.get("prediction", "NORMAL")),
                "window_detection_type": str(scored.get("detection_type", "NORMAL")),
            }
            for f in top_flows
        ]

        with self._telemetry_lock:
            self.last_active_flows = len(flow_recs)
            self.recent_windows.append(win_entry)
            for proto_key, cnt in proto_map.items():
                self.protocol_counts[str(proto_key).upper()] += int(cnt)
            for fe in flow_entries:
                self.recent_flows.append(fe)

    def _handle_window(self, win: dict[str, Any], source_label: str) -> dict[str, Any]:
        t0 = time.perf_counter()
        scored = self._detector_fn(win) if self._detector_fn is not None else self._default_score_window(win)
        elapsed_ms = (time.perf_counter() - t0) * 1000.0

        with self._telemetry_lock:
            self.latencies_ms.append(elapsed_ms)
            self.windows_processed += 1
            self.last_throughput_pps = float(win.get("packets_per_second", 0.0))
            self.last_throughput_bps = float(win.get("bytes_per_second", 0.0))
            self.last_confidence = float(scored.get("confidence", 0.0))

        if scored["prediction"] == "ANOMALOUS":
            with self._telemetry_lock:
                self.anomalous_windows += 1
            sev = str(scored.get("severity", "MEDIUM"))
            dtype = str(scored.get("detection_type", "ANOMALOUS_BEHAVIOR"))
            src_ip = str(scored.get("src_ip", win.get("dominant_src_ip", "")) or "")
            dst_ip = str(scored.get("dst_ip", win.get("dominant_dst_ip", "")) or "")
            proto = str(scored.get("protocol", win.get("dominant_protocol", "")) or "")

            win_start_iso = format_utc_iso(win["window_start"])
            win_end_iso = format_utc_iso(win["window_end"])

            if self.suppression.should_emit(dtype, src_ip, dst_ip, float(win["window_start"])):
                alert_rec = {
                    "timestamp": utc_now_iso(),
                    "window_start": win_start_iso,
                    "window_end": win_end_iso,
                    "prediction": "ANOMALOUS",
                    "anomaly_score": float(scored.get("anomaly_score", 0.0)),
                    "packet_count": int(win["packet_count"]),
                    "total_bytes": int(win["total_bytes"]),
                    "packets_per_second": float(win["packets_per_second"]),
                    "bytes_per_second": float(win["bytes_per_second"]),
                    "tcp_packet_count": int(win["tcp_packet_count"]),
                    "udp_packet_count": int(win["udp_packet_count"]),
                    "source": source_label,
                    "severity": sev,
                    "detection_type": dtype,
                    "src_ip": src_ip,
                    "dst_ip": dst_ip,
                    "protocol": proto,
                    "reason": str(scored.get("detection_reason", "Streaming anomaly detected") or ""),
                }
                inserted = save_alert(alert_rec, db_path=self.db_path, dedup_cooldown_seconds=0, ensure_schema=False)
                if inserted:
                    with self._telemetry_lock:
                        self.alerts_saved += 1
                        if sev in self.severity_counts:
                            self.severity_counts[sev] += 1
                        self.type_counts[dtype] += 1
                    if self.log_path is not None:
                        log_event(
                            "streaming_alert",
                            "WARNING",
                            alert_rec["reason"],
                            log_path=self.log_path,
                            severity=sev,
                            detection_type=dtype,
                            src_ip=src_ip,
                            dst_ip=dst_ip,
                            protocol=proto,
                            confidence=self.last_confidence,
                            window_start=win_start_iso,
                        )
                else:
                    with self._telemetry_lock:
                        self.duplicates_skipped += 1
            else:
                with self._telemetry_lock:
                    self.duplicates_skipped += 1
        else:
            with self._telemetry_lock:
                self.normal_windows += 1

        self._record_window_telemetry(win, scored, elapsed_ms)
        scored["detection_latency_ms"] = round(elapsed_ms, 3)
        return scored

    def build_status_payload(
        self,
        source: BaseCaptureSource | None = None,
        capture_status: str = "running",
    ) -> dict[str, Any]:
        """Thread-safely assemble live telemetry snapshot without exposing raw packet headers."""
        with self._telemetry_lock:
            lats = list(self.latencies_ms)
            recent_wins = list(self.recent_windows)
            proto_counts = dict(self.protocol_counts)
            recent_flows = list(self.recent_flows)
            payload: dict[str, Any] = {
                "updated_at_utc": utc_now_iso(),
                "capture_status": capture_status,
                "capture": source.stats() if source is not None else {},
                "buffer": self.buffer.stats(),
                "windows_processed": self.windows_processed,
                "normal_windows": self.normal_windows,
                "anomalous_windows": self.anomalous_windows,
                "alerts_saved": self.alerts_saved,
                "duplicates_skipped": self.duplicates_skipped,
                "alerts_by_severity": dict(self.severity_counts),
                "alerts_by_type": dict(self.type_counts),
                "throughput_pps": round(self.last_throughput_pps, 2),
                "throughput_bps": round(self.last_throughput_bps, 2),
                "last_confidence": round(self.last_confidence, 4),
                "active_flows": self.last_active_flows,
                "avg_latency_ms": round(sum(lats) / len(lats), 3) if lats else 0.0,
                "peak_latency_ms": round(max(lats), 3) if lats else 0.0,
                "suspicious_sources": self.multilevel.reputation.top_suspicious_sources(limit=10),
                "layers_ready": {
                    "L1_FLOW": True,
                    "L2_WINDOW": True,
                    "L3_CORRELATION": True,
                },
                "recent_windows": recent_wins,
                "protocol_counts": proto_counts,
                "recent_flows": recent_flows,
            }
        return payload

    def get_telemetry_snapshot(self) -> dict[str, Any]:
        """Return a thread-safe snapshot of counters and bounded live telemetry for UI polling."""
        with self._telemetry_lock:
            lats = list(self.latencies_ms)
            return {
                "windows_processed": self.windows_processed,
                "normal_windows": self.normal_windows,
                "anomalous_windows": self.anomalous_windows,
                "alerts_saved": self.alerts_saved,
                "duplicates_skipped": self.duplicates_skipped,
                "throughput_pps": round(self.last_throughput_pps, 2),
                "throughput_bps": round(self.last_throughput_bps, 2),
                "last_confidence": round(self.last_confidence, 4),
                "active_flows": self.last_active_flows,
                "avg_latency_ms": round(sum(lats) / len(lats), 3) if lats else 0.0,
                "peak_latency_ms": round(max(lats), 3) if lats else 0.0,
                "recent_windows": list(self.recent_windows),
                "protocol_counts": dict(self.protocol_counts),
                "recent_flows": list(self.recent_flows),
                "suspicious_sources": self.multilevel.reputation.top_suspicious_sources(limit=10),
            }

    def _emit_status(self, source: BaseCaptureSource, capture_status: str, *, force: bool = False) -> None:
        if self.status_path is None:
            return
        now_mono = time.monotonic()
        if not force and capture_status == "running" and (now_mono - self._last_status_emit_mono) < self._status_emit_interval_s:
            return
        self._last_status_emit_mono = now_mono
        write_live_status_snapshot(self.status_path, self.build_status_payload(source, capture_status))

    def run_source(
        self,
        source: BaseCaptureSource,
        *,
        max_seconds: float | None = None,
        max_packets: int | None = None,
        source_label: str = "live_stream",
        stop_on_eof: bool = True,
    ) -> dict[str, Any]:
        """Consume packets continuously from `source`, flush windows, and cleanly flush on exit."""
        start_wall = time.perf_counter()
        results: list[dict[str, Any]] = []
        source.start()
        self._emit_status(source, "running", force=True)
        try:
            idle_polls = 0
            while True:
                if max_seconds is not None and (time.perf_counter() - start_wall) >= max_seconds:
                    break
                if max_packets is not None and self.buffer.packets_ingested >= max_packets:
                    break

                pkt = source.read_packet(timeout=0.05)
                if pkt is None:
                    if stop_on_eof and not source.is_running() and source._queue.empty():
                        idle_polls += 1
                        if idle_polls >= 2:
                            break
                    continue
                idle_polls = 0
                flushed = self.buffer.ingest_packet(pkt)
                if flushed:
                    has_anom = False
                    for win in flushed:
                        scored = self._handle_window(win, source_label)
                        results.append(scored)
                        if scored.get("prediction") == "ANOMALOUS":
                            has_anom = True
                    self._emit_status(source, "running", force=has_anom)

            for win in self.buffer.flush_ready(force=True):
                results.append(self._handle_window(win, source_label))
        finally:
            source.stop()
            self._emit_status(source, "stopped", force=True)

        total_ms = (time.perf_counter() - start_wall) * 1000.0
        if self.stats_path is not None:
            record_run_stats(
                self.stats_path,
                source=source_label,
                rows_read=self.buffer.packets_ingested,
                skipped_rows=self.buffer.late_packets_dropped,
                windows_processed=self.windows_processed,
                anomalous_count=self.anomalous_windows,
                alerts_saved=self.alerts_saved,
                duplicates_skipped=self.duplicates_skipped,
                elapsed_ms=total_ms,
            )

        lats = list(self.latencies_ms)
        return {
            "capture_stats": source.stats(),
            "buffer_stats": self.buffer.stats(),
            "windows_processed": self.windows_processed,
            "normal_windows": self.normal_windows,
            "anomalous_windows": self.anomalous_windows,
            "alerts_saved": self.alerts_saved,
            "duplicates_skipped": self.duplicates_skipped,
            "avg_latency_ms": round(sum(lats) / len(lats), 3) if lats else 0.0,
            "peak_latency_ms": round(max(lats), 3) if lats else 0.0,
            "elapsed_ms": round(total_ms, 2),
            "window_results": results,
        }
