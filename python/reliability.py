"""Detection reliability, reputation tracking, confidence calibration, and telemetry."""

from __future__ import annotations

import ctypes
import json
import time
from collections import OrderedDict
from dataclasses import dataclass
from pathlib import Path
from typing import Any

PASSIVE_MODE_ONLY = True  # Hard architectural contract: passive detection only, never blocks traffic.

SEVERITY_RISK_INCREMENT = {
    "LOW": 0.12,
    "MEDIUM": 0.20,
    "HIGH": 0.30,
    "CRITICAL": 0.40,
}


def _read_posix_rss_mib() -> float:
    """Read current process resident set size (MiB) on Linux/macOS without external dependencies."""
    try:
        with open("/proc/self/status", "r", encoding="utf-8") as handle:
            for line in handle:
                if line.startswith("VmRSS:"):
                    parts = line.split()
                    if len(parts) >= 2:
                        return float(parts[1]) / 1024.0
    except OSError:
        pass

    try:
        import resource
        import sys

        usage = resource.getrusage(resource.RUSAGE_SELF).ru_maxrss
        divisor = 1024.0 * 1024.0 if sys.platform == "darwin" else 1024.0
        return float(usage) / divisor
    except Exception:
        return 0.0


def get_system_resource_usage() -> dict[str, float]:
    """Read real process RSS memory (MiB) and CPU time (s) cross-platform."""
    import os

    rss_mib = 0.0
    cpu_seconds = 0.0
    if os.name == "nt":
        try:
            class _PROCESS_MEMORY_COUNTERS(ctypes.Structure):
                _fields_ = [
                    ("cb", ctypes.c_ulong),
                    ("PageFaultCount", ctypes.c_ulong),
                    ("PeakWorkingSetSize", ctypes.c_size_t),
                    ("WorkingSetSize", ctypes.c_size_t),
                    ("QuotaPeakPagedPoolUsage", ctypes.c_size_t),
                    ("QuotaPagedPoolUsage", ctypes.c_size_t),
                    ("QuotaPeakNonPagedPoolUsage", ctypes.c_size_t),
                    ("QuotaNonPagedPoolUsage", ctypes.c_size_t),
                    ("PagefileUsage", ctypes.c_size_t),
                    ("PeakPagefileUsage", ctypes.c_size_t),
                ]

            pmc = _PROCESS_MEMORY_COUNTERS()
            pmc.cb = ctypes.sizeof(pmc)
            k32 = ctypes.windll.kernel32
            k32.GetCurrentProcess.restype = ctypes.c_void_p
            h_proc = k32.GetCurrentProcess()

            fn = getattr(k32, "K32GetProcessMemoryInfo", None)
            if fn is None:
                fn = ctypes.windll.psapi.GetProcessMemoryInfo
            fn.argtypes = [ctypes.c_void_p, ctypes.POINTER(_PROCESS_MEMORY_COUNTERS), ctypes.c_ulong]
            fn.restype = ctypes.c_int
            if fn(h_proc, ctypes.byref(pmc), pmc.cb):
                rss_mib = pmc.WorkingSetSize / (1024.0 * 1024.0)
        except Exception:
            pass
    else:
        rss_mib = _read_posix_rss_mib()

    try:
        cpu_seconds = time.process_time()
    except Exception:
        pass

    return {
        "process_rss_mib": round(rss_mib, 2),
        "process_cpu_seconds": round(cpu_seconds, 3),
    }


def calibrate_confidence(
    raw_confidence: float,
    *,
    active_layer_count: int,
    source_reputation: float,
    detection_type: str,
) -> float:
    """Calibrate detection confidence in [0.0, 1.0] using multi-layer consensus & reputation."""
    conf = float(raw_confidence)
    if active_layer_count >= 2:
        conf += 0.06 * (active_layer_count - 1)
    if source_reputation >= 0.35:
        conf += min(0.10, source_reputation * 0.15)
    if detection_type in {"DOS_FLOOD", "PORT_SCAN", "BRUTE_FORCE"}:
        conf = max(conf, 0.80)
    return round(max(0.0, min(0.99, conf)), 4)


@dataclass
class _ReputationEntry:
    score: float = 0.0
    total_windows: int = 0
    flagged_windows: int = 0
    last_detection_type: str = "NORMAL"
    last_seen_ts: float = 0.0


class SourceReputationTracker:
    """Bounded per-source reputation tracker with exponential benign decay."""

    def __init__(self, max_sources: int = 4096, benign_decay: float = 0.85) -> None:
        self.max_sources = int(max_sources)
        self.benign_decay = float(benign_decay)
        self._entries: OrderedDict[str, _ReputationEntry] = OrderedDict()

    def get_score(self, src_ip: str) -> float:
        entry = self._entries.get(src_ip)
        return entry.score if entry is not None else 0.0

    def update(
        self,
        src_ip: str,
        *,
        flagged: bool,
        severity: str,
        detection_type: str,
        timestamp: float,
    ) -> float:
        if not src_ip:
            return 0.0
        entry = self._entries.get(src_ip)
        if entry is None:
            if len(self._entries) >= self.max_sources:
                self._entries.popitem(last=False)
            entry = _ReputationEntry()
            self._entries[src_ip] = entry
        else:
            self._entries.move_to_end(src_ip)

        entry.total_windows += 1
        entry.last_seen_ts = float(timestamp)
        if flagged:
            entry.flagged_windows += 1
            entry.last_detection_type = detection_type
            inc = SEVERITY_RISK_INCREMENT.get(severity, 0.15)
            entry.score = min(1.0, entry.score + inc)
        else:
            entry.score = max(0.0, entry.score * self.benign_decay)

        return round(entry.score, 4)

    def top_suspicious_sources(self, limit: int = 10) -> list[dict[str, Any]]:
        ranked = [
            {
                "src_ip": ip,
                "reputation_risk": round(e.score, 4),
                "flagged_windows": e.flagged_windows,
                "total_windows": e.total_windows,
                "last_detection_type": e.last_detection_type,
            }
            for ip, e in self._entries.items()
            if e.flagged_windows > 0
        ]
        ranked.sort(key=lambda item: (item["reputation_risk"], item["flagged_windows"]), reverse=True)
        return ranked[:limit]


class AlertSuppressionCache:
    """Bounded duplicate alert & incident correlation suppressor."""

    def __init__(self, cooldown_seconds: float = 30.0, max_keys: int = 4096) -> None:
        self.cooldown_seconds = float(cooldown_seconds)
        self.max_keys = int(max_keys)
        self._last_alert: OrderedDict[tuple[str, str, str], tuple[float, int]] = OrderedDict()
        self.total_suppressed = 0

    def should_emit(self, detection_type: str, src_ip: str, dst_ip: str, window_start: float) -> bool:
        if self.cooldown_seconds <= 0:
            return True
        key = (detection_type, src_ip, dst_ip)
        rec = self._last_alert.get(key)
        if rec is not None:
            last_ts, suppressed = rec
            if abs(window_start - last_ts) < self.cooldown_seconds:
                self._last_alert[key] = (last_ts, suppressed + 1)
                self._last_alert.move_to_end(key)
                self.total_suppressed += 1
                return False

        if len(self._last_alert) >= self.max_keys:
            self._last_alert.popitem(last=False)
        self._last_alert[key] = (window_start, 0)
        return True


def write_live_status_snapshot(
    status_path: Path,
    payload: dict[str, Any],
) -> None:
    """Atomically write live status JSON for the monitoring dashboard."""
    status_path.parent.mkdir(parents=True, exist_ok=True)
    enriched = {
        **payload,
        "passive_mode_only": PASSIVE_MODE_ONLY,
        "resources": get_system_resource_usage(),
    }
    tmp_path = status_path.with_suffix(".json.tmp")
    tmp_path.write_text(json.dumps(enriched, separators=(",", ":")), encoding="utf-8")
    tmp_path.replace(status_path)
