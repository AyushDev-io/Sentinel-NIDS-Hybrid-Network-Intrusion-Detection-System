"""Milestone 3: Three-Layer Detection Architecture (Flow, Window, Temporal/Source Correlation)."""

from __future__ import annotations

from collections import defaultdict, deque
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import numpy as np

try:
    from python.advanced_detection import (
        DEFAULT_CONFIG as BASE_RULE_CONFIG,
        assign_severity,
        evaluate_window_rules,
    )
    from python.feature_extraction import FEATURE_COLUMNS as V1_FEATURE_COLUMNS
    from python.predict import load_model_artifacts
    from python.reliability import SourceReputationTracker, calibrate_confidence
except ModuleNotFoundError:
    from advanced_detection import (
        DEFAULT_CONFIG as BASE_RULE_CONFIG,
        assign_severity,
        evaluate_window_rules,
    )
    from feature_extraction import FEATURE_COLUMNS as V1_FEATURE_COLUMNS
    from predict import load_model_artifacts
    from reliability import SourceReputationTracker, calibrate_confidence


@dataclass(frozen=True)
class FlowRuleConfig:
    """Layer 1 individual-flow detection thresholds."""

    syn_flood_min_syn: int = 15
    flow_flood_min_packets: int = 100
    flow_flood_min_pps: float = 1000.0
    micro_burst_min_pps: float = 5000.0
    micro_burst_max_dur_us: float = 1000.0


class FlowLevelDetector:
    """Layer 1: Inspects individual network flows for abnormal packet/byte/flag signatures."""

    def __init__(self, config: FlowRuleConfig = FlowRuleConfig()) -> None:
        self.config = config

    def analyze_flow(self, flow: dict[str, Any]) -> dict[str, Any]:
        pkts = int(flow.get("packets", 0))
        bps = float(flow.get("flow_bytes_per_sec", 0.0))
        pps = float(flow.get("flow_packets_per_sec", 0.0))
        dur = float(flow.get("flow_duration_us", 0.0))
        pkt_std = float(flow.get("packet_length_std", 0.0))
        syn = int(flow.get("syn_flag_count", 0))
        ack = int(flow.get("ack_flag_count", 0))
        fin = int(flow.get("fin_flag_count", 0))
        psh = int(flow.get("psh_flag_count", 0))
        urg = int(flow.get("urg_flag_count", 0))
        invalid_pkts = int(flow.get("invalid_flag_packets", 0))
        proto = str(flow.get("protocol", "OTHER") or "OTHER").upper()
        src = str(flow.get("src_ip", "") or "")
        dst = str(flow.get("dst_ip", "") or "")

        # 1. Per-packet invalid TCP scan flag combinations (SYN+FIN or Xmas FIN+PSH+URG)
        # Note: Do NOT sum syn_flag_count & fin_flag_count across multi-packet flows (normal open+close has both!).
        has_single_pkt_combo = pkts == 1 and ((syn > 0 and fin > 0) or (fin > 0 and psh > 0 and urg > 0))
        if proto == "TCP" and (invalid_pkts > 0 or has_single_pkt_combo):
            return {
                "flagged": True,
                "layer": "L1_FLOW",
                "detection_type": "PORT_SCAN",
                "confidence": 0.92,
                "src_ip": src,
                "dst_ip": dst,
                "protocol": proto,
                "reason": f"Layer 1 anomalous TCP flag combination (SYN={syn}, FIN={fin}, PSH={psh}, URG={urg})",
            }

        # 2. SYN-without-ACK flood on a single flow
        if proto == "TCP" and syn >= self.config.syn_flood_min_syn and ack == 0:
            return {
                "flagged": True,
                "layer": "L1_FLOW",
                "detection_type": "DOS_FLOOD",
                "confidence": 0.93,
                "src_ip": src,
                "dst_ip": dst,
                "protocol": proto,
                "reason": f"Layer 1 TCP SYN-only flood flow (SYN={syn}, ACK=0, pkts={pkts})",
            }

        # 3. High-rate single-flow flood
        if pkts >= self.config.flow_flood_min_packets and pps >= self.config.flow_flood_min_pps:
            return {
                "flagged": True,
                "layer": "L1_FLOW",
                "detection_type": "DOS_FLOOD",
                "confidence": 0.90,
                "src_ip": src,
                "dst_ip": dst,
                "protocol": proto,
                "reason": f"Layer 1 high-rate {proto} flow ({pkts} pkts, {pps:.1f} pkt/s, {bps:.0f} B/s)",
            }

        # 4. Uniform micro-burst flow (low variance + microsecond duration)
        if pkts >= 4 and pps >= self.config.micro_burst_min_pps and 0.0 < dur <= self.config.micro_burst_max_dur_us and pkt_std == 0.0:
            return {
                "flagged": True,
                "layer": "L1_FLOW",
                "detection_type": "ANOMALOUS_BEHAVIOR",
                "confidence": 0.78,
                "src_ip": src,
                "dst_ip": dst,
                "protocol": proto,
                "reason": f"Layer 1 zero-variance micro-burst flow (pkts={pkts}, dur={dur:.1f}us, pps={pps:.0f})",
            }

        return {
            "flagged": False,
            "layer": "L1_FLOW",
            "detection_type": "NORMAL",
            "confidence": 0.0,
            "src_ip": src,
            "dst_ip": dst,
            "protocol": proto,
            "reason": "Normal flow",
        }

    def analyze_flows(self, flows: list[dict[str, Any]]) -> dict[str, Any]:
        findings = [self.analyze_flow(f) for f in flows]
        flagged = [x for x in findings if x["flagged"]]
        if not flagged:
            return {"flagged": False, "flagged_flows": 0, "top_finding": None}
        top = max(flagged, key=lambda x: x["confidence"])
        return {"flagged": True, "flagged_flows": len(flagged), "top_finding": top}


class WindowLevelDetector:
    """Layer 2: Evaluates fixed/sliding time windows with Isolation Forest + behavioral rules."""

    def __init__(self, models_dir: Path) -> None:
        self.preprocessor, self.model, self.metadata = load_model_artifacts(Path(models_dir))
        self.threshold = float(self.metadata["hyperparameters"]["anomaly_score_threshold"])
        steps = getattr(self.preprocessor, "named_steps", {})
        if "imputer" in steps and "scaler" in steps:
            self._medians = np.asarray(steps["imputer"].statistics_, dtype=np.float64)
            self._means = np.asarray(steps["scaler"].mean_, dtype=np.float64)
            self._scales = np.where(steps["scaler"].scale_ == 0.0, 1.0, steps["scaler"].scale_)
            self._fast_scale = True
        else:
            self._fast_scale = False

    def analyze_window(self, win: dict[str, Any]) -> dict[str, Any]:
        # Fast 1x13 NumPy path avoids per-window DataFrame & pandas validation overhead
        x_raw = np.array([[float(win.get(c, 0.0)) for c in V1_FEATURE_COLUMNS]], dtype=np.float64)
        if self._fast_scale:
            nan_mask = ~np.isfinite(x_raw)
            if nan_mask.any():
                x_raw = np.where(nan_mask, self._medians, x_raw)
            x_scaled = (x_raw - self._means) / self._scales
        else:
            x_scaled = self.preprocessor.transform(x_raw)
        score = float(self.model.decision_function(x_scaled)[0])

        eval_row = dict(win)
        eval_row["anomaly_score"] = score
        dtype, sev, reason, flagged = evaluate_window_rules(eval_row, threshold=self.threshold, config=BASE_RULE_CONFIG)

        if dtype in {"DOS_FLOOD", "PORT_SCAN", "BRUTE_FORCE"}:
            conf = 0.90
        elif flagged:
            # Map IForest decision margin to [0.55, 0.95]
            conf = min(0.95, max(0.55, 0.55 + abs(score) * 2.5))
        else:
            conf = max(0.0, min(0.45, 0.40 - score))

        return {
            "flagged": flagged,
            "layer": "L2_WINDOW",
            "anomaly_score": score,
            "detection_type": dtype,
            "severity": sev,
            "confidence": round(conf, 4),
            "reason": reason,
        }


class TemporalSourceCorrelator:
    """Layer 3: Cross-window multi-flow port scan, brute-force, and persistent source tracking."""

    def __init__(
        self,
        horizon_windows: int = 5,
        slow_scan_port_threshold: int = 12,
        slow_auth_burst_threshold: int = 20,
        max_tracked_sources: int = 4096,
    ) -> None:
        self.horizon_windows = int(horizon_windows)
        self.slow_scan_port_threshold = int(slow_scan_port_threshold)
        self.slow_auth_burst_threshold = int(slow_auth_burst_threshold)
        self.max_tracked_sources = int(max_tracked_sources)

        self._src_history: dict[str, deque[dict[str, Any]]] = defaultdict(lambda: deque(maxlen=self.horizon_windows))
        self._src_order: deque[str] = deque()

    def _touch_source(self, src_ip: str) -> None:
        if src_ip not in self._src_history:
            if len(self._src_history) >= self.max_tracked_sources and self._src_order:
                evict = self._src_order.popleft()
                self._src_history.pop(evict, None)
            self._src_order.append(src_ip)

    def correlate(
        self,
        win: dict[str, Any],
        l1_res: dict[str, Any],
        l2_res: dict[str, Any],
    ) -> dict[str, Any]:
        src_ports_detail: dict[str, int] = win.get("src_ports_detail") or {}
        src_ports_set_detail: dict[str, set[int]] = win.get("src_ports_set_detail") or {}
        src_auth_detail: dict[str, int] = win.get("src_auth_detail") or {}
        dom_src = str(win.get("dominant_src_ip", "") or "")
        w_start = float(win.get("window_start", 0.0))

        # Gather active sources seen in this window
        active_srcs = set(src_ports_detail.keys()) | set(src_ports_set_detail.keys())
        if dom_src:
            active_srcs.add(dom_src)

        slow_scan_hit: tuple[str, int] | None = None
        slow_auth_hit: tuple[str, int] | None = None
        persistent_suspicious_src: tuple[str, int] | None = None

        for src in active_srcs:
            self._touch_source(src)
            ports_set = set(src_ports_set_detail.get(src) or ())
            ports_in_win = len(ports_set) if src in src_ports_set_detail else int(src_ports_detail.get(src, 0))
            auth_in_win = sum(cnt for key, cnt in src_auth_detail.items() if key.startswith(f"{src}:"))
            flagged_in_win = bool(
                (l2_res["flagged"] and src == dom_src)
                or (l1_res["flagged"] and l1_res.get("top_finding", {}).get("src_ip") == src)
            )
            self._src_history[src].append(
                {
                    "window_start": w_start,
                    "ports": ports_in_win,
                    "ports_set": ports_set,
                    "auth_pkts": auth_in_win,
                    "flagged": flagged_in_win,
                }
            )
            hist = self._src_history[src]
            # Use true distinct port union when port sets are available; fall back to int sum for count-only tests.
            union_ports: set[int] = set()
            has_sets = False
            for item in hist:
                if item["ports_set"]:
                    has_sets = True
                    union_ports |= item["ports_set"]
            cum_ports = len(union_ports) if has_sets else sum(item["ports"] for item in hist)
            cum_auth = sum(item["auth_pkts"] for item in hist)
            cum_flags = sum(1 for item in hist if item["flagged"])

            if len(hist) >= 2 and cum_ports >= self.slow_scan_port_threshold and ports_in_win >= 2:
                slow_scan_hit = (src, cum_ports)
            if len(hist) >= 2 and cum_auth >= self.slow_auth_burst_threshold and auth_in_win >= 3:
                slow_auth_hit = (src, cum_auth)
            if flagged_in_win and cum_flags >= 2:
                persistent_suspicious_src = (src, cum_flags)

        if slow_scan_hit is not None:
            return {
                "flagged": True,
                "layer": "L3_CORRELATION",
                "detection_type": "PORT_SCAN",
                "confidence": 0.88,
                "src_ip": slow_scan_hit[0],
                "reason": (
                    f"Layer 3 multi-window port scan from {slow_scan_hit[0]} "
                    f"({slow_scan_hit[1]} cumulative port probes across <= {self.horizon_windows} windows)"
                ),
            }
        if slow_auth_hit is not None:
            return {
                "flagged": True,
                "layer": "L3_CORRELATION",
                "detection_type": "BRUTE_FORCE",
                "confidence": 0.87,
                "src_ip": slow_auth_hit[0],
                "reason": (
                    f"Layer 3 persistent auth-port burst from {slow_auth_hit[0]} "
                    f"({slow_auth_hit[1]} auth packets across <= {self.horizon_windows} windows)"
                ),
            }
        if persistent_suspicious_src is not None:
            return {
                "flagged": True,
                "layer": "L3_CORRELATION",
                "detection_type": "ANOMALOUS_BEHAVIOR",
                "confidence": 0.85,
                "src_ip": persistent_suspicious_src[0],
                "reason": (
                    f"Layer 3 persistent suspicious source {persistent_suspicious_src[0]} "
                    f"({persistent_suspicious_src[1]} flagged windows in horizon)"
                ),
            }

        return {"flagged": False, "layer": "L3_CORRELATION", "detection_type": "NORMAL", "confidence": 0.0, "reason": ""}


class MultiLevelDetector:
    """Composes Layer 1 (Flow), Layer 2 (Window), and Layer 3 (Temporal/Source Correlation)."""

    def __init__(self, models_dir: Path) -> None:
        self.layer1 = FlowLevelDetector()
        self.layer2 = WindowLevelDetector(models_dir)
        self.layer3 = TemporalSourceCorrelator()
        self.reputation = SourceReputationTracker()

    @staticmethod
    def _normal_window_result(
        win: dict[str, Any],
        *,
        score: float,
        confidence: float,
        source_reputation: float,
        reason: str,
        src_ip: str,
        dst_ip: str,
        protocol: str,
    ) -> dict[str, Any]:
        return {
            **win,
            "anomaly_score": score,
            "predicted_is_attack": 0,
            "prediction": "NORMAL",
            "detection_type": "NORMAL",
            "severity": "NONE",
            "confidence": confidence,
            "source_reputation": source_reputation,
            "detection_reason": reason,
            "src_ip": src_ip,
            "dst_ip": dst_ip,
            "protocol": protocol,
            "active_layers": [],
            "l1_flagged_flows": 0,
        }

    def process_window(self, win: dict[str, Any]) -> dict[str, Any]:
        flows = win.get("flow_records") or []
        l1_res = self.layer1.analyze_flows(flows)
        l2_res = self.layer2.analyze_window(win)
        l3_res = self.layer3.correlate(win, l1_res, l2_res)

        active_layers: list[str] = []
        if l1_res["flagged"]:
            active_layers.append("L1_FLOW")
        if l2_res["flagged"]:
            active_layers.append("L2_WINDOW")
        if l3_res["flagged"]:
            active_layers.append("L3_CORRELATION")

        pps = float(win.get("packets_per_second", 0.0))
        bps = float(win.get("bytes_per_second", 0.0))
        uniq_ports = float(win.get("unique_destination_ports", 0.0))
        score = float(l2_res["anomaly_score"])
        w_start = float(win.get("window_start", 0.0))

        if not active_layers:
            dom_src = str(win.get("dominant_src_ip", "") or "")
            rep = self.reputation.update(
                dom_src, flagged=False, severity="NONE", detection_type="NORMAL", timestamp=w_start
            )
            return self._normal_window_result(
                win,
                score=score,
                confidence=l2_res["confidence"],
                source_reputation=rep,
                reason="Normal across L1/L2/L3",
                src_ip=dom_src,
                dst_ip=str(win.get("dominant_dst_ip", "") or ""),
                protocol=str(win.get("dominant_protocol", "OTHER") or "OTHER"),
            )

        # Select primary detection type & reason by specificity: L2 signature -> L3 correlation -> L1 flow -> L2 ML
        if l2_res["flagged"] and l2_res["detection_type"] in {"DOS_FLOOD", "PORT_SCAN", "BRUTE_FORCE"}:
            dtype = l2_res["detection_type"]
            reason = l2_res["reason"]
            raw_conf = l2_res["confidence"]
            src_ip = str(win.get("dominant_src_ip", "") or "")
            dst_ip = str(win.get("dominant_dst_ip", "") or "")
            proto = str(win.get("dominant_protocol", "OTHER") or "OTHER")
        elif l3_res["flagged"] and l3_res["detection_type"] in {"PORT_SCAN", "BRUTE_FORCE"}:
            dtype = l3_res["detection_type"]
            reason = l3_res["reason"]
            raw_conf = l3_res["confidence"]
            src_ip = str(l3_res.get("src_ip", win.get("dominant_src_ip", "")) or "")
            dst_ip = str(win.get("dominant_dst_ip", "") or "")
            proto = str(win.get("dominant_protocol", "OTHER") or "OTHER")
        elif l1_res["flagged"]:
            top_f = l1_res["top_finding"]
            dtype = top_f["detection_type"]
            reason = top_f["reason"]
            raw_conf = top_f["confidence"]
            src_ip = str(top_f.get("src_ip", win.get("dominant_src_ip", "")) or "")
            dst_ip = str(top_f.get("dst_ip", win.get("dominant_dst_ip", "")) or "")
            proto = str(top_f.get("protocol", win.get("dominant_protocol", "OTHER")) or "OTHER")
        else:
            if l2_res["flagged"]:
                dtype = l2_res["detection_type"]
                reason = l2_res["reason"]
            else:
                dtype = l3_res["detection_type"]
                reason = l3_res["reason"]
            if dtype == "NORMAL":
                dtype = "ANOMALOUS_BEHAVIOR"
            raw_conf = max(l2_res["confidence"], l3_res["confidence"])
            src_ip = str(l3_res.get("src_ip", "") or win.get("dominant_src_ip", "") or "")
            dst_ip = str(win.get("dominant_dst_ip", "") or "")
            proto = str(win.get("dominant_protocol", "OTHER") or "OTHER")

        prior_rep = self.reputation.get_score(src_ip)
        conf = calibrate_confidence(
            raw_conf,
            active_layer_count=len(active_layers),
            source_reputation=prior_rep,
            detection_type=dtype,
        )

        # False-positive guard: single weak L2-only ML border hits from low-reputation sources stay LOW/suppressed
        if active_layers == ["L2_WINDOW"] and dtype == "ANOMALOUS_BEHAVIOR" and conf < 0.60 and prior_rep < 0.25:
            rep = self.reputation.update(
                src_ip, flagged=False, severity="NONE", detection_type="NORMAL", timestamp=w_start
            )
            return self._normal_window_result(
                win,
                score=score,
                confidence=conf,
                source_reputation=rep,
                reason=f"Suppressed low-confidence single-layer ML signal (conf={conf:.2f})",
                src_ip=src_ip,
                dst_ip=dst_ip,
                protocol=proto,
            )

        eff_score = min(score, -(conf - 0.5) * 0.25)
        severity = assign_severity(dtype, eff_score, pps, bps, uniq_ports)
        rep = self.reputation.update(src_ip, flagged=True, severity=severity, detection_type=dtype, timestamp=w_start)
        layer_tag = "+".join(active_layers)

        return {
            **win,
            "anomaly_score": score,
            "predicted_is_attack": 1,
            "prediction": "ANOMALOUS",
            "detection_type": dtype,
            "severity": severity,
            "confidence": conf,
            "source_reputation": rep,
            "detection_reason": f"[{layer_tag}] {reason}",
            "src_ip": src_ip,
            "dst_ip": dst_ip,
            "protocol": proto,
            "active_layers": active_layers,
            "l1_flagged_flows": l1_res["flagged_flows"],
        }
