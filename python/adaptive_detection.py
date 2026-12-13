"""Milestone 4: Adaptive detection with confidence scoring, temporal correlation, and source profiling."""

from __future__ import annotations

from collections import defaultdict, deque
from dataclasses import dataclass

import numpy as np
import pandas as pd

try:
    from python.advanced_detection import (
        DEFAULT_CONFIG as BASE_RULE_CONFIG,
        assign_severity,
        evaluate_window_rules,
    )
except ModuleNotFoundError:
    from advanced_detection import (
        DEFAULT_CONFIG as BASE_RULE_CONFIG,
        assign_severity,
        evaluate_window_rules,
    )


@dataclass(frozen=True)
class AdaptiveConfig:
    """Calibrated thresholds for adaptive multi-signal intrusion detection."""

    # Calibrated on Day 1 Stratified 5-Fold CV to target FPR <= 0.035
    ml_prob_threshold: float = 0.80
    ml_soft_floor: float = 0.68
    temporal_boost: float = 0.14
    source_persistence_boost: float = 0.10

    # Attack-specific adaptive thresholds
    micro_burst_min_flow_pps: float = 5000.0
    micro_burst_max_dur_us: float = 1000.0
    iforest_threshold: float = 0.0


DEFAULT_ADAPTIVE_CONFIG = AdaptiveConfig()


def _normalize_iforest_confidence(score: float, threshold: float = 0.0) -> float:
    """Map IsolationForest decision_function score to [0.0, 1.0] anomaly confidence."""
    margin = threshold - float(score)
    # Sigmoid centered at threshold: score == threshold -> 0.50, score == -0.15 -> ~0.82
    return float(1.0 / (1.0 + np.exp(-10.0 * margin)))


class SlidingWindowCorrelator:
    """Tracks recent window suspiciousness and per-source repeat behavior causally."""

    def __init__(self, history_len: int = 4) -> None:
        self.recent_suspicious: deque[bool] = deque(maxlen=history_len)
        self.recent_scores: deque[float] = deque(maxlen=history_len)
        self.source_hits: dict[str, int] = defaultdict(int)
        self.source_windows: dict[str, int] = defaultdict(int)

    def step(
        self,
        *,
        src_ip: str,
        raw_ml_prob: float,
        rule_flagged: bool,
        soft_floor: float,
    ) -> tuple[bool, int, float]:
        """
        Inspect trailing context before updating state for the current window.

        Returns (is_temporally_correlated, prior_src_hits, source_risk_score).
        """
        prev_suspicious_count = sum(1 for flag in self.recent_suspicious if flag)
        prior_src_hits = self.source_hits.get(src_ip, 0) if src_ip else 0
        prior_src_seen = self.source_windows.get(src_ip, 0) if src_ip else 0
        src_risk = float(prior_src_hits / prior_src_seen) if prior_src_seen > 0 else 0.0

        current_suspicious = rule_flagged or (raw_ml_prob >= soft_floor)
        temporally_correlated = current_suspicious and (prev_suspicious_count >= 1)

        # Update causal sliding buffers for subsequent windows
        self.recent_suspicious.append(current_suspicious)
        self.recent_scores.append(raw_ml_prob)
        if src_ip:
            self.source_windows[src_ip] += 1
            if current_suspicious:
                self.source_hits[src_ip] += 1

        return temporally_correlated, prior_src_hits, src_risk


def apply_adaptive_detection(
    windows_df: pd.DataFrame,
    *,
    ml_probabilities: np.ndarray | None = None,
    iforest_scores: np.ndarray | None = None,
    config: AdaptiveConfig = DEFAULT_ADAPTIVE_CONFIG,
) -> pd.DataFrame:
    """
    Apply adaptive multi-threshold, sliding-window, and confidence-scored detection.

    Combines behavioral rules (PORT_SCAN, BRUTE_FORCE, DOS_FLOOD), micro-burst checks,
    supervised ensemble probabilities (when supplied), Isolation Forest scores, and
    causal temporal correlation across consecutive windows.
    """
    out = windows_df.copy()
    if out.empty:
        for col, dtype in (
            ("confidence", float),
            ("temporal_correlated", bool),
            ("source_risk_score", float),
            ("detection_type", str),
            ("severity", str),
            ("detection_reason", str),
            ("predicted_is_attack", int),
            ("prediction", str),
        ):
            out[col] = pd.Series(dtype=dtype)
        return out

    if "window_start" in out.columns:
        out = out.sort_values("window_start", kind="mergesort").reset_index(drop=True)

    n = len(out)
    if iforest_scores is not None:
        out["anomaly_score"] = np.asarray(iforest_scores, dtype=float)
    elif "anomaly_score" not in out.columns:
        out["anomaly_score"] = 0.0

    if ml_probabilities is not None:
        ml_probs = np.asarray(ml_probabilities, dtype=float)
    else:
        ml_probs = np.array(
            [_normalize_iforest_confidence(s, config.iforest_threshold) for s in out["anomaly_score"]],
            dtype=float,
        )

    correlator = SlidingWindowCorrelator(history_len=4)

    confidences: list[float] = []
    corr_flags: list[bool] = []
    src_risks: list[float] = []
    det_types: list[str] = []
    severities: list[str] = []
    reasons: list[str] = []
    pred_flags: list[int] = []
    predictions: list[str] = []

    records = out.to_dict(orient="records")
    for idx, row in enumerate(records):
        raw_prob = float(ml_probs[idx])
        score = float(row.get("anomaly_score", 0.0))
        pps = float(row.get("packets_per_second", 0.0))
        bps = float(row.get("bytes_per_second", 0.0))
        uniq_ports = float(row.get("unique_destination_ports", 0.0))
        src_ip = str(row.get("dominant_src_ip", row.get("src_ip", "")) or "")

        # 1. Phase 4 behavioral rule check (PORT_SCAN, BRUTE_FORCE, DOS_FLOOD, or IForest fallback)
        base_dtype, base_sev, base_reason, base_flagged = evaluate_window_rules(
            row,
            threshold=config.iforest_threshold,
            config=BASE_RULE_CONFIG,
        )
        rule_hit = base_flagged and base_dtype in {"DOS_FLOOD", "PORT_SCAN", "BRUTE_FORCE"}

        # 2. Micro-burst check (only when rich intra-flow features are present and packet_size_std == 0)
        mean_flow_pps = float(row.get("mean_flow_packets_per_sec", 0.0))
        min_flow_dur = float(row.get("min_flow_duration_us", 0.0))
        pkt_std = float(row.get("packet_size_std", -1.0))
        zero_std_ratio = float(row.get("zero_std_flow_ratio", 0.0))
        micro_burst = (
            mean_flow_pps >= config.micro_burst_min_flow_pps
            and 0.0 < min_flow_dur <= config.micro_burst_max_dur_us
            and (pkt_std == 0.0 or zero_std_ratio >= 0.80)
            and float(row.get("packet_count", 0.0)) >= 2.0
        )

        # 3. Causal temporal correlation & source persistence profiling
        temporally_correlated, prior_src_hits, src_risk = correlator.step(
            src_ip=src_ip,
            raw_ml_prob=raw_prob,
            rule_flagged=rule_hit or micro_burst,
            soft_floor=config.ml_soft_floor,
        )

        # 4. Compute adaptive confidence score in [0.0, 1.0]
        confidence = raw_prob
        if rule_hit:
            confidence = max(confidence, 0.90)
        elif micro_burst and ml_probabilities is not None and raw_prob >= 0.45:
            confidence = max(confidence, 0.82)

        if temporally_correlated and (raw_prob >= config.ml_soft_floor or rule_hit):
            confidence = min(1.0, confidence + config.temporal_boost)
        if prior_src_hits >= 1 and (raw_prob >= config.ml_soft_floor or rule_hit):
            confidence = min(1.0, confidence + config.source_persistence_boost)

        # 5. Final decision (conservative threshold to avoid FP inflation)
        if rule_hit:
            dtype = base_dtype
            sev = base_sev
            reason = f"{base_reason} [confidence={confidence:.2f}]"
            flagged = True
        elif ml_probabilities is not None:
            flagged = confidence >= config.ml_prob_threshold
            if flagged:
                dtype = "DOS_FLOOD" if (pps >= 500 or float(row.get("udp_ratio", 0.0)) >= 0.85) else "ANOMALOUS_BEHAVIOR"
                # Map ensemble confidence to calibrated score scale for severity assignment
                eff_score = -(confidence - 0.50) * 0.25
                sev = assign_severity(dtype, eff_score, pps, bps, uniq_ports)
                corr_note = ", temporal_corr=True" if temporally_correlated else ""
                burst_note = ", micro_burst=True" if micro_burst else ""
                reason = (
                    f"Adaptive ensemble detection (prob={raw_prob:.3f}, conf={confidence:.3f}"
                    f"{corr_note}{burst_note})"
                )
            else:
                dtype = "NORMAL"
                sev = "NONE"
                reason = f"Below adaptive ensemble threshold (conf={confidence:.3f} < {config.ml_prob_threshold:.2f})"
        else:
            # Unsupervised / packet-hybrid fallback preserves Phase 4 precision
            flagged = base_flagged
            dtype = base_dtype
            sev = base_sev
            reason = base_reason if not flagged else f"{base_reason} [confidence={confidence:.2f}]"
            if not flagged and temporally_correlated and score < -0.005:
                # Only promote borderline consecutive anomalies if actually negative decision score
                flagged = True
                dtype = "ANOMALOUS_BEHAVIOR"
                sev = "LOW"
                reason = f"Temporally correlated ML anomaly (score={score:.4f}, conf={confidence:.2f})"

        confidences.append(round(float(np.clip(confidence, 0.0, 1.0)), 4))
        corr_flags.append(bool(temporally_correlated))
        src_risks.append(round(float(src_risk), 4))
        det_types.append(dtype)
        severities.append(sev)
        reasons.append(reason)
        pred_flags.append(1 if flagged else 0)
        predictions.append("ANOMALOUS" if flagged else "NORMAL")

    out["confidence"] = confidences
    out["temporal_correlated"] = corr_flags
    out["source_risk_score"] = src_risks
    out["detection_type"] = det_types
    out["severity"] = severities
    out["detection_reason"] = reasons
    out["predicted_is_attack"] = pred_flags
    out["prediction"] = predictions
    return out
