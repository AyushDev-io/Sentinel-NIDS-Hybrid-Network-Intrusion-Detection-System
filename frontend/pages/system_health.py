"""Sentinel NIDS — System Health, Diagnostics & Operational Errors page."""

from __future__ import annotations

import html
from typing import Any

import pandas as pd
import streamlit as st

try:
    from frontend.components import (
        format_freshness_label,
        format_timestamp_short,
        render_card_header,
        render_empty_state,
        render_kpi_grid,
    )
    from frontend.theme import PALETTE
    from python.ui_service import NidsPaths, get_system_inventory
except ModuleNotFoundError:
    from components import (
        format_freshness_label,
        format_timestamp_short,
        render_card_header,
        render_empty_state,
        render_kpi_grid,
    )
    from theme import PALETTE
    from python.ui_service import NidsPaths, get_system_inventory


def _status_row_html(label: str, value: str, *, tone: str = "neutral") -> str:
    color = (
        PALETTE["green_bright"]
        if tone == "ok"
        else PALETTE["amber"]
        if tone == "warn"
        else PALETTE["red"]
        if tone == "err"
        else PALETTE["text_primary"]
    )
    return (
        '<div class="soc-engine-row">'
        f'<span class="soc-engine-name">{html.escape(label)}</span>'
        f'<span class="soc-mono" style="color:{color};font-weight:600;">{html.escape(value)}</span>'
        "</div>"
    )


def render_system_health_page(*, paths: NidsPaths) -> None:
    """Render System Health across packet capture, ML models, SQLite DB, telemetry freshness, and logs."""
    inv = get_system_inventory(paths)
    eng = inv.get("engine_health") or {}
    caps = inv.get("capabilities") or {}
    model_info = inv.get("model_info") or {}
    db = inv.get("database") or {}
    cpp = inv.get("cpp_analyzer") or {}
    res = inv.get("resources") or {}
    mon = inv.get("monitoring_stats") or {}
    live = inv.get("live_status") or {}
    t_meta = inv.get("telemetry_meta") or {}
    log_sum = inv.get("log_summary") or {}
    log_events: list[dict[str, Any]] = inv.get("log_events") or []

    fresh_txt, fresh_state = format_freshness_label(t_meta, mon)
    cap_stats = live.get("capture") if isinstance(live.get("capture"), dict) else {}
    buf_stats = live.get("buffer") if isinstance(live.get("buffer"), dict) else {}
    total_err_count = (
        int(mon.get("total_errors", 0) or 0)
        + int(cap_stats.get("capture_errors", 0) or 0)
        + int(log_sum.get("error_count", 0) or 0)
    )

    eng_state = str(eng.get("overall_state", "healthy"))
    eng_col = PALETTE["green_bright"] if eng_state == "healthy" else (PALETTE["amber"] if eng_state == "warning" else PALETTE["red"])

    render_kpi_grid(
        [
            {
                "label": "Engine Health",
                "value": str(eng.get("overall_label", "STANDBY")),
                "value_color": eng_col,
                "icon": "shield_check",
                "accent": eng_col,
                "icon_bg": "rgba(16, 185, 129, 0.14)",
                "icon_border": "rgba(16, 185, 129, 0.28)",
                "sub_html": f"<span>{int(eng.get('health_pct', 100))}% checks passed · {html.escape(str(eng.get('overall_sub', '')))}</span>",
            },
            {
                "label": "Process Resources",
                "value": f"{float(res.get('process_rss_mib', 0.0)):.1f} MiB",
                "icon": "cpu",
                "accent": PALETTE["cyan"],
                "icon_bg": "rgba(56, 189, 248, 0.14)",
                "icon_border": "rgba(56, 189, 248, 0.28)",
                "sub_html": f"<span>CPU time: {float(res.get('process_cpu_seconds', 0.0)):.2f}s</span>",
            },
            {
                "label": "SQLite Alerts Store",
                "value": f"{int(db.get('total_alerts', 0)):,} rows",
                "icon": "database",
                "accent": PALETTE["teal_bright"],
                "icon_bg": "rgba(20, 184, 166, 0.14)",
                "icon_border": "rgba(45, 212, 191, 0.28)",
                "sub_html": f"<span>{float(db.get('size_kib', 0.0)):.1f} KiB · {'Connected' if db.get('table_exists') else 'Uninitialized'}</span>",
            },
            {
                "label": "Operational Errors",
                "value": f"{total_err_count:,}",
                "value_color": PALETTE["red"] if total_err_count > 0 else PALETTE["green_bright"],
                "icon": "alert_triangle",
                "accent": PALETTE["red"] if total_err_count > 0 else PALETTE["green_bright"],
                "icon_bg": "rgba(239, 68, 68, 0.14)" if total_err_count > 0 else "rgba(16, 185, 129, 0.14)",
                "icon_border": "rgba(239, 68, 68, 0.28)" if total_err_count > 0 else "rgba(16, 185, 129, 0.28)",
                "sub_html": f"<span>Warnings: {int(log_sum.get('warning_count', 0) or 0)} | Skipped rows: {int(mon.get('total_skipped_rows', 0) or 0)}</span>",
            },
        ]
    )

    col_a, col_b = st.columns(2, gap="medium")
    with col_a:
        with st.container(key="card_health_capture"):
            render_card_header(
                title="Packet Capture & Host Interfaces",
                icon_name="activity",
                icon_color=PALETTE["teal_bright"],
                subtitle=str(caps.get("recommended_mode", "fallback_pcap_stream")),
            )
            cap_rows = [
                _status_row_html(
                    "Npcap (wpcap.dll)",
                    "Installed" if caps.get("npcap_installed") else "Not Installed",
                    tone="ok" if caps.get("npcap_installed") else "warn",
                ),
                _status_row_html(
                    "Windows Admin / Raw Socket",
                    "Available" if caps.get("raw_socket_available") else ("Admin Only" if not caps.get("is_admin") else "Unavailable"),
                    tone="ok" if caps.get("raw_socket_available") else "warn",
                ),
                _status_row_html(
                    "C++17 pcap_analyzer.exe",
                    f"Available ({cpp.get('size_kib', 0.0)} KiB)" if cpp.get("available") else "Missing Build",
                    tone="ok" if cpp.get("available") else "warn",
                ),
                _status_row_html(
                    "Live Capture Status",
                    str(live.get("capture_status", "idle")).upper(),
                    tone="ok" if live.get("capture_status") == "running" else "neutral",
                ),
                _status_row_html(
                    "Capture Drops / Errors",
                    f"{int(cap_stats.get('packets_dropped', 0) or 0):,} drops / {int(cap_stats.get('capture_errors', 0) or 0):,} errors",
                    tone="err" if int(cap_stats.get("capture_errors", 0) or 0) > 0 else "ok",
                ),
            ]
            st.markdown("".join(cap_rows), unsafe_allow_html=True)

            ifaces = caps.get("interfaces") or []
            if ifaces:
                st.markdown(f'<div style="margin-top:0.7rem;font-size:0.77rem;color:{PALETTE["text_muted"]};">Enumerated Interfaces</div>', unsafe_allow_html=True)
                st.dataframe(pd.DataFrame(ifaces), width="stretch", hide_index=True, height=130)

    with col_b:
        with st.container(key="card_health_engine"):
            render_card_header(
                title="Detection Engine & Model Integrity",
                icon_name="shield_check",
                icon_color=PALETTE["green_bright"],
                subtitle="L1 / L2 / L3 & Artifact Verification",
            )
            eng_rows = [
                _status_row_html(
                    "Active ML Model",
                    f"{model_info.get('algorithm', 'N/A')} ({model_info.get('feature_count', 0)}f)"
                    if model_info.get("models_available")
                    else "Unavailable",
                    tone="ok" if model_info.get("models_available") else "err",
                ),
                _status_row_html(
                    "SHA-256 Model Integrity",
                    "Verified" if model_info.get("sha256_verified") else ("Legacy Metadata (No Digest)" if model_info.get("models_available") else "Failed"),
                    tone="ok" if model_info.get("sha256_verified") else "warn",
                ),
                _status_row_html(
                    "Model Trained Timestamp",
                    format_timestamp_short(model_info.get("trained_at_utc")),
                ),
                _status_row_html(
                    "Passive Contract",
                    "PASSIVE_MODE_ONLY = True" if inv.get("passive_mode_only") else "VIOLATION",
                    tone="ok" if inv.get("passive_mode_only") else "err",
                ),
                _status_row_html(
                    "Telemetry Freshness",
                    fresh_txt,
                    tone="ok" if fresh_state == "healthy" else ("warn" if fresh_state in {"warning", "standby"} else "err" if fresh_state == "error" else "neutral"),
                ),
            ]
            st.markdown("".join(eng_rows), unsafe_allow_html=True)

            v2_cands = model_info.get("v2_candidate_models") or []
            if v2_cands:
                st.markdown(f'<div style="margin-top:0.7rem;font-size:0.77rem;color:{PALETTE["text_muted"]};">Offline v2 Candidate Models</div>', unsafe_allow_html=True)
                st.dataframe(pd.DataFrame(v2_cands), width="stretch", hide_index=True, height=130)

    # Processing Performance & Database Status
    col_c, col_d = st.columns(2, gap="medium")
    with col_c:
        with st.container(key="card_health_perf"):
            render_card_header(
                title="Processing Performance & Buffer",
                icon_name="trending_up",
                icon_color=PALETTE["cyan"],
            )
            perf_rows = [
                _status_row_html("Streaming Throughput", f"{float(live.get('throughput_pps', 0.0) or 0.0):,.2f} pkt/s"),
                _status_row_html("Window Latency (Avg / Peak)", f"{float(live.get('avg_latency_ms', 0.0) or 0.0):.3f} ms / {float(live.get('peak_latency_ms', 0.0) or 0.0):.3f} ms"),
                _status_row_html("Streaming Buffer Drops", f"{int(buf_stats.get('late_packets_dropped', 0) or 0)} late · {int(buf_stats.get('windows_evicted_by_cap', 0) or 0)} evicted"),
                _status_row_html("Batch Runs (monitoring_stats)", f"{int(mon.get('total_runs', 0) or 0):,} runs · {int(mon.get('total_rows_read', 0) or 0):,} packets"),
                _status_row_html("Last Batch Speed", f"{float(mon.get('last_rows_per_sec', 0.0) or 0.0):,.1f} rows/s ({float(mon.get('last_elapsed_ms', 0.0) or 0.0):.1f} ms)"),
            ]
            st.markdown("".join(perf_rows), unsafe_allow_html=True)

    with col_d:
        with st.container(key="card_health_db"):
            render_card_header(
                title="Database & Telemetry Files",
                icon_name="database",
                icon_color=PALETTE["teal_bright"],
            )
            db_rows = [
                _status_row_html("Alerts SQLite Status", str(db.get("status_message", "Unknown")), tone="ok" if db.get("table_exists") else "warn"),
                _status_row_html("Alerts DB Size", f"{float(db.get('size_kib', 0.0)):.2f} KiB"),
                _status_row_html("Live Status JSON", str(t_meta.get("status", "missing")).upper(), tone="ok" if t_meta.get("status") == "ok" else ("err" if t_meta.get("status") == "malformed" else "neutral")),
                _status_row_html("Structured Log File", "Present" if log_sum.get("exists") else "Not created yet", tone="ok" if log_sum.get("exists") else "neutral"),
                _status_row_html("Malformed Log Lines", f"{int(log_sum.get('malformed_lines', 0) or 0)}"),
            ]
            st.markdown("".join(db_rows), unsafe_allow_html=True)

    # Operational Errors & Recent Structured Log Events
    with st.container(key="card_health_logs"):
        render_card_header(
            title="Operational Errors & Structured Event Log",
            icon_name="terminal",
            icon_color=PALETTE["amber"],
            subtitle=f"Tail of {paths.log_path.name}",
        )
        if t_meta.get("status") == "malformed":
            st.warning(str(t_meta.get("message")))
        if cap_stats.get("last_error"):
            st.error(f"Last Capture Error: {cap_stats['last_error']}")

        if log_events:
            lvl_filter = st.selectbox(
                "Log Level Filter",
                ["ALL", "ERROR", "WARNING", "INFO"],
                index=0,
                key="health_log_level_filter",
            )
            shown = [
                {
                    "Timestamp UTC": format_timestamp_short(str(ev.get("timestamp_utc") or "")),
                    "Level": str(ev.get("level", "INFO")),
                    "Event": str(ev.get("event_type", "")),
                    "Message": str(ev.get("message", "")),
                    "Source": str(ev.get("source", ev.get("src_ip", ""))),
                }
                for ev in log_events
                if lvl_filter == "ALL" or str(ev.get("level", "")).upper() == lvl_filter
            ]
            if shown:
                st.dataframe(pd.DataFrame(shown), width="stretch", hide_index=True, height=240)
            else:
                render_empty_state(
                    title=f"No {lvl_filter} Events in Tail",
                    body="No log records matched the selected level in the latest 100 events.",
                    icon_name="terminal",
                )
        else:
            render_empty_state(
                title="No Structured Log Events Yet",
                body="logs/nids.log has no recorded events yet. Pipeline runs and errors write JSON-lines events here automatically.",
                icon_name="terminal",
            )
