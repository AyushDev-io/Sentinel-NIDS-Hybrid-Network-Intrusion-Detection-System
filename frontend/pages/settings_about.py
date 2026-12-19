"""Sentinel NIDS — Settings & About pages."""

from __future__ import annotations

import html
from typing import Any

import streamlit as st

try:
    from frontend.components import render_card_header
    from frontend.theme import PALETTE
    from python.ui_service import CaptureSessionManager, NidsPaths, get_system_inventory
except ModuleNotFoundError:
    from components import render_card_header
    from theme import PALETTE
    from python.ui_service import CaptureSessionManager, NidsPaths, get_system_inventory


def render_settings_page(*, paths: NidsPaths, session_mgr: CaptureSessionManager) -> None:
    """Render UI preferences, verified read-only detection thresholds, and batch offline runner."""
    inv = get_system_inventory(paths)
    thresh = inv.get("detection_thresholds") or {}
    cfg = inv.get("config") or {}

    col_l, col_r = st.columns(2, gap="medium")
    with col_l:
        with st.container(key="card_settings_ui"):
            render_card_header(
                title="SOC Console Preferences",
                icon_name="settings",
                icon_color=PALETTE["teal_bright"],
                subtitle="Session UI behavior",
            )
            st.session_state["auto_refresh_live"] = st.toggle(
                "Auto-refresh during active capture / replay",
                value=bool(st.session_state.get("auto_refresh_live", True)),
                key="settings_auto_refresh_toggle",
            )
            st.session_state["refresh_interval_s"] = st.slider(
                "Live refresh interval (seconds)",
                min_value=1,
                max_value=10,
                value=int(st.session_state.get("refresh_interval_s", 2)),
                key="settings_refresh_slider",
            )
            st.markdown(
                f'<div style="font-size:0.78rem;color:{PALETTE["text_muted"]};margin-top:0.4rem;">'
                "Auto-refresh runs only while a background capture/replay session is active so idle pages never spin."
                "</div>",
                unsafe_allow_html=True,
            )

        with st.container(key="card_settings_batch"):
            render_card_header(
                title="Offline Forensic Scan",
                icon_name="terminal",
                icon_color=PALETTE["cyan"],
                subtitle="Run existing backend pipeline on workspace samples",
            )
            if st.button("Analyze sample.pcap (C++ / Python Pipeline)", key="settings_run_sample_pcap", width="stretch"):
                try:
                    res = session_mgr.run_offline_pcap(paths.sample_pcap_path)
                    st.success(
                        f"Processed {res.get('windows_processed', 0)} windows "
                        f"({res.get('alerts_saved', 0)} alerts saved)."
                    )
                except Exception as exc:
                    st.error(str(exc))

    with col_r:
        with st.container(key="card_settings_thresholds"):
            render_card_header(
                title="Active Detection Thresholds (Read-Only)",
                icon_name="shield_check",
                icon_color=PALETTE["green_bright"],
                subtitle="Verified from backend configs",
            )
            rows = [
                ("IsolationForest Score Threshold", str(thresh.get("iforest_threshold", 0.0))),
                ("DoS Flood Min Packet Rate", f"{float(thresh.get('dos_min_pps_flood', 1000.0)):,.0f} pkt/s"),
                ("DoS Unconditional Packet Rate", f"{float(thresh.get('dos_min_pps_unconditional', 2000.0)):,.0f} pkt/s"),
                ("DoS Min Byte Rate", f"{float(thresh.get('dos_min_bps_flood', 1500000.0)):,.0f} B/s"),
                ("Port Scan Min Ports / Source", f"{int(thresh.get('port_scan_min_ports_per_src', 10))} ports"),
                ("Brute-Force Min Auth Packets", f"{int(thresh.get('brute_force_min_auth_pkts', 15))} pkts"),
                ("L1 Flow SYN Flood Min SYN", f"{int(thresh.get('l1_syn_flood_min_syn', 15))} SYNs"),
                ("L1 Flow Flood Min Rate", f"{float(thresh.get('l1_flow_flood_min_pps', 1000.0)):,.0f} pkt/s"),
            ]
            html_rows = "".join(
                '<div class="soc-engine-row">'
                f'<span class="soc-engine-name">{html.escape(k)}</span>'
                f'<span class="soc-mono" style="color:{PALETTE["text_primary"]};">{html.escape(v)}</span>'
                "</div>"
                for k, v in rows
            )
            st.markdown(html_rows, unsafe_allow_html=True)

    with st.container(key="card_settings_paths"):
        render_card_header(
            title="Resolved Telemetry & Persistence Paths",
            icon_name="database",
            icon_color=PALETTE["teal_bright"],
        )
        path_rows = "".join(
            '<div class="soc-engine-row">'
            f'<span class="soc-engine-name">{html.escape(label)}</span>'
            f'<span class="soc-mono" style="color:{PALETTE["text_secondary"]};font-size:0.78rem;">{html.escape(val)}</span>'
            "</div>"
            for label, val in (
                ("SQLite Alerts DB", str(paths.db_path)),
                ("Models Directory", str(cfg.get("models_dir", paths.models_dir))),
                ("Live Telemetry JSON", str(cfg.get("status_path", paths.status_path))),
                ("Monitoring Stats JSON", str(cfg.get("stats_path", paths.stats_path))),
                ("Structured Log File", str(cfg.get("log_path", paths.log_path))),
                ("C++17 PCAP Binary", str(paths.pcap_bin_path)),
            )
        )
        st.markdown(path_rows, unsafe_allow_html=True)


def render_about_page(*, overview: dict[str, Any]) -> None:
    """Render Sentinel NIDS architecture, passive contract, and honest limitations."""
    model_info: dict[str, Any] = overview.get("model_info") or {}
    with st.container(key="card_about_overview"):
        render_card_header(
            title="Sentinel NIDS — Architecture & Passive Contract",
            icon_name="info",
            icon_color=PALETTE["teal_bright"],
            subtitle="PASSIVE_MODE_ONLY = True",
        )
        st.markdown(
            f"""
            <div style="font-size:0.87rem;color:{PALETTE["text_secondary"]};line-height:1.6;">
              <p><strong style="color:{PALETTE["text_primary"]};">Sentinel NIDS</strong> is a strictly passive hybrid
              Network Intrusion Detection System combining a native C++17 PCAP parser, a three-layer Python ML &amp;
              behavioral detection pipeline, SQLite alert persistence, and bounded live telemetry.</p>
              <ul>
                <li><strong>Layer 1 — Flow Rules (<code>FlowLevelDetector</code>):</strong> Inspects per-flow malformed TCP flags
                (SYN+FIN, Xmas), SYN-without-ACK floods, high-rate flows, and uniform micro-bursts.</li>
                <li><strong>Layer 2 — Window ML &amp; Rules (<code>WindowLevelDetector</code>):</strong> Scores 1.0s traffic windows
                using <code>{html.escape(str(model_info.get("algorithm", "IsolationForest")))}</code>
                ({int(model_info.get("feature_count", 13))} v1 features) combined with deterministic DoS, port scan,
                brute-force rules, and multi-host web false-positive suppression.</li>
                <li><strong>Layer 3 — Temporal Correlation (<code>TemporalSourceCorrelator</code>):</strong> Tracks cross-window
                destination-port unions and repeated auth-port bursts over a 5-window horizon alongside decaying source reputation.</li>
              </ul>
              <p><strong style="color:{PALETTE["text_primary"]};">Data &amp; Telemetry Integrity:</strong>
              Only <code>ANOMALOUS</code> windows are persisted to <code>data/alerts.db</code> (using existing
              <code>anomaly_score</code> and detection-layer metadata). Live streaming exposes bounded
              <code>recent_windows</code> (max 120), cumulative <code>protocol_counts</code>, and <code>recent_flows</code> (max 25)
              without raw packet payloads.</p>
            </div>
            """,
            unsafe_allow_html=True,
        )

    c_stack, c_scope = st.columns(2, gap="medium")
    with c_stack:
        with st.container(key="card_about_stack"):
            render_card_header(
                title="Technology Stack",
                icon_name="cpu",
                icon_color=PALETTE["cyan"],
            )
            stack_rows = "".join(
                '<div class="soc-engine-row">'
                f'<span class="soc-engine-name">{html.escape(k)}</span>'
                f'<span class="soc-mono" style="color:{PALETTE["text_primary"]};">{html.escape(v)}</span>'
                "</div>"
                for k, v in (
                    ("Packet Parser", "C++17 (CMake, pcap_analyzer.exe)"),
                    ("ML & Feature Pipeline", "Python 3.14 · scikit-learn · numpy · pandas"),
                    ("Persistence", "SQLite 3 (data/alerts.db) · JSON-lines logs"),
                    ("SOC Dashboard", "Streamlit 1.68.0 · Plotly 7.2.0"),
                )
            )
            st.markdown(stack_rows, unsafe_allow_html=True)

    with c_scope:
        with st.container(key="card_about_scope"):
            render_card_header(
                title="Scope & Operational Notes",
                icon_name="shield_check",
                icon_color=PALETTE["green_bright"],
            )
            scope_rows = "".join(
                '<div class="soc-engine-row">'
                f'<span class="soc-engine-name">{html.escape(k)}</span>'
                f'<span style="color:{PALETTE["text_secondary"]};font-size:0.80rem;">{html.escape(v)}</span>'
                "</div>"
                for k, v in (
                    ("Inspection Mode", "Metadata-only L2–L4 headers (no DPI)"),
                    ("Capture Guard", "Npcap / Admin raw socket or PCAP replay"),
                    ("Network Binding", "Loopback 127.0.0.1 only"),
                    ("Alert Scoring", "Persisted anomaly_score + layer tags"),
                )
            )
            st.markdown(scope_rows, unsafe_allow_html=True)
