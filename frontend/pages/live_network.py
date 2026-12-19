"""Sentinel NIDS — Live Network & Streaming Telemetry page."""

from __future__ import annotations

import html
from pathlib import Path
from typing import Any

import pandas as pd
import plotly.graph_objects as go
import streamlit as st

try:
    from frontend.components import (
        build_protocol_donut_figure,
        format_compact_number,
        format_timestamp_table,
        render_card_header,
        render_empty_state,
        render_kpi_grid,
    )
    from frontend.theme import PALETTE, PROTOCOL_COLORS, apply_soc_plotly_theme
    from python.ui_service import (
        CaptureSessionManager,
        NidsPaths,
        generate_controlled_demo_pcap,
        parse_detection_layers,
    )
except ModuleNotFoundError:
    from components import (
        build_protocol_donut_figure,
        format_compact_number,
        format_timestamp_table,
        render_card_header,
        render_empty_state,
        render_kpi_grid,
    )
    from theme import PALETTE, PROTOCOL_COLORS, apply_soc_plotly_theme
    from python.ui_service import (
        CaptureSessionManager,
        NidsPaths,
        generate_controlled_demo_pcap,
        parse_detection_layers,
    )


def _discover_pcap_options(paths: NidsPaths) -> dict[str, Path]:
    options: dict[str, Path] = {}
    if paths.sample_pcap_path.exists():
        options[f"Sample PCAP ({paths.sample_pcap_path.name})"] = paths.sample_pcap_path
    demo_path = paths.root_dir / "data" / "input" / "ui_demo_replay.pcap"
    if demo_path.exists():
        options[f"Multi-Attack Demo PCAP ({demo_path.name})"] = demo_path
    input_dir = paths.root_dir / "data" / "input"
    if input_dir.exists():
        for p in sorted(input_dir.glob("*.pcap")):
            lbl = f"{p.name}"
            if p not in options.values():
                options[lbl] = p
    if not options:
        options["Generate Controlled Demo PCAP"] = demo_path
    return options


def _build_normal_vs_anomalous_figure(recent_windows: list[dict[str, Any]]) -> go.Figure:
    x_vals = [str(w.get("window_start_utc") or idx) for idx, w in enumerate(recent_windows)]
    tick_indices = list(range(0, len(x_vals), max(1, len(x_vals) // 7)))
    tick_vals = [x_vals[i] for i in tick_indices]
    tick_texts = [format_timestamp_table(x_vals[i]).split(", ")[-1] for i in tick_indices]

    norm_pps = [
        float(w.get("packets_per_second", 0.0) or 0.0) if w.get("prediction") != "ANOMALOUS" else 0.0
        for w in recent_windows
    ]
    anom_pps = [
        float(w.get("packets_per_second", 0.0) or 0.0) if w.get("prediction") == "ANOMALOUS" else 0.0
        for w in recent_windows
    ]
    scores = [float(w.get("anomaly_score", 0.0) or 0.0) for w in recent_windows]

    fig = go.Figure()
    fig.add_trace(
        go.Bar(
            x=x_vals,
            y=norm_pps,
            name="Normal (pkt/s)",
            marker_color="rgba(20, 184, 166, 0.72)",
            hovertemplate="<b>Normal</b>: %{y:,.1f} pkt/s<extra></extra>",
        )
    )
    fig.add_trace(
        go.Bar(
            x=x_vals,
            y=anom_pps,
            name="Anomalous (pkt/s)",
            marker_color="rgba(239, 68, 68, 0.85)",
            hovertemplate="<b>Anomalous</b>: %{y:,.1f} pkt/s<extra></extra>",
        )
    )
    fig.add_trace(
        go.Scatter(
            x=x_vals,
            y=scores,
            name="Anomaly Score",
            yaxis="y2",
            mode="lines+markers",
            line={"color": PALETTE["amber"], "width": 2.0},
            marker={"size": 4, "color": PALETTE["amber"]},
            hovertemplate="<b>IForest Score</b>: %{y:.4f}<extra></extra>",
        )
    )

    apply_soc_plotly_theme(fig, height=290, show_legend=True, margin={"l": 46, "r": 48, "t": 34, "b": 34})
    fig.update_layout(
        barmode="stack",
        yaxis={"title": "Packets / sec", "rangemode": "tozero"},
        yaxis2={
            "title": "Anomaly Score",
            "overlaying": "y",
            "side": "right",
            "showgrid": False,
            "zeroline": True,
            "zerolinecolor": "rgba(245, 158, 11, 0.35)",
            "tickfont": {"color": PALETTE["amber"], "size": 11},
        },
    )
    fig.update_xaxes(tickmode="array", tickvals=tick_vals, ticktext=tick_texts)
    return fig


def render_live_network_page(
    *,
    paths: NidsPaths,
    session_mgr: CaptureSessionManager,
    overview: dict[str, Any],
) -> None:
    """Render Live Network monitoring, capture/replay controls, windows, and flows."""
    state = session_mgr.get_state()
    caps = overview.get("capabilities") or {}
    live_status = state.get("live_status") or overview.get("live_status") or {}
    if not isinstance(live_status, dict):
        live_status = {}

    is_running = bool(state.get("running", False))
    cap_stats = state.get("capture_stats") or live_status.get("capture") or {}
    runner_stats = state.get("runner_stats") or {}

    recent_windows: list[dict[str, Any]] = list(
        live_status.get("recent_windows") or overview.get("recent_windows") or []
    )[-120:]
    recent_flows: list[dict[str, Any]] = list(
        live_status.get("recent_flows") or overview.get("recent_flows") or []
    )[-25:]
    proto_counts: dict[str, int] = dict(
        live_status.get("protocol_counts") or overview.get("protocol_counts") or {}
    )

    if state.get("last_error"):
        st.error(f"Capture session error: {state['last_error']}")

    # Capture & Replay Control Panel
    with st.container(key="card_live_controls"):
        render_card_header(
            title="Capture & Replay Controller",
            icon_name="activity",
            icon_color=PALETTE["teal_bright"],
            subtitle=(
                "DEMONSTRATION / PCAP REPLAY"
                if state.get("is_demo_data")
                else ("LIVE CAPTURE" if is_running else f"Recommended: {caps.get('recommended_mode', 'fallback_pcap_stream')}")
            ),
        )

        npcap_ok = bool(caps.get("npcap_installed", False))
        raw_ok = bool(caps.get("raw_socket_available", False))
        is_public_cloud = bool(st.session_state.get("nids_public_cloud_mode", False))
        live_nic_supported = (npcap_ok or raw_ok) and not is_public_cloud
        mode_options = (
            ["PCAP Replay Stream (Demo)", "Live NIC Capture"]
            if live_nic_supported
            else ["PCAP Replay Stream (Demo)"]
        )
        if st.session_state.get("live_mode_select") not in mode_options:
            st.session_state["live_mode_select"] = mode_options[0]

        if not live_nic_supported:
            cap_reason = (
                "Hosted cloud sandboxes disable raw NIC access."
                if is_public_cloud
                else "Npcap (<code>wpcap.dll</code>) is not installed and raw sockets require Administrator privileges."
            )
            st.markdown(
                f'<div style="padding:0.55rem 0.85rem;border-radius:8px;'
                f'background:rgba(56,189,248,0.08);border:1px solid rgba(56,189,248,0.28);'
                f'font-size:0.80rem;color:{PALETTE["text_secondary"]};margin-bottom:0.75rem;">'
                f'<strong style="color:#7DD3FC;">Host Capture Capability:</strong> {cap_reason} '
                f"Live NIC capture is hidden on this host; use <strong>PCAP Replay Stream</strong> below for verified streaming detection."
                f"</div>",
                unsafe_allow_html=True,
            )

        c1, c2, c3, c4 = st.columns([1.25, 1.45, 0.85, 0.85], gap="small")
        with c1:
            mode_choice = st.selectbox(
                "Capture Mode",
                mode_options,
                index=0,
                key="live_mode_select",
                disabled=not live_nic_supported,
                help=(
                    None
                    if live_nic_supported
                    else "Live NIC capture requires a local host with Npcap or Administrator raw-socket privileges."
                ),
            )
        with c2:
            pcap_opts = _discover_pcap_options(paths)
            pcap_label = st.selectbox(
                "PCAP Source",
                list(pcap_opts.keys()),
                index=0,
                key="live_pcap_select",
                disabled=(mode_choice == "Live NIC Capture"),
            )
        with c3:
            max_sec = st.number_input(
                "Max Sec",
                min_value=1.0,
                max_value=600.0,
                value=20.0,
                step=5.0,
                key="live_max_seconds",
            )
        with c4:
            win_sec = st.number_input(
                "Window (s)",
                min_value=0.5,
                max_value=10.0,
                value=1.0,
                step=0.5,
                key="live_window_seconds",
            )

        with st.expander("Upload Custom PCAP Capture (Max 5 MiB)", expanded=False):
            uploaded_file = st.file_uploader(
                "Classic libpcap (.pcap)",
                type=["pcap"],
                key="live_custom_pcap_upload",
                help="Validated and analyzed inside your workspace via pure-Python libpcap parsing.",
            )
            if uploaded_file is not None and st.button(
                "Stream Uploaded PCAP",
                key="live_upload_stream_btn",
                disabled=is_running,
                width="stretch",
            ):
                try:
                    saved_pcap = session_mgr.save_uploaded_pcap(
                        uploaded_file.getvalue(),
                        filename=uploaded_file.name,
                    )
                    session_mgr.start_session(
                        mode="demo_pcap_replay",
                        pcap_path=saved_pcap,
                        max_seconds=float(max_sec),
                        window_seconds=float(win_sec),
                        dedup_cooldown=5,
                        realtime_pacing=True,
                    )
                    st.rerun()
                except Exception as exc:
                    st.error(str(exc))

        if st.session_state.get("nids_public_cloud_mode"):
            st.caption(
                "Public Cloud Sandbox: Isolated per-session SQLite & telemetry workspace seeded from "
                "multi-attack PCAP traffic. Select 'PCAP Replay Stream (Demo)' or upload a classic .pcap above."
            )

        capture_error_slot = st.empty()
        b1, b2, b3, b4 = st.columns([1.15, 1.0, 1.0, 1.35], gap="small")
        with b1:
            if st.button(
                "Start Session",
                key="live_start_btn",
                type="primary",
                disabled=is_running,
                width="stretch",
            ):
                try:
                    if mode_choice == "Live NIC Capture":
                        session_mgr.start_session(
                            mode="live_nic",
                            max_seconds=float(max_sec),
                            window_seconds=float(win_sec),
                            dedup_cooldown=5,
                        )
                    else:
                        target_pcap = pcap_opts[pcap_label]
                        if not target_pcap.exists():
                            generate_controlled_demo_pcap(target_pcap)
                        session_mgr.start_session(
                            mode="demo_pcap_replay",
                            pcap_path=target_pcap,
                            max_seconds=float(max_sec),
                            window_seconds=float(win_sec),
                            dedup_cooldown=5,
                            realtime_pacing=True,
                        )
                    st.rerun()
                except Exception as exc:
                    capture_error_slot.error(str(exc))

        with b2:
            if st.button(
                "Stop Session",
                key="live_stop_btn",
                disabled=not is_running,
                width="stretch",
            ):
                session_mgr.stop_session()
                st.rerun()

        with b3:
            if st.button("Generate Demo PCAP", key="live_gen_demo_btn", width="stretch"):
                demo_out = paths.root_dir / "data" / "input" / "ui_demo_replay.pcap"
                generate_controlled_demo_pcap(demo_out)
                st.success(f"Generated {demo_out.name}")

        with b4:
            if st.button("Refresh Snapshot", key="live_refresh_btn", width="stretch"):
                st.rerun()

    # Live KPI Row
    cap_status_txt = str(live_status.get("capture_status", "idle")).upper()
    if is_running:
        cap_status_txt = "RUNNING (REPLAY)" if state.get("is_demo_data") else "RUNNING (LIVE)"
    pps_val = float(runner_stats.get("throughput_pps") or live_status.get("throughput_pps") or 0.0)
    bps_val = float(runner_stats.get("throughput_bps") or live_status.get("throughput_bps") or 0.0)
    norm_w = int(runner_stats.get("normal_windows") or live_status.get("normal_windows") or 0)
    anom_w = int(runner_stats.get("anomalous_windows") or live_status.get("anomalous_windows") or 0)
    q_size = int(cap_stats.get("queue_size", 0) or 0)
    q_cap = int(cap_stats.get("queue_capacity", 8192) or 8192)
    drops = int(cap_stats.get("packets_dropped", 0) or 0)

    render_kpi_grid(
        [
            {
                "label": "Capture Status",
                "value": cap_status_txt,
                "value_color": PALETTE["green_bright"] if is_running else PALETTE["teal_bright"],
                "icon": "activity",
                "accent": PALETTE["teal_bright"],
                "icon_bg": "rgba(20, 184, 166, 0.14)",
                "icon_border": "rgba(45, 212, 191, 0.28)",
                "sub_html": f"<span>Mode: {html.escape(str(cap_stats.get('mode', 'idle')))}</span>",
            },
            {
                "label": "Packet Rate",
                "value": f"{pps_val:,.1f} pkt/s",
                "icon": "trending_up",
                "accent": PALETTE["cyan"],
                "icon_bg": "rgba(56, 189, 248, 0.14)",
                "icon_border": "rgba(56, 189, 248, 0.28)",
                "sub_html": f"<span>Bandwidth: {bps_val / 1024.0:,.1f} KiB/s</span>",
                "sparkline": [float(w.get("packets_per_second", 0.0) or 0.0) for w in recent_windows[-24:]],
                "spark_stroke": PALETTE["cyan"],
                "spark_fill": "rgba(56, 189, 248, 0.18)",
            },
            {
                "label": "Windows (Normal / Anom)",
                "value": f"{norm_w:,} / {anom_w:,}",
                "icon": "shield_check",
                "accent": PALETTE["green_bright"] if anom_w == 0 else PALETTE["orange"],
                "icon_bg": "rgba(16, 185, 129, 0.14)",
                "icon_border": "rgba(16, 185, 129, 0.28)",
                "sub_html": f"<span>Alerts saved: {int(live_status.get('alerts_saved', 0) or 0)}</span>",
            },
            {
                "label": "Queue & Drops",
                "value": f"{q_size:,} / {q_cap:,}",
                "icon": "layers",
                "accent": PALETTE["blue"],
                "icon_bg": "rgba(59, 130, 246, 0.14)",
                "icon_border": "rgba(59, 130, 246, 0.28)",
                "sub_html": f"<span>Dropped: {drops:,} | Capt: {int(cap_stats.get('packets_captured', 0) or 0):,}</span>",
            },
        ]
    )

    # Charts Row: Normal vs Anomalous Trends + Protocol Mix
    trend_col, proto_col = st.columns([1.75, 1.0], gap="medium")
    with trend_col:
        with st.container(key="card_live_trends"):
            render_card_header(
                title="Normal vs Anomalous Traffic Trends",
                icon_name="bar_chart",
                icon_color=PALETTE["teal_bright"],
                subtitle=f"Bounded {len(recent_windows)}/120 windows",
            )
            if recent_windows:
                fig = _build_normal_vs_anomalous_figure(recent_windows)
                st.plotly_chart(
                    fig,
                    width="stretch",
                    theme=None,
                    config={"displayModeBar": False},
                    key="live_trends_chart",
                )
            else:
                render_empty_state(
                    title="No Recent Windows Buffered",
                    body="Start a PCAP replay or live capture session above to observe per-window normal vs anomalous rates.",
                    icon_name="activity",
                )

    with proto_col:
        with st.container(key="card_live_proto"):
            render_card_header(
                title="Session Protocol Mix",
                icon_name="pie_chart",
                icon_color=PALETTE["blue"],
                subtitle="Cumulative protocol_counts",
            )
            if proto_counts and sum(int(v or 0) for v in proto_counts.values()) > 0:
                fig_p = build_protocol_donut_figure(proto_counts, height=225)
                st.plotly_chart(
                    fig_p,
                    width="stretch",
                    theme=None,
                    config={"displayModeBar": False},
                    key="live_proto_donut",
                )
                total_p = max(1, sum(int(v or 0) for v in proto_counts.values()))
                summary_bits = " · ".join(
                    f"{k}: {(int(v) / total_p) * 100:.1f}% ({format_compact_number(int(v))})"
                    for k, v in proto_counts.items()
                    if int(v or 0) > 0
                )
                st.markdown(
                    f'<div style="font-size:0.77rem;color:{PALETTE["text_secondary"]};text-align:center;">'
                    f"{html.escape(summary_bits)}</div>",
                    unsafe_allow_html=True,
                )
            else:
                render_empty_state(
                    title="No Cumulative Protocol Stats",
                    body="Protocol counts populate automatically as packets flow through StreamingDetectionRunner.",
                    icon_name="pie_chart",
                )

    # Recent Windows & Recent Flows Tables
    win_tab, flow_tab = st.tabs([
        f"Recent Network Windows ({len(recent_windows)} / 120)",
        f"Recent Network Flows ({len(recent_flows)} / 25)",
    ])

    with win_tab:
        with st.container(key="card_live_windows"):
            if recent_windows:
                win_rows = [
                    {
                        "Window UTC": format_timestamp_table(w.get("window_start_utc")),
                        "Packets": int(w.get("packet_count", 0) or 0),
                        "pkt/s": round(float(w.get("packets_per_second", 0.0) or 0.0), 1),
                        "KiB/s": round(float(w.get("bytes_per_second", 0.0) or 0.0) / 1024.0, 2),
                        "TCP": int(w.get("tcp_packets", 0) or 0),
                        "UDP": int(w.get("udp_packets", 0) or 0),
                        "ICMP": int(w.get("icmp_packets", 0) or 0),
                        "Flows": int(w.get("active_flows", 0) or 0),
                        "Prediction": str(w.get("prediction", "NORMAL")),
                        "Category": str(w.get("detection_type", "NORMAL")),
                        "Severity": str(w.get("severity", "NONE")),
                        "Score": round(float(w.get("anomaly_score", 0.0) or 0.0), 4),
                        "Layers": ", ".join(w.get("active_layers") or []) or "—",
                        "Latency (ms)": round(float(w.get("detection_latency_ms", 0.0) or 0.0), 2),
                    }
                    for w in reversed(recent_windows)
                ]
                st.dataframe(pd.DataFrame(win_rows), width="stretch", hide_index=True, height=340)
            else:
                render_empty_state(
                    title="No Recent Windows Available",
                    body="No bounded window snapshots exist in reports/live_status.json yet.",
                    icon_name="layers",
                )

    with flow_tab:
        with st.container(key="card_live_flows"):
            if recent_flows:
                flow_rows = [
                    {
                        "Window UTC": format_timestamp_table(f.get("window_start_utc")),
                        "Source IP": str(f.get("src_ip") or "—"),
                        "Dest IP": str(f.get("dst_ip") or "—"),
                        "Dst Port": f.get("dst_port") if f.get("dst_port") is not None else "—",
                        "Protocol": str(f.get("protocol", "OTHER")),
                        "Packets": int(f.get("packets", 0) or 0),
                        "Bytes": int(f.get("bytes", 0) or 0),
                        "pkt/s": round(float(f.get("packets_per_sec", 0.0) or 0.0), 1),
                        "Dur (ms)": round(float(f.get("duration_ms", 0.0) or 0.0), 3),
                        "SYN/ACK/RST/FIN": (
                            f"{int(f.get('syn_flag_count', 0) or 0)}/"
                            f"{int(f.get('ack_flag_count', 0) or 0)}/"
                            f"{int(f.get('rst_flag_count', 0) or 0)}/"
                            f"{int(f.get('fin_flag_count', 0) or 0)}"
                        ),
                        "Window Verdict": str(f.get("window_prediction", "NORMAL")),
                    }
                    for f in reversed(recent_flows)
                ]
                st.dataframe(pd.DataFrame(flow_rows), width="stretch", hide_index=True, height=340)
            else:
                render_empty_state(
                    title="No Recent Flows Available",
                    body="Bounded flow telemetry (up to 25 recent flows) populates during live capture or PCAP replay.",
                    icon_name="network",
                )
