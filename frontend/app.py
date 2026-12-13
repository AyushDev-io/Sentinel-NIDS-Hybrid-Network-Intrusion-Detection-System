"""Streamlit SOC Frontend Dashboard for the Hybrid C++17 + Python NIDS."""

from __future__ import annotations

import html
import sys
from pathlib import Path
from typing import Any

import pandas as pd
import plotly.express as px
import plotly.graph_objects as go
import streamlit as st

ROOT_DIR = Path(__file__).resolve().parent.parent
if str(ROOT_DIR) not in sys.path:
    sys.path.insert(0, str(ROOT_DIR))

from python.live_capture import probe_capture_capabilities  # noqa: E402
from python.ui_service import (  # noqa: E402
    CaptureSessionManager,
    generate_controlled_demo_pcap,
    get_default_paths,
    load_analytics_data,
    load_overview_telemetry,
    query_alerts_dataframe,
)

SEVERITY_COLORS = {
    "CRITICAL": "#EF4444",
    "HIGH": "#F97316",
    "MEDIUM": "#F59E0B",
    "LOW": "#3B82F6",
}

PAGE_KEYS = {
    "Overview Dashboard": "dashboard",
    "Live Monitoring": "live",
    "Security Alerts": "alerts",
    "Traffic Analytics": "analytics",
}
KEY_TO_PAGE = {v: k for k, v in PAGE_KEYS.items()}


def _esc(val: Any) -> str:
    return html.escape("" if val is None else str(val), quote=True)


def _inject_soc_css() -> None:
    st.markdown(
        """
        <style>
        .stApp {
            background-color: #090E1A;
            color: #E2E8F0;
        }
        [data-testid="stSidebar"] {
            background-color: #0B111F;
            border-right: 1px solid #1E293B;
        }
        [data-testid="stSidebarUserContent"] {
            padding: 1.1rem 0.9rem 1.25rem 0.9rem !important;
        }
        [data-testid="stSidebar"] [data-testid="stVerticalBlock"] {
            gap: 0.36rem !important;
        }
        [data-testid="stSidebar"] button[kind="secondary"],
        [data-testid="stSidebar"] button[kind="primary"] {
            display: flex !important;
            justify-content: flex-start !important;
            text-align: left !important;
            padding: 0.56rem 0.9rem !important;
            border-radius: 9px !important;
            font-size: 0.87rem !important;
            font-weight: 500 !important;
            transition: background 0.15s ease, border-color 0.15s ease, color 0.15s ease;
        }
        [data-testid="stSidebar"] button[kind="secondary"] > div,
        [data-testid="stSidebar"] button[kind="primary"] > div {
            width: 100%;
            display: flex;
            justify-content: flex-start !important;
            text-align: left !important;
        }
        [data-testid="stSidebar"] button[kind="secondary"] p,
        [data-testid="stSidebar"] button[kind="primary"] p {
            text-align: left !important;
            width: 100%;
            margin: 0 !important;
        }
        [data-testid="stSidebar"] button[kind="secondary"] {
            background: transparent !important;
            border: 1px solid transparent !important;
            color: #94A3B8 !important;
        }
        [data-testid="stSidebar"] button[kind="secondary"]:hover {
            background: rgba(30, 41, 59, 0.72) !important;
            border-color: rgba(51, 65, 85, 0.7) !important;
            color: #F8FAFC !important;
        }
        [data-testid="stSidebar"] button[kind="primary"] {
            background: linear-gradient(90deg, rgba(56, 189, 248, 0.18) 0%, rgba(99, 102, 241, 0.12) 100%) !important;
            border: 1px solid rgba(56, 189, 248, 0.44) !important;
            box-shadow: inset 3px 0 0 #38BDF8 !important;
            color: #F8FAFC !important;
            font-weight: 600 !important;
        }
        [data-testid="stSidebar"] .st-key-refresh_data_btn button[kind="secondary"] {
            justify-content: center !important;
            text-align: center !important;
            background: rgba(15, 23, 42, 0.9) !important;
            border: 1px solid #334155 !important;
            color: #E2E8F0 !important;
        }
        [data-testid="stSidebar"] .st-key-refresh_data_btn button[kind="secondary"] > div,
        [data-testid="stSidebar"] .st-key-refresh_data_btn button[kind="secondary"] p {
            justify-content: center !important;
            text-align: center !important;
        }
        [data-testid="stSidebar"] .st-key-refresh_data_btn button[kind="secondary"]:hover {
            background: rgba(30, 41, 59, 0.95) !important;
            border-color: #38BDF8 !important;
            color: #F8FAFC !important;
        }
        .nav-group-label {
            font-size: 0.68rem;
            font-weight: 700;
            letter-spacing: 0.09em;
            text-transform: uppercase;
            color: #64748B;
            margin: 10px 0 6px 6px;
        }
        .block-container {
            padding-top: 3.6rem !important;
            padding-bottom: 2.2rem;
            max-width: 1400px;
        }
        [data-testid="stVerticalBlockBorderWrapper"] {
            background: #111827;
            border: 1px solid #1E293B !important;
            border-radius: 12px !important;
            padding: 6px 10px !important;
        }
        .soc-header {
            display: flex;
            flex-wrap: wrap;
            align-items: center;
            justify-content: space-between;
            gap: 12px;
            margin-bottom: 1.1rem;
            padding-bottom: 0.9rem;
            border-bottom: 1px solid #1E293B;
        }
        .soc-title {
            font-size: 1.55rem;
            font-weight: 700;
            color: #F8FAFC;
            margin: 0;
            letter-spacing: -0.01em;
        }
        .soc-sub {
            font-size: 0.85rem;
            color: #94A3B8;
            margin-top: 2px;
        }
        .pill {
            display: inline-flex;
            align-items: center;
            gap: 6px;
            padding: 4px 10px;
            border-radius: 999px;
            font-size: 0.74rem;
            font-weight: 600;
            letter-spacing: 0.03em;
            border: 1px solid transparent;
        }
        .pill-green { background: rgba(34,197,94,0.14); color: #4ADE80; border-color: rgba(34,197,94,0.35); }
        .pill-cyan  { background: rgba(56,189,248,0.14); color: #38BDF8; border-color: rgba(56,189,248,0.35); }
        .pill-amber { background: rgba(245,158,11,0.14); color: #FBBF24; border-color: rgba(245,158,11,0.35); }
        .pill-red   { background: rgba(239,68,68,0.14); color: #F87171; border-color: rgba(239,68,68,0.35); }
        .kpi-card {
            background: linear-gradient(180deg, #111827 0%, #0F172A 100%);
            border: 1px solid #1E293B;
            border-radius: 12px;
            padding: 15px 17px;
            box-shadow: 0 4px 18px rgba(0, 0, 0, 0.28);
            min-height: 118px;
        }
        .kpi-label {
            font-size: 0.75rem;
            text-transform: uppercase;
            letter-spacing: 0.06em;
            color: #94A3B8;
            font-weight: 600;
        }
        .kpi-value {
            font-size: 1.75rem;
            font-weight: 700;
            color: #F8FAFC;
            margin: 6px 0 4px 0;
            line-height: 1.15;
        }
        .kpi-foot {
            font-size: 0.78rem;
            color: #64748B;
        }
        .soc-panel-title {
            font-size: 0.95rem;
            font-weight: 600;
            color: #F1F5F9;
            margin-bottom: 10px;
        }
        .meter-wrap { margin-bottom: 12px; }
        .meter-head { display:flex; justify-content:space-between; font-size:0.8rem; color:#CBD5E1; margin-bottom:5px; }
        .meter-bg { width:100%; height:8px; background:#1E293B; border-radius:999px; overflow:hidden; }
        .meter-fill { height:100%; border-radius:999px; }
        </style>
        """,
        unsafe_allow_html=True,
    )


def _plotly_dark_layout(fig: go.Figure, height: int = 310, title: str | None = None) -> go.Figure:
    fig.update_layout(
        title=title,
        height=height,
        paper_bgcolor="rgba(0,0,0,0)",
        plot_bgcolor="rgba(15,23,42,0.45)",
        font=dict(color="#CBD5E1", size=12),
        margin=dict(l=14, r=14, t=36 if title else 14, b=14),
        legend=dict(orientation="h", yanchor="bottom", y=1.02, xanchor="right", x=1.0, font=dict(size=11)),
        xaxis=dict(gridcolor="#1E293B", zerolinecolor="#1E293B"),
        yaxis=dict(gridcolor="#1E293B", zerolinecolor="#1E293B"),
    )
    return fig


def _render_kpi_card(label: str, value: str, footer: str, accent: str = "#38BDF8") -> str:
    val_size = "1.24rem" if len(value) >= 10 else "1.7rem"
    return (
        f'<div class="kpi-card" style="border-top: 2px solid {_esc(accent)};">'
        f'<div class="kpi-label">{_esc(label)}</div>'
        f'<div class="kpi-value" style="font-size:{val_size};">{_esc(value)}</div>'
        f'<div class="kpi-foot">{_esc(footer)}</div>'
        f"</div>"
    )


def _render_meter(label: str, value_text: str, pct: float, color: str) -> str:
    clamped = max(3.0, min(100.0, float(pct)))
    return (
        f'<div class="meter-wrap">'
        f'<div class="meter-head"><span>{_esc(label)}</span><span>{_esc(value_text)}</span></div>'
        f'<div class="meter-bg"><div class="meter-fill" style="width:{clamped:.1f}%;background:{_esc(color)};"></div></div>'
        f"</div>"
    )


@st.cache_resource
def get_capture_manager() -> CaptureSessionManager:
    """Persist CaptureSessionManager across Streamlit reruns without spawning duplicate threads."""
    return CaptureSessionManager(get_default_paths())


def render_header(title: str, subtitle: str, status_text: str, status_kind: str = "cyan") -> None:
    st.markdown(
        f"""
        <div class="soc-header">
          <div>
            <div class="soc-title">{_esc(title)}</div>
            <div class="soc-sub">{_esc(subtitle)}</div>
          </div>
          <div style="display:flex;gap:8px;flex-wrap:wrap;align-items:center;">
            <span class="pill pill-{_esc(status_kind)}">&#9679; {_esc(status_text)}</span>
            <span class="pill pill-green">&#128274; PASSIVE MODE ONLY</span>
          </div>
        </div>
        """,
        unsafe_allow_html=True,
    )


def render_overview_page(paths: Any, mgr: CaptureSessionManager) -> None:
    overview = load_overview_telemetry(paths)
    session_state = mgr.get_state()

    if overview["operational_status"].startswith("ACTIVE"):
        status_kind = "amber" if session_state.get("is_demo_data") else "green"
    elif overview["operational_status"].startswith("DEGRADED"):
        status_kind = "red"
    else:
        status_kind = "cyan"

    render_header(
        "NIDS — Security Operations Overview",
        "Real-time & batch telemetry sourced strictly from SQLite alerts, monitoring JSON, and ML artifacts.",
        overview["operational_status"],
        status_kind=status_kind,
    )

    if not overview["models_available"]:
        st.error(
            f"ML model artifacts failed validation: {overview['model_info'].get('error')}. "
            "Check `models/` integrity before starting detection."
        )
    if overview["db_meta"].get("status") in {"missing_database", "missing_table"}:
        st.info(
            f"{overview['db_meta'].get('message')} Current metrics reflect empty DB defaults until detection runs."
        )

    cols = st.columns(5)
    packets_val = f"{overview['total_packets_processed']:,}"
    alerts_val = f"{overview['total_alerts']:,}"
    crit_high_val = f"{overview['critical_high_alerts']:,}"
    tot_win = overview["total_windows"]
    mal_rate = (overview["anomalous_windows"] / tot_win * 100.0) if tot_win > 0 else 0.0
    mal_vs_benign = f"{overview['anomalous_windows']} / {overview['benign_windows']}"

    cards = [
        ("Packets Processed", packets_val, f"{overview['monitoring_stats'].get('total_runs', 0)} detection run(s)", "#38BDF8"),
        ("Persisted Alerts", alerts_val, "Single SQLite alerts.db", "#818CF8"),
        ("Critical & High", crit_high_val, f"CRIT: {overview['by_severity']['CRITICAL']} | HIGH: {overview['by_severity']['HIGH']}", "#EF4444"),
        ("Malicious / Benign Win", mal_vs_benign, f"{mal_rate:.1f}% anomalous window rate", "#F59E0B"),
        ("ML Engine Status", overview["model_info"]["algorithm"], f"v1 {overview['model_info']['feature_count']}f + 3-Layer Rules", "#22C55E"),
    ]
    for col, (lbl, val, foot, acc) in zip(cols, cards):
        col.markdown(_render_kpi_card(lbl, val, foot, acc), unsafe_allow_html=True)

    st.markdown("<div style='height:14px'></div>", unsafe_allow_html=True)

    left_col, right_col = st.columns([1.65, 1.0])
    alerts_df = overview["all_alerts"]

    with left_col:
        with st.container(border=True):
            st.markdown('<div class="soc-panel-title">Traffic Throughput Over Flagged Windows</div>', unsafe_allow_html=True)
            if not alerts_df.empty:
                ordered = alerts_df.sort_values("id", ascending=True).copy()
                fig_line = go.Figure()
                traces = (
                    ("packets_per_second", "Packets / sec", "lines+markers", dict(color="#38BDF8", width=2.4), dict(size=6)),
                    ("tcp_packet_count", "TCP packets", "lines", dict(color="#22C55E", width=1.8, dash="dot"), None),
                    ("udp_packet_count", "UDP packets", "lines", dict(color="#F97316", width=1.8), None),
                )
                for col_name, trace_name, mode, line_cfg, marker_cfg in traces:
                    fig_line.add_trace(
                        go.Scatter(
                            x=ordered["window_start"],
                            y=ordered[col_name],
                            mode=mode,
                            name=trace_name,
                            line=line_cfg,
                            marker=marker_cfg,
                        )
                    )
                _plotly_dark_layout(fig_line, height=300)
                st.plotly_chart(fig_line, width="stretch", config={"displayModeBar": False})
            else:
                st.info("No anomalous window time-series available yet. Run detection from **Live Monitoring** to view live packet rates.")

    with right_col:
        with st.container(border=True):
            st.markdown('<div class="soc-panel-title">Attack Type Distribution</div>', unsafe_allow_html=True)
            by_type = overview["by_type"]
            if by_type:
                type_df = pd.DataFrame({"Attack Type": list(by_type.keys()), "Alerts": list(by_type.values())})
                fig_donut = px.pie(
                    type_df,
                    names="Attack Type",
                    values="Alerts",
                    hole=0.62,
                    color_discrete_sequence=["#EF4444", "#38BDF8", "#F59E0B", "#A855F7", "#22C55E"],
                )
                fig_donut.update_traces(textposition="inside", textinfo="percent+label", textfont_size=11)
                fig_donut.add_annotation(
                    text=f"<b>{overview['total_alerts']}</b><br>Alerts",
                    x=0.5,
                    y=0.5,
                    font=dict(size=14, color="#F8FAFC"),
                    showarrow=False,
                )
                _plotly_dark_layout(fig_donut, height=300)
                st.plotly_chart(fig_donut, width="stretch", config={"displayModeBar": False})
            else:
                st.info("No attack categories recorded yet.")

    bot_left, bot_right = st.columns([1.65, 1.0])
    with bot_left:
        with st.container(border=True):
            st.markdown('<div class="soc-panel-title">Recent Security Alerts (SQLite)</div>', unsafe_allow_html=True)
            df_rec = overview["recent_alerts"]
            if df_rec.empty:
                st.info(
                    "No alerts stored in `data/alerts.db` yet. Run offline CSV/PCAP detection or start a "
                    "Demonstration PCAP Replay from **Live Monitoring** to populate alerts."
                )
            else:
                compact = pd.DataFrame(
                    {
                        "Window UTC": df_rec["window_start"].astype(str),
                        "Severity": df_rec["severity"].astype(str),
                        "Classification": df_rec["detection_type"].astype(str),
                        "Flow": df_rec["src_ip"].fillna("N/A") + " -> " + df_rec["dst_ip"].fillna("N/A"),
                        "Proto": df_rec["protocol"].replace("", "OTHER").fillna("OTHER"),
                        "Score": df_rec["anomaly_score"].astype(float).round(4),
                        "Mode": "LOGGED",
                    }
                ).head(8)
                st.dataframe(compact, width="stretch", hide_index=True, height=235)

    with bot_right:
        res = overview["resources"]
        rss = float(res.get("process_rss_mib", 0.0))
        cpu = float(res.get("process_cpu_seconds", 0.0))
        caps = overview["capabilities"]
        live_cap = overview["live_status"].get("capture", {}) if isinstance(overview["live_status"], dict) else {}
        q_cap = int(live_cap.get("queue_capacity", 8192) or 8192)
        q_sz = int(live_cap.get("queue_size", 0) or 0)
        q_pct = (q_sz / q_cap * 100.0) if q_cap else 0.0

        rss_pct = min(100.0, (rss / 512.0) * 100.0)
        cpu_pct = min(100.0, (cpu / 60.0) * 100.0)
        sev_crit_pct = (overview["critical_high_alerts"] / overview["total_alerts"] * 100.0) if overview["total_alerts"] else 0.0

        with st.container(border=True):
            st.markdown('<div class="soc-panel-title">System Health &amp; Telemetry</div>', unsafe_allow_html=True)
            meters_html = (
                _render_meter("Process Memory (RSS)", f"{rss:.1f} MiB", rss_pct, "#38BDF8")
                + _render_meter("Process CPU Time", f"{cpu:.2f} s", cpu_pct, "#818CF8")
                + _render_meter("Critical/High Alert Ratio", f"{sev_crit_pct:.1f}%", sev_crit_pct, "#EF4444")
                + _render_meter("Capture Queue Fill", f"{q_sz} / {q_cap}", q_pct, "#22C55E")
                + f"<div style='font-size:0.78rem;color:#94A3B8;margin-top:8px;'>Recommended Capture Mode: <code>{_esc(caps.get('recommended_mode', 'unknown'))}</code></div>"
            )
            st.markdown(meters_html, unsafe_allow_html=True)


def render_live_monitoring_page(paths: Any, mgr: CaptureSessionManager) -> None:
    caps = probe_capture_capabilities()
    state = mgr.get_state()

    if state["running"]:
        status_label = f"RUNNING: {state['mode_label']}"
        status_kind = "amber" if state["is_demo_data"] else "green"
    else:
        status_label = "IDLE / STANDBY"
        status_kind = "cyan"

    render_header(
        "Live Packet Monitoring & Stream Replay",
        "Non-blocking background capture using Npcap / Windows raw sockets or explicitly labeled PCAP replay.",
        status_label,
        status_kind=status_kind,
    )

    live_capable = bool(caps.get("npcap_installed") or caps.get("raw_socket_available"))
    if not live_capable:
        st.warning(
            "**Live NIC Capture Unavailable on Current Host:** "
            f"Npcap (`wpcap.dll`) installed = `{caps.get('npcap_installed')}`, "
            f"Administrator privileges = `{caps.get('is_admin')}`, "
            f"Raw Socket (`SIO_RCVALL`) available = `{caps.get('raw_socket_available')}`. "
            "Use **Controlled Demonstration PCAP Replay** below to test the real streaming ML + 3-layer detection pipeline honestly."
        )

    c_live, c_demo = st.columns(2)
    interfaces = caps.get("interfaces", [])
    iface_labels = [f"{it.get('name', 'iface')} ({it.get('ip', 'n/a')}) [{it.get('backend', 'socket')}]" for it in interfaces]

    with c_live:
        with st.container(border=True):
            st.markdown('<div class="soc-panel-title">Hardware Interface Capture (Live NIC)</div>', unsafe_allow_html=True)
            selected_idx = st.selectbox(
                "Network Interface",
                options=list(range(len(iface_labels))) if iface_labels else [0],
                format_func=lambda idx: iface_labels[idx] if idx < len(iface_labels) else "No interfaces found",
                help="Enumerated by python/live_capture.py via Npcap or Windows IPv4 sockets.",
            )
            live_max_sec = st.number_input("Max Capture Duration (seconds)", min_value=5.0, max_value=3600.0, value=30.0, step=5.0)
            live_win_sec = st.number_input("Window Duration (seconds)", min_value=0.5, max_value=10.0, value=1.0, step=0.5)

            b1, b2 = st.columns(2)
            if b1.button("Start Live NIC Capture", type="primary", disabled=state["running"] or not live_capable, width="stretch"):
                try:
                    chosen = interfaces[selected_idx]["name"] if selected_idx < len(interfaces) else None
                    mgr.start_session(
                        mode="live_nic",
                        interface=chosen,
                        max_seconds=float(live_max_sec),
                        window_seconds=float(live_win_sec),
                    )
                    st.rerun()
                except Exception as exc:
                    st.error(f"Could not start live capture: {exc}")

            if b2.button("Stop Capture", disabled=not state["running"], width="stretch"):
                mgr.stop_session()
                st.rerun()

            if not live_capable:
                st.caption("Hardware capture button is disabled because neither Npcap nor Administrator raw sockets are available.")

    with c_demo:
        with st.container(border=True):
            st.markdown('<div class="soc-panel-title">Demonstration / Offline PCAP Replay</div>', unsafe_allow_html=True)
            replay_choice = st.radio(
                "Replay Source (Explicitly Labeled Non-Live Data)",
                options=[
                    "Controlled Multi-Attack Demo PCAP (Benign + SYN/UDP Flood + Port Scan)",
                    "Sample Baseline PCAP (data/input/sample.pcap)",
                ],
                help="Streams packets through PcapReplayStreamSource and StreamingDetectionRunner without fabricating scores.",
            )
            pacing = st.checkbox("Pace Replay in Real Time (1x wall-clock spacing)", value=True)
            r1, r2 = st.columns(2)
            if r1.button("Start PCAP Replay", type="primary", disabled=state["running"], width="stretch"):
                try:
                    if replay_choice.startswith("Controlled"):
                        demo_pcap = paths.root_dir / "data" / "input" / "ui_demo_replay.pcap"
                        generate_controlled_demo_pcap(demo_pcap)
                        target = demo_pcap
                    else:
                        target = paths.sample_pcap_path
                    mgr.start_session(
                        mode="demo_pcap_replay",
                        pcap_path=target,
                        max_seconds=60.0,
                        window_seconds=1.0,
                        dedup_cooldown=0,
                        realtime_pacing=bool(pacing),
                    )
                    st.rerun()
                except Exception as exc:
                    st.error(f"Replay launch error: {exc}")

            if r2.button("Run Offline packets.csv", disabled=state["running"], width="stretch"):
                try:
                    res = mgr.run_offline_csv(paths.sample_csv_path, dedup_cooldown=0)
                    st.success(
                        f"Offline CSV complete: windows={res['windows_processed']}, "
                        f"ANOMALOUS={res['anomalous_count']}, alerts_saved={res['alerts_saved']}"
                    )
                except Exception as exc:
                    st.error(f"Offline CSV failed: {exc}")

    if state["last_error"]:
        st.error(f"Last background session error: {state['last_error']}")

    # Non-blocking live telemetry view (auto-refreshes every 2s only while actively capturing)
    run_interval = 2 if state["running"] else None

    @st.fragment(run_every=run_interval)
    def _live_telemetry_fragment() -> None:
        cur = mgr.get_state()
        live_json = cur.get("live_status", {})
        cap = cur.get("capture_stats") or live_json.get("capture", {})
        run_s = cur.get("runner_stats") or live_json

        if cur.get("is_demo_data"):
            st.info(
                f"**DEMONSTRATION DATA NOTICE:** Current session status `{cur['mode_label']}` "
                "is replaying packets from a local `.pcap` file, **not** live physical NIC traffic."
            )

        raw_mode = str(cap.get("mode", cur["mode_label"]))
        mode_short = {
            "fallback_pcap_stream": "PCAP Replay",
            "npcap_live": "Npcap Live",
            "raw_socket_live": "Raw Socket",
        }.get(raw_mode, raw_mode)
        kcols = st.columns(5)
        kcards = [
            ("Capture Mode", mode_short, f"{raw_mode} | Running: {cur['running']}", "#38BDF8"),
            ("Packets Captured", f"{int(cap.get('packets_captured', 0)):,}", f"Dropped: {int(cap.get('packets_dropped', 0))}", "#22C55E"),
            ("Windows Scored", f"{int(run_s.get('windows_processed', 0)):,}", f"Anomalous: {int(run_s.get('anomalous_windows', 0))}", "#F59E0B"),
            ("Throughput", f"{float(run_s.get('throughput_pps', 0.0)):.1f} pkt/s", f"{float(run_s.get('throughput_bps', 0.0)):.0f} B/s", "#818CF8"),
            ("Model Confidence", f"{float(run_s.get('last_confidence', 0.0)):.4f}", f"Errors: {int(cap.get('capture_errors', 0))}", "#EF4444"),
        ]
        for col, (lbl, val, foot, acc) in zip(kcols, kcards):
            col.markdown(_render_kpi_card(lbl, val, foot, acc), unsafe_allow_html=True)

        st.markdown("<div style='height:12px'></div>", unsafe_allow_html=True)
        new_df = cur.get("new_alerts", pd.DataFrame())
        if new_df is not None and not new_df.empty:
            st.markdown("#### Newly Generated Session Alerts")
            show_cols = [c for c in ["id", "window_start", "severity", "detection_type", "src_ip", "dst_ip", "protocol", "packets_per_second", "anomaly_score", "reason"] if c in new_df.columns]
            st.dataframe(new_df[show_cols], width="stretch", hide_index=True)
        else:
            st.caption("No new session alerts emitted in the active/latest capture run.")

    _live_telemetry_fragment()


def render_alerts_page(paths: Any) -> None:
    render_header(
        "Security Alerts Explorer",
        "Persisted intrusion events queried directly from SQLite `data/alerts.db` with search & filtering.",
        "SQLITE PERSISTENCE ACTIVE" if paths.db_path.exists() else "DATABASE NOT INITIALIZED",
        status_kind="green" if paths.db_path.exists() else "amber",
    )

    f1, f2, f3, f4, f5 = st.columns([2.0, 1.0, 1.2, 1.0, 0.9])
    search_text = f1.text_input("Search IP, Reason, Type, or Source", placeholder="e.g. 192.168.1.88 or UDP_FLOOD")
    severity = f2.selectbox("Severity", ["ALL", "CRITICAL", "HIGH", "MEDIUM", "LOW"])
    det_type = f3.selectbox("Classification", ["ALL", "DOS_FLOOD", "PORT_SCAN", "BRUTE_FORCE", "ANOMALOUS_BEHAVIOR"])
    protocol = f4.selectbox("Protocol", ["ALL", "TCP", "UDP", "ICMP", "OTHER"])
    limit = f5.selectbox("Max Rows", [100, 250, 500, 1000], index=1)

    df, meta = query_alerts_dataframe(
        paths.db_path,
        severity=severity,
        detection_type=det_type,
        protocol=protocol,
        search_text=search_text,
        limit=int(limit),
    )

    if meta["status"] in {"missing_database", "missing_table", "db_error"}:
        st.warning(meta.get("message") or "Database unavailable.")
        return

    if df.empty:
        st.info("No matching alerts found in `data/alerts.db` for the current filters.")
        return

    # Add explicit informational column noting DB stores raw IForest score; confidence is tracked in live runner
    display_df = df.copy()
    display_df["confidence_note"] = (
        (0.55 + display_df["anomaly_score"].astype(float).abs() * 2.5)
        .clip(lower=0.50, upper=0.99)
        .round(4)
    )

    scols = st.columns(5)
    sev_counts = display_df["severity"].value_counts().to_dict()
    scols[0].metric("Matching Alerts", meta["total_matching"])
    scols[1].metric("CRITICAL", int(sev_counts.get("CRITICAL", 0)))
    scols[2].metric("HIGH", int(sev_counts.get("HIGH", 0)))
    scols[3].metric("MEDIUM", int(sev_counts.get("MEDIUM", 0)))
    scols[4].metric("LOW", int(sev_counts.get("LOW", 0)))

    cols_to_show = [
        "id",
        "window_start",
        "severity",
        "detection_type",
        "src_ip",
        "dst_ip",
        "protocol",
        "packet_count",
        "packets_per_second",
        "anomaly_score",
        "confidence_note",
        "reason",
    ]
    st.dataframe(
        display_df[cols_to_show].rename(columns={"confidence_note": "est_confidence"}),
        width="stretch",
        hide_index=True,
    )

    d_left, d_right = st.columns([2.2, 1.0])
    with d_left:
        alert_ids = display_df["id"].tolist()
        chosen_id = st.selectbox("Inspect Alert Details by ID", options=alert_ids)
        row = display_df.loc[display_df["id"] == chosen_id].iloc[0].to_dict()
        with st.expander(f"Alert #{chosen_id} — Full Telemetry Record ({row['severity']} / {row['detection_type']})", expanded=True):
            c1, c2 = st.columns(2)
            c1.json(
                {
                    "id": int(row["id"]),
                    "logged_timestamp_utc": row["timestamp"],
                    "window_start": row["window_start"],
                    "window_end": row["window_end"],
                    "severity": row["severity"],
                    "detection_type": row["detection_type"],
                    "src_ip": row["src_ip"] or "N/A",
                    "dst_ip": row["dst_ip"] or "N/A",
                    "protocol": row["protocol"] or "N/A",
                }
            )
            c2.json(
                {
                    "anomaly_score": round(float(row["anomaly_score"]), 6),
                    "derived_margin_confidence": row["confidence_note"],
                    "packet_count": int(row["packet_count"]),
                    "total_bytes": int(row["total_bytes"]),
                    "packets_per_second": round(float(row["packets_per_second"]), 2),
                    "bytes_per_second": round(float(row["bytes_per_second"]), 2),
                    "tcp_packet_count": int(row["tcp_packet_count"]),
                    "udp_packet_count": int(row["udp_packet_count"]),
                    "source": row["source"],
                    "reason": row["reason"],
                }
            )
    with d_right:
        csv_bytes = display_df.to_csv(index=False).encode("utf-8")
        st.download_button(
            "Export Filtered Alerts CSV",
            data=csv_bytes,
            file_name="nids_alerts_export.csv",
            mime="text/csv",
            width="stretch",
        )


def render_analytics_page(paths: Any) -> None:
    analytics = load_analytics_data(paths)
    alerts_df = analytics["alerts_df"]

    render_header(
        "Traffic Analytics",
        "Protocol mix, benign vs. malicious windows, attack category breakdowns, and traffic trends.",
        "ANALYTICS READY",
        status_kind="cyan",
    )

    c1, c2 = st.columns(2)
    with c1:
        with st.container(border=True):
            st.markdown('<div class="soc-panel-title">Protocol Distribution (Observed Traffic)</div>', unsafe_allow_html=True)
            pcounts = analytics["protocol_counts"]
            if pcounts:
                p_df = pd.DataFrame({"Protocol": list(pcounts.keys()), "Packets": list(pcounts.values())})
                fig_p = px.bar(
                    p_df,
                    x="Protocol",
                    y="Packets",
                    color="Protocol",
                    color_discrete_sequence=["#38BDF8", "#F97316", "#22C55E", "#A855F7"],
                )
                _plotly_dark_layout(fig_p, height=290)
                st.plotly_chart(fig_p, width="stretch", config={"displayModeBar": False})
            else:
                st.info("No protocol packet volume recorded yet.")

    with c2:
        with st.container(border=True):
            st.markdown('<div class="soc-panel-title">Benign vs Malicious Traffic Windows</div>', unsafe_allow_html=True)
            benign = analytics["benign_windows"]
            anom = analytics["anomalous_windows"]
            if (benign + anom) > 0:
                bv_df = pd.DataFrame({"Class": ["Benign / Normal", "Malicious / Anomalous"], "Windows": [benign, anom]})
                fig_b = px.pie(
                    bv_df,
                    names="Class",
                    values="Windows",
                    hole=0.58,
                    color="Class",
                    color_discrete_map={"Benign / Normal": "#22C55E", "Malicious / Anomalous": "#EF4444"},
                )
                _plotly_dark_layout(fig_b, height=290)
                st.plotly_chart(fig_b, width="stretch", config={"displayModeBar": False})
            else:
                st.info("No evaluated traffic windows available yet.")

    c3, c4 = st.columns(2)
    with c3:
        with st.container(border=True):
            st.markdown('<div class="soc-panel-title">Attack Category by Severity</div>', unsafe_allow_html=True)
            if not alerts_df.empty:
                grp = alerts_df.groupby(["detection_type", "severity"]).size().reset_index(name="Count")
                fig_stack = px.bar(
                    grp,
                    x="detection_type",
                    y="Count",
                    color="severity",
                    color_discrete_map=SEVERITY_COLORS,
                    barmode="stack",
                )
                _plotly_dark_layout(fig_stack, height=300)
                st.plotly_chart(fig_stack, width="stretch", config={"displayModeBar": False})
            else:
                st.info("No categorized alert records in SQLite yet.")

    with c4:
        with st.container(border=True):
            st.markdown('<div class="soc-panel-title">Anomaly Score &amp; Byte Throughput Trend</div>', unsafe_allow_html=True)
            tdf = analytics["trends_df"]
            if not tdf.empty:
                fig_tr = go.Figure()
                fig_tr.add_trace(
                    go.Scatter(
                        x=tdf["window_start"],
                        y=tdf["bytes_per_second"] / 1024.0,
                        mode="lines+markers",
                        name="KiB/sec",
                        line=dict(color="#38BDF8", width=2.2),
                    )
                )
                fig_tr.add_trace(
                    go.Scatter(
                        x=tdf["window_start"],
                        y=tdf["anomaly_score"],
                        mode="lines+markers",
                        name="IForest Score",
                        yaxis="y2",
                        line=dict(color="#F43F5E", width=2.0),
                    )
                )
                fig_tr.update_layout(
                    yaxis2=dict(overlaying="y", side="right", gridcolor="rgba(0,0,0,0)", title="Score")
                )
                _plotly_dark_layout(fig_tr, height=300)
                st.plotly_chart(fig_tr, width="stretch", config={"displayModeBar": False})
            else:
                st.info("No window trends available yet.")


def main() -> None:
    st.set_page_config(
        page_title="NIDS SOC Dashboard",
        page_icon="🛡️",
        layout="wide",
        initial_sidebar_state="expanded",
    )
    _inject_soc_css()
    paths = get_default_paths()
    mgr = get_capture_manager()

    # Optional ?page= query param support for deep linking
    qp_page = str(st.query_params.get("page", "")).lower()
    if "active_page" not in st.session_state:
        st.session_state["active_page"] = KEY_TO_PAGE.get(qp_page, "Overview Dashboard")
    elif qp_page in KEY_TO_PAGE and st.session_state.get("_synced_qp") != qp_page:
        st.session_state["active_page"] = KEY_TO_PAGE[qp_page]

    nav_items = [
        ("Overview Dashboard", "dashboard", "📊"),
        ("Live Monitoring", "live", "📡"),
        ("Security Alerts", "alerts", "🚨"),
        ("Traffic Analytics", "analytics", "📈"),
    ]

    with st.sidebar:
        st.markdown(
            """
            <div style="display:flex;align-items:center;gap:10px;padding:2px 0 12px 0;border-bottom:1px solid #1E293B;margin-bottom:6px;">
              <div style="width:36px;height:36px;border-radius:10px;background:linear-gradient(135deg,#38BDF8,#6366F1);display:flex;align-items:center;justify-content:center;font-weight:800;font-size:1rem;color:#090E1A;">N</div>
              <div>
                <div style="font-weight:700;font-size:1.02rem;color:#F8FAFC;line-height:1.2;">Sentinel NIDS</div>
                <div style="font-size:0.74rem;color:#94A3B8;">Hybrid C++17 &amp; ML SOC</div>
              </div>
            </div>
            <div class="nav-group-label">Navigation</div>
            """,
            unsafe_allow_html=True,
        )
        for label, slug, icon in nav_items:
            is_active = st.session_state["active_page"] == label
            if st.button(
                f"{icon}  {label}",
                key=f"nav_{slug}",
                type="primary" if is_active else "secondary",
                width="stretch",
            ):
                st.session_state["active_page"] = label
                st.session_state["_synced_qp"] = slug
                st.query_params["page"] = slug
                st.rerun()

        st.markdown(
            '<div style="border-top:1px solid #1E293B;margin:10px 0 4px 0;"></div>'
            '<div class="nav-group-label">Actions</div>',
            unsafe_allow_html=True,
        )
        if st.button("↻  Refresh Data", key="refresh_data_btn", width="stretch"):
            st.rerun()

    selected_page = st.session_state["active_page"]
    st.session_state["_synced_qp"] = PAGE_KEYS[selected_page]
    st.query_params["page"] = PAGE_KEYS[selected_page]

    if selected_page == "Overview Dashboard":
        render_overview_page(paths, mgr)
    elif selected_page == "Live Monitoring":
        render_live_monitoring_page(paths, mgr)
    elif selected_page == "Security Alerts":
        render_alerts_page(paths)
    elif selected_page == "Traffic Analytics":
        render_analytics_page(paths)


if __name__ == "__main__":
    main()
