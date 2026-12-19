"""Sentinel NIDS — Network Security Overview page."""

from __future__ import annotations

import html
from typing import Any

import pandas as pd
import streamlit as st

try:
    from frontend.components import (
        build_network_traffic_figure,
        build_protocol_donut_figure,
        format_compact_number,
        format_timestamp_table,
        layer_badges_html,
        render_card_header,
        render_empty_state,
        render_kpi_grid,
        severity_badge_html,
    )
    from frontend.icons import get_icon_svg
    from frontend.theme import PALETTE, PROTOCOL_COLORS
    from python.ui_service import parse_detection_layers
except ModuleNotFoundError:
    from components import (
        build_network_traffic_figure,
        build_protocol_donut_figure,
        format_compact_number,
        format_timestamp_table,
        layer_badges_html,
        render_card_header,
        render_empty_state,
        render_kpi_grid,
        severity_badge_html,
    )
    from icons import get_icon_svg
    from theme import PALETTE, PROTOCOL_COLORS
    from python.ui_service import parse_detection_layers


def _compute_real_window_trend(values: list[float]) -> tuple[str, str]:
    """
    Compute honest half-split trend across real recent_windows observations.

    Returns ("", "") when fewer than 4 historical points exist or baseline is zero.
    """
    if len(values) < 4:
        return "", ""
    mid = len(values) // 2
    earlier = sum(values[:mid]) / max(1, mid)
    recent = sum(values[mid:]) / max(1, len(values) - mid)
    if earlier <= 0.0:
        return "", ""
    pct = ((recent - earlier) / earlier) * 100.0
    if abs(pct) < 0.05:
        return "0.0% vs earlier windows", PALETTE["text_secondary"]
    arrow = "▲" if pct > 0 else "▼"
    color = PALETTE["green_bright"] if pct >= 0 else PALETTE["amber"]
    return f"{arrow} {pct:+.1f}% vs earlier windows", color


def _build_overview_kpis(overview: dict[str, Any]) -> list[dict[str, Any]]:
    recent_wins: list[dict[str, Any]] = overview.get("recent_windows") or []
    pkt_series = [float(w.get("packet_count", 0) or 0) for w in recent_wins]
    flow_series = [float(w.get("active_flows", 0) or 0) for w in recent_wins]
    lat_series = [float(w.get("detection_latency_ms", 0.0) or 0.0) for w in recent_wins]
    anom_series = [1.0 if w.get("prediction") == "ANOMALOUS" else 0.0 for w in recent_wins]

    pkt_trend_txt, pkt_trend_col = _compute_real_window_trend(pkt_series)
    flow_trend_txt, flow_trend_col = _compute_real_window_trend(flow_series)

    total_pkts = int(overview.get("total_packets_processed", 0))
    active_flows = int(overview.get("active_flows", 0))
    total_alerts = int(overview.get("total_alerts", 0))
    critical_cnt = int(overview.get("critical_alerts", 0))
    high_cnt = int(overview.get("high_alerts", 0))
    eng = overview.get("engine_health") or {}
    eng_lbl = str(eng.get("overall_label", "STANDBY"))
    eng_sub = str(eng.get("overall_sub", "System ready"))
    eng_state = str(eng.get("overall_state", "healthy"))

    eng_color = (
        PALETTE["green_bright"]
        if eng_state == "healthy"
        else PALETTE["amber"]
        if eng_state == "warning"
        else PALETTE["red"]
    )
    eng_icon = "check_circle" if eng_state == "healthy" else "alert_triangle"

    pkt_sub_html = (
        f'<span style="color:{pkt_trend_col};font-weight:600;">{html.escape(pkt_trend_txt)}</span>'
        if pkt_trend_txt
        else (
            f"<span>Across {int(overview.get('total_windows', 0)):,} processed windows</span>"
            if int(overview.get("total_windows", 0)) > 0
            else "<span>Awaiting capture or batch run</span>"
        )
    )
    flow_sub_html = (
        f'<span style="color:{flow_trend_col};font-weight:600;">{html.escape(flow_trend_txt)}</span>'
        if flow_trend_txt
        else (
            f"<span>{len(overview.get('recent_flows') or []):,} recent subflows cached</span>"
            if active_flows > 0
            else "<span>Active only during streaming</span>"
        )
    )
    alert_sub_html = (
        f'<span style="display:inline-flex;align-items:center;gap:5px;">'
        f'<span class="soc-status-dot" style="background:{PALETTE["red"]};width:7px;height:7px;"></span>'
        f'<strong style="color:#FCA5A5;">{critical_cnt} Critical</strong></span>'
        f'<span style="display:inline-flex;align-items:center;gap:5px;margin-left:4px;">'
        f'<span class="soc-status-dot" style="background:{PALETTE["orange"]};width:7px;height:7px;"></span>'
        f'<strong style="color:#FDBA74;">{high_cnt} High</strong></span>'
    )

    return [
        {
            "label": "Packets Processed",
            "value": f"{total_pkts:,}",
            "icon": "trending_up",
            "accent": PALETTE["teal_bright"],
            "icon_bg": "rgba(20, 184, 166, 0.14)",
            "icon_border": "rgba(45, 212, 191, 0.28)",
            "sub_html": pkt_sub_html,
            "sparkline": pkt_series[-24:],
            "spark_stroke": PALETTE["teal_bright"],
            "spark_fill": "rgba(20, 184, 166, 0.18)",
        },
        {
            "label": "Active Flows",
            "value": f"{active_flows:,}",
            "icon": "network",
            "accent": PALETTE["cyan"],
            "icon_bg": "rgba(59, 130, 246, 0.15)",
            "icon_border": "rgba(56, 189, 248, 0.28)",
            "sub_html": flow_sub_html,
            "sparkline": flow_series[-24:],
            "spark_stroke": PALETTE["blue"],
            "spark_fill": "rgba(59, 130, 246, 0.18)",
        },
        {
            "label": "Security Alerts",
            "value": f"{total_alerts:,}",
            "icon": "shield_alert",
            "accent": PALETTE["red"],
            "icon_bg": "rgba(239, 68, 68, 0.15)",
            "icon_border": "rgba(239, 68, 68, 0.30)",
            "sub_html": alert_sub_html,
            "sparkline": anom_series[-24:] if sum(anom_series[-24:]) > 0 else [],
            "spark_stroke": PALETTE["red"],
            "spark_fill": "rgba(239, 68, 68, 0.18)",
        },
        {
            "label": "Detection Engine",
            "value": eng_lbl,
            "value_color": eng_color,
            "icon": eng_icon,
            "accent": eng_color,
            "icon_bg": "rgba(16, 185, 129, 0.14)" if eng_state == "healthy" else "rgba(245, 158, 11, 0.14)",
            "icon_border": "rgba(16, 185, 129, 0.30)" if eng_state == "healthy" else "rgba(245, 158, 11, 0.30)",
            "sub_html": f"<span>{html.escape(eng_sub)}</span>",
            "sparkline": lat_series[-24:],
            "spark_stroke": eng_color,
            "spark_fill": "rgba(16, 185, 129, 0.16)",
        },
    ]


def _render_protocol_legend(proto_counts: dict[str, int]) -> None:
    total = max(1, sum(int(v or 0) for v in proto_counts.values()))
    ordered = ["TCP", "UDP", "ICMP", "ARP", "ICMP / OTHER", "OTHER"]
    items: list[tuple[str, int]] = []
    for key in ordered:
        val = int(proto_counts.get(key, 0) or 0)
        if val > 0:
            items.append((key, val))
    for key, raw_val in proto_counts.items():
        if key not in ordered and int(raw_val or 0) > 0:
            items.append((str(key), int(raw_val)))

    rows_html: list[str] = []
    for label, count in items:
        pct = (count / total) * 100.0
        color = PROTOCOL_COLORS.get(label, "#38BDF8")
        rows_html.append(
            '<div class="soc-proto-item">'
            '<div class="soc-proto-left">'
            f'<span class="soc-status-dot" style="background:{color};width:9px;height:9px;"></span>'
            f"<span>{html.escape(label)}</span>"
            "</div>"
            f'<div class="soc-proto-right">{pct:.1f}% '
            f'<span style="color:{PALETTE["text_muted"]};font-weight:500;">({format_compact_number(count)})</span>'
            "</div>"
            "</div>"
        )
    st.markdown(f'<div class="soc-proto-legend">{"".join(rows_html)}</div>', unsafe_allow_html=True)


def _render_recent_alerts_table(recent_df: pd.DataFrame) -> None:
    rows_html: list[str] = []
    display_df = recent_df.head(4)
    for row in display_df.to_dict(orient="records"):
        sev_pill = severity_badge_html(str(row.get("severity", "MEDIUM")))
        dtype = html.escape(str(row.get("detection_type", "ANOMALOUS_BEHAVIOR")))
        src = html.escape(str(row.get("src_ip") or "N/A"))
        dst = str(row.get("dst_ip") or "")
        flow_txt = f"{src} → {html.escape(dst)}" if dst else src
        ts_txt = html.escape(format_timestamp_table(str(row.get("timestamp") or row.get("window_start") or "")))
        score_txt = f"{float(row.get('anomaly_score', 0.0)):.4f}"
        layers_html = layer_badges_html(parse_detection_layers(str(row.get("reason", "")), str(row.get("source", ""))))
        rows_html.append(
            "<tr>"
            f"<td>{sev_pill}</td>"
            f"<td><strong>{dtype}</strong></td>"
            f'<td class="soc-mono">{flow_txt}</td>'
            f'<td class="soc-mono">{score_txt}</td>'
            f"<td>{layers_html}</td>"
            f'<td style="color:{PALETTE["text_secondary"]};">{ts_txt}</td>'
            "</tr>"
        )

    table_html = (
        '<div class="soc-table-wrap">'
        '<table class="soc-table">'
        "<thead><tr>"
        "<th>Severity</th><th>Detection</th><th>Source → Dest</th><th>Score</th><th>Layers</th><th>Time</th>"
        "</tr></thead>"
        f"<tbody>{''.join(rows_html)}</tbody>"
        "</table>"
        "</div>"
    )
    st.markdown(table_html, unsafe_allow_html=True)


def _render_engine_status_panel(overview: dict[str, Any]) -> None:
    eng = overview.get("engine_health") or {}
    components = eng.get("components") or []
    rate_pps = float(overview.get("processing_rate_pps", 0.0))
    live_status = overview.get("live_status") or {}
    avg_lat = float(live_status.get("avg_latency_ms", 0.0) or 0.0)

    comp_col, rate_col = st.columns([1.65, 0.82], gap="small")
    with comp_col:
        row_blocks: list[str] = []
        for comp in components:
            state = str(comp.get("state", "standby"))
            dot_col = (
                PALETTE["green_bright"]
                if state == "healthy"
                else PALETTE["teal_bright"]
                if state == "standby"
                else PALETTE["amber"]
                if state == "warning"
                else PALETTE["red"]
            )
            txt_col = dot_col if state in {"healthy", "warning", "error"} else "#5EEAD4"
            name = html.escape(str(comp.get("name", "")))
            status = html.escape(str(comp.get("status", "Unknown")))
            detail = html.escape(str(comp.get("detail", "")))
            row_blocks.append(
                '<div class="soc-engine-row">'
                f'<div><div class="soc-engine-name">{name}</div>'
                f'<div style="font-size:0.71rem;color:{PALETTE["text_muted"]};">{detail}</div></div>'
                f'<div class="soc-engine-state" style="color:{txt_col};">'
                f'<span class="soc-status-dot" style="background:{dot_col};box-shadow:0 0 6px {dot_col};"></span>'
                f"{status}</div>"
                "</div>"
            )
        st.markdown("".join(row_blocks), unsafe_allow_html=True)

    with rate_col:
        pulse_svg = get_icon_svg("activity", size=28, color=PALETTE["teal_bright"], stroke_width=2.1)
        rate_display = f"{rate_pps:,.0f}" if rate_pps >= 10 else f"{rate_pps:,.1f}"
        lat_html = (
            f'<div style="font-size:0.74rem;color:{PALETTE["text_muted"]};margin-top:0.35rem;">'
            f"Avg latency: {avg_lat:.2f} ms</div>"
            if avg_lat > 0
            else f'<div style="font-size:0.74rem;color:{PALETTE["text_muted"]};margin-top:0.35rem;">'
            f"Window: {float(overview.get('model_info', {}).get('window_seconds', 1.0)):.1f}s</div>"
        )
        st.markdown(
            f'<div style="border-left:1px solid {PALETTE["border"]};padding-left:0.9rem;height:100%;'
            'display:flex;flex-direction:column;align-items:center;justify-content:center;text-align:center;'
            'min-height:175px;">'
            f'<div style="margin-bottom:0.35rem;">{pulse_svg}</div>'
            f'<div style="font-size:1.52rem;font-weight:700;color:{PALETTE["text_primary"]};'
            f'font-variant-numeric:tabular-nums;line-height:1.15;">{rate_display} '
            f'<span style="font-size:0.92rem;font-weight:500;color:{PALETTE["text_secondary"]};">pkt/s</span></div>'
            f'<div style="font-size:0.78rem;color:{PALETTE["text_secondary"]};margin-top:0.2rem;">Processing Rate</div>'
            f"{lat_html}"
            "</div>",
            unsafe_allow_html=True,
        )


def render_overview_page(overview: dict[str, Any]) -> None:
    """Render the Network Security Overview dashboard matching Sentinel NIDS SOC layout."""
    telemetry_meta = overview.get("telemetry_meta") or {}
    if telemetry_meta.get("status") == "malformed":
        st.warning(str(telemetry_meta.get("message") or "Malformed live telemetry detected."))

    # Row 1: KPI Cards
    render_kpi_grid(_build_overview_kpis(overview))

    # Row 2: Network Traffic (left) + Protocol Distribution (right)
    traffic_col, proto_col = st.columns([1.85, 1.0], gap="medium")

    with traffic_col:
        with st.container(key="card_traffic"):
            h_col, range_col, mode_col = st.columns([1.9, 1.05, 1.05], gap="small")
            with h_col:
                render_card_header(
                    title="Network Traffic",
                    icon_name="bar_chart",
                    icon_color=PALETTE["teal_bright"],
                )
            with range_col:
                window_range = st.selectbox(
                    "Range",
                    ["All (≤120w)", "Last 60w", "Last 30w", "Last 15w"],
                    index=0,
                    key="overview_traffic_range",
                    label_visibility="collapsed",
                )
            with mode_col:
                series_view = st.selectbox(
                    "Series",
                    ["Auto", "TCP vs UDP", "Packet Rate", "Packets In/Out"],
                    index=0,
                    key="overview_traffic_series",
                    label_visibility="collapsed",
                )

            recent_windows: list[dict[str, Any]] = list(overview.get("recent_windows") or [])
            if recent_windows:
                limit_map = {"Last 15w": 15, "Last 30w": 30, "Last 60w": 60}
                slice_n = limit_map.get(window_range)
                sliced = recent_windows[-slice_n:] if slice_n else recent_windows
                mode_map = {
                    "Auto": "auto",
                    "TCP vs UDP": "tcp_udp",
                    "Packet Rate": "rate",
                    "Packets In/Out": "directional",
                }
                fig, subtitle = build_network_traffic_figure(
                    sliced,
                    view_mode=mode_map.get(series_view, "auto"),
                    height=225,
                )
                st.plotly_chart(
                    fig,
                    width="stretch",
                    theme=None,
                    config={"displayModeBar": False},
                    key="overview_traffic_chart",
                )
                st.markdown(
                    f'<div style="font-size:0.72rem;color:{PALETTE["text_muted"]};margin-top:-0.4rem;">'
                    f"{html.escape(subtitle)} · {len(sliced)} window(s) shown</div>",
                    unsafe_allow_html=True,
                )
            else:
                render_empty_state(
                    title="No Streamed Traffic Windows Yet",
                    body=(
                        "Live per-second traffic windows (recent_windows) appear once live capture "
                        "or PCAP replay runs in Live Network. Historical alert-only rows remain in Security Alerts."
                    ),
                    icon_name="activity",
                )

    with proto_col:
        with st.container(key="card_proto"):
            proto_source = str(overview.get("protocol_source", "none"))
            src_label = (
                "Live Telemetry"
                if proto_source == "live_telemetry"
                else "PCAP Summary"
                if proto_source == "traffic_summary"
                else "Alert Windows"
                if proto_source == "alerts_history"
                else "No Data"
            )
            render_card_header(
                title="Protocol Distribution",
                icon_name="pie_chart",
                icon_color=PALETTE["teal_bright"],
                subtitle=src_label,
            )
            proto_counts = overview.get("protocol_counts") or {}
            if proto_counts and sum(int(v or 0) for v in proto_counts.values()) > 0:
                d_col, leg_col = st.columns([1.1, 0.95], gap="small")
                with d_col:
                    donut_fig = build_protocol_donut_figure(proto_counts, height=205)
                    st.plotly_chart(
                        donut_fig,
                        width="stretch",
                        theme=None,
                        config={"displayModeBar": False},
                        key="overview_proto_donut",
                    )
                with leg_col:
                    _render_protocol_legend(proto_counts)
            else:
                render_empty_state(
                    title="Protocol Telemetry Unavailable",
                    body="No cumulative protocol counts have been recorded yet.",
                    icon_name="pie_chart",
                )

    # Row 3: Recent Security Alerts (left) + Detection Engine Status (right)
    alerts_col, engine_col = st.columns([1.45, 1.0], gap="medium")

    with alerts_col:
        with st.container(key="card_recent_alerts"):
            head_l, head_r = st.columns([3.0, 1.0], gap="small")
            with head_l:
                render_card_header(
                    title="Recent Security Alerts",
                    icon_name="bell",
                    icon_color=PALETTE["red"],
                )
            with head_r:
                if st.button("View All →", key="overview_view_all_alerts", width="stretch"):
                    st.session_state["active_page"] = "alerts"
                    st.rerun(scope="app")

            recent_df: pd.DataFrame = overview.get("recent_alerts", pd.DataFrame())
            if recent_df is not None and not recent_df.empty:
                _render_recent_alerts_table(recent_df)
                alert_options = {
                    int(r["id"]): f"#{int(r['id'])} · {r['severity']} · {r['detection_type']} ({r['src_ip'] or 'N/A'})"
                    for r in recent_df.head(15).to_dict(orient="records")
                }
                sel_col, btn_col = st.columns([3.2, 1.1], gap="small")
                with sel_col:
                    chosen_id = st.selectbox(
                        "Inspect alert",
                        options=list(alert_options.keys()),
                        format_func=lambda aid: alert_options[aid],
                        key="overview_selected_alert_id",
                        label_visibility="collapsed",
                    )
                with btn_col:
                    if st.button("Inspect Alert", key="overview_inspect_alert_btn", width="stretch"):
                        st.session_state["selected_alert_id"] = int(chosen_id)
                        st.session_state["alerts_detail_selector"] = int(chosen_id)
                        st.session_state["active_page"] = "alerts"
                        st.rerun(scope="app")
            else:
                render_empty_state(
                    title="No Persisted Security Alerts",
                    body="SQLite alerts.db is clean. Normal windows are filtered out and never stored as alerts.",
                    icon_name="shield_check",
                )

    with engine_col:
        with st.container(key="card_engine_status"):
            render_card_header(
                title="Detection Engine Status",
                icon_name="shield_check",
                icon_color=PALETTE["green_bright"],
            )
            _render_engine_status_panel(overview)
