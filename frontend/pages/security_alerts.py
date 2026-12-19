"""Sentinel NIDS — Live Security Alerts Explorer & Investigation Interface."""

from __future__ import annotations

import html
from typing import Any

import pandas as pd
import streamlit as st

try:
    from frontend.components import (
        format_timestamp_short,
        format_timestamp_table,
        layer_badges_html,
        render_card_header,
        render_empty_state,
        render_kpi_grid,
        render_siem_alert_table,
        severity_badge_html,
    )
    from frontend.theme import PALETTE
    from python.alert_storage import VALID_SEVERITIES, utc_now_iso
    from python.ui_service import (
        NidsPaths,
        compute_time_bounds,
        get_alert_severity_counts,
        get_alerts_watermark,
        parse_detection_layers,
        query_alerts_incremental,
    )
except ModuleNotFoundError:
    from components import (
        format_timestamp_short,
        format_timestamp_table,
        layer_badges_html,
        render_card_header,
        render_empty_state,
        render_kpi_grid,
        render_siem_alert_table,
        severity_badge_html,
    )
    from theme import PALETTE
    from python.alert_storage import VALID_SEVERITIES, utc_now_iso
    from python.ui_service import (
        NidsPaths,
        compute_time_bounds,
        get_alert_severity_counts,
        get_alerts_watermark,
        parse_detection_layers,
        query_alerts_incremental,
    )

_TIME_PRESETS = ["All Time", "Last 15 min", "Last 1 hour", "Last 6 hours", "Last 24 hours", "Last 7 days"]
_LAYER_OPTIONS = ["ALL", "L1 Flow", "L2 Window ML", "L3 Temporal", "L2 Behavioral Rules", "Batch Temporal"]


def _init_alert_state() -> None:
    defaults: dict[str, Any] = {
        "alerts_filter_severity": "ALL",
        "alerts_filter_type": "ALL",
        "alerts_filter_layer": "ALL",
        "alerts_filter_proto": "ALL",
        "alerts_filter_time": "All Time",
        "alerts_filter_src_ip": "",
        "alerts_filter_dst_ip": "",
        "alerts_filter_search": "",
        "alerts_filter_limit": 250,
        "alerts_live_watch": False,
        "alerts_view_mode": "SIEM Feed",
        "alerts_cache_df": None,
        "alerts_cache_max_id": 0,
        "alerts_cache_total_rows": 0,
        "alerts_cache_total_matching": 0,
        "alerts_cache_filter_sig": None,
        "alerts_new_ids": set(),
    }
    for k, v in defaults.items():
        if k not in st.session_state:
            st.session_state[k] = set() if isinstance(v, set) else v


def _reset_alert_filters() -> None:
    st.session_state["alerts_filter_severity"] = "ALL"
    st.session_state["alerts_filter_type"] = "ALL"
    st.session_state["alerts_filter_layer"] = "ALL"
    st.session_state["alerts_filter_proto"] = "ALL"
    st.session_state["alerts_filter_time"] = "All Time"
    st.session_state["alerts_filter_src_ip"] = ""
    st.session_state["alerts_filter_dst_ip"] = ""
    st.session_state["alerts_filter_search"] = ""
    st.session_state["alerts_filter_limit"] = 250


def _clear_new_alerts() -> None:
    st.session_state["alerts_new_ids"] = set()


def _select_alert_id(alert_id: int) -> None:
    st.session_state["selected_alert_id"] = int(alert_id)
    st.session_state["alerts_detail_selector"] = int(alert_id)


def _on_detail_select_change() -> None:
    if "alerts_detail_selector" in st.session_state:
        st.session_state["selected_alert_id"] = int(st.session_state["alerts_detail_selector"])


def _render_alert_investigation_panel(row: dict[str, Any], *, is_new_in_session: bool) -> None:
    alert_id = int(row.get("id", 0) or 0)
    sev = str(row.get("severity", "MEDIUM") or "MEDIUM").upper()
    dtype = str(row.get("detection_type", "ANOMALOUS_BEHAVIOR") or "ANOMALOUS_BEHAVIOR")
    prediction = str(row.get("prediction", "ANOMALOUS") or "ANOMALOUS")
    src_ip = str(row.get("src_ip") or "N/A")
    dst_ip = str(row.get("dst_ip") or "N/A")
    proto = str(row.get("protocol") or "N/A")
    score = float(row.get("anomaly_score", 0.0) or 0.0)
    pkt_cnt = int(row.get("packet_count", 0) or 0)
    tot_bytes = int(row.get("total_bytes", 0) or 0)
    pps = float(row.get("packets_per_second", 0.0) or 0.0)
    bps = float(row.get("bytes_per_second", 0.0) or 0.0)
    tcp_cnt = int(row.get("tcp_packet_count", 0) or 0)
    udp_cnt = int(row.get("udp_packet_count", 0) or 0)
    other_cnt = max(0, pkt_cnt - tcp_cnt - udp_cnt)
    reason_raw = str(row.get("reason") or "").strip()
    reason_display = reason_raw if reason_raw else "No detection explanation stored in SQLite."
    source_lbl = str(row.get("source") or "N/A")
    ts_str = str(row.get("timestamp") or "")
    win_start = str(row.get("window_start") or "")
    win_end = str(row.get("window_end") or "")

    # Derived presentation values (explicitly separated from stored DB columns)
    layers = parse_detection_layers(reason_raw, source_lbl)
    safe_pkts = max(1, pkt_cnt)
    tcp_pct = (tcp_cnt / safe_pkts) * 100.0 if pkt_cnt > 0 else 0.0
    udp_pct = (udp_cnt / safe_pkts) * 100.0 if pkt_cnt > 0 else 0.0
    other_pct = (other_cnt / safe_pkts) * 100.0 if pkt_cnt > 0 else 0.0

    sev_badge = severity_badge_html(sev)
    layers_html = layer_badges_html(layers)
    session_status = "New in current UI session" if is_new_in_session else "Previously persisted"
    status_pill = (
        '<span class="soc-new-pill">NEW IN SESSION</span>'
        if is_new_in_session
        else '<span class="soc-stored-pill">Persisted Record</span>'
    )

    detail_html = (
        '<div style="display:flex;align-items:center;justify-content:space-between;flex-wrap:wrap;'
        'gap:0.75rem;padding-bottom:0.85rem;border-bottom:1px solid #1C2A44;margin-bottom:0.9rem;">'
        '<div style="display:flex;align-items:center;gap:0.65rem;flex-wrap:wrap;">'
        f'<span class="soc-mono" style="font-size:1.05rem;font-weight:700;color:#F8FAFC;">Alert #{alert_id}</span>'
        f"{sev_badge}"
        f"{status_pill}"
        f'<span style="font-size:0.95rem;font-weight:600;color:#2DD4BF;">{html.escape(dtype)}</span>'
        "</div>"
        f"<div>{layers_html}</div>"
        "</div>"
        f'<div style="font-size:0.74rem;font-weight:700;letter-spacing:0.05em;text-transform:uppercase;'
        f'color:{PALETTE["teal_bright"]};margin-bottom:0.55rem;">Stored Database Fields (data/alerts.db)</div>'
        '<div style="display:grid;grid-template-columns:repeat(auto-fit,minmax(195px,1fr));gap:0.82rem;">'
        f'<div><div style="font-size:0.72rem;color:{PALETTE["text_muted"]};">Source IP (src_ip)</div>'
        f'<div class="soc-mono" style="font-size:0.88rem;color:{PALETTE["text_primary"]};">{html.escape(src_ip)}</div></div>'
        f'<div><div style="font-size:0.72rem;color:{PALETTE["text_muted"]};">Destination IP (dst_ip)</div>'
        f'<div class="soc-mono" style="font-size:0.88rem;color:{PALETTE["text_primary"]};">{html.escape(dst_ip)}</div></div>'
        f'<div><div style="font-size:0.72rem;color:{PALETTE["text_muted"]};">Protocol / Prediction</div>'
        f'<div style="font-size:0.86rem;font-weight:600;color:{PALETTE["text_primary"]};">'
        f'{html.escape(proto)} · {html.escape(prediction)}</div></div>'
        f'<div><div style="font-size:0.72rem;color:{PALETTE["text_muted"]};">Anomaly Score (anomaly_score)</div>'
        f'<div class="soc-mono" style="font-size:0.88rem;font-weight:700;color:#FCA5A5;">{score:.6f}</div></div>'
        f'<div><div style="font-size:0.72rem;color:{PALETTE["text_muted"]};">Logged Timestamp (timestamp)</div>'
        f'<div style="font-size:0.83rem;color:{PALETTE["text_secondary"]};">{html.escape(format_timestamp_short(ts_str))}</div></div>'
        f'<div><div style="font-size:0.72rem;color:{PALETTE["text_muted"]};">Window (window_start → window_end)</div>'
        f'<div style="font-size:0.83rem;color:{PALETTE["text_secondary"]};">'
        f'{html.escape(format_timestamp_table(win_start))} → {html.escape(format_timestamp_table(win_end))}</div></div>'
        f'<div><div style="font-size:0.72rem;color:{PALETTE["text_muted"]};">Traffic Volume (packet_count / total_bytes)</div>'
        f'<div class="soc-mono" style="font-size:0.83rem;color:{PALETTE["text_primary"]};">'
        f'{pkt_cnt:,} pkts · {tot_bytes:,} B</div></div>'
        f'<div><div style="font-size:0.72rem;color:{PALETTE["text_muted"]};">Traffic Rate (pkt/s · B/s)</div>'
        f'<div class="soc-mono" style="font-size:0.83rem;color:{PALETTE["text_primary"]};">'
        f'{pps:,.1f} pkt/s · {bps:,.0f} B/s</div></div>'
        f'<div><div style="font-size:0.72rem;color:{PALETTE["text_muted"]};">TCP / UDP Counts (tcp / udp_packet_count)</div>'
        f'<div class="soc-mono" style="font-size:0.83rem;color:{PALETTE["text_primary"]};">'
        f'TCP {tcp_cnt:,} · UDP {udp_cnt:,}</div></div>'
        f'<div><div style="font-size:0.72rem;color:{PALETTE["text_muted"]};">Ingestion Source (source)</div>'
        f'<div class="soc-mono" style="font-size:0.81rem;color:{PALETTE["text_secondary"]};overflow-wrap:anywhere;">{html.escape(source_lbl)}</div></div>'
        "</div>"
        f'<div style="margin-top:0.85rem;padding:0.72rem 0.9rem;border-radius:8px;background:#091120;'
        f'border:1px solid {PALETTE["border"]};">'
        f'<div style="font-size:0.72rem;color:{PALETTE["text_muted"]};margin-bottom:0.25rem;">'
        "Stored Detection Explanation (reason)</div>"
        f'<div style="font-size:0.85rem;color:{PALETTE["text_primary"]};line-height:1.45;">{html.escape(reason_display)}</div>'
        "</div>"
        f'<div style="margin-top:0.95rem;padding-top:0.8rem;border-top:1px dashed {PALETTE["border"]};">'
        f'<div style="font-size:0.74rem;font-weight:700;letter-spacing:0.05em;text-transform:uppercase;'
        f'color:{PALETTE["cyan"]};margin-bottom:0.55rem;">Derived Presentation Fields (Computed from Stored Record)</div>'
        '<div style="display:grid;grid-template-columns:repeat(auto-fit,minmax(210px,1fr));gap:0.8rem;">'
        f'<div><div style="font-size:0.72rem;color:{PALETTE["text_muted"]};">Detection Layer (parsed from reason)</div>'
        f'<div style="margin-top:3px;">{layers_html}</div></div>'
        f'<div><div style="font-size:0.72rem;color:{PALETTE["text_muted"]};">Protocol Packet Share (derived)</div>'
        f'<div class="soc-mono" style="font-size:0.82rem;color:{PALETTE["text_secondary"]};">'
        f'TCP {tcp_pct:.1f}% · UDP {udp_pct:.1f}% · Other {other_pct:.1f}%</div></div>'
        f'<div><div style="font-size:0.72rem;color:{PALETTE["text_muted"]};">Feed Status (UI session only)</div>'
        f'<div style="font-size:0.82rem;color:{PALETTE["text_secondary"]};">{html.escape(session_status)}</div></div>'
        "</div></div>"
    )
    st.markdown(detail_html, unsafe_allow_html=True)


def render_security_alerts_page(
    *,
    paths: NidsPaths,
    overview: dict[str, Any],
    is_monitoring_active: bool = False,
) -> None:
    """Render Live Security Alerts with incremental SQLite polling, full filters, and investigation panel."""
    _init_alert_state()

    # Read current filter values from session_state first so incremental retrieval and KPIs stay 100% in sync (0-tick lag)
    sev_filter = str(st.session_state.get("alerts_filter_severity", "ALL"))
    type_filter = str(st.session_state.get("alerts_filter_type", "ALL"))
    layer_filter = str(st.session_state.get("alerts_filter_layer", "ALL"))
    proto_filter = str(st.session_state.get("alerts_filter_proto", "ALL"))
    time_preset = str(st.session_state.get("alerts_filter_time", "All Time"))
    src_ip_q = str(st.session_state.get("alerts_filter_src_ip", ""))
    dst_ip_q = str(st.session_state.get("alerts_filter_dst_ip", ""))
    search_q = str(st.session_state.get("alerts_filter_search", ""))
    row_limit = int(st.session_state.get("alerts_filter_limit", 250))

    pre_watermark = get_alerts_watermark(paths.db_path)
    live_wm = (
        (int(pre_watermark.get("max_id", 0) or 0), int(pre_watermark.get("total_count", 0) or 0))
        if pre_watermark.get("status") == "ok"
        else None
    )
    sev_cache_wm = st.session_state.get("alerts_sev_cache_wm")
    if live_wm is not None and sev_cache_wm == live_wm and "alerts_sev_cache_val" in st.session_state:
        sev_summary = st.session_state["alerts_sev_cache_val"]
    else:
        sev_summary = get_alert_severity_counts(paths.db_path)
        if sev_summary.get("status") == "ok" and live_wm is not None:
            st.session_state["alerts_sev_cache_wm"] = live_wm
            st.session_state["alerts_sev_cache_val"] = sev_summary

    time_from, time_to = compute_time_bounds(time_preset)
    filtered_df, db_meta, sync_info = query_alerts_incremental(
        paths.db_path,
        cached_df=st.session_state.get("alerts_cache_df"),
        last_seen_id=int(st.session_state.get("alerts_cache_max_id", 0) or 0),
        cached_total_rows=int(st.session_state.get("alerts_cache_total_rows", 0) or 0),
        cached_total_matching=int(st.session_state.get("alerts_cache_total_matching", 0) or 0),
        cached_filter_sig=st.session_state.get("alerts_cache_filter_sig"),
        watermark=pre_watermark,
        severity=sev_filter,
        detection_type=type_filter,
        protocol=proto_filter,
        layer=layer_filter,
        src_ip=src_ip_q,
        dst_ip=dst_ip_q,
        time_from=time_from,
        time_to=time_to,
        search_text=search_q,
        limit=row_limit,
    )

    new_alert_ids: set[int] = set(st.session_state.get("alerts_new_ids") or set())
    sync_mode = str(sync_info.get("mode", "full"))
    watermark = sync_info.get("watermark") or pre_watermark
    if db_meta.get("status") == "ok":
        st.session_state["alerts_cache_df"] = filtered_df
        st.session_state["alerts_cache_max_id"] = int(watermark.get("max_id", 0) or 0)
        st.session_state["alerts_cache_total_rows"] = int(watermark.get("total_count", 0) or 0)
        st.session_state["alerts_cache_total_matching"] = int(db_meta.get("total_matching", 0) or 0)
        st.session_state["alerts_cache_filter_sig"] = sync_info.get("filter_sig")
        if sync_mode == "incremental" and sync_info.get("new_ids"):
            new_alert_ids.update(int(x) for x in sync_info["new_ids"])
            st.session_state["alerts_new_ids"] = new_alert_ids

    by_sev = sev_summary.get("by_severity") or {}
    db_total_alerts = int(sev_summary.get("total", 0))
    db_status = str(sev_summary.get("status", db_meta.get("status", "ok")))

    live_watch_enabled = bool(st.session_state.get("alerts_live_watch", False))
    last_check_utc = utc_now_iso()

    # Live Connection & Watch Control Strip
    conn_dot = (
        PALETTE["green_bright"]
        if db_status == "ok"
        else PALETTE["amber"]
        if db_status in {"missing_database", "missing_table"}
        else PALETTE["red"]
    )
    conn_label = (
        f"SQLite Connected ({paths.db_path.name})"
        if db_status == "ok"
        else ("SQLite Uninitialized" if db_status in {"missing_database", "missing_table"} else "SQLite Error")
    )
    mon_label = (
        "Auto-refresh active (1–2s)"
        if is_monitoring_active
        else ("Live Watch (2s)" if live_watch_enabled else "Standby")
    )

    s_left, s_tog, s_ref, s_ack = st.columns([3.2, 1.15, 0.72, 0.88], gap="small")
    with s_left:
        st.markdown(
            '<div class="soc-live-strip">'
            '<div style="display:flex;align-items:center;gap:0.58rem;flex-wrap:wrap;">'
            f'<span class="soc-status-dot" style="background:{conn_dot};box-shadow:0 0 8px {conn_dot};"></span>'
            f'<span><strong style="color:{PALETTE["text_primary"]};">{html.escape(conn_label)}</strong></span>'
            f'<span style="color:{PALETTE["border_strong"]};">|</span>'
            f'<span>{html.escape(mon_label)}</span>'
            f'<span style="color:{PALETTE["border_strong"]};">|</span>'
            f'<span>Poll: {html.escape(format_timestamp_table(last_check_utc))}</span>'
            "</div>"
            "</div>",
            unsafe_allow_html=True,
        )
    with s_tog:
        st.toggle(
            "Live Watch (2s)",
            key="alerts_live_watch",
        )
    with s_ref:
        if st.button("Refresh", key="alerts_manual_refresh_btn", width="stretch"):
            st.session_state["alerts_cache_filter_sig"] = None
            st.session_state["alerts_sev_cache_wm"] = None
            st.rerun()
    with s_ack:
        st.button(
            f"Mark Seen ({len(new_alert_ids)})" if new_alert_ids else "All Seen",
            key="alerts_mark_seen_btn",
            disabled=len(new_alert_ids) == 0,
            on_click=_clear_new_alerts,
            width="stretch",
        )

    # Section 1: Alert Dashboard Header — Real SQLite Totals & Severity Counts
    render_kpi_grid(
        [
            {
                "label": "Total Alerts",
                "value": f"{db_total_alerts:,}",
                "icon": "bell",
                "accent": PALETTE["teal_bright"],
                "icon_bg": "rgba(20, 184, 166, 0.14)",
                "icon_border": "rgba(45, 212, 191, 0.28)",
                "sub_html": (
                    f'<span style="color:#5EEAD4;">+{len(new_alert_ids)} new in session</span>'
                    if new_alert_ids
                    else "<span>Persisted in SQLite alerts.db</span>"
                ),
            },
            {
                "label": "Critical Alerts",
                "value": f"{int(by_sev.get('CRITICAL', 0)):,}",
                "value_color": "#FCA5A5" if int(by_sev.get("CRITICAL", 0)) > 0 else PALETTE["text_primary"],
                "icon": "shield_alert",
                "accent": PALETTE["red"],
                "icon_bg": "rgba(239, 68, 68, 0.15)",
                "icon_border": "rgba(239, 68, 68, 0.30)",
                "sub_html": "<span>Immediate triage priority</span>",
            },
            {
                "label": "High Severity",
                "value": f"{int(by_sev.get('HIGH', 0)):,}",
                "value_color": "#FDBA74" if int(by_sev.get("HIGH", 0)) > 0 else PALETTE["text_primary"],
                "icon": "alert_triangle",
                "accent": PALETTE["orange"],
                "icon_bg": "rgba(249, 115, 22, 0.15)",
                "icon_border": "rgba(249, 115, 22, 0.30)",
                "sub_html": "<span>Elevated threat indicator</span>",
            },
            {
                "label": "Medium Severity",
                "value": f"{int(by_sev.get('MEDIUM', 0)):,}",
                "value_color": "#FDE68A" if int(by_sev.get("MEDIUM", 0)) > 0 else PALETTE["text_primary"],
                "icon": "activity",
                "accent": PALETTE["amber"],
                "icon_bg": "rgba(245, 158, 11, 0.15)",
                "icon_border": "rgba(245, 158, 11, 0.30)",
                "sub_html": "<span>Investigate anomalous pattern</span>",
            },
            {
                "label": "Low Severity",
                "value": f"{int(by_sev.get('LOW', 0)):,}",
                "value_color": "#93C5FD" if int(by_sev.get("LOW", 0)) > 0 else PALETTE["text_primary"],
                "icon": "info",
                "accent": PALETTE["slate_blue"],
                "icon_bg": "rgba(96, 165, 250, 0.14)",
                "icon_border": "rgba(96, 165, 250, 0.28)",
                "sub_html": "<span>Baseline outlier signal</span>",
            },
        ],
        columns=5,
    )

    # Section 3: Comprehensive Filtering & Search
    all_alerts_df: pd.DataFrame = overview.get("all_alerts", pd.DataFrame())
    known_types = ["ALL", "DOS_FLOOD", "PORT_SCAN", "BRUTE_FORCE", "ANOMALOUS_BEHAVIOR"]
    for src_df in (all_alerts_df, filtered_df):
        if src_df is not None and not src_df.empty:
            for dtype in sorted(set(src_df["detection_type"].dropna().astype(str))):
                if dtype and dtype not in known_types:
                    known_types.append(dtype)

    known_protos = ["ALL", "TCP", "UDP", "ICMP", "OTHER"]
    for src_df in (all_alerts_df, filtered_df):
        if src_df is not None and not src_df.empty:
            for p in sorted(set(src_df["protocol"].dropna().astype(str))):
                if p and p not in known_protos:
                    known_protos.append(p)

    with st.container(key="card_alerts_filters"):
        render_card_header(
            title="Filter & Search Alerts",
            icon_name="search",
            icon_color=PALETTE["teal_bright"],
            subtitle="Queries SQLite alerts.db directly",
        )
        r1_c1, r1_c2, r1_c3, r1_c4, r1_c5 = st.columns([1.0, 1.2, 1.15, 0.9, 1.1], gap="small")
        with r1_c1:
            st.selectbox(
                "Severity",
                ["ALL", *reversed(VALID_SEVERITIES)],
                key="alerts_filter_severity",
            )
        with r1_c2:
            st.selectbox(
                "Detection Type",
                known_types,
                key="alerts_filter_type",
            )
        with r1_c3:
            st.selectbox(
                "Detection Layer",
                _LAYER_OPTIONS,
                key="alerts_filter_layer",
            )
        with r1_c4:
            st.selectbox(
                "Protocol",
                known_protos,
                key="alerts_filter_proto",
            )
        with r1_c5:
            st.selectbox(
                "Time Range",
                _TIME_PRESETS,
                key="alerts_filter_time",
            )

        r2_c1, r2_c2, r2_c3, r2_c4, r2_c5 = st.columns([1.1, 1.1, 1.6, 0.75, 0.95], gap="small")
        with r2_c1:
            st.text_input(
                "Source IP",
                placeholder="e.g. 192.168.1.50",
                key="alerts_filter_src_ip",
            )
        with r2_c2:
            st.text_input(
                "Destination IP",
                placeholder="e.g. 10.0.0.99",
                key="alerts_filter_dst_ip",
            )
        with r2_c3:
            st.text_input(
                "Search Reason / Source",
                placeholder="Keyword in reason, source, or IP...",
                key="alerts_filter_search",
            )
        with r2_c4:
            st.selectbox(
                "Limit",
                [50, 100, 250, 500],
                key="alerts_filter_limit",
            )
        with r2_c5:
            st.markdown('<div style="height:1.68rem;"></div>', unsafe_allow_html=True)
            st.button(
                "Clear Filters",
                key="alerts_clear_filters_btn",
                on_click=_reset_alert_filters,
                width="stretch",
            )

    # Graceful DB Error & Missing DB Handling
    if db_meta.get("status") == "db_error":
        st.error(f"Database error: {db_meta.get('message')}")
        with st.container(key="card_alerts_db_error"):
            render_empty_state(
                title="Unable to Read Alerts Database",
                body=str(db_meta.get("message") or "SQLite reported a read error."),
                icon_name="alert_triangle",
            )
        return

    if db_meta.get("status") in {"missing_database", "missing_table"}:
        with st.container(key="card_alerts_empty_db"):
            render_empty_state(
                title="Alerts Database Not Initialized",
                body=str(db_meta.get("message") or "Run detection or a live/replay capture session to store alerts."),
                icon_name="database",
            )
        return

    if filtered_df.empty:
        with st.container(key="card_alerts_empty"):
            render_empty_state(
                title="No Security Alerts Found" if db_total_alerts == 0 else "No Alerts Match Active Filters",
                body=(
                    "SQLite alerts.db currently contains 0 anomalous alerts. Normal windows are never persisted."
                    if db_total_alerts == 0
                    else "Adjust or clear your active severity, IP, time-range, or detection-layer filters."
                ),
                icon_name="shield_check",
            )
        return

    # Latest Alert Indicator Banner
    latest_row = filtered_df.iloc[0].to_dict()
    latest_id = int(latest_row.get("id", 0) or 0)
    latest_is_new = latest_id in new_alert_ids
    latest_sev_pill = severity_badge_html(str(latest_row.get("severity", "MEDIUM")))
    latest_new_tag = '<span class="soc-new-pill">LATEST · NEW</span>' if latest_is_new else '<span class="soc-stored-pill">LATEST</span>'

    b_info, b_btn = st.columns([4.2, 1.0], gap="small")
    with b_info:
        st.markdown(
            '<div class="soc-latest-banner">'
            '<div style="display:flex;align-items:center;gap:0.6rem;flex-wrap:wrap;">'
            f"{latest_new_tag}"
            f"{latest_sev_pill}"
            f'<strong style="color:{PALETTE["text_primary"]};">#{latest_id} · {html.escape(str(latest_row.get("detection_type", "")))}</strong>'
            f'<span class="soc-mono" style="color:{PALETTE["teal_bright"]};">'
            f'{html.escape(str(latest_row.get("src_ip") or "N/A"))} → {html.escape(str(latest_row.get("dst_ip") or "N/A"))}</span>'
            f'<span class="soc-mono" style="color:{PALETTE["text_secondary"]};">Score: {float(latest_row.get("anomaly_score", 0.0) or 0.0):.4f}</span>'
            f'<span style="color:{PALETTE["text_muted"]};">{html.escape(format_timestamp_table(str(latest_row.get("timestamp") or "")))}</span>'
            "</div>"
            "</div>",
            unsafe_allow_html=True,
        )
    with b_btn:
        st.button(
            "Jump to Latest",
            key="alerts_jump_latest_btn",
            on_click=_select_alert_id,
            args=(latest_id,),
            width="stretch",
        )

    # Section 2: Live Alert Feed Card
    id_list = [int(x) for x in filtered_df["id"].tolist()]
    current_id = st.session_state.get("selected_alert_id")
    if current_id not in id_list:
        current_id = id_list[0]
        st.session_state["selected_alert_id"] = current_id
    if st.session_state.get("alerts_detail_selector") not in id_list:
        st.session_state["alerts_detail_selector"] = int(current_id)

    with st.container(key="card_alerts_table"):
        t_head, t_mode, dl_col = st.columns([2.5, 1.35, 0.9], gap="small")
        sync_lbl = (
            f"Incremental (+{len(sync_info.get('new_ids', []))} new)"
            if sync_mode == "incremental"
            else ("Cached (up to date)" if sync_mode == "cached" else "SQLite Query")
        )
        with t_head:
            render_card_header(
                title=f"Live Alert Feed ({len(filtered_df):,} / {int(db_meta.get('total_matching', len(filtered_df))):,} matching)",
                icon_name="bell",
                icon_color=PALETTE["red"],
                subtitle=sync_lbl,
            )
        with t_mode:
            view_mode = st.radio(
                "Feed View",
                ["SIEM Feed", "Grid"],
                horizontal=True,
                key="alerts_view_mode",
                label_visibility="collapsed",
            )
        with dl_col:
            st.download_button(
                "Export CSV",
                data=filtered_df.to_csv(index=False).encode("utf-8"),
                file_name="sentinel_nids_alerts.csv",
                mime="text/csv",
                key="alerts_export_csv_btn",
                width="stretch",
            )

        if view_mode == "SIEM Feed":
            render_siem_alert_table(
                filtered_df,
                parse_layers_fn=parse_detection_layers,
                new_alert_ids=new_alert_ids,
                selected_alert_id=int(current_id),
                max_rows=row_limit,
            )
        else:
            table_df = filtered_df.copy()
            table_df["Status"] = ["NEW" if int(x) in new_alert_ids else "Stored" for x in table_df["id"]]
            table_df["Detection Layer"] = [
                ", ".join(parse_detection_layers(str(r or ""), str(s or "")))
                for r, s in zip(table_df["reason"], table_df["source"])
            ]
            table_df["Timestamp"] = [format_timestamp_table(str(t)) for t in table_df["timestamp"]]
            table_df["Anomaly Score"] = table_df["anomaly_score"].astype(float).round(4)
            display_cols = [
                "id",
                "Status",
                "severity",
                "detection_type",
                "src_ip",
                "dst_ip",
                "Anomaly Score",
                "Detection Layer",
                "Timestamp",
            ]
            renamed = table_df[display_cols].rename(
                columns={
                    "id": "ID",
                    "severity": "Severity",
                    "detection_type": "Detection Type",
                    "src_ip": "Source IP",
                    "dst_ip": "Destination IP",
                }
            )
            sel_event = st.dataframe(
                renamed,
                width="stretch",
                hide_index=True,
                height=360,
                on_select="rerun",
                selection_mode="single-row",
                key="alerts_ledger_table",
            )
            selected_rows = getattr(getattr(sel_event, "selection", None), "rows", None) or []
            if selected_rows:
                chosen_idx = int(selected_rows[0])
                if 0 <= chosen_idx < len(id_list):
                    current_id = id_list[chosen_idx]
                    _select_alert_id(current_id)

        # Quick Alert Selector & Prev/Next Navigator
        cur_idx = id_list.index(int(current_id))
        label_map = {
            int(r["id"]): f"#{int(r['id'])} · {r['severity']} · {r['detection_type']} ({r['src_ip'] or 'N/A'} → {r['dst_ip'] or 'N/A'})"
            for r in filtered_df.to_dict(orient="records")
        }
        n_sel, n_prev, n_next = st.columns([3.4, 0.75, 0.75], gap="small")
        with n_sel:
            chosen_id = st.selectbox(
                "Select Alert to Investigate",
                options=id_list,
                format_func=lambda aid: label_map.get(aid, f"#{aid}"),
                key="alerts_detail_selector",
                on_change=_on_detail_select_change,
                label_visibility="collapsed",
            )
            current_id = int(chosen_id)
            st.session_state["selected_alert_id"] = current_id
            cur_idx = id_list.index(current_id)
        with n_prev:
            st.button(
                "← Newer",
                key="alerts_prev_btn",
                disabled=(cur_idx == 0),
                on_click=_select_alert_id,
                args=(id_list[max(0, cur_idx - 1)],),
                width="stretch",
            )
        with n_next:
            st.button(
                "Older →",
                key="alerts_next_btn",
                disabled=(cur_idx >= len(id_list) - 1),
                on_click=_select_alert_id,
                args=(id_list[min(len(id_list) - 1, cur_idx + 1)],),
                width="stretch",
            )

    # Section 4: Alert Investigation Panel
    with st.container(key="card_alert_detail"):
        render_card_header(
            title="Alert Investigation Panel",
            icon_name="layers",
            icon_color=PALETTE["cyan"],
            subtitle="Stored SQLite metadata separated from derived UI presentation fields",
        )
        detail_row = filtered_df.loc[filtered_df["id"] == current_id].iloc[0].to_dict()
        _render_alert_investigation_panel(
            detail_row,
            is_new_in_session=(int(current_id) in new_alert_ids),
        )
