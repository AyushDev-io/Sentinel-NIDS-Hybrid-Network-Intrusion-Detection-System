"""Sentinel NIDS — Security Alerts Explorer & Detail Inspector."""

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
        severity_badge_html,
    )
    from frontend.theme import PALETTE
    from python.alert_storage import VALID_SEVERITIES
    from python.ui_service import NidsPaths, parse_detection_layers, query_alerts_dataframe
except ModuleNotFoundError:
    from components import (
        format_timestamp_short,
        format_timestamp_table,
        layer_badges_html,
        render_card_header,
        render_empty_state,
        render_kpi_grid,
        severity_badge_html,
    )
    from theme import PALETTE
    from python.alert_storage import VALID_SEVERITIES
    from python.ui_service import NidsPaths, parse_detection_layers, query_alerts_dataframe


def _render_alert_detail_card(row: dict[str, Any]) -> None:
    alert_id = int(row.get("id", 0) or 0)
    sev = str(row.get("severity", "MEDIUM") or "MEDIUM").upper()
    dtype = str(row.get("detection_type", "ANOMALOUS_BEHAVIOR") or "ANOMALOUS_BEHAVIOR")
    src_ip = str(row.get("src_ip") or "N/A")
    dst_ip = str(row.get("dst_ip") or "N/A")
    proto = str(row.get("protocol") or "N/A")
    score = float(row.get("anomaly_score", 0.0) or 0.0)
    reason = str(row.get("reason") or "No reason logged")
    source_lbl = str(row.get("source") or "N/A")
    layers = parse_detection_layers(reason, source_lbl)

    sev_badge = severity_badge_html(sev)
    layers_html = layer_badges_html(layers)

    detail_html = (
        '<div style="display:flex;align-items:center;justify-content:space-between;flex-wrap:wrap;'
        'gap:0.75rem;padding-bottom:0.85rem;border-bottom:1px solid #1C2A44;margin-bottom:0.9rem;">'
        '<div style="display:flex;align-items:center;gap:0.65rem;flex-wrap:wrap;">'
        f'<span class="soc-mono" style="font-size:1.05rem;font-weight:700;color:#F8FAFC;">Alert #{alert_id}</span>'
        f"{sev_badge}"
        f'<span style="font-size:0.95rem;font-weight:600;color:#2DD4BF;">{html.escape(dtype)}</span>'
        "</div>"
        f"<div>{layers_html}</div>"
        "</div>"
        '<div style="display:grid;grid-template-columns:repeat(auto-fit,minmax(190px,1fr));gap:0.85rem;">'
        f'<div><div style="font-size:0.73rem;color:{PALETTE["text_muted"]};">Source IP</div>'
        f'<div class="soc-mono" style="font-size:0.88rem;color:{PALETTE["text_primary"]};">{html.escape(src_ip)}</div></div>'
        f'<div><div style="font-size:0.73rem;color:{PALETTE["text_muted"]};">Destination IP</div>'
        f'<div class="soc-mono" style="font-size:0.88rem;color:{PALETTE["text_primary"]};">{html.escape(dst_ip)}</div></div>'
        f'<div><div style="font-size:0.73rem;color:{PALETTE["text_muted"]};">Protocol</div>'
        f'<div style="font-size:0.88rem;font-weight:600;color:{PALETTE["text_primary"]};">{html.escape(proto)}</div></div>'
        f'<div><div style="font-size:0.73rem;color:{PALETTE["text_muted"]};">Anomaly Score (IForest)</div>'
        f'<div class="soc-mono" style="font-size:0.88rem;font-weight:700;color:#FCA5A5;">{score:.6f}</div></div>'
        f'<div><div style="font-size:0.73rem;color:{PALETTE["text_muted"]};">Logged Timestamp</div>'
        f'<div style="font-size:0.84rem;color:{PALETTE["text_secondary"]};">{html.escape(format_timestamp_short(str(row.get("timestamp") or "")))}</div></div>'
        f'<div><div style="font-size:0.73rem;color:{PALETTE["text_muted"]};">Detection Window</div>'
        f'<div style="font-size:0.84rem;color:{PALETTE["text_secondary"]};">'
        f'{html.escape(format_timestamp_table(str(row.get("window_start") or "")))} → '
        f'{html.escape(format_timestamp_table(str(row.get("window_end") or "")))}</div></div>'
        f'<div><div style="font-size:0.73rem;color:{PALETTE["text_muted"]};">Window Volume & Rate</div>'
        f'<div class="soc-mono" style="font-size:0.84rem;color:{PALETTE["text_primary"]};">'
        f'{int(row.get("packet_count", 0) or 0):,} pkts · {float(row.get("packets_per_second", 0.0) or 0.0):,.1f} pkt/s</div></div>'
        f'<div><div style="font-size:0.73rem;color:{PALETTE["text_muted"]};">TCP / UDP Split & Bytes</div>'
        f'<div class="soc-mono" style="font-size:0.84rem;color:{PALETTE["text_primary"]};">'
        f'TCP {int(row.get("tcp_packet_count", 0) or 0):,} / UDP {int(row.get("udp_packet_count", 0) or 0):,} · '
        f'{int(row.get("total_bytes", 0) or 0):,} B</div></div>'
        "</div>"
        f'<div style="margin-top:0.9rem;padding:0.72rem 0.9rem;border-radius:8px;background:#091120;'
        f'border:1px solid {PALETTE["border"]};">'
        f'<div style="font-size:0.72rem;color:{PALETTE["text_muted"]};margin-bottom:0.25rem;">'
        f'Detection Reason & Source ({html.escape(source_lbl)})</div>'
        f'<div style="font-size:0.85rem;color:{PALETTE["text_primary"]};line-height:1.45;">{html.escape(reason)}</div>'
        "</div>"
    )
    st.markdown(detail_html, unsafe_allow_html=True)


def render_security_alerts_page(*, paths: NidsPaths, overview: dict[str, Any]) -> None:
    """Render the full SQLite Security Alerts explorer with filtering, search, and detail view."""
    all_alerts_df: pd.DataFrame = overview.get("all_alerts", pd.DataFrame())
    known_types = ["ALL", "DOS_FLOOD", "PORT_SCAN", "BRUTE_FORCE", "ANOMALOUS_BEHAVIOR"]
    if all_alerts_df is not None and not all_alerts_df.empty:
        for dtype in sorted(set(all_alerts_df["detection_type"].dropna().astype(str))):
            if dtype not in known_types:
                known_types.append(dtype)

    known_protos = ["ALL", "TCP", "UDP", "ICMP", "OTHER"]
    if all_alerts_df is not None and not all_alerts_df.empty:
        for p in sorted(set(all_alerts_df["protocol"].dropna().astype(str))):
            if p and p not in known_protos:
                known_protos.append(p)

    # Filter Toolbar
    with st.container(key="card_alerts_filters"):
        render_card_header(
            title="Filter & Search Persisted SQLite Alerts",
            icon_name="search",
            icon_color=PALETTE["teal_bright"],
            subtitle=f"Source: {paths.db_path.name}",
        )
        f1, f2, f3, f4, f5 = st.columns([1.0, 1.2, 0.9, 1.85, 0.75], gap="small")
        with f1:
            sev_filter = st.selectbox(
                "Severity",
                ["ALL", *reversed(VALID_SEVERITIES)],
                index=0,
                key="alerts_filter_severity",
            )
        with f2:
            type_filter = st.selectbox(
                "Category",
                known_types,
                index=0,
                key="alerts_filter_type",
            )
        with f3:
            proto_filter = st.selectbox(
                "Protocol",
                known_protos,
                index=0,
                key="alerts_filter_proto",
            )
        with f4:
            search_q = st.text_input(
                "Search IP / Reason / Source",
                value="",
                placeholder="e.g. 192.168.1.50, UDP flood, port 22...",
                key="alerts_filter_search",
            )
        with f5:
            row_limit = st.selectbox(
                "Limit",
                [100, 250, 500, 1000],
                index=1,
                key="alerts_filter_limit",
            )

    has_active_filter = (
        sev_filter != "ALL"
        or type_filter != "ALL"
        or proto_filter != "ALL"
        or bool(search_q.strip())
        or int(row_limit) > 1000
    )

    if not has_active_filter and all_alerts_df is not None and (not all_alerts_df.empty or overview.get("db_meta", {}).get("status") != "ok"):
        filtered_df = all_alerts_df.head(int(row_limit)).copy()
        db_meta = overview.get("db_meta") or {}
    else:
        filtered_df, db_meta = query_alerts_dataframe(
            paths.db_path,
            severity=sev_filter,
            detection_type=type_filter,
            protocol=proto_filter,
            search_text=search_q,
            limit=int(row_limit),
        )

    # Matching Summary KPIs
    total_matching = int(db_meta.get("total_matching", len(filtered_df)))
    crit_cnt = int((filtered_df["severity"].str.upper() == "CRITICAL").sum()) if not filtered_df.empty else 0
    high_cnt = int((filtered_df["severity"].str.upper() == "HIGH").sum()) if not filtered_df.empty else 0
    med_low_cnt = max(0, len(filtered_df) - crit_cnt - high_cnt)
    uniq_srcs = int(filtered_df["src_ip"].replace("", pd.NA).dropna().nunique()) if not filtered_df.empty else 0

    render_kpi_grid(
        [
            {
                "label": "Matching Alerts",
                "value": f"{total_matching:,}",
                "icon": "bell",
                "accent": PALETTE["teal_bright"],
                "icon_bg": "rgba(20, 184, 166, 0.14)",
                "icon_border": "rgba(45, 212, 191, 0.28)",
                "sub_html": f"<span>Showing up to {len(filtered_df):,} row(s)</span>",
            },
            {
                "label": "Critical Severity",
                "value": f"{crit_cnt:,}",
                "value_color": "#FCA5A5" if crit_cnt > 0 else PALETTE["text_primary"],
                "icon": "shield_alert",
                "accent": PALETTE["red"],
                "icon_bg": "rgba(239, 68, 68, 0.15)",
                "icon_border": "rgba(239, 68, 68, 0.30)",
                "sub_html": "<span>Immediate triage priority</span>",
            },
            {
                "label": "High / Med / Low",
                "value": f"{high_cnt:,} / {med_low_cnt:,}",
                "icon": "alert_triangle",
                "accent": PALETTE["orange"],
                "icon_bg": "rgba(249, 115, 22, 0.15)",
                "icon_border": "rgba(249, 115, 22, 0.30)",
                "sub_html": f"<span>{high_cnt} High · {med_low_cnt} Med/Low</span>",
            },
            {
                "label": "Unique Source IPs",
                "value": f"{uniq_srcs:,}",
                "icon": "network",
                "accent": PALETTE["cyan"],
                "icon_bg": "rgba(56, 189, 248, 0.15)",
                "icon_border": "rgba(56, 189, 248, 0.28)",
                "sub_html": "<span>Observed in filtered result set</span>",
            },
        ]
    )

    if db_meta.get("status") in {"missing_database", "missing_table", "db_error"}:
        with st.container(key="card_alerts_empty_db"):
            render_empty_state(
                title="Alerts Database Unavailable",
                body=str(db_meta.get("message") or "No alerts table found in SQLite yet."),
                icon_name="database",
            )
        return

    if filtered_df.empty:
        with st.container(key="card_alerts_empty"):
            render_empty_state(
                title="No Alerts Match Active Filters",
                body="Clear filters or run offline/streaming detection to inspect persisted SQLite alerts.",
                icon_name="shield_check",
            )
        return

    # Full Alerts Table
    with st.container(key="card_alerts_table"):
        t_head, dl_col = st.columns([3.4, 1.0], gap="small")
        with t_head:
            render_card_header(
                title="Alert Ledger",
                icon_name="bell",
                icon_color=PALETTE["red"],
                subtitle="Ordered newest first (persisted SQLite records)",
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

        table_df = filtered_df.copy()
        table_df["Layers"] = [
            ", ".join(parse_detection_layers(str(r or ""), str(s or "")))
            for r, s in zip(table_df["reason"], table_df["source"])
        ]
        table_df["Logged UTC"] = [format_timestamp_table(str(t)) for t in table_df["timestamp"]]
        table_df["Anomaly Score"] = table_df["anomaly_score"].astype(float).round(4)
        table_df["pkt/s"] = table_df["packets_per_second"].astype(float).round(1)

        display_cols = [
            "id",
            "Logged UTC",
            "severity",
            "detection_type",
            "src_ip",
            "dst_ip",
            "protocol",
            "Anomaly Score",
            "Layers",
            "pkt/s",
            "packet_count",
            "reason",
        ]
        renamed = table_df[display_cols].rename(
            columns={
                "id": "ID",
                "severity": "Severity",
                "detection_type": "Category",
                "src_ip": "Source IP",
                "dst_ip": "Destination IP",
                "protocol": "Protocol",
                "packet_count": "Packets",
                "reason": "Reason",
            }
        )
        sel_event = st.dataframe(
            renamed,
            width="stretch",
            hide_index=True,
            height=340,
            on_select="rerun",
            selection_mode="single-row",
            key="alerts_ledger_table",
        )

    # Alert Detail Inspector
    with st.container(key="card_alert_detail"):
        render_card_header(
            title="Alert Detail Inspector",
            icon_name="layers",
            icon_color=PALETTE["cyan"],
            subtitle="Forensic window breakdown & verified detection layers",
        )

        id_list = [int(x) for x in filtered_df["id"].tolist()]
        selected_rows = getattr(getattr(sel_event, "selection", None), "rows", None) or []
        if selected_rows:
            chosen_idx = int(selected_rows[0])
            if 0 <= chosen_idx < len(id_list):
                st.session_state["selected_alert_id"] = id_list[chosen_idx]

        current_id = st.session_state.get("selected_alert_id")
        if current_id not in id_list:
            current_id = id_list[0]
            st.session_state["selected_alert_id"] = current_id

        label_map = {
            int(r["id"]): f"#{int(r['id'])} · {r['severity']} · {r['detection_type']} ({r['src_ip'] or 'N/A'} → {r['dst_ip'] or 'N/A'})"
            for r in filtered_df.to_dict(orient="records")
        }
        chosen_id = st.selectbox(
            "Select Alert Record",
            options=id_list,
            index=id_list.index(current_id),
            format_func=lambda aid: label_map.get(aid, f"#{aid}"),
            key="alerts_detail_selector",
        )
        st.session_state["selected_alert_id"] = int(chosen_id)
        detail_row = filtered_df.loc[filtered_df["id"] == chosen_id].iloc[0].to_dict()
        _render_alert_detail_card(detail_row)
