"""Sentinel NIDS — Threat Analysis & Historical Intelligence page."""

from __future__ import annotations

import pandas as pd
import plotly.express as px
import plotly.graph_objects as go
import streamlit as st

try:
    from frontend.components import (
        format_timestamp_table,
        render_card_header,
        render_empty_state,
        render_kpi_grid,
    )
    from frontend.theme import PALETTE, SEVERITY_COLORS, apply_soc_plotly_theme
    from python.ui_service import NidsPaths, load_analytics_data
except ModuleNotFoundError:
    from components import (
        format_timestamp_table,
        render_card_header,
        render_empty_state,
        render_kpi_grid,
    )
    from theme import PALETTE, SEVERITY_COLORS, apply_soc_plotly_theme
    from python.ui_service import NidsPaths, load_analytics_data


def _build_category_severity_chart(alerts_df: pd.DataFrame) -> go.Figure:
    grouped = (
        alerts_df.groupby(["detection_type", "severity"], as_index=False)
        .size()
        .rename(columns={"size": "count"})
    )
    fig = go.Figure()
    for sev in ("CRITICAL", "HIGH", "MEDIUM", "LOW"):
        sub = grouped[grouped["severity"].str.upper() == sev]
        if sub.empty:
            continue
        fig.add_trace(
            go.Bar(
                x=sub["detection_type"],
                y=sub["count"],
                name=sev.title(),
                marker_color=SEVERITY_COLORS[sev]["solid"],
                hovertemplate=f"<b>%{{x}}</b> ({sev})<br>Alerts: %{{y:,}}<extra></extra>",
            )
        )
    apply_soc_plotly_theme(fig, height=280, show_legend=True, margin={"l": 42, "r": 16, "t": 32, "b": 42})
    fig.update_layout(barmode="stack")
    fig.update_yaxes(title_text="Alert Count", rangemode="tozero")
    return fig


def _build_layer_breakdown_chart(layer_counts: dict[str, int]) -> go.Figure:
    items = sorted(layer_counts.items(), key=lambda kv: kv[1], reverse=True)
    labels = [k for k, _ in items]
    values = [int(v) for _, v in items]
    colors = [PALETTE["teal_bright"], PALETTE["blue"], PALETTE["cyan"], PALETTE["amber"], "#94A3B8"][: len(labels)]
    fig = go.Figure(
        data=[
            go.Bar(
                x=values,
                y=labels,
                orientation="h",
                marker_color=colors,
                hovertemplate="<b>%{y}</b><br>Triggered Alerts: %{x:,}<extra></extra>",
            )
        ]
    )
    apply_soc_plotly_theme(fig, height=280, show_legend=False, margin={"l": 125, "r": 20, "t": 22, "b": 34})
    fig.update_layout(hovermode="closest")
    fig.update_yaxes(autorange="reversed")
    fig.update_xaxes(title_text="Persisted Alerts", rangemode="tozero")
    return fig


def _build_alert_timeline_figure(trends_df: pd.DataFrame) -> go.Figure:
    fig = go.Figure()
    work = trends_df.copy()
    work["_dt"] = pd.to_datetime(work["window_start"], errors="coerce", utc=True)
    work = work.sort_values("_dt", kind="mergesort")
    use_dt = work["_dt"].notna().all()

    for sev in ("CRITICAL", "HIGH", "MEDIUM", "LOW"):
        mask = work["severity"].str.upper() == sev
        sub = work.loc[mask]
        if sub.empty:
            continue
        x_vals = sub["_dt"] if use_dt else [format_timestamp_table(str(t)) for t in sub["window_start"]]
        fig.add_trace(
            go.Scatter(
                x=x_vals,
                y=sub["packets_per_second"],
                mode="markers+lines" if len(sub) > 1 else "markers",
                name=sev.title(),
                line={"color": SEVERITY_COLORS[sev]["solid"], "width": 1.6},
                marker={"size": 8, "color": SEVERITY_COLORS[sev]["solid"]},
                customdata=list(zip(sub["detection_type"], sub["src_ip"].fillna("N/A"), sub["anomaly_score"])),
                hovertemplate=(
                    "<b>%{customdata[0]}</b> (" + sev + ")<br>"
                    "Source: %{customdata[1]}<br>"
                    "Rate: %{y:,.1f} pkt/s<br>"
                    "Score: %{customdata[2]:.4f}<extra></extra>"
                ),
            )
        )
    apply_soc_plotly_theme(fig, height=290, show_legend=True, margin={"l": 48, "r": 16, "t": 34, "b": 42})
    if use_dt:
        fig.update_xaxes(type="date", tickformat="%H:%M:%S")
    fig.update_yaxes(title_text="Packets / sec", rangemode="tozero")
    return fig


def _build_top_sources_figure(source_df: pd.DataFrame) -> go.Figure:
    top = source_df.head(10).copy()
    fig = go.Figure(
        data=[
            go.Bar(
                x=top["alerts"],
                y=top["src_ip"],
                orientation="h",
                marker_color=PALETTE["cyan"],
                customdata=list(zip(top["peak_pps"], top["worst_anomaly_score"], top["categories"])),
                hovertemplate=(
                    "<b>%{y}</b><br>"
                    "Alerts: %{x:,}<br>"
                    "Peak Rate: %{customdata[0]:,.1f} pkt/s<br>"
                    "Worst Score: %{customdata[1]:.4f}<br>"
                    "Types: %{customdata[2]}<extra></extra>"
                ),
            )
        ]
    )
    apply_soc_plotly_theme(fig, height=290, show_legend=False, margin={"l": 115, "r": 20, "t": 22, "b": 34})
    fig.update_layout(hovermode="closest")
    fig.update_yaxes(autorange="reversed")
    fig.update_xaxes(title_text="Alert Count", rangemode="tozero")
    return fig


def render_threat_analysis_page(*, paths: NidsPaths, overview: dict[str, Any]) -> None:
    """Render Threat Analysis across persisted SQLite alerts and offline benchmarks."""
    alerts_df = overview.get("all_alerts")
    db_meta = overview.get("db_meta")
    analytics = load_analytics_data(
        paths,
        alerts_data=(alerts_df, db_meta) if alerts_df is not None and db_meta is not None else None,
    )
    df: pd.DataFrame = analytics["alerts_df"]
    layer_counts: dict[str, int] = analytics.get("layer_counts") or {}
    source_df: pd.DataFrame = analytics.get("source_summary_df", pd.DataFrame())
    trends_df: pd.DataFrame = analytics.get("trends_df", pd.DataFrame())

    distinct_cats = int(df["detection_type"].nunique()) if not df.empty else 0
    distinct_srcs = int(len(source_df)) if not source_df.empty else 0
    worst_score = f"{float(df['anomaly_score'].min()):.4f}" if not df.empty else "—"
    anom_w = int(analytics.get("anomalous_windows", 0))
    total_w = int(analytics.get("benign_windows", 0)) + anom_w
    anom_pct = f"{(anom_w / total_w) * 100:.1f}%" if total_w > 0 else "—"

    render_kpi_grid(
        [
            {
                "label": "Stored Threat Alerts",
                "value": f"{len(df):,}",
                "icon": "shield_alert",
                "accent": PALETTE["red"],
                "icon_bg": "rgba(239, 68, 68, 0.15)",
                "icon_border": "rgba(239, 68, 68, 0.30)",
                "sub_html": f"<span>{distinct_cats} distinct attack categories</span>",
            },
            {
                "label": "Offending Source IPs",
                "value": f"{distinct_srcs:,}",
                "icon": "network",
                "accent": PALETTE["cyan"],
                "icon_bg": "rgba(56, 189, 248, 0.15)",
                "icon_border": "rgba(56, 189, 248, 0.28)",
                "sub_html": "<span>Persisted in SQLite alerts.db</span>",
            },
            {
                "label": "Worst Anomaly Score",
                "value": worst_score,
                "icon": "trending_up",
                "accent": PALETTE["amber"],
                "icon_bg": "rgba(245, 158, 11, 0.15)",
                "icon_border": "rgba(245, 158, 11, 0.30)",
                "sub_html": "<span>Lower IsolationForest score = stronger outlier</span>",
            },
            {
                "label": "Anomalous Window Rate",
                "value": anom_pct,
                "icon": "bar_chart",
                "accent": PALETTE["teal_bright"],
                "icon_bg": "rgba(20, 184, 166, 0.14)",
                "icon_border": "rgba(45, 212, 191, 0.28)",
                "sub_html": f"<span>{anom_w:,} anomalous / {total_w:,} total windows</span>",
            },
        ]
    )

    if df.empty:
        with st.container(key="card_threat_empty"):
            render_empty_state(
                title="No Historical Threat Alerts Stored",
                body=(
                    "Historical threat distribution, source-IP ranking, and alert trends require persisted records in "
                    "data/alerts.db. Run a PCAP replay or offline CSV scan first."
                ),
                icon_name="bar_chart",
            )
    else:
        c_left, c_right = st.columns([1.2, 1.0], gap="medium")
        with c_left:
            with st.container(key="card_threat_categories"):
                render_card_header(
                    title="Attack Category & Severity Distribution",
                    icon_name="bar_chart",
                    icon_color=PALETTE["teal_bright"],
                    subtitle="Historical SQLite alerts",
                )
                st.plotly_chart(
                    _build_category_severity_chart(df),
                    width="stretch",
                    theme=None,
                    config={"displayModeBar": False},
                    key="threat_category_chart",
                )

        with c_right:
            with st.container(key="card_threat_layers"):
                render_card_header(
                    title="Detection Layer Activation Breakdown",
                    icon_name="layers",
                    icon_color=PALETTE["cyan"],
                    subtitle="Parsed from persisted reason metadata",
                )
                if layer_counts:
                    st.plotly_chart(
                        _build_layer_breakdown_chart(layer_counts),
                        width="stretch",
                        theme=None,
                        config={"displayModeBar": False},
                        key="threat_layers_chart",
                    )
                else:
                    render_empty_state(title="No Layer Metadata", body="No layer tags found in alert records.")

        t_left, t_right = st.columns([1.25, 1.0], gap="medium")
        with t_left:
            with st.container(key="card_threat_trends"):
                render_card_header(
                    title="Historical Alert Timeline",
                    icon_name="activity",
                    icon_color=PALETTE["orange"],
                    subtitle="Anomalous windows by rate & severity",
                )
                st.plotly_chart(
                    _build_alert_timeline_figure(trends_df),
                    width="stretch",
                    theme=None,
                    config={"displayModeBar": False},
                    key="threat_timeline_chart",
                )

        with t_right:
            with st.container(key="card_threat_sources"):
                render_card_header(
                    title="Top Threat Source IPs",
                    icon_name="shield_alert",
                    icon_color=PALETTE["red"],
                    subtitle="Ranked by persisted alert volume",
                )
                if not source_df.empty:
                    st.plotly_chart(
                        _build_top_sources_figure(source_df),
                        width="stretch",
                        theme=None,
                        config={"displayModeBar": False},
                        key="threat_sources_chart",
                    )
                else:
                    render_empty_state(title="No Source IP Records", body="No non-empty src_ip alerts recorded.")

        if not source_df.empty:
            with st.container(key="card_threat_source_table"):
                render_card_header(
                    title="Source-Based Threat Summary",
                    icon_name="network",
                    icon_color=PALETTE["cyan"],
                    subtitle="Aggregated per source IP from alerts.db",
                )
                show_src = source_df.rename(
                    columns={
                        "src_ip": "Source IP",
                        "alerts": "Alerts",
                        "critical_count": "Critical",
                        "high_count": "High",
                        "peak_pps": "Peak pkt/s",
                        "worst_anomaly_score": "Worst Score",
                        "categories": "Detection Categories",
                        "last_seen": "Last Seen UTC",
                    }
                )
                st.dataframe(show_src, width="stretch", hide_index=True, height=250)

    # Offline Model Comparison Benchmarks (explicitly separated from live runtime stats)
    win_cmp: pd.DataFrame = analytics.get("window_model_comparison", pd.DataFrame())
    flow_cmp: pd.DataFrame = analytics.get("flow_model_comparison", pd.DataFrame())
    if not win_cmp.empty or not flow_cmp.empty:
        with st.container(key="card_threat_benchmarks"):
            render_card_header(
                title="Offline ML Model Benchmarks (CIC-DDoS2019 Day 1 → Day 2)",
                icon_name="cpu",
                icon_color=PALETTE["teal_bright"],
                subtitle="Static evaluation report (reports/model_comparison_results.json)",
            )
            b1, b2 = st.tabs(["Window Models (929 Held-Out Windows)", "Flow Models (191,694 Flows)"])
            with b1:
                if not win_cmp.empty:
                    st.dataframe(win_cmp, width="stretch", hide_index=True)
            with b2:
                if not flow_cmp.empty:
                    st.dataframe(flow_cmp, width="stretch", hide_index=True)
