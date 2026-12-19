"""Reusable Sentinel NIDS SOC UI components, badges, sparklines, and Plotly charts."""

from __future__ import annotations

import html
from datetime import datetime
from typing import Any

import plotly.graph_objects as go
import streamlit as st

try:
    from frontend.icons import get_icon_svg, get_sentinel_logo_svg
    from frontend.theme import (
        PALETTE,
        PROTOCOL_COLORS,
        apply_soc_plotly_theme,
        severity_colors,
        status_pill_colors,
    )
except ModuleNotFoundError:
    from icons import get_icon_svg, get_sentinel_logo_svg
    from theme import (
        PALETTE,
        PROTOCOL_COLORS,
        apply_soc_plotly_theme,
        severity_colors,
        status_pill_colors,
    )

NAV_ITEMS: tuple[tuple[str, str, str], ...] = (
    ("overview", "Overview", "Monitoring"),
    ("live", "Live Network", "Monitoring"),
    ("alerts", "Security Alerts", "Operations"),
    ("threat_analysis", "Threat Analysis", "Intelligence"),
    ("system_health", "System Health", "Platform"),
)

FOOTER_NAV_ITEMS: tuple[tuple[str, str, str], ...] = (
    ("settings", "Settings", "Platform"),
    ("about", "About", "Platform"),
)


def format_compact_number(value: int | float) -> str:
    """Format large integer telemetry counts compactly for donut center annotations."""
    num = float(value)
    if num >= 1_000_000:
        return f"{num / 1_000_000:.2f}M"
    if num >= 10_000:
        return f"{num / 1_000:.1f}K"
    return f"{int(round(num)):,}"


def format_timestamp_short(ts_str: str | None) -> str:
    """Format ISO-8601 UTC timestamp cleanly without mutating invalid strings."""
    if not ts_str:
        return "No telemetry yet"
    raw = str(ts_str).strip()
    try:
        dt = datetime.fromisoformat(raw.replace("Z", "+00:00"))
        return dt.strftime("%b %d, %Y %H:%M:%S UTC")
    except ValueError:
        return raw


def format_timestamp_table(ts_str: str | None) -> str:
    """Format compact timestamp for table rows."""
    if not ts_str:
        return "—"
    raw = str(ts_str).strip()
    try:
        dt = datetime.fromisoformat(raw.replace("Z", "+00:00"))
        return dt.strftime("%b %d, %H:%M:%S")
    except ValueError:
        return raw[:19]


def format_freshness_label(telemetry_meta: dict[str, Any], mon_stats: dict[str, Any]) -> tuple[str, str]:
    """Return honest (label, state_key) describing telemetry recency or failure."""
    status = str(telemetry_meta.get("status", "missing"))
    if status == "malformed":
        return (str(telemetry_meta.get("message") or "Live telemetry JSON malformed"), "warning")
    if status == "io_error":
        return (str(telemetry_meta.get("message") or "Live telemetry read error"), "error")
    age_s = telemetry_meta.get("age_seconds")
    if status == "ok" and age_s is not None:
        sec = float(age_s)
        if sec < 60:
            return (f"Telemetry updated {int(round(sec))}s ago", "healthy")
        if sec < 3600:
            return (f"Telemetry updated {int(sec // 60)}m ago", "standby")
        return (f"Last telemetry {int(sec // 3600)}h ago", "standby")
    if mon_stats.get("last_run_utc"):
        return (f"Last batch run: {format_timestamp_table(str(mon_stats['last_run_utc']))}", "standby")
    return ("No live or replay telemetry recorded yet", "idle")


def build_svg_sparkline(
    values: list[float],
    *,
    stroke: str = "#14B8A6",
    fill: str = "rgba(20, 184, 166, 0.18)",
    width: int = 76,
    height: int = 26,
) -> str:
    """Build a lightweight inline SVG sparkline ONLY when >= 2 real observations exist."""
    if len(values) < 2:
        return ""
    clean = [float(v) for v in values]
    vmin = min(clean)
    vmax = max(clean)
    span = vmax - vmin
    pad_y = 3.0
    usable_h = height - 2 * pad_y
    n = len(clean)

    pts: list[tuple[float, float]] = []
    for idx, val in enumerate(clean):
        x = (idx / max(1, n - 1)) * (width - 2) + 1
        if span <= 1e-9:
            y = height * 0.55
        else:
            norm = (val - vmin) / span
            y = pad_y + usable_h * (1.0 - norm)
        pts.append((round(x, 1), round(y, 1)))

    line_coords = " ".join(f"{x},{y}" for x, y in pts)
    area_coords = f"1,{height} {line_coords} {width - 1},{height}"
    return (
        f'<svg width="{width}" height="{height}" viewBox="0 0 {width} {height}" fill="none" '
        f'style="display:block;flex-shrink:0;">'
        f'<polygon points="{area_coords}" fill="{fill}"/>'
        f'<polyline points="{line_coords}" stroke="{stroke}" stroke-width="2" '
        f'stroke-linecap="round" stroke-linejoin="round"/>'
        f"</svg>"
    )


def severity_badge_html(severity: str) -> str:
    """Return escaped HTML severity pill matching SOC semantic palette."""
    sev = str(severity or "MEDIUM").strip().upper()
    colors = severity_colors(sev)
    label = html.escape(sev.title() if sev != "NONE" else "Normal")
    return (
        f'<span class="soc-sev-pill" style="color:{colors["fg"]};background:{colors["bg"]};'
        f'border:1px solid {colors["border"]};">{label}</span>'
    )


def layer_badges_html(layers: list[str]) -> str:
    """Return compact escaped HTML detection-layer tags."""
    if not layers:
        return '<span class="soc-layer-pill">—</span>'
    return "".join(f'<span class="soc-layer-pill">{html.escape(str(lyr))}</span>' for lyr in layers)


def _select_nav_page(slug: str) -> None:
    st.session_state["active_page"] = slug


def render_sidebar(*, active_page: str, total_alerts: int = 0) -> str:
    """Render persistent Sentinel NIDS left navigation rail and return active page slug."""
    with st.sidebar:
        brand_html = (
            '<div class="sentinel-brand">'
            f"{get_sentinel_logo_svg(size=46)}"
            '<div class="sentinel-brand-title">SENTINEL</div>'
            '<div class="sentinel-brand-sub">NIDS</div>'
            "</div>"
        )
        st.markdown(brand_html, unsafe_allow_html=True)

        for slug, label, _ in NAV_ITEMS:
            st.button(
                label,
                key=f"nav_{slug}",
                width="stretch",
                on_click=_select_nav_page,
                args=(slug,),
            )

        st.markdown('<div class="sentinel-sidebar-divider"></div>', unsafe_allow_html=True)

        for slug, label, _ in FOOTER_NAV_ITEMS:
            st.button(
                label,
                key=f"nav_{slug}",
                width="stretch",
                on_click=_select_nav_page,
                args=(slug,),
            )

    return str(st.session_state.get("active_page", active_page))


def render_top_header(
    *,
    breadcrumb_group: str,
    breadcrumb_page: str,
    title: str,
    status_text: str,
    status_kind: str,
    timestamp_text: str,
) -> None:
    """Render the SOC top header with breadcrumb, page title, capture status pill, and timestamp."""
    bg, border, fg, dot = status_pill_colors(status_kind)
    clock_svg = get_icon_svg("clock", size=14, color=PALETTE["text_secondary"], stroke_width=2.0)
    header_html = (
        '<div class="soc-header">'
        "<div>"
        f'<div class="soc-breadcrumb">{html.escape(breadcrumb_group)} &nbsp;/&nbsp; '
        f'<span class="soc-breadcrumb-active">{html.escape(breadcrumb_page)}</span></div>'
        f'<h1 class="soc-page-title">{html.escape(title)}</h1>'
        "</div>"
        '<div class="soc-header-meta">'
        f'<span class="soc-status-pill" style="background:{bg};border:1px solid {border};color:{fg};">'
        f'<span class="soc-status-dot" style="background:{dot};box-shadow:0 0 8px {dot};"></span>'
        f"{html.escape(status_text)}"
        "</span>"
        f'<span class="soc-time-chip">{clock_svg}<span>{html.escape(timestamp_text)}</span></span>'
        "</div>"
        "</div>"
    )
    st.markdown(header_html, unsafe_allow_html=True)


def render_kpi_grid(cards: list[dict[str, Any]], *, columns: int = 4) -> None:
    """Render responsive 4- or 5-card KPI strip with semantic icons and optional real sparklines."""
    card_blocks: list[str] = []
    for card in cards:
        icon_name = str(card.get("icon", "activity"))
        accent = str(card.get("accent", PALETTE["teal_bright"]))
        icon_bg = str(card.get("icon_bg", "rgba(20, 184, 166, 0.14)"))
        icon_border = str(card.get("icon_border", "rgba(20, 184, 166, 0.30)"))
        label = html.escape(str(card.get("label", "")))
        value = html.escape(str(card.get("value", "0")))
        value_color = str(card.get("value_color", PALETTE["text_primary"]))
        sub_html = str(card.get("sub_html", ""))
        spark_values = card.get("sparkline") or []
        spark_stroke = str(card.get("spark_stroke", accent))
        spark_fill = str(card.get("spark_fill", "rgba(20, 184, 166, 0.16)"))
        spark_svg = build_svg_sparkline(spark_values, stroke=spark_stroke, fill=spark_fill) if len(spark_values) >= 2 else ""

        icon_svg = get_icon_svg(icon_name, size=20, color=accent, stroke_width=2.0)
        card_blocks.append(
            '<div class="soc-kpi-card">'
            '<div class="soc-kpi-top">'
            f'<div class="soc-kpi-icon-box" style="background:{icon_bg};border:1px solid {icon_border};">{icon_svg}</div>'
            "<div>"
            f'<div class="soc-kpi-label">{label}</div>'
            f'<div class="soc-kpi-value" style="color:{value_color};">{value}</div>'
            "</div>"
            "</div>"
            '<div class="soc-kpi-bottom">'
            f'<div class="soc-kpi-sub">{sub_html}</div>'
            f"{spark_svg}"
            "</div>"
            "</div>"
        )

    grid_cls = "soc-kpi-grid soc-kpi-grid-5" if columns == 5 else "soc-kpi-grid"
    st.markdown(f'<div class="{grid_cls}">{"".join(card_blocks)}</div>', unsafe_allow_html=True)


def render_siem_alert_table(
    alerts_df: Any,
    *,
    parse_layers_fn: Any,
    new_alert_ids: set[int] | None = None,
    selected_alert_id: int | None = None,
    max_rows: int = 100,
) -> None:
    """Render a reusable enterprise SIEM alert table with severity pills, layers, and live-arrival highlights."""
    new_ids = new_alert_ids or set()
    rows_html: list[str] = []
    records = alerts_df.head(max_rows).to_dict(orient="records")
    for row in records:
        aid = int(row.get("id", 0) or 0)
        is_new = aid in new_ids
        is_selected = selected_alert_id is not None and aid == int(selected_alert_id)
        row_cls = "soc-alert-row-selected" if is_selected else ("soc-alert-row-new" if is_new else "")
        status_pill = (
            '<span class="soc-new-pill">NEW</span>'
            if is_new
            else '<span class="soc-stored-pill">Stored</span>'
        )
        sev_pill = severity_badge_html(str(row.get("severity", "MEDIUM")))
        dtype = html.escape(str(row.get("detection_type", "ANOMALOUS_BEHAVIOR")))
        src = html.escape(str(row.get("src_ip") or "N/A"))
        dst = html.escape(str(row.get("dst_ip") or "—"))
        score_txt = f"{float(row.get('anomaly_score', 0.0) or 0.0):.4f}"
        layers_html = layer_badges_html(parse_layers_fn(str(row.get("reason", "")), str(row.get("source", ""))))
        ts_txt = html.escape(format_timestamp_table(str(row.get("timestamp") or row.get("window_start") or "")))
        rows_html.append(
            f'<tr class="{row_cls}">'
            f'<td class="soc-mono" style="color:{PALETTE["text_muted"]};">#{aid}</td>'
            f"<td>{status_pill}</td>"
            f"<td>{sev_pill}</td>"
            f"<td><strong>{dtype}</strong></td>"
            f'<td class="soc-mono">{src}</td>'
            f'<td class="soc-mono">{dst}</td>'
            f'<td class="soc-mono">{score_txt}</td>'
            f"<td>{layers_html}</td>"
            f'<td style="color:{PALETTE["text_secondary"]};">{ts_txt}</td>'
            "</tr>"
        )

    table_html = (
        '<div class="soc-table-wrap" style="max-height:390px;overflow-y:auto;">'
        '<table class="soc-table">'
        "<thead><tr>"
        "<th>ID</th><th>Status</th><th>Severity</th><th>Detection Type</th>"
        "<th>Source IP</th><th>Destination IP</th><th>Anomaly Score</th><th>Detection Layer</th><th>Timestamp</th>"
        "</tr></thead>"
        f"<tbody>{''.join(rows_html)}</tbody>"
        "</table>"
        "</div>"
    )
    st.markdown(table_html, unsafe_allow_html=True)


def render_card_header(
    *,
    title: str,
    icon_name: str,
    icon_color: str = "#2DD4BF",
    subtitle: str = "",
) -> None:
    """Render standardized SOC section card header with inline SVG icon."""
    icon_svg = get_icon_svg(icon_name, size=17, color=icon_color, stroke_width=2.0)
    sub_html = f'<span class="soc-card-sub">{html.escape(subtitle)}</span>' if subtitle else ""
    st.markdown(
        '<div class="soc-card-head">'
        '<div class="soc-card-title-wrap">'
        f"{icon_svg}"
        f'<div class="soc-card-title">{html.escape(title)}</div>'
        "</div>"
        f"{sub_html}"
        "</div>",
        unsafe_allow_html=True,
    )


def render_empty_state(*, title: str, body: str, icon_name: str = "radar") -> None:
    """Render an explicit, honest empty state without fabricating placeholder telemetry."""
    icon_svg = get_icon_svg(icon_name, size=24, color=PALETTE["text_muted"], stroke_width=1.8)
    st.markdown(
        '<div class="soc-empty">'
        f'<div style="margin-bottom:0.45rem;">{icon_svg}</div>'
        f'<div class="soc-empty-title">{html.escape(title)}</div>'
        f'<div class="soc-empty-body">{html.escape(body)}</div>'
        "</div>",
        unsafe_allow_html=True,
    )


def render_bottom_status_bar(
    *,
    telemetry_meta: dict[str, Any],
    mon_stats: dict[str, Any],
    engine_health: dict[str, Any],
    processing_rate_pps: float,
) -> None:
    """Render the bottom telemetry freshness, processing status, and system health bar."""
    fresh_label, fresh_state = format_freshness_label(telemetry_meta, mon_stats)
    dot_color = (
        PALETTE["green"]
        if fresh_state == "healthy"
        else PALETTE["amber"]
        if fresh_state == "warning"
        else PALETTE["red"]
        if fresh_state == "error"
        else PALETTE["teal"]
        if fresh_state == "standby"
        else PALETTE["text_muted"]
    )
    health_pct = int(engine_health.get("health_pct", 100))
    health_color = (
        PALETTE["green"]
        if health_pct >= 90
        else PALETTE["amber"]
        if health_pct >= 60
        else PALETTE["red"]
    )
    rate_txt = f"{processing_rate_pps:,.1f} pkt/s" if processing_rate_pps > 0 else "Idle (0.0 pkt/s)"
    overall_lbl = str(engine_health.get("overall_label", "STANDBY"))

    bar_html = (
        '<div class="soc-bottom-bar">'
        '<div class="soc-bottom-left">'
        f'<span class="soc-status-dot" style="background:{dot_color};box-shadow:0 0 8px {dot_color};"></span>'
        f"<span>{html.escape(fresh_label)}</span>"
        f'<span style="color:{PALETTE["border_strong"]};">|</span>'
        f'<span>Processing: <strong style="color:{PALETTE["text_primary"]};">{html.escape(rate_txt)}</strong></span>'
        "</div>"
        '<div class="soc-bottom-right">'
        f'<span>Engine: <strong style="color:{PALETTE["text_primary"]};">{html.escape(overall_lbl)}</strong></span>'
        f'<span style="color:{PALETTE["border_strong"]};">|</span>'
        "<span>System Health</span>"
        '<div class="soc-health-bar-track">'
        f'<div class="soc-health-bar-fill" style="width:{health_pct}%;background:{health_color};"></div>'
        "</div>"
        f'<span style="color:{PALETTE["text_primary"]};font-weight:700;font-variant-numeric:tabular-nums;">{health_pct}%</span>'
        "</div>"
        "</div>"
    )
    st.markdown(bar_html, unsafe_allow_html=True)


def build_network_traffic_figure(
    recent_windows: list[dict[str, Any]],
    *,
    view_mode: str = "auto",
    height: int = 285,
) -> tuple[go.Figure, str]:
    """
    Build the responsive Plotly time-series chart from bounded recent_windows telemetry.

    Returns (figure, descriptive_subtitle) without fabricating directional packets when
    capture originates from a non-local PCAP replay.
    """
    x_labels = [format_timestamp_table(w.get("window_start_utc")) for w in recent_windows]
    # Preserve unique ordered labels if timestamps repeat across sub-second slides
    x_axis = [str(w.get("window_start_utc") or idx) for idx, w in enumerate(recent_windows)]
    tick_indices = list(range(0, len(x_axis), max(1, len(x_axis) // 6)))
    tick_vals = [x_axis[i] for i in tick_indices]
    tick_texts = [x_labels[i].split(", ")[-1] if ", " in x_labels[i] else x_labels[i] for i in tick_indices]

    total_in = sum(int(w.get("packets_in", 0) or 0) for w in recent_windows)
    total_out = sum(int(w.get("packets_out", 0) or 0) for w in recent_windows)
    has_directional = (total_in + total_out) > 0

    mode = view_mode
    if mode == "auto":
        mode = "directional" if has_directional else "tcp_udp"

    fig = go.Figure()
    if mode == "directional":
        y_in = [int(w.get("packets_in", 0) or 0) for w in recent_windows]
        y_out = [int(w.get("packets_out", 0) or 0) for w in recent_windows]
        s1_name, s1_y = "Packets In", y_in
        s2_name, s2_y = "Packets Out", y_out
        subtitle = (
            "Host ingress vs egress packets/window"
            if has_directional
            else "Host NIC ingress/egress (0 matched local host IPs during PCAP replay)"
        )
    elif mode == "rate":
        s1_name = "Packets / Window"
        s1_y = [int(w.get("packet_count", 0) or 0) for w in recent_windows]
        s2_name = "Packets / Sec"
        s2_y = [float(w.get("packets_per_second", 0.0) or 0.0) for w in recent_windows]
        subtitle = "Measured packet volume and per-second rate"
    else:
        s1_name = "TCP Packets"
        s1_y = [int(w.get("tcp_packets", 0) or 0) for w in recent_windows]
        s2_name = "UDP Packets"
        s2_y = [int(w.get("udp_packets", 0) or 0) for w in recent_windows]
        subtitle = "Measured TCP vs UDP packets per window"

    fig.add_trace(
        go.Scatter(
            x=x_axis,
            y=s1_y,
            name=s1_name,
            mode="lines",
            line={"color": PALETTE["teal_bright"], "width": 2.4, "shape": "spline", "smoothing": 0.65},
            fill="tozeroy",
            fillcolor="rgba(20, 184, 166, 0.14)",
            hovertemplate=f"<b>{s1_name}</b>: %{{y:,.0f}}<extra></extra>",
        )
    )
    fig.add_trace(
        go.Scatter(
            x=x_axis,
            y=s2_y,
            name=s2_name,
            mode="lines",
            line={"color": PALETTE["blue"], "width": 2.3, "shape": "spline", "smoothing": 0.65},
            fill="tozeroy",
            fillcolor="rgba(59, 130, 246, 0.11)",
            hovertemplate=f"<b>{s2_name}</b>: %{{y:,.0f}}<extra></extra>",
        )
    )

    apply_soc_plotly_theme(fig, height=height, show_legend=True, margin={"l": 44, "r": 14, "t": 32, "b": 32})
    fig.update_xaxes(
        tickmode="array",
        tickvals=tick_vals,
        ticktext=tick_texts,
        title_text="",
    )
    fig.update_yaxes(title_text="Packets", rangemode="tozero")
    return fig, subtitle


def build_protocol_donut_figure(
    proto_counts: dict[str, int],
    *,
    height: int = 215,
) -> go.Figure:
    """Build a crisp dark SOC donut chart for protocol distribution."""
    ordered_keys = ["TCP", "UDP", "ICMP", "ARP", "ICMP / OTHER", "OTHER"]
    labels: list[str] = []
    values: list[int] = []
    colors: list[str] = []

    for key in ordered_keys:
        val = int(proto_counts.get(key, 0) or 0)
        if val > 0:
            labels.append(key)
            values.append(val)
            colors.append(PROTOCOL_COLORS.get(key, "#64748B"))

    for key, raw_val in proto_counts.items():
        if key not in ordered_keys and int(raw_val or 0) > 0:
            labels.append(str(key))
            values.append(int(raw_val))
            colors.append("#38BDF8")

    total = sum(values)
    fig = go.Figure(
        data=[
            go.Pie(
                labels=labels,
                values=values,
                hole=0.67,
                sort=False,
                direction="clockwise",
                marker={"colors": colors, "line": {"color": PALETTE["bg_card"], "width": 3}},
                textinfo="none",
                hovertemplate="<b>%{label}</b><br>Packets: %{value:,}<br>Share: %{percent}<extra></extra>",
            )
        ]
    )
    apply_soc_plotly_theme(fig, height=height, show_legend=False, margin={"l": 6, "r": 6, "t": 6, "b": 6})
    fig.update_layout(
        hovermode="closest",
        annotations=[
            {
                "text": f"<b>{format_compact_number(total)}</b><br><span style='font-size:11px;color:#94A3B8'>Total</span>",
                "x": 0.5,
                "y": 0.5,
                "font": {"size": 19, "color": PALETTE["text_primary"]},
                "showarrow": False,
            }
        ],
    )
    return fig
