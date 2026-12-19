"""Centralized Sentinel NIDS dark SOC theme tokens, CSS, and Plotly styling."""

from __future__ import annotations

from typing import Any

import plotly.graph_objects as go
import streamlit as st

try:
    from frontend.icons import get_icon_data_uri
except ModuleNotFoundError:
    from icons import get_icon_data_uri

PALETTE: dict[str, str] = {
    "bg_canvas": "#080E1A",
    "bg_sidebar": "#0C1424",
    "bg_card": "#101A2E",
    "bg_card_top": "#121E36",
    "bg_card_hover": "#152340",
    "bg_input": "#0B1324",
    "border": "#1C2A44",
    "border_strong": "#293D63",
    "teal": "#14B8A6",
    "teal_bright": "#2DD4BF",
    "blue": "#3B82F6",
    "cyan": "#38BDF8",
    "green": "#10B981",
    "green_bright": "#22C55E",
    "red": "#EF4444",
    "red_soft": "#7F1D1D",
    "orange": "#F97316",
    "amber": "#F59E0B",
    "slate_blue": "#60A5FA",
    "text_primary": "#F1F5F9",
    "text_secondary": "#94A3B8",
    "text_muted": "#64748B",
    "grid": "#18253E",
}

SEVERITY_COLORS: dict[str, dict[str, str]] = {
    "CRITICAL": {"fg": "#FCA5A5", "bg": "rgba(239, 68, 68, 0.16)", "border": "rgba(239, 68, 68, 0.42)", "solid": "#EF4444"},
    "HIGH": {"fg": "#FDBA74", "bg": "rgba(249, 115, 22, 0.16)", "border": "rgba(249, 115, 22, 0.42)", "solid": "#F97316"},
    "MEDIUM": {"fg": "#FDE68A", "bg": "rgba(245, 158, 11, 0.16)", "border": "rgba(245, 158, 11, 0.42)", "solid": "#F59E0B"},
    "LOW": {"fg": "#93C5FD", "bg": "rgba(96, 165, 250, 0.14)", "border": "rgba(96, 165, 250, 0.36)", "solid": "#60A5FA"},
    "NONE": {"fg": "#94A3B8", "bg": "rgba(148, 163, 184, 0.12)", "border": "rgba(148, 163, 184, 0.25)", "solid": "#64748B"},
}

PROTOCOL_COLORS: dict[str, str] = {
    "TCP": "#14B8A6",
    "UDP": "#3B82F6",
    "ICMP": "#94A3B8",
    "ICMP / OTHER": "#64748B",
    "ARP": "#38BDF8",
    "OTHER": "#64748B",
}

NAV_ICONS: dict[str, str] = {
    "overview": "home",
    "live": "activity",
    "alerts": "bell",
    "threat_analysis": "bar_chart",
    "system_health": "cpu",
    "settings": "settings",
    "about": "info",
}

_MESH_BG_SVG = (
    '<svg xmlns="http://www.w3.org/2000/svg" width="260" height="200" viewBox="0 0 260 200" fill="none">'
    '<path d="M-20 155 Q 65 95, 145 140 T 280 110" stroke="#14B8A6" stroke-opacity="0.16" stroke-width="1"/>'
    '<path d="M-20 172 Q 70 115, 155 154 T 280 128" stroke="#38BDF8" stroke-opacity="0.12" stroke-width="1"/>'
    '<path d="M-15 135 Q 60 72, 138 118 T 275 88" stroke="#14B8A6" stroke-opacity="0.10" stroke-width="1"/>'
    '<circle cx="48" cy="128" r="2" fill="#2DD4BF" fill-opacity="0.28"/>'
    '<circle cx="118" cy="122" r="1.8" fill="#38BDF8" fill-opacity="0.25"/>'
    '<circle cx="176" cy="138" r="2" fill="#2DD4BF" fill-opacity="0.22"/>'
    '<circle cx="88" cy="148" r="1.5" fill="#2DD4BF" fill-opacity="0.22"/>'
    '<line x1="48" y1="128" x2="118" y2="122" stroke="#2DD4BF" stroke-opacity="0.14" stroke-width="0.8"/>'
    '<line x1="118" y1="122" x2="176" y2="138" stroke="#38BDF8" stroke-opacity="0.12" stroke-width="0.8"/>'
    '<line x1="48" y1="128" x2="88" y2="148" stroke="#2DD4BF" stroke-opacity="0.12" stroke-width="0.8"/>'
    '</svg>'
)


def _nav_icon_css(active_page: str, alert_count: int) -> str:
    rules: list[str] = []
    for slug, icon_name in NAV_ICONS.items():
        is_active = slug == active_page
        color = "#FFFFFF" if is_active else "#8FA3C0"
        uri = get_icon_data_uri(icon_name, size=16, color=color, stroke_width=2.0)
        rules.append(
            f"""
            [data-testid="stSidebar"] .st-key-nav_{slug} button::before {{
                content: "";
                display: inline-block;
                width: 17px;
                height: 17px;
                flex: 0 0 17px;
                background-image: {uri};
                background-repeat: no-repeat;
                background-position: center;
                background-size: 16px 16px;
            }}
            """
        )
        if is_active:
            rules.append(
                f"""
                [data-testid="stSidebar"] .st-key-nav_{slug} button {{
                    background: linear-gradient(90deg, rgba(20, 184, 166, 0.24) 0%, rgba(16, 42, 58, 0.55) 100%) !important;
                    border: 1px solid rgba(45, 212, 191, 0.34) !important;
                    color: #F8FAFC !important;
                    font-weight: 600 !important;
                    box-shadow: 0 4px 14px rgba(20, 184, 166, 0.12) !important;
                }}
                """
            )
    if alert_count > 0:
        badge_txt = str(alert_count) if alert_count <= 999 else "999+"
        rules.append(
            f"""
            [data-testid="stSidebar"] .st-key-nav_alerts button::after {{
                content: "{badge_txt}";
                margin-left: auto;
                padding: 1px 7px;
                border-radius: 999px;
                background: #DC2626;
                color: #FFFFFF;
                font-size: 0.70rem;
                font-weight: 700;
                line-height: 1.35;
                font-variant-numeric: tabular-nums;
                box-shadow: 0 1px 6px rgba(220, 38, 38, 0.45);
            }}
            """
        )
    return "\n".join(rules)


def inject_soc_theme(*, active_page: str, alert_count: int = 0) -> None:
    """Inject the global Sentinel NIDS SOC stylesheet into the active Streamlit page."""
    from urllib.parse import quote

    mesh_uri = f'url("data:image/svg+xml,{quote(_MESH_BG_SVG)}")'
    nav_dynamic = _nav_icon_css(active_page, alert_count)

    css = f"""
    <style>
    :root {{
        --bg-canvas: {PALETTE["bg_canvas"]};
        --bg-sidebar: {PALETTE["bg_sidebar"]};
        --bg-card: {PALETTE["bg_card"]};
        --border-subtle: {PALETTE["border"]};
        --accent-teal: {PALETTE["teal"]};
        --accent-teal-bright: {PALETTE["teal_bright"]};
        --accent-blue: {PALETTE["blue"]};
        --text-primary: {PALETTE["text_primary"]};
        --text-secondary: {PALETTE["text_secondary"]};
        --text-muted: {PALETTE["text_muted"]};
    }}

    /* Hide generic Streamlit chrome */
    #MainMenu,
    [data-testid="stToolbar"],
    [data-testid="stDecoration"],
    [data-testid="stStatusWidget"],
    footer {{
        display: none !important;
    }}

    [data-testid="stHeader"] {{
        background: transparent !important;
        height: 0.5rem !important;
    }}

    html, body, [data-testid="stAppViewContainer"] {{
        background: radial-gradient(circle at 80% -10%, rgba(20, 184, 166, 0.06), transparent 42%),
                    radial-gradient(circle at 18% 0%, rgba(59, 130, 246, 0.05), transparent 38%),
                    {PALETTE["bg_canvas"]} !important;
        color: {PALETTE["text_primary"]} !important;
        font-family: "Inter", "Segoe UI", system-ui, -apple-system, sans-serif !important;
    }}

    .block-container {{
        max-width: 1520px !important;
        padding: 0.85rem 1.55rem 1.25rem 1.55rem !important;
    }}

    /* Tighten Streamlit vertical block spacing cleanly */
    [data-testid="stMainBlockContainer"] [data-testid="stVerticalBlock"] {{
        gap: 0.68rem !important;
    }}

    /* Persistent Left Sidebar */
    [data-testid="stSidebar"] {{
        background-color: {PALETTE["bg_sidebar"]} !important;
        background-image: {mesh_uri} !important;
        background-repeat: no-repeat !important;
        background-position: left bottom 48px !important;
        background-size: 255px auto !important;
        border-right: 1px solid {PALETTE["border"]} !important;
        min-width: 228px !important;
        max-width: 248px !important;
    }}

    [data-testid="stSidebar"] [data-testid="stSidebarContent"] {{
        padding: 1.15rem 0.85rem 1rem 0.85rem !important;
        display: flex;
        flex-direction: column;
    }}

    [data-testid="stSidebar"] [class*="st-key-nav_"] button {{
        width: 100% !important;
        display: flex !important;
        align-items: center !important;
        justify-content: flex-start !important;
        gap: 10px !important;
        padding: 0.56rem 0.82rem !important;
        border-radius: 10px !important;
        border: 1px solid transparent !important;
        background: transparent !important;
        color: #94A3B8 !important;
        font-size: 0.89rem !important;
        font-weight: 500 !important;
        text-align: left !important;
        transition: background 140ms ease, border-color 140ms ease, color 140ms ease !important;
        min-height: 40px !important;
    }}

    [data-testid="stSidebar"] [class*="st-key-nav_"] button:hover {{
        background: rgba(255, 255, 255, 0.04) !important;
        border-color: rgba(148, 163, 184, 0.14) !important;
        color: #E2E8F0 !important;
    }}

    [data-testid="stSidebar"] [class*="st-key-nav_"] button p {{
        margin: 0 !important;
        font-size: 0.89rem !important;
        line-height: 1.25 !important;
    }}

    {nav_dynamic}

    /* Brand mark */
    .sentinel-brand {{
        display: flex;
        flex-direction: column;
        align-items: center;
        justify-content: center;
        text-align: center;
        padding: 0.25rem 0.5rem 1.05rem 0.5rem;
        margin-bottom: 0.55rem;
        border-bottom: 1px solid rgba(28, 42, 68, 0.65);
    }}
    .sentinel-brand-title {{
        margin-top: 0.45rem;
        font-size: 0.96rem;
        font-weight: 800;
        letter-spacing: 0.11em;
        line-height: 1.18;
        color: #F8FAFC;
    }}
    .sentinel-brand-sub {{
        font-size: 0.72rem;
        font-weight: 700;
        letter-spacing: 0.20em;
        color: #94A3B8;
        margin-top: 1px;
    }}
    .sentinel-sidebar-divider {{
        height: 1px;
        background: rgba(28, 42, 68, 0.75);
        margin: 0.75rem 0.25rem;
    }}

    /* Top Header */
    .soc-header {{
        display: flex;
        align-items: flex-end;
        justify-content: space-between;
        gap: 1rem;
        padding-bottom: 0.65rem;
        margin-bottom: 0.25rem;
        border-bottom: 1px solid rgba(28, 42, 68, 0.65);
        flex-wrap: wrap;
    }}
    .soc-breadcrumb {{
        font-size: 0.78rem;
        font-weight: 500;
        color: {PALETTE["text_secondary"]};
        margin-bottom: 0.14rem;
    }}
    .soc-breadcrumb-active {{
        color: {PALETTE["teal_bright"]};
        font-weight: 600;
    }}
    .soc-page-title {{
        margin: 0 !important;
        padding: 0 !important;
        font-size: 1.55rem !important;
        font-weight: 700 !important;
        letter-spacing: -0.02em !important;
        color: {PALETTE["text_primary"]} !important;
        line-height: 1.15 !important;
    }}
    .soc-header-meta {{
        display: flex;
        align-items: center;
        gap: 0.85rem;
        flex-wrap: wrap;
    }}
    .soc-status-pill {{
        display: inline-flex;
        align-items: center;
        gap: 7px;
        padding: 0.34rem 0.82rem;
        border-radius: 999px;
        font-size: 0.74rem;
        font-weight: 700;
        letter-spacing: 0.05em;
        text-transform: uppercase;
        white-space: nowrap;
    }}
    .soc-status-dot {{
        width: 8px;
        height: 8px;
        border-radius: 999px;
        display: inline-block;
    }}
    .soc-time-chip {{
        display: inline-flex;
        align-items: center;
        gap: 6px;
        padding-left: 0.85rem;
        border-left: 1px solid {PALETTE["border"]};
        color: {PALETTE["text_secondary"]};
        font-size: 0.81rem;
        font-variant-numeric: tabular-nums;
        white-space: nowrap;
    }}

    /* Dashboard Cards */
    [class*="st-key-card_"] {{
        background: linear-gradient(180deg, {PALETTE["bg_card_top"]} 0%, {PALETTE["bg_card"]} 100%) !important;
        border: 1px solid {PALETTE["border"]} !important;
        border-radius: 12px !important;
        padding: 0.85rem 1.05rem !important;
        box-shadow: 0 8px 24px rgba(2, 6, 23, 0.42) !important;
    }}

    /* KPI Grid */
    .soc-kpi-grid {{
        display: grid;
        grid-template-columns: repeat(4, minmax(0, 1fr));
        gap: 0.85rem;
        margin-bottom: 0.15rem;
    }}
    .soc-kpi-grid-5 {{
        grid-template-columns: repeat(5, minmax(0, 1fr));
    }}
    .soc-kpi-card {{
        background: linear-gradient(180deg, {PALETTE["bg_card_top"]} 0%, {PALETTE["bg_card"]} 100%);
        border: 1px solid {PALETTE["border"]};
        border-radius: 12px;
        padding: 0.82rem 0.98rem;
        box-shadow: 0 8px 22px rgba(2, 6, 23, 0.40);
        display: flex;
        flex-direction: column;
        justify-content: space-between;
        min-height: 108px;
    }}
    .soc-kpi-top {{
        display: flex;
        align-items: center;
        gap: 0.72rem;
    }}
    .soc-kpi-icon-box {{
        width: 40px;
        height: 40px;
        border-radius: 10px;
        display: flex;
        align-items: center;
        justify-content: center;
        flex: 0 0 40px;
    }}
    .soc-kpi-label {{
        font-size: 0.78rem;
        font-weight: 500;
        color: {PALETTE["text_secondary"]};
        line-height: 1.2;
    }}
    .soc-kpi-value {{
        font-size: 1.52rem;
        font-weight: 700;
        letter-spacing: -0.02em;
        color: {PALETTE["text_primary"]};
        font-variant-numeric: tabular-nums;
        line-height: 1.15;
        margin-top: 2px;
    }}
    .soc-kpi-bottom {{
        display: flex;
        align-items: flex-end;
        justify-content: space-between;
        gap: 0.5rem;
        margin-top: 0.42rem;
        min-height: 24px;
    }}
    .soc-kpi-sub {{
        font-size: 0.74rem;
        color: {PALETTE["text_secondary"]};
        line-height: 1.28;
        display: flex;
        align-items: center;
        gap: 0.45rem;
        flex-wrap: wrap;
    }}

    /* Card Section Header */
    .soc-card-head {{
        display: flex;
        align-items: center;
        justify-content: space-between;
        gap: 0.65rem;
        margin-bottom: 0.35rem;
    }}
    .soc-card-title-wrap {{
        display: flex;
        align-items: center;
        gap: 0.5rem;
    }}
    [data-testid="stMarkdownContainer"] .soc-card-title,
    .soc-card-title {{
        font-size: 0.98rem !important;
        font-weight: 600 !important;
        color: {PALETTE["text_primary"]} !important;
        margin: 0 !important;
        padding: 0 !important;
        line-height: 1.25 !important;
        letter-spacing: -0.01em !important;
    }}
    .soc-card-sub {{
        font-size: 0.74rem;
        color: {PALETTE["text_muted"]};
        white-space: nowrap;
    }}

    /* Tables & Badges */
    .soc-table-wrap {{
        width: 100%;
        overflow-x: auto;
    }}
    .soc-table {{
        width: 100%;
        border-collapse: collapse;
        font-size: 0.82rem;
        font-variant-numeric: tabular-nums;
    }}
    .soc-table th {{
        text-align: left;
        padding: 0.5rem 0.55rem;
        color: {PALETTE["text_muted"]};
        font-weight: 600;
        font-size: 0.75rem;
        border-bottom: 1px solid {PALETTE["border"]};
        white-space: nowrap;
    }}
    .soc-table td {{
        padding: 0.54rem 0.55rem;
        color: {PALETTE["text_primary"]};
        border-bottom: 1px solid rgba(28, 42, 68, 0.55);
        vertical-align: middle;
        white-space: nowrap;
    }}
    .soc-table tbody tr {{
        transition: background 120ms ease;
    }}
    .soc-table tbody tr:hover {{
        background: rgba(20, 184, 166, 0.08);
    }}
    .soc-table tbody tr.soc-alert-row-new {{
        background: rgba(20, 184, 166, 0.09);
        box-shadow: inset 3px 0 0 {PALETTE["teal_bright"]};
    }}
    .soc-table tbody tr.soc-alert-row-selected {{
        background: rgba(56, 189, 248, 0.11);
        box-shadow: inset 3px 0 0 {PALETTE["cyan"]};
    }}
    .soc-table tr:last-child td {{
        border-bottom: none;
    }}
    .soc-new-pill {{
        display: inline-flex;
        align-items: center;
        padding: 1px 7px;
        border-radius: 999px;
        font-size: 0.67rem;
        font-weight: 700;
        letter-spacing: 0.04em;
        background: rgba(20, 184, 166, 0.20);
        color: #5EEAD4;
        border: 1px solid rgba(45, 212, 191, 0.45);
    }}
    .soc-stored-pill {{
        display: inline-flex;
        align-items: center;
        padding: 1px 7px;
        border-radius: 999px;
        font-size: 0.67rem;
        font-weight: 600;
        background: rgba(100, 116, 139, 0.14);
        color: #94A3B8;
        border: 1px solid rgba(100, 116, 139, 0.26);
    }}
    .soc-live-strip {{
        display: flex;
        align-items: center;
        justify-content: space-between;
        gap: 0.85rem;
        flex-wrap: wrap;
        padding: 0.56rem 0.95rem;
        border-radius: 10px;
        background: rgba(12, 20, 36, 0.92);
        border: 1px solid {PALETTE["border"]};
        font-size: 0.80rem;
        color: {PALETTE["text_secondary"]};
    }}
    .soc-latest-banner {{
        display: flex;
        align-items: center;
        justify-content: space-between;
        gap: 0.75rem;
        flex-wrap: wrap;
        padding: 0.58rem 0.95rem;
        border-radius: 10px;
        background: linear-gradient(90deg, rgba(16, 26, 46, 0.95) 0%, rgba(14, 34, 52, 0.82) 100%);
        border: 1px solid rgba(45, 212, 191, 0.28);
        font-size: 0.81rem;
    }}
    .soc-mono {{
        font-family: "JetBrains Mono", "Cascadia Code", "Consolas", monospace;
        font-size: 0.79rem;
    }}
    .soc-sev-pill {{
        display: inline-flex;
        align-items: center;
        justify-content: center;
        min-width: 66px;
        padding: 2px 9px;
        border-radius: 999px;
        font-size: 0.72rem;
        font-weight: 700;
        line-height: 1.4;
    }}
    .soc-layer-pill {{
        display: inline-flex;
        align-items: center;
        padding: 1px 6px;
        margin-right: 3px;
        border-radius: 5px;
        font-size: 0.69rem;
        font-weight: 600;
        background: rgba(56, 189, 248, 0.12);
        color: #7DD3FC;
        border: 1px solid rgba(56, 189, 248, 0.28);
    }}

    /* Detection Engine Status rows */
    .soc-engine-row {{
        display: flex;
        align-items: center;
        justify-content: space-between;
        gap: 0.65rem;
        padding: 0.46rem 0;
        border-bottom: 1px solid rgba(28, 42, 68, 0.55);
        font-size: 0.84rem;
    }}
    .soc-engine-row:last-child {{
        border-bottom: none;
    }}
    .soc-engine-name {{
        color: {PALETTE["text_secondary"]};
        font-weight: 500;
    }}
    .soc-engine-state {{
        display: inline-flex;
        align-items: center;
        gap: 6px;
        font-weight: 600;
        font-size: 0.81rem;
        white-space: nowrap;
        flex-shrink: 0;
    }}

    /* Protocol Donut Legend */
    .soc-proto-legend {{
        display: flex;
        flex-direction: column;
        gap: 0.58rem;
        padding-top: 0.35rem;
    }}
    .soc-proto-item {{
        display: flex;
        align-items: center;
        justify-content: space-between;
        font-size: 0.83rem;
    }}
    .soc-proto-left {{
        display: flex;
        align-items: center;
        gap: 8px;
        color: {PALETTE["text_secondary"]};
        font-weight: 500;
    }}
    .soc-proto-right {{
        color: {PALETTE["text_primary"]};
        font-weight: 600;
        font-variant-numeric: tabular-nums;
    }}

    /* Empty / Info State */
    .soc-empty {{
        padding: 1.55rem 1.1rem;
        border: 1px dashed {PALETTE["border_strong"]};
        border-radius: 10px;
        background: rgba(8, 14, 26, 0.45);
        text-align: center;
    }}
    .soc-empty-title {{
        font-size: 0.90rem;
        font-weight: 600;
        color: {PALETTE["text_primary"]};
        margin-bottom: 0.25rem;
    }}
    .soc-empty-body {{
        font-size: 0.80rem;
        color: {PALETTE["text_secondary"]};
        max-width: 520px;
        margin: 0 auto;
        line-height: 1.45;
    }}

    /* Bottom Status Area */
    .soc-bottom-bar {{
        margin-top: 0.35rem;
        padding: 0.62rem 1.05rem;
        background: {PALETTE["bg_sidebar"]};
        border: 1px solid {PALETTE["border"]};
        border-radius: 10px;
        display: flex;
        align-items: center;
        justify-content: space-between;
        gap: 1rem;
        flex-wrap: wrap;
        font-size: 0.79rem;
        color: {PALETTE["text_secondary"]};
    }}
    .soc-bottom-left {{
        display: flex;
        align-items: center;
        gap: 0.6rem;
        flex-wrap: wrap;
    }}
    .soc-bottom-right {{
        display: flex;
        align-items: center;
        gap: 0.85rem;
        flex-wrap: wrap;
    }}
    .soc-health-bar-track {{
        width: 120px;
        height: 7px;
        border-radius: 999px;
        background: #1B2740;
        overflow: hidden;
    }}
    .soc-health-bar-fill {{
        height: 100%;
        border-radius: 999px;
    }}

    /* Widget styling overrides inside main area */
    .stButton > button {{
        background: #12203A;
        border: 1px solid {PALETTE["border_strong"]};
        color: {PALETTE["text_primary"]};
        border-radius: 8px;
        font-size: 0.82rem;
        font-weight: 600;
        padding: 0.36rem 0.78rem;
        transition: all 140ms ease;
    }}
    .stButton > button:hover {{
        border-color: {PALETTE["teal"]};
        background: rgba(20, 184, 166, 0.14);
        color: #FFFFFF;
    }}
    .stButton > button[kind="primary"] {{
        background: linear-gradient(180deg, #14B8A6 0%, #0D9488 100%);
        border-color: #2DD4BF;
        color: #06131A;
        font-weight: 700;
    }}
    .stSelectbox [data-baseweb="select"] > div,
    .stTextInput input,
    .stNumberInput input {{
        background-color: {PALETTE["bg_input"]} !important;
        border-color: {PALETTE["border"]} !important;
        color: {PALETTE["text_primary"]} !important;
        border-radius: 8px !important;
    }}
    [data-testid="stDataFrame"] {{
        border: 1px solid {PALETTE["border"]};
        border-radius: 10px;
        overflow: hidden;
    }}
    [data-testid="stMetric"] {{
        background: rgba(16, 26, 46, 0.65);
        border: 1px solid {PALETTE["border"]};
        border-radius: 10px;
        padding: 0.65rem 0.8rem;
    }}

    /* Responsive Breakpoints */
    @media (max-width: 1120px) {{
        .soc-kpi-grid,
        .soc-kpi-grid-5 {{
            grid-template-columns: repeat(2, minmax(0, 1fr));
        }}
    }}
    @media (max-width: 720px) {{
        .soc-kpi-grid,
        .soc-kpi-grid-5 {{
            grid-template-columns: 1fr;
        }}
        .block-container {{
            padding: 0.85rem 0.95rem 1.25rem 0.95rem !important;
        }}
    }}
    </style>
    """
    st.markdown(css, unsafe_allow_html=True)


def apply_soc_plotly_theme(
    fig: go.Figure,
    *,
    height: int = 295,
    show_legend: bool = True,
    margin: dict[str, int] | None = None,
) -> go.Figure:
    """Apply consistent dark SOC canvas, subtle gridlines, and hover tooltips to Plotly figures."""
    fig.update_layout(
        template="plotly_dark",
        paper_bgcolor="rgba(0,0,0,0)",
        plot_bgcolor="rgba(0,0,0,0)",
        height=height,
        margin=margin or {"l": 42, "r": 16, "t": 24, "b": 34},
        font={"family": "Inter, Segoe UI, system-ui, sans-serif", "color": PALETTE["text_secondary"], "size": 12},
        showlegend=show_legend,
        legend={
            "orientation": "h",
            "yanchor": "bottom",
            "y": 1.02,
            "xanchor": "center",
            "x": 0.5,
            "bgcolor": "rgba(0,0,0,0)",
            "font": {"color": PALETTE["text_secondary"], "size": 12},
        },
        hovermode="x unified",
        hoverlabel={
            "bgcolor": "#0D1628",
            "bordercolor": PALETTE["border_strong"],
            "font": {"color": PALETTE["text_primary"], "size": 12},
        },
    )
    fig.update_xaxes(
        showgrid=True,
        gridcolor="rgba(28, 42, 68, 0.55)",
        zeroline=False,
        linecolor=PALETTE["border"],
        tickfont={"color": PALETTE["text_muted"], "size": 11},
    )
    fig.update_yaxes(
        showgrid=True,
        gridcolor="rgba(28, 42, 68, 0.55)",
        zeroline=False,
        linecolor=PALETTE["border"],
        tickfont={"color": PALETTE["text_muted"], "size": 11},
    )
    return fig


def severity_colors(severity: str) -> dict[str, str]:
    """Return consistent semantic colors for a severity string."""
    return SEVERITY_COLORS.get(str(severity or "MEDIUM").strip().upper(), SEVERITY_COLORS["MEDIUM"])


def status_pill_colors(status_kind: str) -> tuple[str, str, str, str]:
    """Return (bg, border, text_color, dot_color) for header capture status badges."""
    kind = str(status_kind).lower()
    if kind in {"live", "active"}:
        return ("rgba(16, 185, 129, 0.14)", "rgba(16, 185, 129, 0.42)", "#34D399", "#10B981")
    if kind in {"replay", "demo"}:
        return ("rgba(56, 189, 248, 0.14)", "rgba(56, 189, 248, 0.40)", "#7DD3FC", "#38BDF8")
    if kind in {"degraded", "error"}:
        return ("rgba(239, 68, 68, 0.16)", "rgba(239, 68, 68, 0.42)", "#FCA5A5", "#EF4444")
    if kind in {"standby"}:
        return ("rgba(20, 184, 166, 0.12)", "rgba(20, 184, 166, 0.35)", "#5EEAD4", "#14B8A6")
    return ("rgba(148, 163, 184, 0.12)", "rgba(148, 163, 184, 0.30)", "#CBD5E1", "#94A3B8")
