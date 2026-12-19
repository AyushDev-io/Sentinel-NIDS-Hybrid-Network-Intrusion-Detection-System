"""Sentinel NIDS SOC Dashboard — Streamlit Entrypoint."""

from __future__ import annotations

import sys
from pathlib import Path
from typing import Any

import streamlit as st

ROOT_DIR = Path(__file__).resolve().parent.parent
if str(ROOT_DIR) not in sys.path:
    sys.path.insert(0, str(ROOT_DIR))

from frontend.components import (  # noqa: E402
    FOOTER_NAV_ITEMS,
    NAV_ITEMS,
    format_timestamp_short,
    render_bottom_status_bar,
    render_sidebar,
    render_top_header,
)
from frontend.pages.live_network import render_live_network_page  # noqa: E402
from frontend.pages.overview import render_overview_page  # noqa: E402
from frontend.pages.security_alerts import render_security_alerts_page  # noqa: E402
from frontend.pages.settings_about import render_about_page, render_settings_page  # noqa: E402
from frontend.pages.system_health import render_system_health_page  # noqa: E402
from frontend.pages.threat_analysis import render_threat_analysis_page  # noqa: E402
from frontend.theme import inject_soc_theme  # noqa: E402
from python import ui_service  # noqa: E402
from python.ui_service import (  # noqa: E402
    CaptureSessionManager,
    NidsPaths,
    load_overview_telemetry,
    query_alerts_dataframe,
)

PAGE_META: dict[str, tuple[str, str, str]] = {
    **{slug: (group, label, label) for slug, label, group in NAV_ITEMS},
    **{slug: (group, label, label) for slug, label, group in FOOTER_NAV_ITEMS},
}
PAGE_META["overview"] = ("Monitoring", "Overview", "Network Security Overview")
PAGE_META["live"] = ("Monitoring", "Live Network", "Live Network Telemetry")
PAGE_META["alerts"] = ("Operations", "Security Alerts", "Security Alerts Explorer")
PAGE_META["threat_analysis"] = ("Intelligence", "Threat Analysis", "Threat Analysis & Trends")
PAGE_META["system_health"] = ("Platform", "System Health", "System Health & Diagnostics")
PAGE_META["settings"] = ("Platform", "Settings", "Console & Pipeline Settings")
PAGE_META["about"] = ("Platform", "About", "About Sentinel NIDS")


@st.cache_resource
def _get_session_manager(root_str: str) -> CaptureSessionManager:
    return CaptureSessionManager(ui_service.get_default_paths(Path(root_str)))


def _header_status_badge(overview: dict[str, Any], session_running: bool, is_demo: bool) -> tuple[str, str]:
    eng = overview.get("engine_health") or {}
    if not overview.get("models_available", False):
        return ("DEGRADED · NO MODELS", "degraded")
    if session_running:
        return ("REPLAY ACTIVE" if is_demo else "CAPTURE ACTIVE", "replay" if is_demo else "live")
    live_cap = (overview.get("live_status") or {}).get("capture") or {}
    if bool(live_cap.get("running", False)) or (overview.get("live_status") or {}).get("capture_status") == "running":
        mode = str(live_cap.get("mode", ""))
        return (
            "CAPTURE ACTIVE" if mode in {"npcap_live", "raw_socket_live"} else "REPLAY ACTIVE",
            "live" if mode in {"npcap_live", "raw_socket_live"} else "replay",
        )
    if eng.get("overall_state") == "warning":
        return ("ATTENTION REQUIRED", "degraded")
    if int(overview.get("total_alerts", 0)) > 0 or (overview.get("recent_windows") or []):
        return ("PASSIVE STANDBY", "standby")
    return ("PASSIVE IDLE", "idle")


def _load_merged_overview(paths: NidsPaths, session_mgr: CaptureSessionManager) -> tuple[dict[str, Any], dict[str, Any]]:
    alerts_data = query_alerts_dataframe(paths.db_path, limit=1000)
    overview = load_overview_telemetry(paths, include_capabilities=True, alerts_data=alerts_data)
    sess_state = session_mgr.get_state()

    if sess_state.get("running"):
        live_snap = sess_state.get("live_status") or {}
        if isinstance(live_snap, dict) and live_snap:
            overview["live_status"] = live_snap
            if live_snap.get("recent_windows"):
                overview["recent_windows"] = list(live_snap["recent_windows"])
            if live_snap.get("recent_flows"):
                overview["recent_flows"] = list(live_snap["recent_flows"])
            if live_snap.get("protocol_counts"):
                overview["protocol_counts"] = dict(live_snap["protocol_counts"])
                overview["protocol_source"] = "live_telemetry"
            overview["active_flows"] = int(live_snap.get("active_flows", overview.get("active_flows", 0)) or 0)
            overview["processing_rate_pps"] = float(
                live_snap.get("throughput_pps", overview.get("processing_rate_pps", 0.0)) or 0.0
            )
            cap = live_snap.get("capture") or {}
            overview["total_packets_processed"] = max(
                int(overview.get("total_packets_processed", 0)),
                int(cap.get("packets_captured", 0) or 0),
            )
    return overview, sess_state


def _render_main_content(
    *,
    active_page: str,
    paths: NidsPaths,
    session_mgr: CaptureSessionManager,
    overview: dict[str, Any],
    sess_state: dict[str, Any],
) -> None:
    group_lbl, page_lbl, page_title = PAGE_META.get(active_page, PAGE_META["overview"])
    status_txt, status_kind = _header_status_badge(
        overview,
        bool(sess_state.get("running", False)),
        bool(sess_state.get("is_demo_data", False)),
    )
    ts_display = format_timestamp_short(overview.get("last_updated_utc"))

    render_top_header(
        breadcrumb_group=group_lbl,
        breadcrumb_page=page_lbl,
        title=page_title,
        status_text=status_txt,
        status_kind=status_kind,
        timestamp_text=ts_display,
    )

    if active_page == "overview":
        render_overview_page(overview)
    elif active_page == "live":
        render_live_network_page(paths=paths, session_mgr=session_mgr, overview=overview)
    elif active_page == "alerts":
        render_security_alerts_page(paths=paths, overview=overview)
    elif active_page == "threat_analysis":
        render_threat_analysis_page(paths=paths, overview=overview)
    elif active_page == "system_health":
        render_system_health_page(paths=paths)
    elif active_page == "settings":
        render_settings_page(paths=paths, session_mgr=session_mgr)
    elif active_page == "about":
        render_about_page(overview=overview)

    render_bottom_status_bar(
        telemetry_meta=overview.get("telemetry_meta") or {},
        mon_stats=overview.get("monitoring_stats") or {},
        engine_health=overview.get("engine_health") or {},
        processing_rate_pps=float(overview.get("processing_rate_pps", 0.0)),
    )


def main() -> None:
    st.set_page_config(
        page_title="Sentinel NIDS — SOC Dashboard",
        page_icon="🛡️",
        layout="wide",
        initial_sidebar_state="expanded",
    )

    if "active_page" not in st.session_state:
        st.session_state["active_page"] = "overview"
    if "auto_refresh_live" not in st.session_state:
        st.session_state["auto_refresh_live"] = True
    if "refresh_interval_s" not in st.session_state:
        st.session_state["refresh_interval_s"] = 2

    active_page = str(st.session_state.get("active_page", "overview"))
    if active_page not in PAGE_META:
        active_page = "overview"
        st.session_state["active_page"] = active_page

    paths = ui_service.get_default_paths(ROOT_DIR)
    session_mgr = _get_session_manager(str(ROOT_DIR))
    if session_mgr.paths != paths:
        session_mgr = CaptureSessionManager(paths)
    overview, sess_state = _load_merged_overview(paths, session_mgr)

    total_alerts = int(overview.get("total_alerts", 0))
    inject_soc_theme(active_page=active_page, alert_count=total_alerts)
    active_page = render_sidebar(active_page=active_page, total_alerts=total_alerts)

    is_running = bool(sess_state.get("running", False))
    auto_refresh = bool(st.session_state.get("auto_refresh_live", True))
    interval_s = int(st.session_state.get("refresh_interval_s", 2))

    if is_running and auto_refresh:
        @st.fragment(run_every=interval_s)
        def _live_panel() -> None:
            fresh_overview, fresh_sess = _load_merged_overview(paths, session_mgr)
            _render_main_content(
                active_page=str(st.session_state.get("active_page", active_page)),
                paths=paths,
                session_mgr=session_mgr,
                overview=fresh_overview,
                sess_state=fresh_sess,
            )

        _live_panel()
    else:
        _render_main_content(
            active_page=active_page,
            paths=paths,
            session_mgr=session_mgr,
            overview=overview,
            sess_state=sess_state,
        )


if __name__ == "__main__":
    main()
