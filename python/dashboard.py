"""Milestone 6: Lightweight real-data HTTP & CLI monitoring dashboard (stdlib only)."""

from __future__ import annotations

import json
import sqlite3
from contextlib import closing
from functools import partial
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any
from urllib.parse import parse_qs, urlparse

try:
    from python.alert_storage import VALID_SEVERITIES, get_recent_alerts, init_alerts_db
    from python.live_capture import probe_capture_capabilities
    from python.monitoring import load_monitoring_stats
    from python.reliability import PASSIVE_MODE_ONLY, get_system_resource_usage
except ModuleNotFoundError:
    from alert_storage import VALID_SEVERITIES, get_recent_alerts, init_alerts_db
    from live_capture import probe_capture_capabilities
    from monitoring import load_monitoring_stats
    from reliability import PASSIVE_MODE_ONLY, get_system_resource_usage

DEFAULT_DASHBOARD_HOST = "127.0.0.1"
DEFAULT_DASHBOARD_PORT = 8080

DASHBOARD_HTML = """<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="utf-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1" />
  <title>NIDS — Real-Time Monitoring Dashboard</title>
  <style>
    :root { --bg:#0f172a; --card:#1e293b; --text:#e2e8f0; --muted:#94a3b8; --accent:#38bdf8; --ok:#22c55e; --warn:#f59e0b; --crit:#ef4444; }
    body { margin:0; font-family:system-ui,-apple-system,Segoe UI,Roboto,sans-serif; background:var(--bg); color:var(--text); padding:20px; }
    h1 { margin:0 0 6px 0; font-size:1.4rem; }
    .sub { color:var(--muted); margin-bottom:18px; font-size:0.9rem; }
    .grid { display:grid; grid-template-columns:repeat(auto-fit,minmax(210px,1fr)); gap:12px; margin-bottom:18px; }
    .card { background:var(--card); border-radius:10px; padding:14px 16px; border:1px solid #334155; }
    .label { color:var(--muted); font-size:0.78rem; text-transform:uppercase; letter-spacing:0.04em; }
    .val { font-size:1.35rem; font-weight:700; margin-top:4px; }
    table { width:100%; border-collapse:collapse; font-size:0.85rem; }
    th, td { text-align:left; padding:8px 10px; border-bottom:1px solid #334155; }
    th { color:var(--muted); font-weight:600; }
    .badge { padding:2px 8px; border-radius:999px; font-size:0.75rem; font-weight:700; }
    .CRITICAL { background:#7f1d1d; color:#fecaca; }
    .HIGH { background:#7c2d12; color:#fed7aa; }
    .MEDIUM { background:#78350f; color:#fde68a; }
    .LOW { background:#1e3a8a; color:#bfdbfe; }
    .two { display:grid; grid-template-columns:1fr 1fr; gap:12px; margin-bottom:18px; }
    @media (max-width:900px){ .two { grid-template-columns:1fr; } }
  </style>
</head>
<body>
  <h1>AI-Driven NIDS — Monitoring Dashboard</h1>
  <div class="sub">Passive Detection Mode (Read-Only Telemetry from SQLite, Live Status &amp; Monitoring Logs) &bull; Auto-refresh every 2s</div>
  <div class="grid" id="kpis"></div>
  <div class="two">
    <div class="card"><div class="label">Alerts by Severity &amp; Category</div><pre id="breakdowns" style="margin:8px 0 0;white-space:pre-wrap;"></pre></div>
    <div class="card"><div class="label">Suspicious Source IPs</div><pre id="sources" style="margin:8px 0 0;white-space:pre-wrap;"></pre></div>
  </div>
  <div class="card">
    <div class="label" style="margin-bottom:8px;">Recent Alerts (SQLite)</div>
    <table>
      <thead><tr><th>ID</th><th>Timestamp</th><th>Severity</th><th>Type</th><th>Flow</th><th>Score</th><th>Reason</th></tr></thead>
      <tbody id="alerts-body"></tbody>
    </table>
  </div>
<script>
function esc(v) {
  return String(v === undefined || v === null ? '' : v)
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&#39;');
}
async function refresh() {
  const [st, al] = await Promise.all([fetch('/api/status').then(r=>r.json()), fetch('/api/alerts?limit=20').then(r=>r.json())]);
  const live = st.live_status || {};
  const mon = st.monitoring_stats || {};
  const res = st.resources || {};
  const dbAgg = st.db_summary || {};
  const pkts = live.capture ? live.capture.packets_captured : (mon.total_rows_read || 0);
  const norm = live.windows_processed !== undefined ? live.normal_windows : Math.max(0, (mon.total_windows_processed||0) - (mon.total_anomalous_windows||0));
  const anom = live.windows_processed !== undefined ? live.anomalous_windows : (mon.total_anomalous_windows || 0);
  const kpis = [
    ['Capture Status', live.capture_status || 'idle'],
    ['Capture Backend', (st.capabilities && st.capabilities.recommended_mode) || 'n/a'],
    ['Packets Processed', pkts],
    ['Throughput', (live.throughput_pps || 0) + ' pkt/s | ' + (live.throughput_bps || 0) + ' B/s'],
    ['Normal vs Anomalous', norm + ' normal / ' + anom + ' anomalous'],
    ['Total DB Alerts', dbAgg.total_alerts || 0],
    ['Model Confidence', live.last_confidence !== undefined ? live.last_confidence : 'n/a'],
    ['Resources (RSS / CPU)', (res.process_rss_mib||0) + ' MiB / ' + (res.process_cpu_seconds||0) + 's']
  ];
  document.getElementById('kpis').innerHTML = kpis.map(([k,v])=>`<div class="card"><div class="label">${esc(k)}</div><div class="val">${esc(v)}</div></div>`).join('');
  document.getElementById('breakdowns').textContent = JSON.stringify({by_severity: dbAgg.by_severity || {}, by_type: dbAgg.by_type || {}}, null, 2);
  document.getElementById('sources').textContent = JSON.stringify((live.suspicious_sources && live.suspicious_sources.length) ? live.suspicious_sources : (dbAgg.top_sources || []), null, 2);
  const rows = (al.alerts || []).map(a => {
    const sevClass = ['CRITICAL','HIGH','MEDIUM','LOW'].includes(a.severity) ? a.severity : 'LOW';
    return `<tr><td>#${esc(a.id)}</td><td>${esc(a.timestamp)}</td><td><span class="badge ${sevClass}">${esc(a.severity)}</span></td><td>${esc(a.detection_type)}</td><td>${esc(a.src_ip||'N/A')} &rarr; ${esc(a.dst_ip||'N/A')} (${esc(a.protocol||'N/A')})</td><td>${esc(Number(a.anomaly_score).toFixed(4))}</td><td>${esc(a.reason||'')}</td></tr>`;
  }).join('');
  document.getElementById('alerts-body').innerHTML = rows || '<tr><td colspan="7">No stored alerts yet.</td></tr>';
}
refresh(); setInterval(refresh, 2000);
</script>
</body>
</html>
"""


def _summarize_alerts_db(db_path: Path) -> dict[str, Any]:
    init_alerts_db(db_path)
    by_sev = {s: 0 for s in VALID_SEVERITIES}
    by_type: dict[str, int] = {}
    top_sources: list[dict[str, Any]] = []
    total = 0

    with closing(sqlite3.connect(db_path)) as conn:
        conn.row_factory = sqlite3.Row
        total = int(conn.execute("SELECT COUNT(*) FROM alerts;").fetchone()[0])
        for row in conn.execute("SELECT severity, COUNT(*) AS cnt FROM alerts GROUP BY severity;"):
            sev = str(row["severity"])
            by_sev[sev] = int(row["cnt"])
        for row in conn.execute("SELECT detection_type, COUNT(*) AS cnt FROM alerts GROUP BY detection_type;"):
            by_type[str(row["detection_type"])] = int(row["cnt"])
        for row in conn.execute(
            "SELECT src_ip, COUNT(*) AS alert_count, MAX(timestamp) AS last_seen "
            "FROM alerts WHERE src_ip != '' GROUP BY src_ip ORDER BY alert_count DESC LIMIT 10;"
        ):
            top_sources.append(dict(row))

    return {
        "total_alerts": total,
        "by_severity": by_sev,
        "by_type": by_type,
        "top_sources": top_sources,
    }


def collect_dashboard_snapshot(
    *,
    db_path: Path,
    stats_path: Path,
    status_path: Path,
    include_capabilities: bool = True,
) -> dict[str, Any]:
    """Assemble real NIDS telemetry from SQLite, monitoring stats, live status, and OS metrics."""
    live_status: dict[str, Any] = {"capture_status": "idle"}
    if status_path.exists():
        try:
            loaded = json.loads(status_path.read_text(encoding="utf-8"))
            if isinstance(loaded, dict):
                live_status = loaded
        except (OSError, json.JSONDecodeError):
            pass

    return {
        "passive_mode_only": PASSIVE_MODE_ONLY,
        "live_status": live_status,
        "monitoring_stats": load_monitoring_stats(stats_path),
        "db_summary": _summarize_alerts_db(db_path),
        "resources": get_system_resource_usage(),
        "capabilities": probe_capture_capabilities() if include_capabilities else {},
    }


class _DashboardHandler(BaseHTTPRequestHandler):
    def __init__(
        self,
        *args: Any,
        db_path: Path,
        stats_path: Path,
        status_path: Path,
        **kwargs: Any,
    ) -> None:
        self.db_path = db_path
        self.stats_path = stats_path
        self.status_path = status_path
        super().__init__(*args, **kwargs)

    def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
        return  # Keep console clean during HTTP polling

    def _send_security_headers(self) -> None:
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("X-Frame-Options", "DENY")
        self.send_header("Cache-Control", "no-store")
        self.send_header(
            "Content-Security-Policy",
            "default-src 'self'; script-src 'unsafe-inline'; style-src 'unsafe-inline'; object-src 'none'",
        )

    def _send_json(self, payload: dict[str, Any], code: int = 200) -> None:
        body = json.dumps(payload, indent=2).encode("utf-8")
        self.send_response(code)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self._send_security_headers()
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self) -> None:  # noqa: N802
        parsed = urlparse(self.path)
        if parsed.path == "/":
            html = DASHBOARD_HTML.encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self.send_header("Content-Length", str(len(html)))
            self._send_security_headers()
            self.end_headers()
            self.wfile.write(html)
            return

        if parsed.path == "/api/status":
            snap = collect_dashboard_snapshot(
                db_path=self.db_path,
                stats_path=self.stats_path,
                status_path=self.status_path,
            )
            self._send_json(snap)
            return

        if parsed.path == "/api/alerts":
            qs = parse_qs(parsed.query)
            try:
                limit = max(1, min(200, int(qs.get("limit", ["20"])[0])))
            except ValueError:
                limit = 20
            alerts = get_recent_alerts(limit=limit, db_path=self.db_path)
            self._send_json({"count": len(alerts), "alerts": alerts})
            return

        self._send_json({"error": "Not found"}, code=404)


def create_dashboard_server(
    *,
    host: str = DEFAULT_DASHBOARD_HOST,
    port: int = DEFAULT_DASHBOARD_PORT,
    db_path: Path,
    stats_path: Path,
    status_path: Path,
    allow_non_loopback: bool = False,
) -> ThreadingHTTPServer:
    """Create a ThreadingHTTPServer bound to host:port serving real NIDS telemetry."""
    if not allow_non_loopback and host not in {"127.0.0.1", "localhost", "::1"}:
        raise ValueError(
            f"Refusing non-loopback dashboard bind '{host}' without allow_non_loopback=True."
        )
    if port < 0 or port > 65535:
        raise ValueError(f"Invalid TCP port: {port}")
    handler = partial(
        _DashboardHandler,
        db_path=db_path,
        stats_path=stats_path,
        status_path=status_path,
    )
    return ThreadingHTTPServer((host, port), handler)


def serve_dashboard(
    *,
    host: str = DEFAULT_DASHBOARD_HOST,
    port: int = DEFAULT_DASHBOARD_PORT,
    db_path: Path,
    stats_path: Path,
    status_path: Path,
) -> int:
    """Run the monitoring HTTP dashboard until interrupted with Ctrl+C."""
    server = create_dashboard_server(
        host=host,
        port=port,
        db_path=db_path,
        stats_path=stats_path,
        status_path=status_path,
    )
    actual_port = server.server_address[1]
    print(f"NIDS Monitoring Dashboard listening on http://{host}:{actual_port} (Ctrl+C to stop)")
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("\nDashboard stopped gracefully.")
    finally:
        server.server_close()
    return 0
