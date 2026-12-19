"""Minimalist inline monochrome SVG icon library and Sentinel NIDS crest emblem."""

from __future__ import annotations

from urllib.parse import quote


def _svg_wrap(body: str, *, size: int = 18, color: str = "currentColor", stroke_width: float = 1.9) -> str:
    return (
        f'<svg xmlns="http://www.w3.org/2000/svg" width="{size}" height="{size}" '
        f'viewBox="0 0 24 24" fill="none" stroke="{color}" stroke-width="{stroke_width}" '
        f'stroke-linecap="round" stroke-linejoin="round">{body}</svg>'
    )


_ICON_BODIES: dict[str, str] = {
    "home": '<path d="M15 21v-8a1 1 0 0 0-1-1h-4a1 1 0 0 0-1 1v8"/><path d="M3 10a2 2 0 0 1 .709-1.528l7-5.999a2 2 0 0 1 2.582 0l7 5.999A2 2 0 0 1 21 10v9a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2z"/>',
    "activity": '<path d="M22 12h-2.48a2 2 0 0 0-1.93 1.46l-2.35 8.36a.25.25 0 0 1-.48 0L9.24 2.18a.25.25 0 0 0-.48 0l-2.35 8.36A2 2 0 0 1 4.49 12H2"/>',
    "bell": '<path d="M6 8a6 6 0 0 1 12 0c0 7 3 9 3 9H3s3-2 3-9"/><path d="M10.3 21a1.94 1.94 0 0 0 3.4 0"/>',
    "bar_chart": '<line x1="18" x2="18" y1="20" y2="10"/><line x1="12" x2="12" y1="20" y2="4"/><line x1="6" x2="6" y1="20" y2="14"/>',
    "cpu": '<rect width="16" height="16" x="4" y="4" rx="2"/><rect width="6" height="6" x="9" y="9" rx="1"/><path d="M15 2v2"/><path d="M15 20v2"/><path d="M2 15h2"/><path d="M2 9h2"/><path d="M20 15h2"/><path d="M20 9h2"/><path d="M9 2v2"/><path d="M9 20v2"/>',
    "settings": '<path d="M12.22 2h-.44a2 2 0 0 0-2 2v.18a2 2 0 0 1-1 1.73l-.43.25a2 2 0 0 1-2 0l-.15-.08a2 2 0 0 0-2.73.73l-.22.38a2 2 0 0 0 .73 2.73l.15.1a2 2 0 0 1 1 1.72v.51a2 2 0 0 1-1 1.74l-.15.09a2 2 0 0 0-.73 2.73l.22.38a2 2 0 0 0 2.73.73l.15-.08a2 2 0 0 1 2 0l.43.25a2 2 0 0 1 1 1.73V20a2 2 0 0 0 2 2h.44a2 2 0 0 0 2-2v-.18a2 2 0 0 1 1-1.73l.43-.25a2 2 0 0 1 2 0l.15.08a2 2 0 0 0 2.73-.73l.22-.39a2 2 0 0 0-.73-2.73l-.15-.08a2 2 0 0 1-1-1.74v-.5a2 2 0 0 1 1-1.74l.15-.09a2 2 0 0 0 .73-2.73l-.22-.38a2 2 0 0 0-2.73-.73l-.15.08a2 2 0 0 1-2 0l-.43-.25a2 2 0 0 1-1-1.73V4a2 2 0 0 0-2-2z"/><circle cx="12" cy="12" r="3"/>',
    "info": '<circle cx="12" cy="12" r="10"/><path d="M12 16v-4"/><path d="M12 8h.01"/>',
    "trending_up": '<polyline points="22 7 13.5 15.5 8.5 10.5 2 17"/><polyline points="16 7 22 7 22 13"/>',
    "network": '<circle cx="12" cy="5" r="2.2"/><circle cx="5" cy="18" r="2.2"/><circle cx="19" cy="18" r="2.2"/><circle cx="12" cy="12" r="2.2"/><line x1="12" y1="7.2" x2="12" y2="9.8"/><line x1="10.4" y1="13.5" x2="6.6" y2="16.5"/><line x1="13.6" y1="13.5" x2="17.4" y2="16.5"/>',
    "shield_alert": '<path d="M20 13c0 5-3.5 7.5-7.66 8.95a1 1 0 0 1-.67-.01C7.5 20.5 4 18 4 13V6a1 1 0 0 1 1-1c2 0 4.5-1.2 6.24-2.72a1.17 1.17 0 0 1 1.52 0C14.51 3.81 17 5 19 5a1 1 0 0 1 1 1z"/><path d="M12 8v4"/><path d="M12 16h.01"/>',
    "shield_check": '<path d="M20 13c0 5-3.5 7.5-7.66 8.95a1 1 0 0 1-.67-.01C7.5 20.5 4 18 4 13V6a1 1 0 0 1 1-1c2 0 4.5-1.2 6.24-2.72a1.17 1.17 0 0 1 1.52 0C14.51 3.81 17 5 19 5a1 1 0 0 1 1 1z"/><path d="m9 12 2 2 4-4"/>',
    "check_circle": '<circle cx="12" cy="12" r="10"/><path d="m9 12 2 2 4-4"/>',
    "alert_triangle": '<path d="m21.73 18-8-14a2 2 0 0 0-3.48 0l-8 14A2 2 0 0 0 4 21h16a2 2 0 0 0 1.73-3"/><path d="M12 9v4"/><path d="M12 17h.01"/>',
    "pie_chart": '<path d="M21 12c.552 0 1.005-.449.95-.998a10 10 0 0 0-8.953-8.951c-.55-.055-.998.398-.998.95v8a1 1 0 0 0 1 1z"/><path d="M21.21 15.89A10 10 0 1 1 8 2.83"/>',
    "clock": '<circle cx="12" cy="12" r="10"/><polyline points="12 6 12 12 16 14"/>',
    "database": '<ellipse cx="12" cy="5" rx="9" ry="3"/><path d="M3 5V19A9 3 0 0 0 21 19V5"/><path d="M3 12A9 3 0 0 0 21 12"/>',
    "layers": '<path d="m12.83 2.18a2 2 0 0 0-1.66 0L2.6 6.08a1 1 0 0 0 0 1.83l8.58 3.91a2 2 0 0 0 1.66 0l8.58-3.9a1 1 0 0 0 0-1.83Z"/><path d="m22 17.65-9.17 4.16a2 2 0 0 1-1.66 0L2 17.65"/><path d="m22 12.65-9.17 4.16a2 2 0 0 1-1.66 0L2 12.65"/>',
    "search": '<circle cx="11" cy="11" r="8"/><path d="m21 21-4.3-4.3"/>',
    "terminal": '<polyline points="4 17 10 11 4 5"/><line x1="12" x2="20" y1="19" y2="19"/>',
    "radar": '<path d="M19.07 4.93A10 10 0 0 0 6.99 3.34"/><path d="M4 6h.01"/><path d="M2.29 9.62A10 10 0 1 0 21.31 8.35"/><path d="M16.24 7.76A6 6 0 1 0 8.23 16.67"/><path d="M12 18h.01"/><path d="M17.99 11.66A6 6 0 0 1 15.77 16.67"/><circle cx="12" cy="12" r="2"/><path d="m13.41 10.59 5.66-5.66"/>',
}


def get_icon_svg(name: str, *, size: int = 18, color: str = "#2DD4BF", stroke_width: float = 1.9) -> str:
    """Return an inline monochrome SVG string by name."""
    body = _ICON_BODIES.get(name, _ICON_BODIES["activity"])
    return _svg_wrap(body, size=size, color=color, stroke_width=stroke_width)


def get_icon_data_uri(name: str, *, size: int = 16, color: str = "#94A3B8", stroke_width: float = 1.9) -> str:
    """Return a CSS url(\"data:image/svg+xml,...\") value for pseudo-element icons."""
    svg = get_icon_svg(name, size=size, color=color, stroke_width=stroke_width)
    return f'url("data:image/svg+xml,{quote(svg)}")'


def get_sentinel_logo_svg(size: int = 44) -> str:
    """Return the Sentinel NIDS shield + eagle crest emblem SVG matching the SOC branding."""
    return (
        f'<svg xmlns="http://www.w3.org/2000/svg" width="{size}" height="{size}" viewBox="0 0 48 48" fill="none">'
        '<defs>'
        '<linearGradient id="sentinelShieldGrad" x1="8" y1="4" x2="40" y2="44" gradientUnits="userSpaceOnUse">'
        '<stop offset="0%" stop-color="#2DD4BF"/>'
        '<stop offset="100%" stop-color="#0284C7"/>'
        '</linearGradient>'
        '<linearGradient id="sentinelShieldFill" x1="10" y1="6" x2="38" y2="42" gradientUnits="userSpaceOnUse">'
        '<stop offset="0%" stop-color="#0D3B46" stop-opacity="0.85"/>'
        '<stop offset="100%" stop-color="#0B192E" stop-opacity="0.95"/>'
        '</linearGradient>'
        '</defs>'
        '<path d="M24 3.5L7.5 10.2V22.8C7.5 33.4 14.7 41.2 24 44.5C33.3 41.2 40.5 33.4 40.5 22.8V10.2L24 3.5Z" '
        'fill="url(#sentinelShieldFill)" stroke="url(#sentinelShieldGrad)" stroke-width="2.4" stroke-linejoin="round"/>'
        '<path d="M24 7.2L11 12.6V22.5C11 31.1 16.7 37.6 24 40.6C31.3 37.6 37 31.1 37 22.5V12.6L24 7.2Z" '
        'stroke="#2DD4BF" stroke-opacity="0.28" stroke-width="1"/>'
        '<path d="M16.5 17.5C20 14.2 27.2 13.8 31.5 16.5C28.8 17.3 27.2 18.4 26.2 19.6C29.4 19.3 31.8 20.5 33 22.5'
        'C29.8 22.3 27.8 23.2 26.6 24.4C29.2 25.1 31 26.8 31.6 29.2C27.5 27.5 23.2 27.8 19.6 30.8'
        'C19.8 26.8 18.8 23.6 16.5 21.8L20.2 20.5C18.4 19.6 17.2 18.6 16.5 17.5Z" '
        'fill="url(#sentinelShieldGrad)"/>'
        '<circle cx="25.5" cy="17.8" r="1.15" fill="#080E1A"/>'
        '</svg>'
    )
