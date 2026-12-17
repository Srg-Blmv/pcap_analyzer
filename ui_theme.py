import html

import streamlit as st


FONT_SANS = "'Fira Sans', 'Segoe UI', sans-serif"
FONT_MONO = "'Fira Code', ui-monospace, monospace"

TOKENS = {
    "light": {
        "bg": "#F4F6F8",
        "surface": "#FFFFFF",
        "surface_alt": "#E9EEF3",
        "text": "#15212B",
        "muted": "#526170",
        "border": "#C7D2DD",
        "accent": "#0A5CB8",
        "accent_text": "#FFFFFF",
        "link": "#0A5CB8",
        "focus": "#0A5CB8",
        "success": "#0B6B3B",
        "warning": "#7A4F00",
        "danger": "#9B1C12",
        "danger_bg": "#9B1C12",
        "info": "#0A4F9E",
        "node_fill": "#E7F0FB",
        "node_border": "#0A5CB8",
        "edge": "#617386",
        "chart": ["#0A5CB8", "#0B7A5A", "#9A5B00", "#B42318", "#5B3E9B", "#0A7280", "#7A4E2D"],
    },
    "dark": {
        "bg": "#0C141C",
        "surface": "#101A24",
        "surface_alt": "#131F2A",
        "text": "#E8EFF5",
        "muted": "#A7B6C4",
        "border": "#2B3D4D",
        "accent": "#1F6FCB",
        "accent_text": "#FFFFFF",
        "link": "#73B7FF",
        "focus": "#73B7FF",
        "success": "#7ADFAE",
        "warning": "#F5BD6E",
        "danger": "#FF9E96",
        "danger_bg": "#B42318",
        "info": "#82C4FF",
        "node_fill": "#132C45",
        "node_border": "#73B7FF",
        "edge": "#6F8294",
        "chart": ["#6CB6FF", "#5BD3A0", "#F0B35A", "#FF8A80", "#B79CFF", "#5AD4E6", "#D8A47F"],
    },
}

STATUS_LABELS = {
    "complete": "Готово",
    "success": "Готово",
    "ready": "Готово",
    "failed": "Ошибка",
    "error": "Ошибка",
    "running": "Выполняется",
    "loading": "Выполняется",
    "skipped": "Пропущено",
    "partial": "Частично",
    "warning": "Предупреждение",
    "unknown": "Статус неизвестен",
    "interrupted": "Прервано",
    "threat": "Угроза",
}

STAGE_LABELS = {
    "input": "Подготовка файла",
    "suricata": "Suricata",
    "zeek": "Zeek",
    "clamav": "ClamAV",
    "ndpi": "nDPI",
    "summary": "Подготовка сводки",
    "tshark": "TShark",
}

_STATUS_BACKGROUNDS = {
    "light": {
        "green": ("#E3F3EA", "#0B6B3B"),
        "red": ("#FBE9E7", "#9B1C12"),
        "blue": ("#E7F0FB", "#0A4F9E"),
        "orange": ("#FCEFDA", "#7A4F00"),
        "gray": ("#E9EEF3", "#40505F"),
    },
    "dark": {
        "green": ("#113025", "#7ADFAE"),
        "red": ("#3B1B1A", "#FF9E96"),
        "blue": ("#132C45", "#82C4FF"),
        "orange": ("#382813", "#F5BD6E"),
        "gray": ("#1E2B36", "#B9C6D2"),
    },
}

_STATUS_STYLE = {
    "complete": ("green", ":material/check_circle:"),
    "success": ("green", ":material/check_circle:"),
    "ready": ("green", ":material/check_circle:"),
    "failed": ("red", ":material/error:"),
    "error": ("red", ":material/error:"),
    "running": ("blue", ":material/sync:"),
    "loading": ("blue", ":material/sync:"),
    "skipped": ("gray", ":material/block:"),
    "partial": ("orange", ":material/warning:"),
    "warning": ("orange", ":material/warning:"),
    "unknown": ("orange", ":material/help:"),
    "interrupted": ("orange", ":material/stop_circle:"),
    "threat": ("red", ":material/error:"),
}


def _active_theme():
    try:
        return "dark" if st.context.theme.type == "dark" else "light"
    except Exception:
        return "light"


def get_tokens(theme=None):
    return dict(TOKENS[theme or _active_theme()])


def apply_theme():
    t = get_tokens()
    css = f"""
@import url('https://fonts.googleapis.com/css2?family=Fira+Sans:wght@400;500;600;700&family=Fira+Code:wght@400;500&display=swap');

:root {{
  --pcap-bg: {t["bg"]};
  --pcap-surface: {t["surface"]};
  --pcap-surface-alt: {t["surface_alt"]};
  --pcap-text: {t["text"]};
  --pcap-muted: {t["muted"]};
  --pcap-border: {t["border"]};
  --pcap-accent: {t["accent"]};
  --pcap-accent-text: {t["accent_text"]};
  --pcap-link: {t["link"]};
  --pcap-focus: {t["focus"]};
  --pcap-success: {t["success"]};
  --pcap-warning: {t["warning"]};
  --pcap-danger: {t["danger"]};
  --pcap-danger-bg: {t["danger_bg"]};
  --pcap-info: {t["info"]};
  --pcap-font-sans: {FONT_SANS};
  --pcap-font-mono: {FONT_MONO};
  --pcap-radius: 10px;
}}

body {{
  font-variant-numeric: tabular-nums;
}}

.pcap-page-header {{
  display: flex;
  flex-wrap: wrap;
  align-items: flex-end;
  justify-content: space-between;
  gap: 0.35rem 1rem;
  padding-bottom: 0.65rem;
  margin-bottom: 0.75rem;
  border-bottom: 1px solid var(--pcap-border);
}}

.pcap-page-header .pcap-eyebrow {{
  margin: 0 0 0.1rem;
  color: var(--pcap-link);
  font-size: 0.72rem;
  font-weight: 600;
  letter-spacing: 0.12em;
  text-transform: uppercase;
}}

.pcap-page-header h1 {{
  margin: 0;
  padding: 0;
  color: var(--pcap-text);
  font-family: var(--pcap-font-sans);
  font-size: clamp(1.45rem, 3.1vw, 1.9rem);
  font-weight: 600;
  line-height: 1.15;
}}

.pcap-page-header .pcap-meta {{
  margin: 0.2rem 0 0;
  color: var(--pcap-muted);
  font-size: 0.88rem;
  line-height: 1.35;
}}

.pcap-results-title {{
  margin: 0;
  padding: 0;
  color: var(--pcap-text);
  font-size: 1.25rem;
  font-weight: 400;
  line-height: 1.15;
}}

.st-key-summary_header .react-aria-ComboBox > [role="group"] {{
  min-height: 44px;
}}

.st-key-summary_header input[role="combobox"] {{
  min-height: 44px;
  font-size: 0.9rem;
  text-overflow: ellipsis;
}}

@media (pointer: coarse) {{
  .st-key-summary_header input[role="combobox"] {{
    font-size: 16px;
  }}
}}

.st-key-capture_overview summary em {{
  color: var(--pcap-muted);
  font-size: 0.85em;
  font-style: normal;
}}

.pcap-section {{
  display: flex;
  align-items: center;
  gap: 0.5rem;
  margin: 0.55rem 0 0.35rem;
}}

.pcap-section::before {{
  content: "";
  flex: none;
  width: 3px;
  height: 0.95rem;
  border-radius: 2px;
  background: var(--pcap-accent);
}}

.pcap-section h2 {{
  margin: 0;
  padding: 0;
  color: var(--pcap-text);
  font-family: var(--pcap-font-sans);
  font-size: 0.98rem;
  font-weight: 600;
  line-height: 1.25;
}}

.pcap-kpi-strip {{
  display: grid;
  grid-template-columns: repeat(auto-fit, minmax(125px, 1fr));
  gap: 1px;
  margin: 0.35rem 0 0.75rem;
  border: 1px solid var(--pcap-border);
  border-radius: var(--pcap-radius);
  background: var(--pcap-border);
  overflow: hidden;
}}

.pcap-kpi {{
  min-width: 0;
  padding: 0.42rem 0.68rem;
  background: var(--pcap-surface);
}}

.pcap-kpi-label {{
  color: var(--pcap-muted);
  font-size: 0.7rem;
  font-weight: 600;
  line-height: 1.2;
  letter-spacing: 0.05em;
  text-transform: uppercase;
}}

.pcap-kpi-value {{
  color: var(--pcap-text);
  font-family: var(--pcap-font-sans);
  font-size: 1.1rem;
  font-variant-numeric: tabular-nums;
  font-weight: 600;
  line-height: 1.25;
}}

.pcap-kpi-meta {{
  color: var(--pcap-muted);
  font-size: 0.71rem;
  line-height: 1.2;
}}

.st-key-capture_metrics {{
  container-type: inline-size;
}}

.st-key-capture_metrics .pcap-kpi-strip {{
  margin: 0;
  grid-template-columns: repeat(5, minmax(0, 1fr));
}}

.st-key-capture_metrics .pcap-kpi {{
  display: flex;
  flex-direction: column;
  gap: 0.2rem;
  padding: 0.45rem 0.65rem;
  background: var(--pcap-surface-alt);
  overflow-wrap: anywhere;
}}

.st-key-capture_metrics .pcap-kpi-label {{
  color: var(--pcap-text);
  font-size: 0.85rem;
  font-weight: 400;
  letter-spacing: 0;
  text-transform: none;
}}

.st-key-capture_metrics .pcap-kpi-value {{
  order: -1;
  font-size: 1.15rem;
  font-weight: 400;
  line-height: 1.2;
}}

.st-key-capture_metrics .pcap-kpi-meta {{
  font-size: 0.8rem;
}}

@container (width < 34rem) {{
  .st-key-capture_metrics .pcap-kpi-strip {{
    grid-template-columns: repeat(3, minmax(0, 1fr));
  }}
  .st-key-capture_metrics .pcap-kpi:last-child {{
    grid-column: span 2;
  }}
}}

@container (width < 24rem) {{
  .st-key-capture_metrics .pcap-kpi-strip {{
    grid-template-columns: minmax(0, 1fr);
  }}
  .st-key-capture_metrics .pcap-kpi:last-child {{
    grid-column: auto;
  }}
  .st-key-capture_metrics .pcap-kpi {{
    display: grid;
    grid-template-columns: minmax(0, 1fr) minmax(0, max-content);
    align-items: baseline;
    gap: 0.15rem 0.75rem;
  }}
  .st-key-capture_metrics .pcap-kpi-value {{
    order: 0;
    text-align: right;
  }}
  .st-key-capture_metrics .pcap-kpi-meta {{
    grid-column: 1 / -1;
  }}
}}

.pcap-mono {{
  font-family: var(--pcap-font-mono);
  font-variant-numeric: tabular-nums;
}}

:where(a, button, input, textarea, select, [tabindex]):focus-visible {{
  outline: 2px solid var(--pcap-focus) !important;
  outline-offset: 2px !important;
}}

.st-key-confirm_delete button {{
  background: var(--pcap-danger-bg) !important;
  border-color: var(--pcap-danger-bg) !important;
  color: #ffffff !important;
}}

.st-key-confirm_delete button:hover {{
  filter: brightness(0.92);
}}
"""
    st.html(f"<style>{css}</style>")


def page_header(title, meta=None):
    title_html = html.escape(str(title))
    meta_html = (
        f'<p class="pcap-meta">{html.escape(str(meta))}</p>' if meta else ""
    )
    st.html(
        '<div class="pcap-page-header">'
        '<div><p class="pcap-eyebrow">PCAP Analyzer</p>'
        f"<h1>{title_html}</h1>{meta_html}</div>"
        "</div>"
    )


def section(title):
    st.html(f'<div class="pcap-section"><h2>{html.escape(str(title))}</h2></div>')


def status_badge(state, text=None, help=None):
    key = str(state).strip().lower()
    color, icon = _STATUS_STYLE.get(key, ("gray", ":material/info:"))
    label = str(text) if text not in (None, "") else STATUS_LABELS.get(key, key or "—")
    return st.badge(label, icon=icon, color=color, help=help)


def status_cell_style(state, theme=None):
    key = str(state).strip().lower()
    color, _ = _STATUS_STYLE.get(key, ("gray", ":material/info:"))
    palette = _STATUS_BACKGROUNDS[theme or _active_theme()]
    background, foreground = palette.get(color, palette["gray"])
    return f"background-color: {background}; color: {foreground}; font-weight: 600;"


def kpi_strip(items):
    cards = []
    for item in items:
        if isinstance(item, dict):
            label = item.get("label", "")
            value = item.get("value", "—")
            meta = item.get("meta")
        else:
            label, value, *rest = item
            meta = rest[0] if rest else None
        if value is None:
            value = "—"
        elif isinstance(value, int) and not isinstance(value, bool):
            value = f"{value:,}".replace(",", "\u202f")
        meta_html = (
            f'<div class="pcap-kpi-meta">{html.escape(str(meta))}</div>' if meta else ""
        )
        cards.append(
            '<div class="pcap-kpi" role="listitem">'
            f'<div class="pcap-kpi-label">{html.escape(str(label))}</div>'
            f'<div class="pcap-kpi-value">{html.escape(str(value))}</div>'
            f"{meta_html}</div>"
        )
    st.html(f'<div class="pcap-kpi-strip" role="list">{"".join(cards)}</div>')


def chart_theme():
    theme = _active_theme()
    t = get_tokens(theme)
    layout = {
        "paper_bgcolor": "rgba(0,0,0,0)",
        "plot_bgcolor": "rgba(0,0,0,0)",
        "font": {"family": FONT_SANS, "size": 12, "color": t["text"]},
        "title": {"font": {"family": FONT_SANS, "size": 14, "color": t["text"]}, "x": 0},
        "colorway": list(t["chart"]),
        "margin": {"l": 8, "r": 8, "t": 36, "b": 8},
        "xaxis": {
            "gridcolor": t["border"],
            "linecolor": t["border"],
            "zerolinecolor": t["border"],
            "tickfont": {"color": t["muted"]},
            "title": {"font": {"color": t["muted"]}},
        },
        "yaxis": {
            "gridcolor": t["border"],
            "linecolor": t["border"],
            "zerolinecolor": t["border"],
            "tickfont": {"color": t["muted"]},
            "title": {"font": {"color": t["muted"]}},
        },
        "legend": {"font": {"color": t["text"]}, "bgcolor": "rgba(0,0,0,0)"},
        "hoverlabel": {
            "bgcolor": t["surface"],
            "bordercolor": t["border"],
            "font": {"color": t["text"], "family": FONT_SANS},
        },
    }
    try:
        import plotly.graph_objects as go

        plotly_template = go.layout.Template(layout=layout)
    except ImportError:
        plotly_template = None
    echarts = {
        "color": list(t["chart"]),
        "backgroundColor": "rgba(0,0,0,0)",
        "textStyle": {"fontFamily": FONT_SANS, "color": t["text"]},
        "title": {
            "textStyle": {"color": t["text"], "fontFamily": FONT_SANS, "fontWeight": 600},
            "subtextStyle": {"color": t["muted"]},
        },
        "legend": {"textStyle": {"color": t["text"]}},
        "tooltip": {
            "backgroundColor": t["surface"],
            "borderColor": t["border"],
            "textStyle": {"color": t["text"]},
        },
    }
    return {
        "mode": theme,
        "tokens": t,
        "palette": list(t["chart"]),
        "plotly_template": plotly_template,
        "plotly_layout": layout,
        "echarts": echarts,
    }
