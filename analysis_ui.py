from pathlib import Path
from datetime import datetime, timezone
from html import escape

import streamlit as st

from analysis_run import load_manifest
from capture_quality import show_capture_overview
from ui_theme import STAGE_LABELS, STATUS_LABELS, section, status_badge


def investigation_filters(
    page,
    analysis_id,
    title,
    fields=("ip", "protocol", "from", "to", "severity"),
    expander=False,
):
    if not fields:
        return {}
    key = f"filters:{analysis_id}"
    saved = st.session_state.setdefault(key, {})
    labels = {
        "ip": "IP", "protocol": "Протокол", "from": "С (UTC)",
        "to": "По (UTC)", "severity": "Критичность",
    }
    placeholders = {
        "ip": "Например, 10.0.0.1",
        "protocol": "tcp / udp",
        "from": "ГГГГ-ММ-ДД ЧЧ:ММ",
        "to": "ГГГГ-ММ-ДД ЧЧ:ММ",
        "severity": "Целое число",
    }
    widths = {"ip": 170, "protocol": 145, "from": 190, "to": 190, "severity": 130}
    widget_keys = {field: f"{page}:{key}:{field}" for field in fields}
    pending_reset = f"reset:{page}:{key}"
    if st.session_state.pop(pending_reset, False):
        saved.clear()
        for widget in widget_keys.values():
            st.session_state[widget] = ""
    for field, widget in widget_keys.items():
        if widget not in st.session_state:
            st.session_state[widget] = saved.get(field, "")

    if expander:
        box = st.expander(
            title,
            icon=":material/filter_alt:",
            key=f"filters_box:{page}:{analysis_id}",
            on_change="rerun",
        )
    else:
        box = st.container(border=True)
    with box:
        if not expander:
            section(title)
        with st.form(f"filters_form:{page}:{analysis_id}", border=False):
            with st.container(horizontal=True, wrap=True, gap="small", vertical_alignment="bottom"):
                for field in fields:
                    st.text_input(
                        labels[field],
                        key=widget_keys[field],
                        placeholder=placeholders.get(field),
                        width=widths.get(field, 160),
                    )
            with st.container(horizontal=True, wrap=True, gap="small"):
                applied = st.form_submit_button(
                    "Применить", type="primary", icon=":material/filter_alt:"
                )
                reset = st.form_submit_button(
                    "Сбросить", icon=":material/restart_alt:"
                )
            if reset:
                st.session_state[pending_reset] = True
                st.rerun()
            if applied:
                for field, widget in widget_keys.items():
                    saved[field] = st.session_state[widget].strip()

    values = {field: saved.get(field) for field in fields}
    try:
        for field in ("from", "to"):
            if values.get(field):
                timestamp = datetime.fromisoformat(values[field])
                values[field] = timestamp if timestamp.tzinfo else timestamp.replace(tzinfo=timezone.utc)
        if values.get("from") and values.get("to") and values["from"] > values["to"]:
            raise ValueError
        if values.get("severity"):
            values["severity"] = int(values["severity"])
    except ValueError:
        st.error(
            "Проверьте диапазон времени ISO 8601 и целое значение критичности.",
            icon=":material/error:",
        )
        return None
    return values


def select_analysis(root, title):
    choices = {}
    if root.is_dir():
        for directory in sorted(root.iterdir()):
            if directory.is_symlink() or not directory.is_dir():
                continue
            try:
                manifest = load_manifest(directory)
                if manifest is not None and not isinstance(manifest, dict):
                    raise ValueError("Неверный формат манифеста")
                choices[directory.name] = manifest
            except (OSError, ValueError):
                choices[directory.name] = {"status": "Ошибка чтения манифеста"}

    def label(key):
        manifest = choices[key] or {}
        name = manifest.get("original_name")
        return f"{name} · {key[:8]}" if name else key

    options = list(choices)
    previous = st.session_state.get("key")
    with st.container(key="summary_header", gap="xxsmall"):
        st.html(f'<h1 class="pcap-results-title">{escape(title)}</h1>')
        selected = st.selectbox(
            "Файл PCAP",
            options,
            index=options.index(previous) if previous in choices else None,
            format_func=label,
            key="analysis_picker",
            placeholder="Выберите захват" if options else "Нет сохранённых захватов",
        )
    st.session_state.key = selected
    st.session_state.analysis_selection = (root / selected, choices[selected]) if selected else None
    if selected is None:
        return None
    manifest = choices[selected]
    if manifest:
        for name, result in manifest.get("stages", {}).items():
            if result["status"] in {"failed", "skipped", "running", "unknown"}:
                status = result["status"]
                text = f"{STAGE_LABELS.get(name, name)} · {STATUS_LABELS.get(status, status)}"
                if result.get("detail"):
                    text += f" · {result['detail']}"
                status_badge(status, text)
    show_capture_overview(root / selected, manifest or {})
    return selected


def read_source(path, reader, *args, default=None):
    path = Path(path)
    selection = st.session_state.get("analysis_selection")
    if selection and selection[1] and path.is_relative_to(selection[0]):
        source = path.relative_to(selection[0]).parts[0]
        if source == "clamav.log":
            source = "clamav"
        stage = selection[1].get("stages", {}).get(source)
        if stage and stage["status"] in {"running", "failed", "skipped", "unknown"} and source != "summary":
            st.caption(f"{path.name} · источник недоступен")
            return default
    try:
        if not path.exists():
            st.caption(f"{path.name} · источник недоступен")
            return default
        if path.is_file() and path.stat().st_size == 0:
            st.caption(f"{path.name} · нет событий")
            return default
        result = reader(*args) if args else reader(path)
        if result is None:
            st.warning(f"{path.name} · ошибка чтения", icon=":material/warning:")
            return default
        if getattr(result, "empty", False):
            st.caption(f"{path.name} · нет событий")
        return result
    except Exception as error:
        st.warning(f"{path.name} · ошибка чтения: {error}", icon=":material/warning:")
        return default
