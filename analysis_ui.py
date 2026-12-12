from pathlib import Path
from datetime import datetime, timezone

import streamlit as st

from analysis_run import load_manifest


def investigation_filters(page, analysis_id, title, fields=("ip", "protocol", "from", "to", "severity")):
    key = f"filters:{analysis_id}"
    saved = st.session_state.setdefault(key, {})
    labels = {
        "ip": "IP", "protocol": "Протокол", "from": "С (UTC)",
        "to": "По (UTC)", "severity": "Severity",
    }

    def update(field, widget):
        st.session_state[key][field] = st.session_state[widget].strip()

    if not fields:
        return {}
    with st.expander(title):
        for field, column in zip(fields, st.columns(len(fields), gap="small")):
            widget = f"{page}:{key}:{field}"
            if widget not in st.session_state:
                st.session_state[widget] = saved.get(field, "")
            column.text_input(labels[field], key=widget, on_change=update, args=(field, widget),
                              placeholder="ГГГГ-ММ-ДД ЧЧ:ММ" if field in {"from", "to"} else None)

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
        st.error("Проверьте диапазон времени ISO 8601 и целое значение severity.")
        return None
    return values


def select_analysis(root):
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
    selected = st.selectbox("Анализ", options, index=options.index(previous)
                            if previous in choices else None, format_func=label, key="analysis_picker")
    st.session_state.key = selected
    st.session_state.analysis_selection = (root / selected, choices[selected]) if selected else None
    if selected is None:
        st.info("Выберите сохранённый анализ.")
        return None
    manifest = choices[selected]
    if manifest:
        for name, result in manifest.get("stages", {}).items():
            if result["status"] in {"failed", "skipped", "running", "unknown"}:
                st.caption(f"{name} · {result['status']} · {result.get('detail') or ''}")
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
            st.warning(f"{path.name} · ошибка чтения")
            return default
        if getattr(result, "empty", False):
            st.caption(f"{path.name} · нет событий")
        return result
    except Exception as error:
        st.warning(f"{path.name} · ошибка чтения: {error}")
        return default
