from contextlib import nullcontext
from datetime import datetime
from importlib import reload
from pathlib import Path

import streamlit as st

import analysis_run
import source_updates


LOG_DIR = Path("data")

st.set_page_config(layout="wide")

# An existing Streamlit process can still hold the module from before source selection.
if not hasattr(source_updates, "SOURCE_UPDATES"):
    reload(source_updates)
if not hasattr(analysis_run, "can_remove_analysis"):
    reload(analysis_run)

with st.expander("Обновление источников"):
    with st.form("source_updates", border=False):
        labels = source_updates.SOURCE_UPDATES
        selected_sources = []
        dates = {}
        for label, column in zip(labels, st.columns(len(labels), gap="small")):
            if column.checkbox(label, value=True):
                selected_sources.append(label)
            dates[label] = column.empty()
        update_selected = st.form_submit_button("Обновить выбранные")
    if update_selected:
        if not selected_sources:
            st.info("Выберите хотя бы один источник.")
        else:
            with st.spinner("Обновление источников…", show_time=True):
                try:
                    reload(source_updates)
                    for label, success, detail in source_updates.update_sources(LOG_DIR, selected_sources):
                        display = st.success if success else st.error
                        if success and "Частичное обновление." in detail:
                            display = st.warning
                        display(f"{label} · {detail}")
                except OSError as error:
                    st.error(f"Ошибка обновления: {error}")
    for label, placeholder in dates.items():
        try:
            stamp = (LOG_DIR / f".updated-{label}").read_text(encoding="utf-8")
        except FileNotFoundError:
            stamp = "нет данных"
        except (OSError, UnicodeError):
            stamp = "ошибка чтения"
        placeholder.caption(f"Обновление · {stamp}")


if 'key' not in st.session_state:
    st.session_state.key = None

uploaded_file = st.file_uploader("Файл захвата", type=["pcapng", "pcap"])



stage_labels = {
    "input": "Подготовка файла",
    "suricata": "Suricata",
    "zeek": "Zeek",
    "clamav": "ClamAV",
    "ndpi": "nDPI",
    "summary": "Подготовка сводки",
    "tshark": "tshark",
}
stage_states = {
    "running": "Выполняется…",
    "complete": "Готово",
    "failed": "Ошибка",
    "skipped": "Пропущено",
    "unknown": "Статус неизвестен",
}


def stage_line(name, state, detail):
    line = f"{stage_labels.get(name, name)} · {stage_states.get(state, state)}"
    return f"{line} · {detail}" if detail else line


def show_stage_result(name, state, detail):
    display = {"complete": st.success, "failed": st.error, "unknown": st.warning}
    display.get(state, st.caption)(stage_line(name, state, detail))


@st.dialog("Удалить анализ?")
def confirm_remove(run_id, name):
    st.text(f"{name} · {run_id[:8]}")
    st.caption("Файл захвата и результаты этого анализа будут удалены с диска.")
    with st.container(horizontal=True):
        if st.button("Отмена"):
            st.rerun()
        confirmed = st.button("Удалить", type="primary")
    if not confirmed:
        return
    try:
        analysis_run.remove_analysis(LOG_DIR, run_id)
    except (OSError, ValueError) as error:
        st.error(str(error))
        return
    if st.session_state.key == run_id:
        st.session_state.key = None
    result = st.session_state.get("analysis_result")
    if result and result["id"] == run_id:
        del st.session_state.analysis_result
    st.rerun()


start_upload = uploaded_file is not None and st.button("Запустить анализ")
progress = st.empty()
candidates = {}
history = []
if LOG_DIR.is_dir():
    for directory in LOG_DIR.iterdir():
        if directory.is_symlink() or not directory.is_dir():
            continue
        try:
            candidate = analysis_run.load_manifest(directory)
            if candidate is None:
                captures = [p for p in directory.iterdir() if p.suffix.lower() in {".pcap", ".pcapng"}]
                if len(captures) != 1:
                    continue
                capture = captures[0]
                name, finished, ready = capture.name, None, True
            elif isinstance(candidate, dict) and candidate.get("id") == directory.name:
                name = candidate.get("original_name") or directory.name
                manifest_path = directory / analysis_run.MANIFEST
                if analysis_run.can_remove_analysis(candidate, directory.name) and not manifest_path.is_symlink():
                    candidates[directory.name] = name
                filename = candidate.get("input")
                capture = directory / filename if filename in {"capture.pcap", "capture.pcapng"} else None
                finished = candidate.get("finished_at")
                if finished is None and candidate["status"] in {"complete", "partial", "failed"}:
                    finished = manifest_path.stat().st_mtime
                ready = candidate.get("stages", {}).get("input", {}).get("status") == "complete"
            else:
                continue
            ready = ready and capture is not None and not capture.is_symlink() and capture.is_file()
            history.append((finished or 0, directory.name, name, capture, ready))
        except (OSError, ValueError):
            continue

repeat_capture = None
if history:
    history.sort(reverse=True)
    st.caption("История анализов")

    def queue_action(click_key, run_key):
        row = st.session_state[click_key].row
        if 0 <= row < len(history):
            st.session_state[run_key] = history[row][1]

    st.dataframe(
        [{
            "PCAP": name,
            "Время завершения": datetime.fromtimestamp(finished).astimezone().strftime("%d.%m.%Y %H:%M:%S") if finished else "—",
            "Повторить": ":material/replay:" if ready else None,
            "Удалить": ":material/delete:" if run_id in candidates else None,
        } for finished, run_id, name, _, ready in history],
        column_config={
            "Повторить": st.column_config.ButtonColumn(
                type="tertiary", key="repeat_click", on_click=queue_action,
                args=("repeat_click", "repeat_run_id"),
            ),
            "Удалить": st.column_config.ButtonColumn(
                type="tertiary", key="delete_click", on_click=queue_action,
                args=("delete_click", "delete_run_id"),
            ),
        },
        hide_index=True, row_height=32, key="analysis_history",
    )

    repeat_id = st.session_state.pop("repeat_run_id", None)
    if repeat_id:
        for _, run_id, name, capture, ready in history:
            if run_id == repeat_id and ready:
                repeat_capture, repeat_name = capture, name
                break

if start_upload or repeat_capture is not None:
    st.session_state.pop("analysis_result", None)
    finished_stages = set()
    try:
        if repeat_capture is None:
            uploaded_file.seek(0)
            source = nullcontext(uploaded_file)
            name = uploaded_file.name
        else:
            source = repeat_capture.open("rb")
            name = repeat_name
        with source as stream:
            def show_stage(name, state, detail):
                if state == "running":
                    completed = len(finished_stages)
                    total = len(stage_labels)
                    label = stage_labels.get(name, name)
                    progress.progress(completed / total, text=f"{label} · этап {completed + 1} из {total}")
                else:
                    finished_stages.add(name)

            directory, manifest = analysis_run.run_analysis(LOG_DIR, name, stream, on_stage=show_stage)
        st.session_state.key = directory.name
        st.session_state.analysis_result = manifest
        st.session_state.analysis_success_toast = manifest["status"] == "complete"
    except (OSError, ValueError) as error:
        progress.error(f"Ошибка запуска анализа: {error}")
    else:
        st.rerun()
elif manifest := st.session_state.get("analysis_result"):
    if st.session_state.pop("analysis_success_toast", False):
        st.toast(f"Анализ завершён · {manifest['original_name']}", icon=":material/check_circle:")
    with progress.container():
        if manifest["status"] != "complete":
            st.warning(f"Анализ завершился с ошибками · {manifest['original_name']}")
        with st.expander("Результаты этапов"):
            for name, result in manifest["stages"].items():
                show_stage_result(name, result["status"], result["detail"])

delete_id = st.session_state.pop("delete_run_id", None)
if delete_id in candidates:
    confirm_remove(delete_id, candidates[delete_id])
