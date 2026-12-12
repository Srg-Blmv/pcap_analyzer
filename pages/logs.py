from functools import partial
from pathlib import Path

import duckdb
import streamlit as st

from analysis_ui import read_source, select_analysis
from investigation import ALERT_GROUP_FIELDS


LOG_DIR = Path("data")
ALERT_COLUMNS = [
    "timestamp", "src_ip", "src_port", "dest_ip", "dest_port", "proto", "app_proto",
    "alert.signature", "alert.category", "alert.severity", "alert.signature_id", "payload",
]


def identifier(name):
    return '"' + name.replace('"', '""') + '"'


def event_projection(fields, flatten, parents=()):
    for name, datatype in fields:
        path = (*parents, name)
        if flatten and datatype.id == "struct":
            yield from event_projection(datatype.children, flatten, path)
        else:
            column = ".".join(map(identifier, path))
            if datatype.id in {"array", "list", "map", "struct"}:
                column = f"CAST(to_json({column}) AS VARCHAR)"
            yield f"{column} AS {identifier('.'.join(path))}"


def read_json_log(path):
    with duckdb.connect() as db:
        source = db.read_json(str(path), format="newline_delimited", sample_size=-1)
        fields = list(zip(source.columns, source.types))
        schema = {name: str(datatype) for name, datatype in fields}
        flatten = path.name == "eve.json"
        if flatten and "timestamp" in schema:
            schema["timestamp"] = "VARCHAR"
        projection = ", ".join(event_projection(fields, flatten))
        return db.execute(
            f"SELECT {projection} FROM read_json(?, format = 'newline_delimited', columns = ?)",
            [str(path), schema],
        ).df()


def read_text_log(path):
    with duckdb.connect() as db:
        return db.execute("SELECT content FROM read_text(?)", [str(path)]).fetchone()[0]


def clamav_file_results(path):
    results = {}
    try:
        with path.open(encoding="utf-8", errors="replace") as log:
            for line in log:
                _, source, entry = line.partition("/extract_files/")
                name, separator, result = entry.rstrip().partition(": ")
                if not source or not separator or not result:
                    continue
                if result == "OK":
                    result = "Угроз не обнаружено"
                elif result.endswith(" FOUND"):
                    result = f"Угроза · {result.removesuffix(' FOUND')}"
                elif result == "ERROR" or result.endswith(" ERROR"):
                    detail = result.removesuffix("ERROR").rstrip()
                    result = f"Ошибка проверки · {detail}" if detail else "Ошибка проверки"
                results[name] = result
    except FileNotFoundError:
        pass
    return results


def read_extracted_file(path):
    if path.resolve() != path.absolute() or not path.is_file():
        raise OSError("Извлечённый файл недоступен.")
    return path.read_bytes()


def show_extracted_files(directory):
    folder = directory / "zeek" / "extract_files"
    if not folder.is_dir() or folder.resolve() != folder.absolute():
        st.caption("Извлечённых файлов нет.")
        return
    files = sorted(path for path in folder.iterdir() if not path.is_symlink() and path.is_file())
    if not files:
        st.caption("Извлечённых файлов нет.")
        return
    try:
        results = clamav_file_results(directory / "clamav.log")
    except OSError:
        st.caption("Журнал ClamAV недоступен.")
        results = {}
    selection = st.dataframe(
        [{"Файл": path.name, "ClamAV": results.get(path.name, "Нет результата")} for path in files],
        hide_index=True, selection_mode="single-row", on_select="rerun",
        key=f"extracted_file_selection:{directory.name}",
    )
    rows = selection.selection.rows
    if not rows or not 0 <= rows[0] < len(files):
        st.caption("Выберите строку, чтобы скачать файл.")
        return
    path = files[rows[0]]
    st.download_button(
        "Скачать", data=partial(read_extracted_file, path), file_name=path.name,
        mime="application/octet-stream", icon=":material/download:", on_click="ignore",
    )


st.set_page_config(layout="wide")
selected = select_analysis(LOG_DIR)
if selected is not None:
    directory = LOG_DIR / selected
    st.subheader("Suricata")
    events = read_source(directory / "suricata/eve.json", read_json_log)
    if events is not None:
        alerts = events.loc[events["event_type"].eq("alert")] if "event_type" in events else events.iloc[:0]
        alerts = alerts.reindex(columns=ALERT_COLUMNS)
        group_key = f"alert_group:{selected}"
        group = st.session_state.get(group_key)
        with st.expander("alert only", expanded=group is not None):
            if group is not None:
                st.caption(f"Группа Suricata · SID {group['signature_id']}")
                st.button("Показать все алерты", on_click=st.session_state.pop, args=(group_key, None))
                for name in ALERT_GROUP_FIELDS:
                    column = "alert.signature_id" if name == "signature_id" else name
                    value = group[name]
                    alerts = alerts.loc[alerts[column].isna() if value is None else alerts[column].eq(value)]
            st.dataframe(alerts.reset_index(drop=True), height=700)
        with st.expander("all event"):
            st.dataframe(events, height=700)

    st.subheader("Zeek")
    for path in sorted((directory / "zeek").glob("*.log")):
        table = read_source(path, read_json_log)
        if table is not None:
            with st.expander(f"{path.name} ({len(table)})"):
                st.dataframe(table, height=700)

    st.subheader("Файлы")
    files_section = st.expander("Извлечённые файлы", key=f"extracted_files:{selected}", on_change="rerun")
    if files_section.open:
        with files_section:
            show_extracted_files(directory)

    st.subheader("nDPI")
    folder = directory / "ndpi"
    with st.expander("nDPI json"):
        table = read_source(folder / "ndpi.json", read_json_log)
        if table is not None:
            st.dataframe(table)
    with st.expander("nDPI summary"):
        contents = read_source(folder / "ndpi_summary.log", read_text_log)
        if contents is not None:
            st.code(contents, language="text")
