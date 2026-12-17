import os
import subprocess

import streamlit as st

from analysis_metrics import analysis_metrics
from ui_theme import STAGE_LABELS, STATUS_LABELS, kpi_strip, status_badge


@st.cache_data(show_spinner=False, max_entries=32)
def capture_metadata(path, size, modified_ns):
    output = subprocess.run(
        ["capinfos", "-M", "-c", "-s", "-a", "-e", "-l", "-I", str(path)],
        check=True, capture_output=True, text=True, errors="replace", timeout=120,
        env={**os.environ, "LC_ALL": "C", "TZ": "UTC"},
    ).stdout
    fields = {}
    interfaces = []
    truncated = False
    for line in output.splitlines():
        name, _, value = line.partition(":")
        value = value.strip()
        if name.startswith("Interface #"):
            interfaces.append({"Интерфейс": name.split()[1]})
        elif line.startswith(" ") and interfaces:
            label, _, detail = line.strip().partition(" = ")
            if label == "Encapsulation":
                interfaces[-1]["Тип канала"] = detail
            elif label == "Number of packets":
                interfaces[-1]["Пакеты"] = detail
        elif name == "Packet size limit":
            truncated |= value.startswith("inferred:")
        else:
            fields[name] = value
    return fields, interfaces, truncated


def show_capture_overview(directory, manifest):
    fields, interfaces, truncated = {}, [], None
    try:
        filename = manifest.get("input")
        candidates = [directory / filename] if filename in {"capture.pcap", "capture.pcapng"} else []
        if not candidates:
            candidates = sorted(path for path in directory.iterdir() if path.suffix.lower() in {".pcap", ".pcapng"})
        if len(candidates) == 1 and not candidates[0].is_symlink():
            path = candidates[0]
            info = path.stat()
            fields, interfaces, truncated = capture_metadata(path, info.st_size, info.st_mtime_ns)
    except (OSError, ValueError, subprocess.SubprocessError):
        pass

    stages = {name: result for name, result in manifest.get("stages", {}).items() if name != "input"}
    metrics = analysis_metrics(directory, manifest)
    headline = " · ".join(
        f"{item['label']}: {'—' if item['value'] is None else item['value']}"
        for item in metrics
        if item["label"] in ("Алерты Suricata", "IOC Zeek", "Заражённые файлы")
    )
    with st.expander(f"Анализ · *{headline}*", key="capture_overview", icon=":material/fact_check:"):
        with st.container(key="capture_metrics"):
            kpi_strip(item for item in metrics if item["label"] != "Заражённые файлы")
        quality, tools = st.columns(2) if stages else (st.container(), None)
        with quality:
            if fields:
                with st.container(horizontal=True, gap="small", wrap=True, vertical_alignment="center"):
                    size = fields.get("File size", "").removesuffix(" bytes")
                    if size.isdecimal():
                        byte_count = int(size)
                        if byte_count >= 1024**2:
                            size = f"{byte_count / 1024**2:.1f} МиБ"
                        elif byte_count >= 1024:
                            size = f"{byte_count / 1024:.1f} КиБ"
                        else:
                            size = f"{byte_count} Б"
                        st.badge(size, icon=":material/save:", color="gray")
                    if truncated:
                        status_badge("warning", "Есть усечение")
                    start = fields.get("Earliest packet time", "n/a")
                    end = fields.get("Latest packet time", "n/a")
                    st.caption("Период недоступен" if "n/a" in (start, end) else f"{start} → {end} UTC")
                if interfaces:
                    st.dataframe(interfaces, hide_index=True)
            else:
                st.caption("Метаданные захвата недоступны")
        if stages:
            with tools:
                with st.container(horizontal=True, gap="xxsmall", wrap=True, vertical_alignment="center"):
                    for name, result in stages.items():
                        label = STAGE_LABELS.get(name, name)
                        status = result["status"]
                        detail = result.get("detail")
                        state = STATUS_LABELS.get(status, status)
                        if name == "clamav" and detail == "Обнаружена угроза":
                            status_badge("threat", f"{label} · Угроза", help=detail)
                        else:
                            status_badge(status, f"{label} · {state}", help=detail)
