import os
import subprocess

import streamlit as st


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
    with st.expander("Качество захвата и этапы анализа"):
        quality, tools = st.columns(2) if stages else (st.container(), None)
        with quality:
            if fields:
                with st.container(horizontal=True, gap="small"):
                    size = fields.get("File size", "").removesuffix(" bytes")
                    if size.isdecimal():
                        byte_count = int(size)
                        if byte_count >= 1024**2:
                            size = f"{byte_count / 1024**2:.1f} МиБ"
                        elif byte_count >= 1024:
                            size = f"{byte_count / 1024:.1f} КиБ"
                        else:
                            size = f"{byte_count} Б"
                        st.badge(size, color="gray")
                    if truncated:
                        st.badge("Есть усечение", color="orange")
                    start = fields.get("Earliest packet time", "n/a")
                    end = fields.get("Latest packet time", "n/a")
                    st.caption("Период недоступен" if "n/a" in (start, end) else f"{start} → {end} UTC")
                if interfaces:
                    st.dataframe(interfaces, hide_index=True)
            else:
                st.caption("Метаданные захвата недоступны")
        if stages:
            with tools:
                states = {
                    "complete": ("готово", "green"),
                    "failed": ("ошибка", "red"),
                    "running": ("выполняется", "blue"),
                    "skipped": ("пропущен", "gray"),
                    "unknown": ("статус неизвестен", "orange"),
                }
                labels = {
                    "suricata": "Suricata", "zeek": "Zeek",
                    "clamav": "ClamAV", "ndpi": "nDPI", "summary": "Сводка", "tshark": "TShark",
                }
                with st.container(horizontal=True, gap="xxsmall", vertical_alignment="center"):
                    for name, result in stages.items():
                        label = labels.get(name, name)
                        status = result["status"]
                        state, color = states.get(status, (status, "gray"))
                        detail = result.get("detail")
                        if name == "clamav" and detail == "Обнаружена угроза":
                            st.badge(f"{label} · угроза", color="orange", help=detail)
                        elif status == "complete":
                            st.badge(label, color=color, icon=":material/check:", help=detail or state)
                        else:
                            st.badge(f"{label} · {state}", color=color, help=detail)
