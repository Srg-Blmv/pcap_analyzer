from pathlib import Path

import streamlit as st


st.set_page_config(layout="wide", page_title="PCAP Analyzer", page_icon=":material/radar:")

pages = {
    "Анализ": [
        st.Page(
            "pages/upload_capture.py",
            title="Анализ захвата",
            icon=":material/publish:",
            default=True,
        ),
    ],
    "Результаты": [
        st.Page("pages/summary_duck.py", title="Сводка", icon=":material/dashboard:"),
        st.Page("pages/logs.py", title="Журналы", icon=":material/article:"),
        st.Page("pages/network_map.py", title="Карта сети", icon=":material/hub:"),
        st.Page("pages/endpoints.py", title="Узлы", icon=":material/devices:"),
    ],
}
if (Path(__file__).resolve().parent / ".streamlit/pt-fusion.enabled").is_file():
    pages.setdefault("Настройки", []).append(
        st.Page(
            "pages/pt_fusion_settings.py",
            title="PT Fusion",
            icon=":material/tune:",
        )
    )

st.navigation(pages).run()
