from pathlib import Path

import streamlit as st


st.set_page_config(layout="wide")
pages = [
    st.Page("pages/upload_capture.py", title="Запуск анализа", default=True),
    st.Page("pages/summary_duck.py", title="Сводка"),
    st.Page("pages/logs.py", title="Журналы"),
    st.Page("pages/network_map.py", title="Карта"),
    st.Page("pages/endpoints.py", title="Узлы"),
]
if (Path(__file__).resolve().parent / ".streamlit/pt-fusion.enabled").is_file():
    pages.append(st.Page("pages/pt_fusion_settings.py", title="PT Fusion"))

st.navigation(pages).run()
