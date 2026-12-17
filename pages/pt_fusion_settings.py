from datetime import datetime

import json
import streamlit as st

from pt_fusion import SERVERS, collections, saved_feeds, update_feed
from ui_theme import apply_theme, page_header, section, status_badge


st.set_page_config(layout="wide")
apply_theme()
page_header("PT Fusion", "Каталог коллекций и обновление IOC-фидов")

with st.container(border=True):
    section("Подключение")
    server = st.selectbox("Сервер", SERVERS, key="pt_fusion_endpoint")
    key = st.text_input("Ключ API", type="password", key="pt_fusion_key")
    if key and st.button("Показать каталог", icon=":material/search:"):
        try:
            with st.spinner("Загрузка каталога…"):
                catalog = collections(server, key)
            status_badge("complete", "Каталог загружен")
            st.json(catalog, expanded=1)
        except ValueError as error:
            st.error(str(error), icon=":material/error:")

    section("Обновление фида")
    with st.form("pt_fusion_feed", border=False):
        feed_id = st.text_input("ID коллекции", placeholder="current-act")
        kinds = st.multiselect("Типы IOC", ("ip", "domain"), default=["ip", "domain"],
                               format_func={"ip": "IP-адреса", "domain": "Домены"}.get)
        submitted = st.form_submit_button(
            "Обновить фид",
            type="primary",
            icon=":material/sync:",
            disabled=not key,
        )
    if submitted:
        try:
            with st.spinner("Загрузка фида…"):
                count = update_feed(server, key, feed_id.strip(), kinds)
            status_badge("complete", f"Загружено IOC · {count}")
        except json.JSONDecodeError:
            st.error("Фид повреждён или имеет неизвестную схему JSON.", icon=":material/error:")
        except (OSError, EOFError, ValueError) as error:
            st.error(str(error), icon=":material/error:")

    section("Активные коллекции")
    feeds = saved_feeds()
    if feeds:
        active = []
        for feed in feeds:
            updated = datetime.fromtimestamp(feed.stat().st_mtime).astimezone()
            active.append(f"{feed.stem} · {updated:%d.%m.%Y %H:%M %z}")
        status_badge("complete", f"Активных коллекций: {len(feeds)}")
        st.caption("\n\n".join(active))
    else:
        status_badge("skipped", "Фид ещё не загружен")
