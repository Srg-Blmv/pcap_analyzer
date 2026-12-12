from datetime import datetime

import json
import streamlit as st

from pt_fusion import SERVERS, collections, saved_feeds, update_feed


st.subheader("PT Fusion")
status = st.empty()
server = st.selectbox("Сервер", SERVERS, key="pt_fusion_endpoint")
key = st.text_input("Ключ API", type="password", key="pt_fusion_key")
if key and st.button("Показать каталог"):
    try:
        with st.spinner("Загрузка каталога…"):
            st.json(collections(server, key), expanded=1)
    except ValueError as error:
        st.error(str(error))

with st.form("pt_fusion_feed"):
    feed_id = st.text_input("ID коллекции", placeholder="current-act")
    kinds = st.multiselect("Типы IOC", ("ip", "domain"), default=["ip", "domain"],
                           format_func={"ip": "IP-адреса", "domain": "Домены"}.get)
    if st.form_submit_button("Обновить фид", disabled=not key):
        try:
            with st.spinner("Загрузка фида…"):
                count = update_feed(server, key, feed_id.strip(), kinds)
            st.success(f"Загружено IOC · {count}")
        except json.JSONDecodeError:
            st.error("Фид повреждён или имеет неизвестную схему JSON.")
        except (OSError, EOFError, ValueError) as error:
            st.error(str(error))

feeds = saved_feeds()
if feeds:
    active = []
    for feed in feeds:
        updated = datetime.fromtimestamp(feed.stat().st_mtime).astimezone()
        active.append(f"{feed.stem} · {updated:%d.%m.%Y %H:%M %z}")
    status.caption("Активные коллекции\n\n" + "\n\n".join(active))
else:
    status.caption("Фид ещё не загружен")
