import pandas as pd
import streamlit as st
import json
import os
from pathlib import Path
import geoip2.database
import ipaddress
import re
from streamlit_echarts import st_echarts
import plotly.express as px
import subprocess


LOG_DIR = Path("data")
from analysis_ui import read_source, select_analysis
from ui_theme import apply_theme, kpi_strip, section


# ========= MAIN ===============
st.set_page_config(layout="wide")
apply_theme()
select_folder = select_analysis(LOG_DIR, "Узлы")


def get_ip_dialog(folder):
    # tshark ipv4 dialog

    ipv4_dialog =  Path(f"{folder}/ipv4_dialog.csv")
    if ipv4_dialog.is_file():
        df = pd.read_csv(ipv4_dialog, names=['src.ip', 'src.mac', 'src.vendor', 'dst.ip', 'dst.mac', 'dst.vendor'])
        # Сортируем по src.ip
        df = df.sort_values(by=df.columns[0])
        # в колонке вендлора оставляем только название по умолнича там VMware_ab:a5:72
        df.iloc[:, 2] = df.iloc[:, 2].str.split('_').str[0]
        df.iloc[:, 5] = df.iloc[:, 5].str.split('_').str[0]

        #  src.ip, src.mac, src.vendor
        unique_src = df[['src.ip', 'src.mac', 'src.vendor']].drop_duplicates()

        #  dst.ip, dst.mac, dst.vendor
        unique_dst = df[['dst.ip', 'dst.mac', 'dst.vendor']].drop_duplicates()

        # Переименовываем колонки для объединения
        unique_src.columns = ['ip', 'mac', 'vendor']
        unique_dst.columns = ['ip', 'mac', 'vendor']

        # Объединяем src и dst в один DataFrame
        unique_all = pd.concat([unique_src, unique_dst], ignore_index=True)

        # Удаляем дубликаты по всем трем колонкам (ip + mac + vendor)
        unique_all = unique_all.drop_duplicates()

        # Сортируем по ip
        unique_all = unique_all.sort_values(by='ip').reset_index(drop=True)

        # Объединяем обе колонки в одну
        uniq_vendor = pd.concat([df['src.vendor'], df['dst.vendor']], ignore_index=True)
        # Удаляем дубликаты
        uniq_vendor = uniq_vendor.drop_duplicates().reset_index(drop=True)
    else:
        unique_all = None
        uniq_vendor = None
    return unique_all, uniq_vendor


if select_folder != None:
    # get data zeek
    folder_tshark = Path(f"{LOG_DIR}/{select_folder}/tshark/")

    ipv4_dialog, uniq_vendor = read_source(
        folder_tshark / "ipv4_dialog.csv", get_ip_dialog, folder_tshark, default=(None, None)
    )
    if ipv4_dialog is not None and uniq_vendor is not None:
        kpi_strip([
            {"label": "IP + MAC", "value": len(ipv4_dialog), "meta": "уникальных записей"},
            {"label": "Производители MAC", "value": len(uniq_vendor), "meta": "уникальных"},
        ])
        with st.container(border=True):
            section("IP-адреса и MAC")
            st.dataframe(ipv4_dialog, hide_index=True)
        with st.container(border=True):
            section("Производители MAC")
            st.dataframe(uniq_vendor, hide_index=True)
    else:
        st.info("Данные об узлах не найдены.", icon=":material/inbox:")
