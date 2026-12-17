import json
import os
import re
import subprocess
from pathlib import Path

import pandas as pd
import plotly.express as px
import streamlit as st
from streamlit_echarts import st_echarts

LOG_DIR = Path("data")
from analysis_summary import search_public_ip
from suricata_alerts import group_suricata_alerts
from analysis_ui import read_source, select_analysis
from ui_theme import apply_theme

# берем файл и возвращаем DF


def suricata_get_df(file):
    # если eve.json ceществует
    if Path(file).is_file():
        # Читаем eve.json построчно
        data = []
        df_alert = []
        uniq_alert = []

        severity_counts = []

        with open(file) as f:
            for line in f:
                data.append(json.loads(line))

        # # Превращаем в DataFrame
        df = pd.json_normalize(data)  # нормализует вложенные поля
        # делаем только алерты
        # df_alert = df[df["event_type"] == "alert"].copy()

        cols = [
            "timestamp",
            "src_ip",
            "src_port",
            "dest_ip",
            "dest_port",
            "proto",
            "app_proto",
            "alert.signature",
            "alert.category",
            "alert.severity",
            "alert.signature_id",
            "payload",
        ]
        # Если в сурикате нет такой создатим и напишем пустое значение
        # for c in cols:
        #     if c not in df_alert.columns:
        #         df_alert[c] = ""

        # df_alert = df_alert[cols].reset_index(drop=True)
        # Количество алертов в зависимости от критичности
        # severity_counts = df_alert["alert.severity"].value_counts().sort_index()

        # Уникальные алерты с критичность 3
        # uniq_alert = df_alert[['src_ip', 'src_port',
        #                    'dest_ip', 'dest_port', 'proto', 'app_proto', 'alert.signature']].drop_duplicates().reset_index(drop=True)

        return df  # , df_alert, severity_counts, uniq_alert
    else:
        return None


# ZEEK DNS IP
def zeek(folder):
    # ZEEK
    uniq_ip = []
    uniq_dns = []
    conn_log = Path(f"{folder}/conn.log")
    dns_log = Path(f"{folder}/dns.log")
    if conn_log.is_file():
        with open(conn_log) as f:
            data = []
            for line in f:
                data.append(json.loads(line))
        df = pd.json_normalize(data)
        uniq_ip = pd.unique(df[["id.orig_h", "id.resp_h"]].values.ravel())
    else:
        uniq_ip = None

    if dns_log.is_file():
        with open(dns_log) as f:
            data = [json.loads(line) for line in f]  # список словарей
        df = pd.json_normalize(data)

        # Все поля, которые нас интересуют
        target_cols = ["query", "qtype_name", "rcode_name", "answers"]

        # Для каждого столбца, если его нет в DataFrame – добавляем с NaN
        df = df.reindex(columns=target_cols)
        if "answers" in df.columns:
            df["answers"] = df["answers"].apply(
                lambda x: ", ".join(x) if isinstance(x, list) else x
            )

        # Теперь берём только нужные колонки и убираем дубликаты по ним
        uniq_dns = df[target_cols].drop_duplicates()

    else:
        uniq_dns = None
    return uniq_ip, uniq_dns


# zeek intel alerts
def zeek_get_alerts(folder):
    zeek_alerts = []
    intel_file = Path(f"{folder}/intel.log")
    if intel_file.is_file():
        with open(intel_file) as f:
            data = []
            for line in f:
                data.append(json.loads(line))
        zeek_alerts = pd.json_normalize(data)
        return zeek_alerts
    else:
        return None


# ndpix
def ndpi(file):
    lines = file.read_text(errors="ignore").splitlines()
    lines = lines[12:]

    protocols = []
    in_detected = False

    for line in lines:
        if "Detected protocols:" in line:
            in_detected = True
            continue

        if in_detected:
            if not line.strip():  # пустая строка - конец секции
                break

            match = re.search(r"^\s*(\S+).*\bflows:\s+(\d+)", line)
            if match:
                protocol = match.group(1)
                flows = int(match.group(2))
                protocols.append({"protocol": protocol, "flows": flows})

    # Search public IP
    df_protocols = pd.DataFrame(protocols)

    return lines, df_protocols


# ndpi json summary.
def ndpi_log(file):
    data = []

    if Path(file).is_file():
        with open(file) as f:
            lines = f.readlines()
            for line in lines:
                data.append(json.loads(line))
        rows = []
        for flow in data:
            row = {}

            row["vlan_id"] = flow.get("vlan_id", 0)
            row["src_ip"] = flow.get("src_ip", 0)
            row["dest_ip"] = flow.get("dest_ip", 0)
            row["src_port"] = flow.get("src_port", 0)
            row["dst_port"] = flow.get("dst_port", 0)
            row["L3-L4"] = flow.get("proto", "N/A")
            row["duration"] = flow.get("duration", 0)

            # xfer (если есть)
            # xfer = flow.get('xfer', {})
            # row['direction'] = xfer.get('data_ratio_str', 'N/A')
            # row['src2dst_bytes'] = xfer.get('src2dst_bytes', 0)
            # row['dst2src_bytes'] = xfer.get('dst2src_bytes', 0)
            # row['src2dst_packets'] = xfer.get('src2dst_packets', 0)
            # row['dst2src_packets'] = xfer.get('dst2src_packets', 0)

            # ndpi (если есть)
            ndpi = flow.get("ndpi", {})
            row["ndpi_proto"] = ndpi.get("proto", "Unknown")
            row["proto_by_ip"] = ndpi.get("proto_by_ip", "Unknown")
            # row['breed'] = ndpi.get('breed', 'Unknown')
            # row['encrypted'] = 'Yes' if ndpi.get('encrypted', 0) else 'No'

            # flow_risk (если есть)
            flow_risk = ndpi.get("flow_risk", {})
            if flow_risk:
                risk_names = [flow_risk[r].get("risk", "Unknown") for r in flow_risk]
                row["risks"] = ", ".join(risk_names)
            else:
                row["risks"] = "None"

            rows.append(row)
        df = pd.DataFrame(rows)  # .sort_values(by=["src_ip"])
        return df


# Public IP
def ndpi_protocol_pie(protocols, col):
    # DPI Protocols
    height = "400px"
    protocols_sorted = protocols.sort_values("flows", ascending=True)

    if len(protocols) > 10:
        height = "600px"
        fig = px.bar(
            protocols.sort_values("flows"),
            y="protocol",
            x="flows",
            orientation="h",
            title="nDPI",
            height=600,
            text_auto=True,
        )
        fig.update_layout(margin=dict(l=0, r=0, t=30, b=0))
        fig.update_xaxes(type="log")
        fig.update_xaxes(visible=False)  # скрыть вообще всё на оси X
        fig.update_layout(yaxis={"categoryorder": "total ascending"})
        fig.update_traces(textposition="outside")
        with col1:
            st.plotly_chart(fig, width="stretch", config={"displayModeBar": False})

    else:
        options_ndpi = {
            "title": {"text": "nDPI", "subtext": "", "left": "right"},
            "tooltip": {"trigger": "item"},
            "legend": {
                "orient": "vertical",
                "left": "left",
            },
            "series": [
                {
                    "name": "flows",
                    "type": "pie",
                    "radius": "70%",
                    "avoidLabelOverlap": True,
                    "itemStyle": {
                        "borderRadius": 10,
                        "borderColor": "#fff",
                        "borderWidth": 2,
                    },
                    # "label": {"show": True, "position": "center"},
                    "emphasis": {
                        "label": {"show": True, "fontSize": 40, "fontWeight": "bold"}
                    },
                    "labelLine": {"show": True},
                    "data": [
                        {"value": row["flows"], "name": f"{(row['protocol'])}"}
                        for _, row in protocols_sorted.iterrows()
                    ],
                    "emphasis": {
                        "itemStyle": {
                            "shadowBlur": 10,
                            "shadowOffsetX": 0,
                            "shadowColor": "rgba(0, 0, 0, 0.5)",
                        }
                    },
                }
            ],
            "backgroundColor": "rgba(0, 0, 0, 0)",  # Transparent background
        }
        with col:
            st_echarts(options=options_ndpi, height=height)


# suricata Files
def suricata_get_fileinfo(suricata_df):
    fileinfo = []
    # копируем только алерты
    fileinfo = (
        suricata_df[suricata_df["event_type"] == "fileinfo"]
        .copy()
        .reset_index(drop=True)
    )
    fileinfo.dropna(how="all", axis=1, inplace=True)
    if fileinfo.empty:
        return None
    return fileinfo


# suricata anamoly
def suricata_get_anomaly(suricata_df):
    anomaly = []
    # копируем только алерты
    anomaly = (
        suricata_df[suricata_df["event_type"] == "anomaly"]
        .copy()
        .reset_index(drop=True)
    )
    anomaly.dropna(how="all", axis=1, inplace=True)
    if anomaly.empty:
        return None
    return anomaly


# suricata Alers
def suricata_get_alert_counts(suricata_df):
    alerts = suricata_df.loc[suricata_df["event_type"] == "alert"]
    if alerts.empty or "alert.severity" not in alerts:
        return None
    return alerts["alert.severity"].value_counts().sort_index().to_frame().reset_index()


def suricata_pie(suricata_alerts_count, col):

    severity_colors = {
        1: "#ff4444",
        2: "#ffaa44",
        3: "#44aaff",
    }

    options_suricata = {
        "title": {"text": "suricata alert", "subtext": "", "left": "right"},
        "tooltip": {"trigger": "item"},
        "legend": {
            "orient": "vertical",
            "left": "left",
        },
        "series": [
            {
                "name": "count",
                "type": "pie",
                # "radius": ["40%", "70%"],
                "radius": "70%",
                "avoidLabelOverlap": False,
                "itemStyle": {
                    "borderRadius": 10,
                    "borderColor": "#fff",
                    "borderWidth": 2,
                },
                # "label": {"show": True, "position": "center"},
                "emphasis": {
                    "label": {"show": True, "fontSize": 40, "fontWeight": "bold"}
                },
                "labelLine": {"show": True},
                "data": [
                    {
                        "value": row["count"],
                        "name": f"Severity {int(row['alert.severity'])}",
                        "itemStyle": {
                            "color": severity_colors.get(
                                int(row["alert.severity"]), "#999999"
                            )
                        },
                    }
                    for _, row in suricata_alerts_count.iterrows()
                ],
                "color": ["#ff4444", "#ffaa44", "#44aaff"],
                "emphasis": {
                    "itemStyle": {
                        "shadowBlur": 10,
                        "shadowOffsetX": 0,
                        "shadowColor": "rgba(0, 0, 0, 0.5)",
                    }
                },
            }
        ],
        "backgroundColor": "rgba(0, 0, 0, 0)",  # Transparent background
    }

    with col:
        st_echarts(options=options_suricata, height="400px")

    # st.dataframe(
    #     suricata_alert_count,
    #     height=400,
    # )


# files + http.log Скачан c cервера GET
def http_files(folder_zeek):

    http_cols = [
        "id.orig_h",
        "id.resp_h",
        "id.resp_p",
        "method",
        "host",
        "uri",
        "status_code",
        "filename",
        "resp_mime_types",
        "resp_fuids",
    ]
    files_coils_http = ["source", "analyzers", "duration", "sha1", "fuid"]
    # if 'HTTP' in uniq_protos.values:
    path = f"{folder_zeek}/http.log"
    if Path(path).is_file():
        # Создаем DF для http.log
        with open(path, "r") as f:
            data = [json.loads(line.strip()) for line in f if line.strip()]
        # Создаём DataFrame
        df_http_log = pd.DataFrame(data)
        # resp_fuids в http храниться  в виде списка. exlode его разворачивает и дропаем все resp_fuids в которых нету значений.
        df_http_log = df_http_log.explode("resp_fuids").dropna(subset=["resp_fuids"])
        # оставляем только нужные данные а http.logs .reindex это если не все поля присуствуют в логе
        df_http_log = df_http_log.reindex(columns=http_cols)
        # берём только HTTP из files.log и сразу отшибаем не нужные столбцы
        df_files_http = df_files[df_files["source"] == "HTTP"].reindex(
            columns=files_coils_http
        )

        # делаем join
        result_df = df_http_log.merge(
            df_files_http, left_on="resp_fuids", right_on="fuid", how="inner"
        )
        result_df.drop(columns=["resp_fuids"], inplace=True)
        uniq_mime_type = result_df["resp_mime_types"].explode().unique()
        st.badge(f"http Zeek GET: {len(result_df)}")
        st.badge("http uniq mime types:", color="orange")
        st.write("\n".join([f"•{mime} " for mime in uniq_mime_type]))
        st.dataframe(result_df)


# files + http.log Загружен на сервера POST
def http_files_post(folder_zeek):

    http_cols = [
        "id.orig_h",
        "id.resp_h",
        "id.resp_p",
        "method",
        "host",
        "uri",
        "status_code",
        "orig_mime_types",
        "orig_fuids",
        "orig_filenames",
    ]
    files_coils_http = ["source", "analyzers", "duration", "sha1", "fuid"]
    # if 'HTTP' in uniq_protos.values:
    path = f"{folder_zeek}/http.log"
    if Path(path).is_file():
        # Создаем DF для http.log
        with open(path, "r") as f:
            data = [json.loads(line.strip()) for line in f if line.strip()]
        # Создаём DataFrame
        df_http_log = pd.DataFrame(data)

        if "orig_fuids"  in df_http_log.columns: #df_http_log["orig_fuids"] = None
            # orig_fuids в http храниться  в виде списка. exlode его разворачивает и дропаем все orig_fuids в которых нету значений.
            df_http_log = df_http_log.explode("orig_fuids").dropna(subset=["orig_fuids"])
            # оставляем только нужные данные а http.logs .reindex это если не все поля присуствуют в логе
            df_http_log = df_http_log.reindex(columns=http_cols)
            # берём только HTTP из files.log и сразу отшибаем не нужные столбцы
            df_files_http = df_files[df_files["source"] == "HTTP"].reindex(
                columns=files_coils_http
            )

            # делаем join
            result_df = df_http_log.merge(
                df_files_http, left_on="orig_fuids", right_on="fuid", how="inner"
            )
            result_df.drop(columns=["orig_fuids"], inplace=True)
            uniq_mime_type = result_df["orig_mime_types"].explode().unique()
            st.badge(f"http Zeek POST: {len(result_df)}")
            st.badge("http uniq mime types:", color="orange")
            st.write("\n".join([f"•{mime} " for mime in uniq_mime_type]))
            st.dataframe(result_df)



# files + ftp.log
def ftp_files(folder_zeek):

    ftp_cols = [
        "id.orig_h",
        "id.resp_h",
        "id.resp_p",
        "user",
        "password",
        "command",
        "reply_msg",
        "arg",
        "mime_type",
        "fuid",
    ]
    files_coils_http = ["source", "analyzers", "duration", "sha1", "fuid"]
    path = f"{folder_zeek}/ftp.log"
    if Path(path).is_file():
        # Создаем DF для ftp.log
        with open(path, "r") as f:
            data = [json.loads(line.strip()) for line in f if line.strip()]
        # Создаём DataFrame
        df_ftp_log = pd.DataFrame(data)
        # оставляем только нужные данные а ftp.logs .reindex это если не все поля присуствуют в логе  и дропаем строки если нет fuid
        df_ftp_log = df_ftp_log.reindex(columns=ftp_cols).dropna(subset=["fuid"])
        # берём только ftp из files.log и сразу отшибаем не нужные столбцы
        df_files_http = df_files[df_files["source"] == "FTP_DATA"].reindex(
            columns=files_coils_http
        )
        # делаем join
        result_df = df_ftp_log.merge(
            df_files_http, left_on="fuid", right_on="fuid", how="inner"
        )
        uniq_mime_type = result_df["mime_type"].explode().unique()
        st.badge(f"ftp Zeek: {len(result_df)}")
        st.badge("http uniq mime types:", color="orange")
        st.write("\n".join([f"• {mime} " for mime in uniq_mime_type]))
        st.dataframe(result_df)


# ========= MAIN ===============
st.set_page_config(layout="wide")
apply_theme()
select_folder = select_analysis(LOG_DIR, "Сводка")


if select_folder != None:
    # get data zeek
    folder_zeek = Path(f"{LOG_DIR}/{select_folder}/zeek/")
    ip_addrs, dns = read_source(folder_zeek, zeek, default=(None, None))

    # ndpi
    ndpi_file = Path(f"{LOG_DIR}/{select_folder}/ndpi/ndpi_summary.log")
    ndpi_json = Path(f"{LOG_DIR}/{select_folder}/ndpi/ndpi.json")
    ndpi_summary, protocols = read_source(ndpi_file, ndpi, default=(None, pd.DataFrame()))

    # get data suricata
    suricata_file = f"{LOG_DIR}/{select_folder}/suricata/eve.json"
    suricata_df = read_source(suricata_file, suricata_get_df)

    st.subheader(f"Summary pcap: {st.session_state.key}")
    st.html("<hr></hr>")
    (
        col1,
        col2,
    ) = st.columns(2, border=True)

    # cтроим пирог протоколов
    if not protocols.empty:
        ndpi_protocol_pie(protocols, col1)

    # если датасет не пустой, и если если есть алерты строим пирог сурикаты
    if suricata_df is not None:
        fileinfo = suricata_get_fileinfo(suricata_df)
        suricata_anomaly = suricata_get_anomaly(suricata_df)
        suricata_alerts_count = suricata_get_alert_counts(suricata_df)
        uniq_alert = read_source(suricata_file, group_suricata_alerts)
        if suricata_alerts_count is not None:
            suricata_pie(suricata_alerts_count, col2)
        if uniq_alert is not None and not uniq_alert.empty:
            st.badge(f"uniq suricata alert: {len(uniq_alert)}")
            st.caption(
                "Группы алертов по адресам, портам, протоколам и ID сигнатуры"
            )
            st.dataframe(
                uniq_alert,
                hide_index=True,

            )
        else:
            with col2:
                st.markdown(
                    "<div style='text-align: center;'>suricata no alerts</div>",
                    unsafe_allow_html=True,
                )
    else:
        fileinfo = None
        suricata_anomaly = None
        with col2:
            st.markdown(
                "<div style='text-align: center;'>suricata no alerts</div>",
                unsafe_allow_html=True,
            )

    # zeel IOC

    zeek_intel = read_source(folder_zeek / "intel.log", zeek_get_alerts, folder_zeek)
    if zeek_intel is not None:
        st.badge(f"Zeek IOC alert: {len(zeek_intel)}")
        st.dataframe(zeek_intel)

    (
        col1_dns,
        col2_public_ip,
    ) = st.columns(2, border=True)
    # DNS UNIQ
    if dns is not None:
        with col1_dns:
            st.badge(f"DNS: {len(dns)}")
            st.caption("Уникальны доменные имена  (query + qtype_name + rcode_name)")
            st.dataframe(dns, hide_index=True)

    # Public IP

    if ip_addrs is not None:
        df_public_ip = read_source(Path("db/GeoLite2-City.mmdb"),
                                   lambda _: search_public_ip(ip_addrs))
        if df_public_ip is not None and not df_public_ip.empty:
            with col2_public_ip:
                st.badge(f"Public IP: {len(df_public_ip)}")
                st.caption("Уникальные публичные IP адресса, GeoLite2 ")
                st.dataframe(df_public_ip, hide_index=True)

    # =================== ФАЙЛЫ =====================

    # Ищем Файлы
    files_log = f"{folder_zeek}/files.log"

    if Path(files_log).is_file() or fileinfo is not None:
        st.header("Файлы")
        st.html("<hr></hr>")

        if Path(files_log).is_file():

            with open(files_log, "r") as f:
                data = [json.loads(line.strip()) for line in f if line.strip()]
            # Создаём DataFrame
            df_files = pd.DataFrame(data)
            uniq_protos = df_files["source"].drop_duplicates().reset_index(drop=True)
            st.badge(
                f"zeek протоколы в которых найдены файлы: {uniq_protos.values}",
                color="green",
            )
            st.caption("Файлы из Zeek files.log с данными из http/ftp")
            st.caption(
                "Eсли таблица есть но emty значит в файле files.log есть запись, но в файле протокола нет записи о файле."
            )

            if "HTTP" in uniq_protos.values:
                http_files(folder_zeek)
                http_files_post(folder_zeek)
            if "FTP_DATA" in uniq_protos.values:
                ftp_files(folder_zeek)

        # Суриката файлы
        with st.expander("suricata fileinfo", expanded=False):

            if fileinfo is not None:
                st.badge(
                    f"suricata протоколы в которых найдены файлы: {fileinfo['app_proto'].drop_duplicates().reset_index(drop=True).values}",
                    color="green",
                )
                st.badge(f"suricata  fileinfo: {len(fileinfo)}")
                st.dataframe(fileinfo)



    # clamAV
    st.header("clamAV")
    st.html("<hr></hr>")
    clamAV_log = f"{LOG_DIR}/{select_folder}/clamav.log"
    clamAV_log_file = Path(clamAV_log).is_file()
    if clamAV_log_file:
        with open(clamAV_log, 'r', encoding='utf-8') as f:
            content = f.read()

        with st.expander("clamAV summary", expanded=False):
            results, marker, totals = content.partition("----------- SCAN SUMMARY -----------")
            visible = "".join(
                line for line in results.splitlines(keepends=True) if not line.rstrip().endswith(": OK")
            )
            st.code(visible + marker + totals, language='text')



    ndpi_json_session = read_source(ndpi_json, ndpi_log)
    if ndpi_json_session is not None:
        st.header("nDPI Risk sessions ")
        st.badge(f"{len(ndpi_json_session)}")
        st.html("<hr></hr>")
        st.dataframe(ndpi_json_session)






    # Ищем Аномалии
    weird_log = f"{folder_zeek}/weird.log"

    if Path(weird_log).is_file() or suricata_anomaly is not None:
        st.header("Аномалии")
        st.html("<hr></hr>")
        if Path(weird_log).is_file():
            with open(weird_log, "r") as f:
                data = [json.loads(line.strip()) for line in f if line.strip()]
            # Создаём DataFrame
            zeek_anomaly = pd.DataFrame(data)

            st.badge(f"zeek weird: {len(zeek_anomaly)}")
            st.dataframe(zeek_anomaly)

        if suricata_anomaly is not None:
            st.badge(f"suricata anomaly: {len(suricata_anomaly)}")
            st.dataframe(suricata_anomaly)


else:
    pass
