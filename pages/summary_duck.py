import ipaddress
import json
import os
import re
import subprocess
from pathlib import Path

import geoip2.database
import pandas as pd
import plotly.express as px
import streamlit as st
from streamlit_echarts import st_echarts

import duckdb


LOG_DIR = Path("data")
from suricata_alerts import group_suricata_alerts
from analysis_ui import investigation_filters, read_source, select_analysis
from analysis_summary import search_public_ip
from investigation import ALERT_GROUP_FIELDS
from ui_theme import apply_theme, chart_theme, section, status_badge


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


def ndpi_protocol_pie(protocols):
    chart = chart_theme()
    tokens = chart["tokens"]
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
        if chart["plotly_template"] is not None:
            fig.update_layout(template=chart["plotly_template"])
        fig.update_layout(margin=dict(l=0, r=0, t=30, b=0))
        fig.update_xaxes(type="log")
        fig.update_xaxes(visible=False)  # скрыть вообще всё на оси X
        fig.update_layout(yaxis={"categoryorder": "total ascending"})
        fig.update_traces(textposition="outside", marker_color=chart["palette"][0])
        st.plotly_chart(fig, width="stretch", config={"displayModeBar": False})

    else:
        echarts = chart["echarts"]
        options_ndpi = {
            **echarts,
            "title": {**echarts["title"], "text": "nDPI", "subtext": "", "left": "right"},
            "tooltip": {**echarts["tooltip"], "trigger": "item"},
            "legend": {
                **echarts["legend"],
                "orient": "vertical",
                "left": "left",
                "textStyle": echarts["legend"]["textStyle"],
            },
            "series": [
                {
                    "name": "flows",
                    "type": "pie",
                    "radius": "70%",
                    "avoidLabelOverlap": True,
                    "itemStyle": {
                        "borderRadius": 10,
                        "borderColor": tokens["surface"],
                        "borderWidth": 2,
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
        st_echarts(options=options_ndpi, height=height)


def zeek_get_alerts(folder):
    intel_file = Path(f"{folder}/intel.log")
    if intel_file.is_file():
        query = f"""
            SELECT
                any_value("id.orig_h")           AS orig_h,
                any_value("id.orig_p")           AS orig_p,
                any_value("id.resp_h")           AS resp_h,
                any_value("id.resp_p")           AS resp_p,
                "seen.indicator"                 AS indicator,
                any_value("seen.indicator_type") AS indicator_type,
                any_value(sources)               AS sources,
                COUNT(*)                         AS count
            FROM read_json('{intel_file}')
            GROUP BY "seen.indicator"
        """
        try:
            df = duckdb.sql(query).df()
            return df
        except Exception as ex:
            print(ex)
            return None

    else:
        return None


def select_all_from_parquet(file):
    with duckdb.connect() as db:
        return db.execute("SELECT * FROM read_parquet(?)", [str(file)]).df()


def json_query(path, sql="SELECT * FROM read_json(?, format = 'newline_delimited')", *params):
    with duckdb.connect() as db:
        return db.execute(sql, [str(path), *params]).df()


def show_table(label, data):
    if data is not None and not data.empty:
        with st.container(border=True):
            section(label)
            st.dataframe(data, hide_index=True)


def uniq_col(file, col):
    if file.is_file():
        query = f"""
            SELECT DISTINCT
            {col}
            FROM read_parquet('{file}')
        """
        try:
            df = duckdb.sql(query).df()
            return df
        except Exception as ex:
            print(ex)
            return None

    else:
        return None


# ========= MAIN ===============
st.set_page_config(layout="wide")
apply_theme()
select_folder = select_analysis(LOG_DIR, "Сводка")


if select_folder != None:
    folder_zeek = Path(f"{LOG_DIR}/{select_folder}/zeek/")

    suricata_file = f"{LOG_DIR}/{select_folder}/suricata/eve.json"
    tab_ndpi, tab_suricata, tab_network, tab_files, tab_anomalies = st.tabs(
        ["nDPI", "Suricata / Zeek", "Сеть и DNS", "Файлы", "Аномалии"]
    )

    filters = None
    df_suricata_uniq_alert = None
    zeek_intel = None
    suricata_details = None
    dns = None
    public_ip = None
    ftp = None
    http_files = None
    protocols = None
    ndpi_df = None
    infected_files = None

    with tab_suricata:
        filters = investigation_filters(
            "summary", select_folder, "Фильтры алертов Suricata", expander=True
        )
        df_suricata_uniq_alert = (
            read_source(suricata_file, lambda path: group_suricata_alerts(path, filters))
            if filters is not None else None
        )
        if df_suricata_uniq_alert is not None:
            # Запрос сортирует по severity, поэтому для SID остаётся самая критичная группа.
            sid_table = (
                df_suricata_uniq_alert[["signature_id", "alert.signature", "alert.severity", "count"]]
                .dropna(subset=["signature_id"])
                .assign(count=lambda groups: groups.groupby("signature_id")["count"].transform("sum"))
                .drop_duplicates(subset=["signature_id"])
                .rename(columns={
                    "signature_id": "sid",
                    "alert.severity": "severity",
                    "count": "Количество",
                })
            )
            show_table("Уникальные SID", sid_table)

            section("Алерты Suricata")
            st.badge(
                f"Групп алертов: {len(df_suricata_uniq_alert)}",
                icon=":material/notifications:",
                color="blue",
            )
            st.caption(
                "Группы алертов по адресам, портам, протоколам и ID сигнатуры"
            )
            selected_group = st.dataframe(
                df_suricata_uniq_alert,
                hide_index=True,
                height=600,
                key=f"alert_groups:{select_folder}:{filters}",
                on_select="rerun",
                selection_mode="single-row",
            )
            if selected_group.selection.rows and st.button("Открыть события группы"):
                group = df_suricata_uniq_alert.iloc[selected_group.selection.rows[0]].to_dict()
                st.session_state[f"alert_group:{select_folder}"] = {
                    name: group[name] if pd.notna(group[name]) else None for name in ALERT_GROUP_FIELDS
                }
                st.switch_page("pages/logs.py")

        # ZEEK
        zeek_intel = read_source(folder_zeek / "intel.log", zeek_get_alerts, folder_zeek)
        if zeek_intel is not None:
            section("IOC Zeek")
            st.badge(
                f"Уникальных IOC: {len(zeek_intel)}",
                icon=":material/verified_user:",
                color="blue",
            )
            st.caption(
                "Уникальные алерты Zeek IOC, сгруппированные по seen.indicator"
            )
            st.dataframe(zeek_intel)

    with tab_network:
        with st.container(border=True):
            section("DNS")
            dns_uniq_parquet = Path(f"{LOG_DIR}/{select_folder}/summary/uniq_dns.parquet")
            if dns_uniq_parquet.is_file():
                dns = read_source(dns_uniq_parquet, select_all_from_parquet)
            else:
                dns = read_source(folder_zeek / "dns.log", lambda path: json_query(path, """
                    SELECT DISTINCT query, qtype_name, rcode_name, array_to_string(answers, ', ') AS answers
                    FROM read_json(?, columns = {query: 'VARCHAR', qtype_name: 'VARCHAR',
                        rcode_name: 'VARCHAR', answers: 'VARCHAR[]'})
                """))
            if dns is not None:
                st.badge(
                    f"DNS-имена: {len(dns)}",
                    icon=":material/dns:",
                    color="blue",
                )
                st.caption("Уникальные доменные имена (query + qtype_name + rcode_name)")
                st.dataframe(dns, hide_index=True)

        with st.container(border=True):
            section("Публичные IP")
            public_ip_parquet = Path(f"{LOG_DIR}/{select_folder}/summary/public_ip.parquet")
            if public_ip_parquet.is_file():
                public_ip = read_source(public_ip_parquet, select_all_from_parquet)
            else:
                public_ip = read_source(folder_zeek / "conn.log", lambda path: search_public_ip(
                    json_query(path, """
                        SELECT DISTINCT unnest(["id.orig_h", "id.resp_h"]) AS ip
                        FROM read_json(?, columns = {"id.orig_h": 'VARCHAR', "id.resp_h": 'VARCHAR'})
                    """)["ip"].dropna()
                ))
            if public_ip is not None:
                st.badge(
                    f"Публичные IP: {len(public_ip)}",
                    icon=":material/public:",
                    color="blue",
                )
                st.caption("Уникальные публичные IP-адреса, GeoLite2")
                st.dataframe(public_ip, hide_index=True)

    with tab_files:
        # clamAV
        clamAV_log = f"{LOG_DIR}/{select_folder}/clamav.log"
        clamAV_log_file = Path(clamAV_log).is_file()
        with st.container(border=True):
            section("ClamAV")
            if clamAV_log_file:
                with open(clamAV_log, 'r', encoding='utf-8') as f:
                    content = f.read()
                infected = next((line for line in content.splitlines()
                                 if line.startswith("Infected files:")), None)
                if infected is not None:
                    infected_count = infected.partition(":")[2].strip()
                    if infected_count.isdecimal():
                        infected_files = int(infected_count)
                    status_badge(
                        "complete" if infected_count == "0" else "threat",
                        f"Заражённые файлы: {infected_count}",
                    )

                with st.expander("Сводка ClamAV", icon=":material/security:", expanded=False):
                    results, marker, totals = content.partition("----------- SCAN SUMMARY -----------")
                    visible = "".join(
                        line for line in results.splitlines(keepends=True)
                        if not line.rstrip().endswith((": OK", ": Empty file"))
                    )
                    st.code(visible + marker + totals, language='text')
            else:
                st.caption("Журнал ClamAV не найден.")

        http_files_parquet = Path(f"{LOG_DIR}/{select_folder}/summary/http_files.parquet")
        files_log = folder_zeek / "files.log"
        file_protocols = read_source(files_log, lambda path: json_query(path, """
            SELECT DISTINCT source FROM read_json(?, columns = {source: 'VARCHAR'})
        """))
        if file_protocols is not None and "FTP_DATA" in file_protocols["source"].values:
            ftp = read_source(folder_zeek / "ftp.log", lambda path: json_query(path, """
                SELECT ftp.*, files.analyzers, files.duration, files.sha1
                FROM read_json(?) AS ftp
                JOIN read_json(?, columns = {fuid: 'VARCHAR', source: 'VARCHAR', analyzers: 'VARCHAR[]',
                     duration: 'DOUBLE', sha1: 'VARCHAR'}) AS files USING (fuid)
                WHERE files.source = 'FTP_DATA'
            """, str(files_log)))
            show_table("Файлы FTP", ftp)
        http_files = read_source(http_files_parquet, select_all_from_parquet)
        if http_files is None and file_protocols is not None and "HTTP" in file_protocols["source"].values:
            http_files = read_source(folder_zeek / "http.log", lambda path: json_query(path, """
                WITH http AS (
                    SELECT h.* EXCLUDE (resp_fuids, resp_mime_types, filename),
                           unnest(resp_fuids) AS fuid, unnest(resp_mime_types) AS mime_type,
                           unnest(CASE WHEN json_type(filename) = 'ARRAY' THEN filename::VARCHAR[]
                                       WHEN filename IS NOT NULL THEN [json_extract_string(filename, '$')] END)
                               AS file_name,
                           'download' AS direction
                    FROM read_json(?, columns = {"id.orig_h": 'VARCHAR', "id.resp_h": 'VARCHAR',
                        "id.resp_p": 'INTEGER', method: 'VARCHAR', host: 'VARCHAR', uri: 'VARCHAR',
                        status_code: 'INTEGER', resp_fuids: 'VARCHAR[]', resp_mime_types: 'VARCHAR[]',
                        filename: 'JSON'}) h
                    UNION ALL
                    SELECT h.* EXCLUDE (orig_fuids, orig_mime_types, orig_filenames),
                           unnest(orig_fuids) AS fuid, unnest(orig_mime_types) AS mime_type,
                           unnest(CASE WHEN json_type(orig_filenames) = 'ARRAY' THEN orig_filenames::VARCHAR[]
                                       WHEN orig_filenames IS NOT NULL THEN [json_extract_string(orig_filenames, '$')] END)
                               AS file_name,
                           'upload' AS direction
                    FROM read_json(?, columns = {"id.orig_h": 'VARCHAR', "id.resp_h": 'VARCHAR',
                        "id.resp_p": 'INTEGER', method: 'VARCHAR', host: 'VARCHAR', uri: 'VARCHAR',
                        status_code: 'INTEGER', orig_fuids: 'VARCHAR[]', orig_mime_types: 'VARCHAR[]',
                        orig_filenames: 'JSON'}) h
                )
                SELECT http.*, files.analyzers, files.duration, files.sha1
                FROM http JOIN read_json(?, columns = {fuid: 'VARCHAR', source: 'VARCHAR',
                    analyzers: 'VARCHAR[]', duration: 'DOUBLE', sha1: 'VARCHAR'}) AS files USING (fuid)
                WHERE files.source = 'HTTP'
            """, str(path), str(files_log)))
        if http_files is not None:
            with st.container(border=True):
                section("Файлы HTTP")
                st.badge("MIME-типы HTTP", icon=":material/local_offer:", color="orange")
                st.write(", ".join(map(str, http_files["mime_type"].drop_duplicates().tolist())))
                st.badge(
                    f"Файлы HTTP: {len(http_files)}",
                    icon=":material/folder:",
                    color="blue",
                )
                st.dataframe(http_files, hide_index=True)

        suricata_details = read_source(suricata_file, lambda path: json_query(path, """
            SELECT json, json_extract_string(json, 'event_type') AS event_type
            FROM read_ndjson_objects(?)
            WHERE json_extract_string(json, 'event_type') IN ('fileinfo', 'anomaly')
        """))
        if suricata_details is not None:
            events = suricata_details.loc[suricata_details["event_type"] == "fileinfo", "json"]
            if not events.empty:
                with st.expander("Файлы Suricata", icon=":material/description:", expanded=False):
                    st.dataframe(pd.json_normalize(events.map(json.loads)), hide_index=True)

    with tab_ndpi:
        # NDPI
        ndpi_file = Path(f"{LOG_DIR}/{select_folder}/ndpi/ndpi_summary.log")
        ndpi_json = Path(f"{LOG_DIR}/{select_folder}/ndpi/ndpi.json")
        ndpi_summary, protocols = read_source(ndpi_file, ndpi, default=(None, pd.DataFrame()))
        if not protocols.empty:
            ndpi_protocol_pie(protocols)

        ndpi_file_parquet = Path(f"{LOG_DIR}/{select_folder}/summary/ndpi_risk_session.parquet")
        ndpi_df = read_source(ndpi_file_parquet, select_all_from_parquet)
        if ndpi_df is not None:
            with st.container(border=True):
                section("Сессии nDPI с риском")
                st.badge(
                    f"Сессии nDPI с риском: {len(ndpi_df)}",
                    icon=":material/warning_amber:",
                    color="orange",
                )
                st.dataframe(ndpi_df, hide_index=True)
        elif not ndpi_file_parquet.is_file():
            show_table("Сессии nDPI", read_source(ndpi_json, lambda path: json_query(path, """
                SELECT vlan_id, src_ip, dest_ip, src_port, dst_port, proto AS "L3-L4", duration,
                       ndpi->>'proto' AS ndpi_proto, ndpi->>'proto_by_ip' AS proto_by_ip,
                       coalesce(array_to_string(list_transform(json_keys(ndpi->'flow_risk'),
                           key -> json_extract_string(json_extract(ndpi->'flow_risk', key), 'risk')),
                           ', '), 'None') AS risks
                FROM read_json(?, columns = {vlan_id: 'INTEGER', src_ip: 'VARCHAR', dest_ip: 'VARCHAR',
                    src_port: 'INTEGER', dst_port: 'INTEGER', proto: 'VARCHAR', duration: 'DOUBLE', ndpi: 'JSON'})
            """)))

    with tab_anomalies:
        if suricata_details is not None:
            events = suricata_details.loc[suricata_details["event_type"] == "anomaly", "json"]
            show_table("Аномалии Suricata", pd.json_normalize(events.map(json.loads)))
        show_table("Аномалии Zeek", read_source(folder_zeek / "weird.log", json_query))

else:
    pass
