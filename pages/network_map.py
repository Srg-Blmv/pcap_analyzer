import pandas as pd
import streamlit as st
import graphviz
import duckdb
import os
from pathlib import Path
import json
from pyvis.network import Network

LOG_DIR = Path("data")
MAX_EDGES = 200
from analysis_ui import investigation_filters, read_source, select_analysis
from investigation import predicates

st.set_page_config(layout="wide")
# static Graf


def graf(connections, name, rank):
    dot = graphviz.Digraph()
    # TB = слева на право
    # LR = cверху в низ
    dot.attr(label=name, labelloc='t', rankdir=rank,  rank='same')
    for _, row in connections.iterrows():
        if len(row['id.resp_p']) > 3:
            port = (
                f"{row['id.resp_p'][:3]} + {len(row['id.resp_p'])-3} more").replace("[", "").replace("]", "")
        else:
            port = str(row['id.resp_p']).replace("[", "").replace("]", "")
        dot.edge(
            row['id.orig_h'],
            row['id.resp_h'],
            title=f"port: {port}",
            label=str(port)
        )

    return dot


# dinamic Graf
def dinamic_graf():
    net_tcp = Network(directed=True, neighborhood_highlight=True,
                      height="1000px", width="100%")

    net_udp = Network(directed=True, neighborhood_highlight=True)

#     options = {
#         "layout": {
#             "hierarchical": {
#                 "enabled": True,
#                 "direction": "UD",
#                 "sortMethod": "directed",  # СМЕНИТЕ на "hubsize" — группирует хабы, сокращает treeSpacing в широких графах
#                 "levelSeparation": 80,
#                 "nodeSpacing": 170,
#                 "treeSpacing": 140,
#                 "blockShifting": True,       # ✅ Сдвигает блоки узлов для коротких рёбер
#                 "edgeMinimization": True,    # ✅ Минимизирует длины рёбер математически
#                 "parentCentralization": True, # ✅ Централизует детей к родителям
#                 "shakeTowards": "leaves"  #  Встряхивает листья вверх, сжимая дерево
#             }
#         },
#         "edges": {
#             "length": 150,           # Фиксированная длина рёбер
#             "smooth": True
#         },
#         "nodes": {
#             "shape": "dot",
#             "size": 12,  # Уменьшаем размер узлов
#             "font": {"size": 10}  # Уменьшаем шрифт
#         },
#         "physics": {
#             "enabled": False  # Отключаем физику для стабильного иерархического вида
#         }
#     }
    options = {
        "nodes": {"shape": "dot", "size": 18, "font": {"size": 14}},
        "edges": {"font": {"size": 14}, "length": 400},
        "interaction": {"dragNodes": True},
        "physics": {"enabled": False}
        # "physics": {
        #     "barnesHut": {
        #         "theta": 0.55,
        #         "gravitationalConstant": -35100,
        #         "centralGravity": 0,
        #         "springLength": 0,
        #         "damping": 1
        #     },
        #     "maxVelocity": 125,
        #     "minVelocity": 0.75,
        #     "timestep": 1,
        #     "wind": {
        #         "y": 0.4
        #     }
        # },
        # "configure": {
        #     "enabled": True,
        #     #            "filter": ["physics"]
        # }
    }

    net_tcp.set_options(json.dumps(options))
    net_udp.set_options(json.dumps(options))

    all_ips_tcp = set(gr_tcp['id.orig_h']).union(set(gr_tcp['id.resp_h']))
    all_ips_udp = set(gr_udp['id.orig_h']).union(set(gr_udp['id.resp_h']))

    for ip in all_ips_tcp:
        net_tcp.add_node(ip, label=ip, shape="circle")

    for ip in all_ips_udp:
        net_udp.add_node(ip, label=ip, shape="circle")

    for _, row in gr_tcp.iterrows():
        if len(row['id.resp_p']) > 3:
            port = (
                f"{row['id.resp_p'][:3]} + {len(row['id.resp_p'])-3} more").replace("[", "").replace("]", "")
        else:
            port = str(row['id.resp_p']).replace("[", "").replace("]", "")

        net_tcp.add_edge(
            row['id.orig_h'],
            row['id.resp_h'],
            title=f"port: {port}",
            smooth={"type": "continuous"},  # , "roundness": 0.1},
            label=str(port),
        )

    for _, row in gr_udp.iterrows():
        if len(row['id.resp_p']) > 3:
            port = (
                f"{row['id.resp_p'][:3]} + {len(row['id.resp_p'])-3} more").replace("[", "").replace("]", "")
        else:
            port = str(row['id.resp_p']).replace("[", "").replace("]", "")

        net_udp.add_edge(
            row['id.orig_h'],
            row['id.resp_h'],
            title=f"port: {port}",
            smooth={"type": "continuous"},  # , "roundness": 0.1},
            label=str(port),
        )
    net_tcp.write_html('net_tcp_work.html')
    net_udp.write_html('net_udp_work.html')

    HtmlFile_tcp = open("net_tcp_work.html", "r", encoding="utf-8")
    HtmlFile_udp = open("net_udp_work.html", "r", encoding="utf-8")
    st.header("TCP")
    st.html("<hr></hr>")
    # , scrolling=False)
    st.components.v1.html(HtmlFile_tcp.read(), height=700)
    st.header("UDP")
    st.html("<hr></hr>")
    # , scrolling=False)
    st.components.v1.html(HtmlFile_udp.read(), height=700)


def graph_download_buttons(dot, name):
    st.download_button(
        f"Скачать {name} SVG",
        data=lambda: dot.pipe(format="svg"),
        file_name=f"{name.lower()}_network.svg",
        mime="image/svg+xml",
        on_click="ignore",
    )
    st.download_button(
        f"Скачать {name} PDF",
        data=lambda: dot.pipe(format="pdf"),
        file_name=f"{name.lower()}_network.pdf",
        mime="application/pdf",
        on_click="ignore",
    )


def connections(path, filters):
    conditions, params = predicates(
        filters, ('"id.orig_h"', '"id.resp_h"'), "proto", ("to_timestamp(ts)",),
    )
    where = "WHERE " + " AND ".join(conditions) if conditions else ""
    with duckdb.connect() as db:
        return db.execute(f"""
            SELECT DISTINCT "id.orig_h", "id.resp_h", "id.resp_p", proto
            FROM read_json(?, columns = {{"id.orig_h": 'VARCHAR', "id.resp_h": 'VARCHAR',
                "id.resp_p": 'INTEGER', proto: 'VARCHAR', ts: 'DOUBLE'}})
            {where}
        """, [str(path), *params]).df()





st.set_page_config(layout="wide")
select_folder = select_analysis(LOG_DIR)



# static_graf = st.checkbox("Static Graf", value=True)
st.caption("Если коннектов много, то отображение работает медленно и нужно использовать LR.")

if select_folder != None:
    zeek_con = Path(f'{LOG_DIR}/{select_folder}/zeek/conn.log')

    filters = investigation_filters("map", select_folder, "Фильтры карты", ("ip", "protocol", "from", "to"))
    df = read_source(zeek_con, connections, zeek_con, filters) if filters is not None else None
    if df is not None and not df.empty:
        only_ipv4 = df[
            df["id.orig_h"].str.contains(r'\.', na=False) &
            df["id.resp_h"].str.contains(r'\.', na=False)
        ]

        only_tcp = only_ipv4.loc[only_ipv4["proto"] == 'tcp']
        only_udp = only_ipv4.loc[only_ipv4["proto"] == 'udp']

        gr_tcp = only_tcp.groupby(['id.orig_h', 'id.resp_h']).agg(
            {'id.resp_p': lambda ports: sorted(ports.dropna().tolist())}).reset_index()

        gr_udp = only_udp.groupby(['id.orig_h', 'id.resp_h']).agg(
            {'id.resp_p': lambda ports: sorted(ports.dropna().tolist())}).reset_index()


        rank = st.radio(
            "направление графа",
            ["TB", "LR"],
            captions=[
                "cверху в низ",
                "слева на право"
            ],
        )


        st.caption(
            f"Связи на карте: TCP {min(len(gr_tcp), MAX_EDGES)} из {len(gr_tcp)}, "
            f"UDP {min(len(gr_udp), MAX_EDGES)} из {len(gr_udp)}."
        )
        dot_tcp = graf(gr_tcp.head(MAX_EDGES), "IPv4 TCP", rank)
        dot_udp = graf(gr_udp.head(MAX_EDGES), "IPv4 UDP", rank)





        with st.container(horizontal=True, wrap=False):
             graph_download_buttons(dot_tcp, "TCP")
             graph_download_buttons(dot_udp, "UDP")




        if st.button("Отобразить TCP граф"):
            st.header("TCP")
            st.html("<hr></hr>")
            st.graphviz_chart(dot_tcp)


        if st.button("Отобразить UDP граф"):
            st.header("UDP")
            st.html("<hr></hr>")
            st.graphviz_chart(dot_udp)
