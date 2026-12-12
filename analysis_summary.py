import ipaddress
import json
from pathlib import Path

import geoip2.database
import pandas as pd


def search_public_ip(ip_addrs):
    import geoip2.errors

    rows = {}
    with geoip2.database.Reader("db/GeoLite2-City.mmdb") as reader:
        for value in ip_addrs:
            try:
                address = ipaddress.ip_address(value)
            except ValueError:
                continue
            if not address.is_global or address.is_multicast or address in rows:
                continue
            try:
                response = reader.city(address)
            except geoip2.errors.AddressNotFoundError:
                rows[address] = {"ip": str(address), "сity": "-", "country": "-", "registered_country": "-"}
                continue
            rows[address] = {
                "ip": str(address),
                "сity": response.city.names.get("en", "-"),
                "country": response.country.names.get("en", "-"),
                "registered_country": response.registered_country.names.get("en", "-"),
            }
    return pd.DataFrame(rows.values())


def zeek(folder):
    # ZEEK
    uniq_ip = []
    uniq_dns = []
    conn_log = Path(f"{folder}/zeek/conn.log")
    dns_log = Path(f"{folder}/zeek/dns.log")
    if conn_log.is_file():
        with open(conn_log) as f:
            data = []
            for line in f:
                data.append(json.loads(line))
        df = pd.json_normalize(data)
        uniq_ip = pd.unique(df[["id.orig_h", "id.resp_h"]].values.ravel())
        pd.DataFrame({"ip": uniq_ip}).to_parquet(f"{folder}/summary/uniq_ip.parquet",  index=False)
        if uniq_ip is not None:
            df_public_ip = search_public_ip(uniq_ip)
            if not df_public_ip.empty:
                df_public_ip.to_parquet(f"{folder}/summary/public_ip.parquet",  index=False)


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
        uniq_dns.to_parquet(f"{folder}/summary/uniq_dns.parquet", index=False)

    else:
        uniq_dns = None


def http_files(folder):
    #deepseek
    #
    files_log = f"{folder}/zeek/files.log"
    print(files_log)
    if not Path(files_log).is_file():
        print(Path(files_log).is_file())
        return

    with open(files_log, "r") as f:
        data = [json.loads(line.strip()) for line in f if line.strip()]
    # Создаём DataFrame
    df_files = pd.DataFrame(data)

    http_cols = ["id.orig_h", "id.resp_h", "id.resp_p", "method",
                    "host", "uri", "status_code"]

    http_log = f"{folder}/zeek/http.log"

    if not Path(http_log).is_file():
        return

    with open(http_log, "r") as f:
        data = [json.loads(line.strip()) for line in f if line.strip()]
    df = pd.DataFrame(data).reindex(columns=http_cols + [
        "resp_fuids", "orig_fuids",
        "resp_mime_types", "orig_mime_types",
        "filename", "orig_filenames",
    ])

    def as_list(v):
        if isinstance(v, list):
            return v
        if v is None or (isinstance(v, float) and pd.isna(v)):
            return []
        return [v]

    def get_by_idx(lst, i):
        return lst[i] if i < len(lst) else None

    def flatten(df, fuids_col, mimes_col, name_col, direction):
        rows = []
        for _, r in df.iterrows():
            fuids = as_list(r.get(fuids_col))
            mimes = as_list(r.get(mimes_col))
            names = as_list(r.get(name_col))
            for i, fuid in enumerate(fuids):
                rows.append({
                    **{c: r.get(c) for c in http_cols},
                    "fuid": fuid,
                    "mime_type": get_by_idx(mimes, i),
                    "file_name": get_by_idx(names, i),
                    "direction": direction,
                })
        return pd.DataFrame(rows)

    df_resp = flatten(df, "resp_fuids", "resp_mime_types", "filename", "download")
    df_orig = flatten(df, "orig_fuids", "orig_mime_types", "orig_filenames", "upload")

    df_union = pd.concat([df_resp, df_orig], ignore_index=True)

    df_files_http = df_files[df_files["source"] == "HTTP"].reindex(
        columns=["source", "analyzers", "duration", "sha1", "fuid"]
    )
    result_df = df_union.merge(df_files_http, on="fuid", how="inner")
    result_df.to_parquet(f"{folder}/summary/http_files.parquet", index=False)


def ndpi_log(folder):
    file = folder / "ndpi/ndpi.json"
    if file.is_file():
        rows = []
        with file.open() as stream:
            for line in stream:
                flow = json.loads(line)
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
        pd.DataFrame(rows).to_parquet(folder / "summary/ndpi_risk_session.parquet", index=False)
