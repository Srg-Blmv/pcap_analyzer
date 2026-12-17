"""Общие показатели выбранного PCAP для всех экранов результатов."""

import ipaddress
from pathlib import Path

import duckdb
import streamlit as st

from suricata_alerts import group_suricata_alerts


METRIC_SOURCES = (
    "suricata/eve.json", "zeek/intel.log", "zeek/dns.log", "zeek/conn.log",
    "zeek/files.log", "zeek/http.log", "zeek/ftp.log", "clamav.log",
    "summary/uniq_dns.parquet", "summary/public_ip.parquet",
    "summary/http_files.parquet",
)


def analysis_metrics(directory, manifest):
    unavailable = tuple(
        name for name, result in (manifest or {}).get("stages", {}).items()
        if result.get("status") in {"running", "failed", "skipped", "unknown"}
    )
    signature = []
    for name in METRIC_SOURCES:
        try:
            stat = (directory / name).stat()
            signature.append((name, stat.st_mtime_ns, stat.st_size))
        except OSError:
            signature.append((name, None, None))
    return _load_metrics(str(directory), tuple(signature), unavailable)


@st.cache_data(show_spinner=False, max_entries=32)
def _load_metrics(directory, signature, unavailable):
    directory = Path(directory)

    def count(source, query, stage="zeek", related=()):
        path = directory / source
        if stage in unavailable or not path.is_file():
            return None
        try:
            if path.stat().st_size == 0:
                return 0
            with duckdb.connect() as db:
                return db.execute(
                    query, [str(path), *(str(directory / name) for name in related)]
                ).fetchone()[0]
        except (OSError, duckdb.Error):
            return None

    alerts = None
    path = directory / "suricata/eve.json"
    if "suricata" not in unavailable and path.is_file():
        try:
            alerts = len(group_suricata_alerts(path))
        except (OSError, duckdb.Error, ValueError):
            pass
    intel = count("zeek/intel.log", '''
        SELECT count(*) FROM (
            SELECT DISTINCT "seen.indicator"
            FROM read_json(?, columns = {"seen.indicator": 'VARCHAR'})
        )
    ''')
    dns = count("summary/uniq_dns.parquet", "SELECT count(*) FROM read_parquet(?)")
    if dns is None:
        dns = count("zeek/dns.log", '''
            SELECT count(*) FROM (
                SELECT DISTINCT query, qtype_name, rcode_name, answers
                FROM read_json(?, columns = {query: 'VARCHAR', qtype_name: 'VARCHAR',
                    rcode_name: 'VARCHAR', answers: 'VARCHAR[]'})
            )
        ''')
    public = count("summary/public_ip.parquet", "SELECT count(*) FROM read_parquet(?)")
    if public is None and "zeek" not in unavailable:
        path = directory / "zeek/conn.log"
        if path.is_file():
            try:
                with duckdb.connect() as db:
                    rows = db.execute('''
                        SELECT DISTINCT unnest(["id.orig_h", "id.resp_h"])
                        FROM read_json(?, columns = {
                            "id.orig_h": 'VARCHAR', "id.resp_h": 'VARCHAR'})
                    ''', [str(path)]).fetchall() if path.stat().st_size else []
                public = 0
                for (value,) in rows:
                    try:
                        address = ipaddress.ip_address(value)
                    except ValueError:
                        continue
                    public += int(address.is_global and not address.is_multicast)
            except (OSError, duckdb.Error):
                pass
    http = count("summary/http_files.parquet", "SELECT count(*) FROM read_parquet(?)")
    if http is None:
        http = count("zeek/http.log", '''
            WITH http AS (
                SELECT resp_fuids, orig_fuids FROM read_json(?, columns = {
                    resp_fuids: 'VARCHAR[]', orig_fuids: 'VARCHAR[]'})
            ), fuids AS (
                SELECT unnest(resp_fuids) fuid FROM http
                UNION ALL SELECT unnest(orig_fuids) fuid FROM http
            )
            SELECT count(*) FROM fuids JOIN read_json(?, columns = {
                fuid: 'VARCHAR', source: 'VARCHAR'}) files USING (fuid)
            WHERE files.source = 'HTTP'
        ''', related=("zeek/files.log",))
    ftp = count("zeek/files.log", '''
        SELECT count(*) FROM read_json(?, columns = {source: 'VARCHAR', fuid: 'VARCHAR'}) files
        JOIN read_json(?, columns = {fuid: 'VARCHAR'}) ftp USING (fuid)
        WHERE files.source = 'FTP_DATA'
    ''', related=("zeek/ftp.log",))
    files = None if http is None and ftp is None else (http or 0) + (ftp or 0)
    infected = None
    if "clamav" not in unavailable:
        try:
            for line in (directory / "clamav.log").read_text().splitlines():
                if line.startswith("Infected files:"):
                    infected = int(line.partition(":")[2].strip())
                    break
        except (OSError, ValueError):
            pass
    return [
        {"label": "Алерты Suricata", "value": alerts, "meta": "групп"},
        {"label": "IOC Zeek", "value": intel},
        {"label": "DNS-имена", "value": dns},
        {"label": "Публичные IP", "value": public},
        {"label": "Файлы", "value": files,
         "meta": f"HTTP + FTP · заражено: {infected if infected is not None else '—'}"},
        {"label": "Заражённые файлы", "value": infected},
    ]
