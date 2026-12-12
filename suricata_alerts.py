from pathlib import Path

import duckdb
import pandas as pd

from investigation import predicates


def group_suricata_alerts(path, filters=None):
    if Path(path).stat().st_size == 0:
        return pd.DataFrame()
    conditions, params = predicates(
        filters or {}, ("src_ip", "dest_ip"), "proto",
        ("TRY_CAST(timestamp AS TIMESTAMPTZ)",), "alert.severity",
    )
    where = " AND ".join(["event_type = 'alert'", *conditions])
    with duckdb.connect() as connection:
        return connection.execute(f"""
            SELECT src_ip, src_port, dest_ip, dest_port, proto, app_proto,
                   alert.signature_id AS signature_id,
                   MIN(alert.signature) AS "alert.signature",
                   MIN(alert.severity) AS "alert.severity",
                   MIN(TRY_CAST(timestamp AS TIMESTAMPTZ)) AS first_seen,
                   MAX(TRY_CAST(timestamp AS TIMESTAMPTZ)) AS last_seen,
                   COUNT(*) AS count
            FROM read_json(?, format = 'newline_delimited', columns = {{
                event_type: 'VARCHAR', timestamp: 'VARCHAR', src_ip: 'VARCHAR',
                src_port: 'INTEGER', dest_ip: 'VARCHAR', dest_port: 'INTEGER',
                proto: 'VARCHAR', app_proto: 'VARCHAR',
                alert: 'STRUCT(signature_id BIGINT, signature VARCHAR, severity INTEGER)'
            }})
            WHERE {where}
            GROUP BY src_ip, src_port, dest_ip, dest_port, proto, app_proto, alert.signature_id
            ORDER BY "alert.severity", signature_id, src_ip, src_port, dest_ip, dest_port, proto, app_proto
        """, [str(path), *params]).df()
