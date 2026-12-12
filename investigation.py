ALERT_GROUP_FIELDS = ("src_ip", "src_port", "dest_ip", "dest_port", "proto", "app_proto", "signature_id")


def predicates(filters, addresses, protocol, timestamps, severity=None):
    conditions, params = [], []
    if addresses and filters.get("ip"):
        conditions.append("(" + " OR ".join(f"{address} = ?" for address in addresses) + ")")
        params.extend([filters["ip"]] * len(addresses))
    if protocol and filters.get("protocol"):
        conditions.append(f"lower({protocol}) = ?")
        params.append(filters["protocol"].lower())
    if timestamps:
        for key, operation, timestamp in (("from", ">=", timestamps[-1]), ("to", "<=", timestamps[0])):
            if filters.get(key):
                conditions.append(f"{timestamp} {operation} ?")
                params.append(filters[key])
    if severity and filters.get("severity") is not None and filters["severity"] != "":
        conditions.append(f"{severity} = ?")
        params.append(filters["severity"])
    return conditions, params
