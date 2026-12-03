"""Turns a window of raw packet observations for one source IP into the
fixed feature vector the ML model was trained on. Used identically by
train_model.py (on synthetic/dataset rows) and packet_sensor.py (on live
captured traffic), so training and inference always agree on features.
"""

FEATURE_ORDER = [
    "pkt_count",
    "pkt_rate",          # packets per second over the window
    "unique_dst_ports",
    "unique_dst_ips",
    "syn_ratio",          # fraction of packets with only the SYN flag set
    "avg_pkt_size",
]

LABELS = ["benign", "port_scan", "ddos"]


def features_from_window(packets, window_seconds):
    """packets: list of dicts with keys dst_port, dst_ip, size, is_syn."""
    pkt_count = len(packets)
    if pkt_count == 0:
        return {f: 0.0 for f in FEATURE_ORDER}

    unique_dst_ports = len({p["dst_port"] for p in packets if p.get("dst_port") is not None})
    unique_dst_ips = len({p["dst_ip"] for p in packets if p.get("dst_ip")})
    syn_count = sum(1 for p in packets if p.get("is_syn"))
    avg_size = sum(p.get("size", 0) for p in packets) / pkt_count

    return {
        "pkt_count": pkt_count,
        "pkt_rate": pkt_count / max(window_seconds, 0.001),
        "unique_dst_ports": unique_dst_ports,
        "unique_dst_ips": unique_dst_ips,
        "syn_ratio": syn_count / pkt_count,
        "avg_pkt_size": avg_size,
    }


def feature_vector(features_dict):
    """Ordered list matching FEATURE_ORDER, for feeding into the model."""
    return [features_dict[f] for f in FEATURE_ORDER]
