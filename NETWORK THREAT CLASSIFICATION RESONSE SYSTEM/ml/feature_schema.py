"""Unified feature schema for NetGuard AI.

Defines the features extracted from network traffic and passed to the models.
This ensures consistency between the training pipeline and the live packet sensor.
"""

FEATURE_ORDER = [
    # General Flow
    "flow_duration",
    "pkt_count",
    "pkt_rate",
    "bytes_count",
    "byte_rate",
    "avg_pkt_size",
    "pkt_size_std",
    
    # TCP / Flags
    "syn_count",
    "syn_rate",
    "ack_count",
    "ack_rate",
    "syn_ack_ratio",
    "rst_count",
    "tcp_pkt_rate",
    
    # ICMP
    "icmp_count",
    "icmp_rate",
    "icmp_byte_rate",
    
    # Ports / Connection
    "unique_dst_ports",
    "dst_port_rate",
    "unique_dst_ips",
    "conn_attempt_count",
    "failed_conn_ratio"
]

def get_default_features():
    return {f: 0.0 for f in FEATURE_ORDER}

def dict_to_vector(features_dict):
    return [features_dict.get(f, 0.0) for f in FEATURE_ORDER]
