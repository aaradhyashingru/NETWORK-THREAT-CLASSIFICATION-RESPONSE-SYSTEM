"""Mapping definitions from CIC-IDS2017, CSE-CIC-IDS2018, CIC-DDoS2019, and
UNSW-NB15 / NetFlow-v2 dataset labels and columns to the unified NetGuard schema.
"""

# Map raw dataset columns (CICFlowMeter + NetFlow-v2 + UNSW-NB15) to NetGuard names
COLUMN_MAPPING = {
    # CIC-IDS2017 / CSE-CIC-IDS2018 / CIC-DDoS2019
    "Flow Duration": "flow_duration",
    "Tot Fwd Pkts": "fwd_pkt_count",
    "Tot Bwd Pkts": "bwd_pkt_count",
    "Total Fwd Packets": "fwd_pkt_count",
    "Total Backward Packets": "bwd_pkt_count",
    "TotLen Fwd Pkts": "fwd_bytes",
    "TotLen Bwd Pkts": "bwd_bytes",
    "Total Length of Fwd Packets": "fwd_bytes",
    "Total Length of Bwd Packets": "bwd_bytes",
    "Flow Pkts/s": "pkt_rate",
    "Flow Packets/s": "pkt_rate",
    "Flow Byts/s": "byte_rate",
    "Flow Bytes/s": "byte_rate",
    "Fwd Pkt Len Mean": "fwd_pkt_len_mean",
    "Bwd Pkt Len Mean": "bwd_pkt_len_mean",
    "Pkt Len Mean": "avg_pkt_size",
    "Packet Length Mean": "avg_pkt_size",
    "Pkt Len Std": "pkt_size_std",
    "Packet Length Std": "pkt_size_std",
    "SYN Flag Cnt": "syn_count",
    "SYN Flag Count": "syn_count",
    "ACK Flag Cnt": "ack_count",
    "ACK Flag Count": "ack_count",
    "RST Flag Cnt": "rst_count",
    "RST Flag Count": "rst_count",
    "PSH Flag Cnt": "psh_count",
    "URG Flag Cnt": "urg_count",
    "FIN Flag Cnt": "fin_count",
    "ECE Flag Cnt": "ece_count",
    "CWE Flag Count": "cwe_count",
    "Protocol": "protocol",
    "Dst Port": "dst_port",
    "Destination Port": "dst_port",
    "Src IP": "src_ip",
    "Source IP": "src_ip",
    "Dst IP": "dst_ip",
    "Destination IP": "dst_ip",
    "Timestamp": "timestamp",
    "Label": "Label",
    # NetFlow-v2 / NF-CSE-CIC-IDS2018-v2 / NF-UNSW-NB15-v2
    "FLOW_DURATION_MILLISECONDS": "flow_duration",
    "IN_PKTS": "fwd_pkt_count",
    "OUT_PKTS": "bwd_pkt_count",
    "IN_BYTES": "fwd_bytes",
    "OUT_BYTES": "bwd_bytes",
    "L4_DST_PORT": "dst_port",
    "PROTOCOL": "protocol",
    "IPV4_SRC_ADDR": "src_ip",
    "IPV4_DST_ADDR": "dst_ip",
    "Attack": "Label",
    # UNSW-NB15 CSV
    "dur": "flow_duration",
    "spkts": "fwd_pkt_count",
    "dpkts": "bwd_pkt_count",
    "sbytes": "fwd_bytes",
    "dbytes": "bwd_bytes",
    "attack_cat": "Label",
}

# Map original dataset labels to NetGuard's 6 core classes
LABEL_MAPPING = {
    # Benign
    "Benign": "NORMAL",
    "BENIGN": "NORMAL",
    "Normal": "NORMAL",
    # CSE-CIC-IDS2018
    "DDoS-LOIC-HTTP": "DDOS",
    "DDoS-HOIC": "DDOS",
    "DDoS-LOIC-UDP": "DDOS",
    "DoS-GoldenEye": "DDOS",
    "DoS-Hulk": "DDOS",
    "DoS-Slowloris": "DDOS",
    "DoS-Slowhttptest": "DDOS",
    "FTP-BruteForce": "BRUTE_FORCE",
    "SSH-Bruteforce": "BRUTE_FORCE",
    "Brute Force -Web": "BRUTE_FORCE",
    "Brute Force -XSS": "BRUTE_FORCE",
    "DoS-SYN-Flood": "SYN_FLOOD",
    "DoS-ICMP-Flood": "ICMP_FLOOD",
    "PortScan": "PORT_SCAN",
    # CIC-IDS2017
    "DDoS": "DDOS",
    "DoS Hulk": "DDOS",
    "DoS GoldenEye": "DDOS",
    "DoS slowloris": "DDOS",
    "DoS Slowhttptest": "DDOS",
    "FTP-Patator": "BRUTE_FORCE",
    "SSH-Patator": "BRUTE_FORCE",
    "Web Attack - Brute Force": "BRUTE_FORCE",
    "Web Attack - Sql Injection": "BRUTE_FORCE",
    "Web Attack - XSS": "BRUTE_FORCE",
    # CIC-DDoS2019
    "DrDoS_NTP": "DDOS",
    "DrDoS_DNS": "DDOS",
    "DrDoS_LDAP": "DDOS",
    "DrDoS_MSSQL": "DDOS",
    "DrDoS_NetBIOS": "DDOS",
    "DrDoS_SNMP": "DDOS",
    "DrDoS_SSDP": "DDOS",
    "DrDoS_UDP": "DDOS",
    "TFTP": "DDOS",
    "UDP-lag": "DDOS",
    "WebDDoS": "DDOS",
    "Syn": "SYN_FLOOD",
    "ICMP": "ICMP_FLOOD",
    # UNSW-NB15
    "DoS": "DDOS",
    "Reconnaissance": "PORT_SCAN",
    "Fuzzers": "PORT_SCAN",
    "Exploits": "BRUTE_FORCE",
}


def map_label(original_label):
    if original_label in LABEL_MAPPING:
        return LABEL_MAPPING[original_label]
    upper = str(original_label).strip().upper()
    if upper in ("NORMAL", "BENIGN", "0"):
        return "NORMAL"
    if "ICMP" in upper:
        return "ICMP_FLOOD"
    if "SYN" in upper:
        return "SYN_FLOOD"
    if "BRUTE" in upper or "PATATOR" in upper:
        return "BRUTE_FORCE"
    if "SCAN" in upper or "RECON" in upper:
        return "PORT_SCAN"
    if "DDOS" in upper or "DOS" in upper or "FLOOD" in upper:
        return "DDOS"
    return "NORMAL"
