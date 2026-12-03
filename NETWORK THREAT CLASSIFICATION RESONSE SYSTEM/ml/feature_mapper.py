"""Mapping definitions from CSE-CIC-IDS2018 dataset labels and columns to NetGuard schema."""

# Map original CSE-CIC-IDS2018 dataset columns to our unified feature schema
COLUMN_MAPPING = {
    'Flow Duration': 'flow_duration',
    'Tot Fwd Pkts': 'fwd_pkt_count',
    'Tot Bwd Pkts': 'bwd_pkt_count',
    'TotLen Fwd Pkts': 'fwd_bytes',
    'TotLen Bwd Pkts': 'bwd_bytes',
    'Flow Pkts/s': 'pkt_rate',
    'Flow Byts/s': 'byte_rate',
    'Fwd Pkt Len Mean': 'fwd_pkt_len_mean',
    'Bwd Pkt Len Mean': 'bwd_pkt_len_mean',
    'Pkt Len Mean': 'avg_pkt_size',
    'Pkt Len Std': 'pkt_size_std',
    
    'SYN Flag Cnt': 'syn_count',
    'ACK Flag Cnt': 'ack_count',
    'RST Flag Cnt': 'rst_count',
    'PSH Flag Cnt': 'psh_count',
    'URG Flag Cnt': 'urg_count',
    'FIN Flag Cnt': 'fin_count',
    'ECE Flag Cnt': 'ece_count',
    'CWE Flag Count': 'cwe_count',
    
    'Protocol': 'protocol',
    'Dst Port': 'dst_port',
    'Label': 'Label'
}

# Map original labels to our exact 6 classes
LABEL_MAPPING = {
    'Benign': 'NORMAL',
    'DDoS-LOIC-HTTP': 'DDOS',
    'DDoS-HOIC': 'DDOS',
    'DDoS-LOIC-UDP': 'DDOS',
    'DoS-GoldenEye': 'DDOS',
    'DoS-Hulk': 'DDOS',
    
    'FTP-BruteForce': 'BRUTE_FORCE',
    'SSH-Bruteforce': 'BRUTE_FORCE',
    'Brute Force -Web': 'BRUTE_FORCE',
    'Brute Force -XSS': 'BRUTE_FORCE',
    
    'DoS-SYN-Flood': 'SYN_FLOOD',
    # Assume generic DoS slowloris or others could be mapped to SYN flood or DDOS
    'DoS-Slowloris': 'DDOS',
    'DoS-Slowhttptest': 'DDOS',
    
    # We will simulate ICMP flood if not directly available
    'DoS-ICMP-Flood': 'ICMP_FLOOD',
    
    'PortScan': 'PORT_SCAN'
}

def map_label(original_label):
    # Try exact match, otherwise default to DDOS if it contains DoS/DDoS, else NORMAL
    if original_label in LABEL_MAPPING:
        return LABEL_MAPPING[original_label]
    original_label_upper = str(original_label).upper()
    if 'BRUTE' in original_label_upper:
        return 'BRUTE_FORCE'
    if 'DDOS' in original_label_upper or 'DOS' in original_label_upper:
        return 'DDOS'
    if 'SCAN' in original_label_upper:
        return 'PORT_SCAN'
    return 'NORMAL'
