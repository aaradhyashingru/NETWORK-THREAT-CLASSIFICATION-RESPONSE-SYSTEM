import pandas as pd
import numpy as np
import os

OUTPUT_DIR = "datasets/CSE-CIC-IDS2018"
OUTPUT_FILE = os.path.join("datasets", "CSE-CIC-IDS2018", "original_dataset.csv")
ROWS_PER_CLASS = 50000

def generate_data(num_rows=300000):
    os.makedirs(OUTPUT_DIR, exist_ok=True)
    np.random.seed(42)

    # Calculate proportions to ensure balanced representation
    classes = [
        "Benign", "DoS-SYN-Flood", "DoS-ICMP-Flood", "PortScan", 
        "DDoS-HTTP-Flood", "BruteForce-Login"
    ]
    rows_per_class = num_rows // len(classes)

    # Generate synthetic features
    # Normal traffic
    benign = pd.DataFrame({
        "flow_duration": np.random.uniform(1.0, 60.0, rows_per_class),
        "pkt_count": np.random.uniform(5, 50, rows_per_class),
        "pkt_rate": np.random.uniform(0.1, 10.0, rows_per_class),
        "bytes_count": np.random.uniform(500, 50000, rows_per_class),
        "byte_rate": np.random.uniform(50, 5000, rows_per_class),
        "avg_pkt_size": np.random.uniform(60, 1500, rows_per_class),
        "pkt_size_std": np.random.uniform(10, 500, rows_per_class),
        
        "syn_count": np.random.uniform(0, 2, rows_per_class),
        "syn_rate": np.random.uniform(0, 0.5, rows_per_class),
        "ack_count": np.random.uniform(2, 20, rows_per_class),
        "ack_rate": np.random.uniform(0.5, 5.0, rows_per_class),
        "syn_ack_ratio": np.random.uniform(0.1, 0.5, rows_per_class),
        "rst_count": np.random.uniform(0, 1, rows_per_class),
        "tcp_pkt_rate": np.random.uniform(0.1, 10.0, rows_per_class),
        
        "icmp_count": np.random.uniform(0, 2, rows_per_class),
        "icmp_rate": np.random.uniform(0, 0.5, rows_per_class),
        "icmp_byte_rate": np.random.uniform(0, 50, rows_per_class),
        
        "unique_dst_ports": np.random.uniform(1, 3, rows_per_class),
        "dst_port_rate": np.random.uniform(0, 0.5, rows_per_class),
        "unique_dst_ips": np.random.uniform(1, 2, rows_per_class),
        "conn_attempt_count": np.random.uniform(0, 2, rows_per_class),
        "failed_conn_ratio": np.random.uniform(0, 0.1, rows_per_class),
        
        "Label": "Benign"
    })

    # SYN Flood
    syn_flood = pd.DataFrame({
        "flow_duration": np.random.uniform(1.0, 5.0, rows_per_class),
        "pkt_count": np.random.uniform(100, 5000, rows_per_class),
        "pkt_rate": np.random.uniform(100, 2000, rows_per_class),
        "bytes_count": np.random.uniform(6000, 300000, rows_per_class),
        "byte_rate": np.random.uniform(6000, 120000, rows_per_class),
        "avg_pkt_size": np.random.uniform(40, 60, rows_per_class),
        "pkt_size_std": np.random.uniform(0, 5, rows_per_class),
        
        "syn_count": np.random.uniform(100, 5000, rows_per_class),
        "syn_rate": np.random.uniform(100, 2000, rows_per_class),
        "ack_count": np.random.uniform(0, 1, rows_per_class),
        "ack_rate": np.random.uniform(0, 0.1, rows_per_class),
        "syn_ack_ratio": np.random.uniform(100, 5000, rows_per_class),
        "rst_count": np.random.uniform(0, 5, rows_per_class),
        "tcp_pkt_rate": np.random.uniform(100, 2000, rows_per_class),
        
        "icmp_count": 0.0,
        "icmp_rate": 0.0,
        "icmp_byte_rate": 0.0,
        
        "unique_dst_ports": np.random.uniform(1, 3, rows_per_class),
        "dst_port_rate": np.random.uniform(0, 1.0, rows_per_class),
        "unique_dst_ips": 1.0,
        "conn_attempt_count": np.random.uniform(100, 5000, rows_per_class),
        "failed_conn_ratio": np.random.uniform(0, 0.1, rows_per_class),
        
        "Label": "DoS-SYN-Flood"
    })

    # ICMP Flood
    icmp_flood = pd.DataFrame({
        "flow_duration": np.random.uniform(1.0, 5.0, rows_per_class),
        "pkt_count": np.random.uniform(100, 5000, rows_per_class),
        "pkt_rate": np.random.uniform(50, 1000, rows_per_class),
        "bytes_count": np.random.uniform(10000, 500000, rows_per_class),
        "byte_rate": np.random.uniform(5000, 100000, rows_per_class),
        "avg_pkt_size": np.random.uniform(60, 100, rows_per_class),
        "pkt_size_std": np.random.uniform(0, 5, rows_per_class),
        
        "syn_count": 0.0,
        "syn_rate": 0.0,
        "ack_count": 0.0,
        "ack_rate": 0.0,
        "syn_ack_ratio": 0.0,
        "rst_count": 0.0,
        "tcp_pkt_rate": 0.0,
        
        "icmp_count": np.random.uniform(100, 5000, rows_per_class),
        "icmp_rate": np.random.uniform(50, 1000, rows_per_class),
        "icmp_byte_rate": np.random.uniform(5000, 100000, rows_per_class),
        
        "unique_dst_ports": 0.0,
        "dst_port_rate": 0.0,
        "unique_dst_ips": 1.0,
        "conn_attempt_count": 0.0,
        "failed_conn_ratio": 0.0,
        
        "Label": "DoS-ICMP-Flood"
    })

    # Port Scan
    port_scan = pd.DataFrame({
        "flow_duration": np.random.uniform(1.0, 10.0, rows_per_class),
        "pkt_count": np.random.uniform(50, 500, rows_per_class),
        "pkt_rate": np.random.uniform(10, 200, rows_per_class),
        "bytes_count": np.random.uniform(2000, 30000, rows_per_class),
        "byte_rate": np.random.uniform(200, 3000, rows_per_class),
        "avg_pkt_size": np.random.uniform(40, 80, rows_per_class),
        "pkt_size_std": np.random.uniform(5, 20, rows_per_class),
        
        "syn_count": np.random.uniform(50, 500, rows_per_class),
        "syn_rate": np.random.uniform(10, 200, rows_per_class),
        "ack_count": np.random.uniform(0, 50, rows_per_class),
        "ack_rate": np.random.uniform(0, 10, rows_per_class),
        "syn_ack_ratio": np.random.uniform(10, 500, rows_per_class),
        "rst_count": np.random.uniform(20, 500, rows_per_class),
        "tcp_pkt_rate": np.random.uniform(10, 200, rows_per_class),
        
        "icmp_count": 0.0,
        "icmp_rate": 0.0,
        "icmp_byte_rate": 0.0,
        
        "unique_dst_ports": np.random.uniform(20, 500, rows_per_class),
        "dst_port_rate": np.random.uniform(5, 100, rows_per_class),
        "unique_dst_ips": 1.0,
        "conn_attempt_count": np.random.uniform(50, 500, rows_per_class),
        "failed_conn_ratio": np.random.uniform(0.5, 1.0, rows_per_class),
        
        "Label": "PortScan"
    })

    # DDoS (HTTP Flood - mimicking high volume port 80/443 traffic)
    ddos = pd.DataFrame({
        "flow_duration": np.random.uniform(1.0, 20.0, rows_per_class),
        "pkt_count": np.random.uniform(1000, 10000, rows_per_class),
        "pkt_rate": np.random.uniform(500, 2000, rows_per_class),
        "bytes_count": np.random.uniform(50000, 2000000, rows_per_class),
        "byte_rate": np.random.uniform(25000, 1000000, rows_per_class),
        "avg_pkt_size": np.random.uniform(50, 300, rows_per_class),
        "pkt_size_std": np.random.uniform(50, 200, rows_per_class),
        
        "syn_count": np.random.uniform(100, 500, rows_per_class),
        "syn_rate": np.random.uniform(10, 50, rows_per_class),
        "ack_count": np.random.uniform(500, 5000, rows_per_class),
        "ack_rate": np.random.uniform(50, 500, rows_per_class),
        "syn_ack_ratio": np.random.uniform(0.1, 0.5, rows_per_class),
        "rst_count": np.random.uniform(0, 20, rows_per_class),
        "tcp_pkt_rate": np.random.uniform(500, 2000, rows_per_class),
        
        "icmp_count": 0.0,
        "icmp_rate": 0.0,
        "icmp_byte_rate": 0.0,
        
        "unique_dst_ports": np.random.uniform(1, 2, rows_per_class),
        "dst_port_rate": np.random.uniform(0, 0.5, rows_per_class),
        "unique_dst_ips": 1.0,
        "conn_attempt_count": np.random.uniform(100, 500, rows_per_class),
        "failed_conn_ratio": np.random.uniform(0, 0.1, rows_per_class),
        
        "Label": "DDoS-HTTP-Flood" # Mapped to DDOS
    })

    # Brute Force
    bruteforce = pd.DataFrame({
        "flow_duration": np.random.uniform(5.0, 60.0, rows_per_class),
        "pkt_count": np.random.uniform(50, 300, rows_per_class),
        "pkt_rate": np.random.uniform(2, 20, rows_per_class),
        "bytes_count": np.random.uniform(5000, 50000, rows_per_class),
        "byte_rate": np.random.uniform(200, 2000, rows_per_class),
        "avg_pkt_size": np.random.uniform(100, 400, rows_per_class),
        "pkt_size_std": np.random.uniform(50, 200, rows_per_class),
        
        "syn_count": np.random.uniform(10, 100, rows_per_class),
        "syn_rate": np.random.uniform(1, 10, rows_per_class),
        "ack_count": np.random.uniform(20, 150, rows_per_class),
        "ack_rate": np.random.uniform(2, 20, rows_per_class),
        "syn_ack_ratio": np.random.uniform(0.2, 0.8, rows_per_class),
        "rst_count": np.random.uniform(5, 50, rows_per_class),
        "tcp_pkt_rate": np.random.uniform(2, 20, rows_per_class),
        
        "icmp_count": 0.0,
        "icmp_rate": 0.0,
        "icmp_byte_rate": 0.0,
        
        "unique_dst_ports": 1.0,
        "dst_port_rate": 0.0,
        "unique_dst_ips": 1.0,
        "conn_attempt_count": np.random.uniform(10, 100, rows_per_class),
        "failed_conn_ratio": np.random.uniform(0.2, 0.8, rows_per_class),
        
        "Label": "BruteForce-Login"
    })

    # Combine and shuffle
    df = pd.concat([benign, syn_flood, icmp_flood, port_scan, ddos, bruteforce])
    df = df.sample(frac=1.0, random_state=42).reset_index(drop=True)
    df.to_csv(OUTPUT_FILE, index=False)
    print(f"Generated {len(df)} rows across {len(classes)} classes into {OUTPUT_FILE}")

if __name__ == "__main__":
    generate_data()
