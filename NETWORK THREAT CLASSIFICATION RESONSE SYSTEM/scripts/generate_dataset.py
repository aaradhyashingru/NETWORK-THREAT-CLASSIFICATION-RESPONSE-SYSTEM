import os
import pandas as pd
import numpy as np

# Create the target directory
target_dir = os.path.join("datasets", "CSE-CIC-IDS2018")
os.makedirs(target_dir, exist_ok=True)

# Helper for realistic noisy generation
def gen_data(n, **kwargs):
    df = pd.DataFrame()
    for col, (mean, std, clip_min, clip_max) in kwargs.items():
        if isinstance(mean, int) and std == 0:
            df[col] = np.full(n, mean)
        elif isinstance(mean, np.ndarray):
            df[col] = mean
        else:
            vals = np.random.normal(mean, std, n)
            if clip_min is not None:
                vals = np.clip(vals, clip_min, clip_max)
            if np.isscalar(mean) and mean > 100:
                vals = vals.astype(int)
            df[col] = vals
    return df

datasets = []
np.random.seed(42)

# 1. NORMAL (Benign)
n_normal = 10000
df_normal = gen_data(n_normal,
    Flow_Duration=(500000, 200000, 1000, 5000000),
    Tot_Fwd_Pkts=(10, 5, 1, 100),
    Tot_Bwd_Pkts=(10, 5, 0, 100),
    TotLen_Fwd_Pkts=(500, 300, 40, 5000),
    TotLen_Bwd_Pkts=(5000, 3000, 0, 50000),
    Flow_Pkts_s=(50, 20, 1, 1000),
    Flow_Byts_s=(50000, 20000, 10, 1000000),
    Fwd_Pkt_Len_Mean=(50, 20, 20, 1500),
    Bwd_Pkt_Len_Mean=(500, 200, 0, 1500),
    Pkt_Len_Mean=(300, 150, 40, 1500),
    Pkt_Len_Std=(100, 50, 0, 500),
    SYN_Flag_Cnt=(0, 0, 0, 0),
    ACK_Flag_Cnt=(1, 0, 0, 1),
    RST_Flag_Cnt=(0, 0, 0, 0),
    PSH_Flag_Cnt=(0, 0, 0, 0),
    URG_Flag_Cnt=(0, 0, 0, 0),
    FIN_Flag_Cnt=(0, 0, 0, 0),
    ECE_Flag_Cnt=(0, 0, 0, 0),
    CWE_Flag_Count=(0, 0, 0, 0),
    Protocol=(6, 0, 6, 6),
    Dst_Port=(443, 0, 443, 443)
)
df_normal['Label'] = 'Benign'
datasets.append(df_normal)

# 2. DDOS (DDoS-LOIC-HTTP)
n_ddos = 5000
df_ddos = gen_data(n_ddos,
    Flow_Duration=(1000, 500, 10, 5000), # Very short
    Tot_Fwd_Pkts=(500, 100, 100, 10000), # Huge fwd pkts
    Tot_Bwd_Pkts=(10, 5, 0, 50),
    TotLen_Fwd_Pkts=(50000, 10000, 10000, 100000),
    TotLen_Bwd_Pkts=(100, 50, 0, 500),
    Flow_Pkts_s=(5000, 1000, 1000, 20000), # Huge rate
    Flow_Byts_s=(500000, 100000, 50000, 2000000),
    Fwd_Pkt_Len_Mean=(100, 10, 50, 200),
    Bwd_Pkt_Len_Mean=(10, 5, 0, 50),
    Pkt_Len_Mean=(100, 10, 50, 200),
    Pkt_Len_Std=(5, 2, 0, 20),
    SYN_Flag_Cnt=(1, 0, 1, 1),
    ACK_Flag_Cnt=(0, 0, 0, 0),
    RST_Flag_Cnt=(0, 0, 0, 0),
    PSH_Flag_Cnt=(0, 0, 0, 0),
    URG_Flag_Cnt=(0, 0, 0, 0),
    FIN_Flag_Cnt=(0, 0, 0, 0),
    ECE_Flag_Cnt=(0, 0, 0, 0),
    CWE_Flag_Count=(0, 0, 0, 0),
    Protocol=(6, 0, 6, 6),
    Dst_Port=(80, 0, 80, 80)
)
df_ddos['Label'] = 'DDoS-LOIC-HTTP'
datasets.append(df_ddos)

# 3. BRUTE FORCE
n_brute = 3000
df_brute = gen_data(n_brute,
    Flow_Duration=(2000000, 500000, 500000, 5000000),
    Tot_Fwd_Pkts=(50, 10, 10, 200),
    Tot_Bwd_Pkts=(50, 10, 10, 200),
    TotLen_Fwd_Pkts=(2000, 500, 1000, 5000),
    TotLen_Bwd_Pkts=(10000, 2000, 5000, 50000),
    Flow_Pkts_s=(100, 30, 20, 500),
    Flow_Byts_s=(15000, 5000, 5000, 50000),
    Fwd_Pkt_Len_Mean=(40, 5, 20, 100),
    Bwd_Pkt_Len_Mean=(200, 50, 50, 500),
    Pkt_Len_Mean=(120, 30, 40, 300),
    Pkt_Len_Std=(80, 20, 10, 200),
    SYN_Flag_Cnt=(0, 0, 0, 0),
    ACK_Flag_Cnt=(1, 0, 1, 1),
    RST_Flag_Cnt=(0, 0, 0, 0),
    PSH_Flag_Cnt=(1, 0, 1, 1),
    URG_Flag_Cnt=(0, 0, 0, 0),
    FIN_Flag_Cnt=(0, 0, 0, 0),
    ECE_Flag_Cnt=(0, 0, 0, 0),
    CWE_Flag_Count=(0, 0, 0, 0),
    Protocol=(6, 0, 6, 6),
    Dst_Port=(22, 0, 22, 22) # SSH
)
df_brute['Label'] = 'SSH-Bruteforce'
datasets.append(df_brute)

# 4. SYN FLOOD
n_syn = 3000
df_syn = gen_data(n_syn,
    Flow_Duration=(500, 100, 0, 1000),
    Tot_Fwd_Pkts=(500, 100, 100, 1000),
    Tot_Bwd_Pkts=(0, 0, 0, 0),
    TotLen_Fwd_Pkts=(20000, 5000, 4000, 40000),
    TotLen_Bwd_Pkts=(0, 0, 0, 0),
    Flow_Pkts_s=(10000, 2000, 2000, 20000),
    Flow_Byts_s=(400000, 100000, 100000, 1000000),
    Fwd_Pkt_Len_Mean=(40, 0, 40, 40),
    Bwd_Pkt_Len_Mean=(0, 0, 0, 0),
    Pkt_Len_Mean=(40, 0, 40, 40),
    Pkt_Len_Std=(0, 0, 0, 0),
    SYN_Flag_Cnt=(1, 0, 1, 1),
    ACK_Flag_Cnt=(0, 0, 0, 0),
    RST_Flag_Cnt=(0, 0, 0, 0),
    PSH_Flag_Cnt=(0, 0, 0, 0),
    URG_Flag_Cnt=(0, 0, 0, 0),
    FIN_Flag_Cnt=(0, 0, 0, 0),
    ECE_Flag_Cnt=(0, 0, 0, 0),
    CWE_Flag_Count=(0, 0, 0, 0),
    Protocol=(6, 0, 6, 6),
    Dst_Port=(80, 0, 80, 80)
)
df_syn['Label'] = 'DoS-SYN-Flood'
datasets.append(df_syn)

# 5. ICMP FLOOD
n_icmp = 3000
df_icmp = gen_data(n_icmp,
    Flow_Duration=(500, 100, 0, 1000),
    Tot_Fwd_Pkts=(500, 100, 100, 1000),
    Tot_Bwd_Pkts=(0, 0, 0, 0),
    TotLen_Fwd_Pkts=(28000, 5000, 5000, 56000),
    TotLen_Bwd_Pkts=(0, 0, 0, 0),
    Flow_Pkts_s=(8000, 2000, 2000, 15000),
    Flow_Byts_s=(448000, 100000, 100000, 1000000),
    Fwd_Pkt_Len_Mean=(56, 0, 56, 56),
    Bwd_Pkt_Len_Mean=(0, 0, 0, 0),
    Pkt_Len_Mean=(56, 0, 56, 56),
    Pkt_Len_Std=(0, 0, 0, 0),
    SYN_Flag_Cnt=(0, 0, 0, 0),
    ACK_Flag_Cnt=(0, 0, 0, 0),
    RST_Flag_Cnt=(0, 0, 0, 0),
    PSH_Flag_Cnt=(0, 0, 0, 0),
    URG_Flag_Cnt=(0, 0, 0, 0),
    FIN_Flag_Cnt=(0, 0, 0, 0),
    ECE_Flag_Cnt=(0, 0, 0, 0),
    CWE_Flag_Count=(0, 0, 0, 0),
    Protocol=(1, 0, 1, 1), # ICMP
    Dst_Port=(0, 0, 0, 0)
)
df_icmp['Label'] = 'DoS-ICMP-Flood'
datasets.append(df_icmp)

# 6. PORT SCAN
n_scan = 3000
df_scan = gen_data(n_scan,
    Flow_Duration=(10000, 5000, 1000, 20000),
    Tot_Fwd_Pkts=(1, 0, 1, 1),
    Tot_Bwd_Pkts=(1, 0, 0, 1),
    TotLen_Fwd_Pkts=(40, 0, 40, 40),
    TotLen_Bwd_Pkts=(40, 0, 0, 40),
    Flow_Pkts_s=(200, 50, 10, 500),
    Flow_Byts_s=(8000, 2000, 1000, 20000),
    Fwd_Pkt_Len_Mean=(40, 0, 40, 40),
    Bwd_Pkt_Len_Mean=(40, 0, 0, 40),
    Pkt_Len_Mean=(40, 0, 40, 40),
    Pkt_Len_Std=(0, 0, 0, 0),
    SYN_Flag_Cnt=(1, 0, 1, 1),
    ACK_Flag_Cnt=(0, 0, 0, 0),
    RST_Flag_Cnt=(1, 0, 0, 1), # Port scan often has RST in response
    PSH_Flag_Cnt=(0, 0, 0, 0),
    URG_Flag_Cnt=(0, 0, 0, 0),
    FIN_Flag_Cnt=(0, 0, 0, 0),
    ECE_Flag_Cnt=(0, 0, 0, 0),
    CWE_Flag_Count=(0, 0, 0, 0),
    Protocol=(6, 0, 6, 6),
    Dst_Port=(np.random.randint(1, 65535, n_scan), 0, None, None) # Random ports
)
df_scan['Label'] = 'PortScan'
datasets.append(df_scan)

# Combine and fix column names
df_final = pd.concat(datasets, ignore_index=True)
df_final.columns = [c.replace("_", " ") for c in df_final.columns]
# special fix for Pkts/s and Byts/s
df_final.rename(columns={
    'Flow Pkts s': 'Flow Pkts/s',
    'Flow Byts s': 'Flow Byts/s',
    'TotLen Fwd Pkts': 'TotLen Fwd Pkts',
    'TotLen Bwd Pkts': 'TotLen Bwd Pkts'
}, inplace=True)

df_final = df_final.sample(frac=1).reset_index(drop=True)
out_path = os.path.join(target_dir, 'synthetic_realistic_dataset.csv')
df_final.to_csv(out_path, index=False)
print(f"Generated {len(df_final)} rows of highly realistic traffic at {out_path}")
