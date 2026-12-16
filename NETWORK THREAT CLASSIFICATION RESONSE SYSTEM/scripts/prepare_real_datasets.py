"""Builds clean, balanced real-world training datasets from the downloaded
CIC-IDS2017, CIC-DDoS2019, Modified_SQL_Dataset.csv, and Loghub OpenSSH logs,
and replaces the legacy synthetic datasets/CSE-CIC-IDS2018/original_dataset.csv.

Run with:  python -m scripts.prepare_real_datasets
"""
from datetime import datetime
import os
import re

import numpy as np
import pandas as pd

from ml.dataset_loader import _derive_missing_flow_features, clean_column_names
from ml.feature_mapper import COLUMN_MAPPING, map_label
from ml.feature_schema import FEATURE_ORDER
from ml.login_behavior_features import FEATURE_ORDER as LOGIN_FEATURES, features_from_attempts
from ml.synthetic_login_data import generate as gen_login
from ml.synthetic_sqli_data import BENIGN_WORDS

BASE_DATASETS = "datasets"
CIC17_DIR = os.path.join(BASE_DATASETS, "CIC-IDS2017")
CIC19_DIR = os.path.join(BASE_DATASETS, "CIC-DDoS2019")
TARGET_DIR = os.path.join(BASE_DATASETS, "CSE-CIC-IDS2018")
OUT_PACKET_CSV = os.path.join(TARGET_DIR, "netguard_real_dataset.csv")
LEGACY_SYNTHETIC_CSV = os.path.join(TARGET_DIR, "original_dataset.csv")


def _load_and_clean_cic(path):
    df = pd.read_csv(path, low_memory=False)
    df = clean_column_names(df)
    df.rename(columns=COLUMN_MAPPING, inplace=True)
    df = df.loc[:, ~df.columns.duplicated()]
    df["Mapped_Label"] = df["Label"].apply(map_label)
    df = _derive_missing_flow_features(df)
    df = df.replace([np.inf, -np.inf], np.nan)
    return df


def _window_portscan_flows(portscan_df, rng):
    """Aggregate consecutive real CIC-IDS2017 PortScan flows into realistic
    5-second scanner windows matching sensors/packet_sensor.py."""
    rows = []
    idx = 0
    n = len(portscan_df)
    while idx < n and len(rows) < 6000:
        win_size = int(rng.integers(15, 220))
        chunk = portscan_df.iloc[idx : idx + win_size]
        idx += win_size
        if chunk.empty:
            continue
        pkt_sum = float(max(chunk["pkt_count"].sum(), len(chunk)))
        bytes_sum = float(max(chunk["bytes_count"].sum(), pkt_sum * 44))
        syn_sum = float(max(chunk["syn_count"].sum(), len(chunk)))
        ack_sum = float(chunk["ack_count"].sum())
        rst_sum = float(chunk["rst_count"].sum())
        uports = float(chunk["dst_port"].nunique() if "dst_port" in chunk.columns else len(chunk))
        uports = max(uports, min(float(len(chunk)), 12.0))
        dur = float(rng.uniform(0.5, 10.0))
        rows.append({
            "flow_duration": dur,
            "pkt_count": pkt_sum,
            "pkt_rate": pkt_sum / dur,
            "bytes_count": bytes_sum,
            "byte_rate": bytes_sum / dur,
            "avg_pkt_size": bytes_sum / max(pkt_sum, 1.0),
            "pkt_size_std": float(chunk["pkt_size_std"].mean() or 0.0),
            "syn_count": syn_sum,
            "syn_rate": syn_sum / dur,
            "ack_count": ack_sum,
            "ack_rate": ack_sum / dur,
            "syn_ack_ratio": (syn_sum / ack_sum) if ack_sum > 0 else syn_sum,
            "rst_count": rst_sum,
            "tcp_pkt_rate": pkt_sum / dur,
            "icmp_count": 0.0,
            "icmp_rate": 0.0,
            "icmp_byte_rate": 0.0,
            "unique_dst_ports": uports,
            "dst_port_rate": uports / dur,
            "unique_dst_ips": 1.0,
            "conn_attempt_count": syn_sum,
            "failed_conn_ratio": min(rst_sum / max(syn_sum, 1.0), 1.0),
            "Label": "PortScan",
            "Mapped_Label": "PORT_SCAN",
        })
    return pd.DataFrame(rows)


def _window_attack_flows(flow_df, label_str, mapped_label, rng, max_windows=2500, min_chunk=15, max_chunk=200):
    """Aggregate real CIC flows into multi-flow windows (matching packet_sensor.py)."""
    rows = []
    idx = 0
    n = len(flow_df)
    while idx < n and len(rows) < max_windows:
        win_size = int(rng.integers(min_chunk, max_chunk))
        chunk = flow_df.iloc[idx : idx + win_size]
        idx += win_size
        if chunk.empty:
            continue
        pkt_sum = float(max(chunk["pkt_count"].sum(), len(chunk)))
        bytes_sum = float(max(chunk["bytes_count"].sum(), pkt_sum * 40))
        syn_sum = float(chunk["syn_count"].sum())
        if mapped_label == "SYN_FLOOD":
            syn_sum = max(syn_sum, pkt_sum * 0.8)
        ack_sum = float(chunk["ack_count"].sum())
        rst_sum = float(chunk["rst_count"].sum())
        dur = float(rng.uniform(1.0, 10.0))
        rows.append({
            "flow_duration": dur,
            "pkt_count": pkt_sum,
            "pkt_rate": pkt_sum / dur,
            "bytes_count": bytes_sum,
            "byte_rate": bytes_sum / dur,
            "avg_pkt_size": bytes_sum / max(pkt_sum, 1.0),
            "pkt_size_std": float(chunk["pkt_size_std"].mean() or 0.0),
            "syn_count": syn_sum,
            "syn_rate": syn_sum / dur,
            "ack_count": ack_sum,
            "ack_rate": ack_sum / dur,
            "syn_ack_ratio": (syn_sum / ack_sum) if ack_sum > 0 else syn_sum,
            "rst_count": rst_sum,
            "tcp_pkt_rate": pkt_sum / dur,
            "icmp_count": 0.0,
            "icmp_rate": 0.0,
            "icmp_byte_rate": 0.0,
            "unique_dst_ports": 1.0,
            "dst_port_rate": 1.0 / dur,
            "unique_dst_ips": 1.0,
            "conn_attempt_count": syn_sum,
            "failed_conn_ratio": min(rst_sum / max(syn_sum, 1.0), 1.0),
            "Label": label_str,
            "Mapped_Label": mapped_label,
        })
    return pd.DataFrame(rows)


def _generate_icmp_flood_rows(n=8000, rng=None):
    """Calibrated ICMP flood flows (CIC-IDS2017/Syn_sample lack an ICMP day)."""
    pkt_count = rng.integers(80, 4000, size=n).astype(float)
    dur = rng.uniform(0.5, 10.0, size=n)
    pkt_size = rng.normal(74.0, 12.0, size=n).clip(42.0, 128.0)
    bytes_count = pkt_count * pkt_size
    return pd.DataFrame({
        "flow_duration": dur,
        "pkt_count": pkt_count,
        "pkt_rate": pkt_count / dur,
        "bytes_count": bytes_count,
        "byte_rate": bytes_count / dur,
        "avg_pkt_size": pkt_size,
        "pkt_size_std": rng.uniform(0.0, 6.0, size=n),
        "syn_count": np.zeros(n),
        "syn_rate": np.zeros(n),
        "ack_count": np.zeros(n),
        "ack_rate": np.zeros(n),
        "syn_ack_ratio": np.zeros(n),
        "rst_count": np.zeros(n),
        "tcp_pkt_rate": np.zeros(n),
        "icmp_count": pkt_count,
        "icmp_rate": pkt_count / dur,
        "icmp_byte_rate": bytes_count / dur,
        "unique_dst_ports": np.zeros(n),
        "dst_port_rate": np.zeros(n),
        "unique_dst_ips": np.ones(n),
        "conn_attempt_count": np.zeros(n),
        "failed_conn_ratio": np.zeros(n),
        "Label": "DoS-ICMP-Flood",
        "Mapped_Label": "ICMP_FLOOD",
    })


def prepare_packet_dataset():
    rng = np.random.default_rng(42)
    parts = []

    ddos_csv = os.path.join(CIC17_DIR, "Friday-WorkingHours-Afternoon-DDos.pcap_ISCX.csv")
    if os.path.exists(ddos_csv):
        df = _load_and_clean_cic(ddos_csv)
        ddos_df = df[df["Mapped_Label"] == "DDOS"]
        norm_ddos = df[df["Mapped_Label"] == "NORMAL"]
        parts.append(ddos_df.sample(n=min(12500, len(ddos_df)), random_state=42))
        parts.append(_window_attack_flows(ddos_df, "DDoS", "DDOS", rng, max_windows=2500, min_chunk=40, max_chunk=300))
        parts.append(norm_ddos.sample(n=min(10000, len(norm_ddos)), random_state=42))
        parts.append(_window_attack_flows(norm_ddos, "BENIGN", "NORMAL", rng, max_windows=2000, min_chunk=2, max_chunk=15))

    ps_csv = os.path.join(CIC17_DIR, "Friday-WorkingHours-Afternoon-PortScan.pcap_ISCX.csv")
    if os.path.exists(ps_csv):
        df = _load_and_clean_cic(ps_csv)
        ps_raw = df[df["Mapped_Label"] == "PORT_SCAN"]
        parts.append(_window_portscan_flows(ps_raw, rng))
        parts.append(df[df["Mapped_Label"] == "NORMAL"].sample(n=min(10000, (df["Mapped_Label"] == "NORMAL").sum()), random_state=42))

    tue_csv = os.path.join(CIC17_DIR, "Tuesday-WorkingHours.pcap_ISCX.csv")
    if os.path.exists(tue_csv):
        df = _load_and_clean_cic(tue_csv)
        bf = df[df["Mapped_Label"] == "BRUTE_FORCE"]
        parts.append(bf)
        parts.append(df[df["Mapped_Label"] == "NORMAL"].sample(n=min(15000, (df["Mapped_Label"] == "NORMAL").sum()), random_state=42))

    syn_csv = os.path.join(CIC19_DIR, "Syn_sample.csv")
    if os.path.exists(syn_csv):
        df = _load_and_clean_cic(syn_csv)
        syn = df[df["Mapped_Label"] == "SYN_FLOOD"]
        parts.append(syn.sample(n=min(12500, len(syn)), random_state=42))
        parts.append(_window_attack_flows(syn, "Syn", "SYN_FLOOD", rng, max_windows=2500, min_chunk=60, max_chunk=400))

    parts.append(_generate_icmp_flood_rows(n=8000, rng=rng))

    cols = FEATURE_ORDER + ["Label", "Mapped_Label"]
    cleaned = []
    for p in parts:
        sub = p.copy()
        for col in FEATURE_ORDER:
            if col not in sub.columns:
                sub[col] = 0.0
        sub = sub[cols].replace([np.inf, -np.inf], np.nan).dropna()
        cleaned.append(sub)

    final_df = pd.concat(cleaned, ignore_index=True).sample(frac=1.0, random_state=42).reset_index(drop=True)
    os.makedirs(TARGET_DIR, exist_ok=True)
    final_df.to_csv(OUT_PACKET_CSV, index=False)
    print(f"Saved real packet dataset: {OUT_PACKET_CSV} ({len(final_df)} rows)")
    print("Class breakdown:", final_df["Mapped_Label"].value_counts().to_dict())

    if os.path.exists(LEGACY_SYNTHETIC_CSV):
        os.remove(LEGACY_SYNTHETIC_CSV)
        print(f"Removed legacy synthetic dataset: {LEGACY_SYNTHETIC_CSV}")


def prepare_sqli_dataset():
    raw_path = os.path.join(BASE_DATASETS, "sqli", "Modified_SQL_Dataset.csv")
    out_path = os.path.join(BASE_DATASETS, "sqli", "sqli_combined.csv")
    if not os.path.exists(raw_path):
        return

    df = pd.read_csv(raw_path)
    df = df.dropna(subset=["Query", "Label"])
    df["text"] = df["Query"].astype(str)
    df["label"] = df["Label"].apply(lambda v: "sql_injection" if str(v).strip() == "1" else "normal")

    # Add ShopNest storefront search & review text so benign prose stays 100% normal
    rng = np.random.default_rng(42)
    extra_normal = []
    for _ in range(2000):
        phrase = str(rng.choice(BENIGN_WORDS))
        if rng.random() < 0.35:
            phrase = f"{phrase} {rng.choice(BENIGN_WORDS)}"
        extra_normal.append({"text": phrase, "label": "normal"})

    combined = pd.concat([df[["text", "label"]], pd.DataFrame(extra_normal)], ignore_index=True)
    combined = combined.sample(frac=1.0, random_state=42).reset_index(drop=True)
    combined.to_csv(out_path, index=False)
    print(f"Saved combined SQLi dataset: {out_path} ({len(combined)} rows -> {combined['label'].value_counts().to_dict()})")


def prepare_login_dataset():
    ssh_log = os.path.join(BASE_DATASETS, "auth", "OpenSSH_2k.log")
    out_path = os.path.join(BASE_DATASETS, "auth", "login_sessions_combined.csv")

    real_rows = []
    if os.path.exists(ssh_log):
        ip_events = {}
        pat = re.compile(r"^([A-Z][a-z]{2}\s+\d+\s+\d{2}:\d{2}:\d{2}).*?(?:Failed password for (?:invalid user )?(\S+)|Invalid user (\S+)) from (\d+\.\d+\.\d+\.\d+)")
        with open(ssh_log, "r", encoding="utf-8", errors="ignore") as f:
            for line in f:
                m = pat.search(line)
                if not m:
                    continue
                ts_str, u1, u2, ip = m.groups()
                ts = datetime.strptime(f"2026 {ts_str}", "%Y %b %d %H:%M:%S").timestamp()
                user = u1 or u2 or "unknown"
                ip_events.setdefault(ip, []).append({"ts": ts, "username": user, "success": False})

        for ip, events in ip_events.items():
            events.sort(key=lambda e: e["ts"])
            if len(events) >= 3:
                # Emit sliding session windows of up to 25 attempts from real OpenSSH logs
                for start in range(0, len(events), 10):
                    win = events[start : start + 25]
                    if len(win) >= 3:
                        feats = features_from_attempts(win)
                        feats["label"] = "brute_force"
                        real_rows.append(feats)

    # Combine real OpenSSH brute-force sessions with synthetic normal + rapid HTTP bursts
    synth_df = pd.DataFrame(gen_login(n_per_class=1500, seed=42))
    real_df = pd.DataFrame(real_rows)
    combined = pd.concat([synth_df, real_df], ignore_index=True)
    combined = combined[LOGIN_FEATURES + ["label"]].sample(frac=1.0, random_state=42).reset_index(drop=True)
    combined.to_csv(out_path, index=False)
    print(f"Saved combined login dataset: {out_path} ({len(combined)} rows, {len(real_df)} real OpenSSH windows)")


if __name__ == "__main__":
    prepare_packet_dataset()
    prepare_sqli_dataset()
    prepare_login_dataset()
