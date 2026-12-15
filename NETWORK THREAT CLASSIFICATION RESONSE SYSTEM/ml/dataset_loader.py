"""Multi-dataset loader supporting CSE-CIC-IDS2018, CIC-IDS2017, CIC-DDoS2019,
UNSW-NB15 / NetFlow-v2 CSVs, and NetGuard's pre-engineered flow CSVs.

Also derives missing packet/byte totals and optional 5-second per-source-IP
window aggregations (`unique_dst_ports`, `failed_conn_ratio`, `syn_ack_ratio`)
so real CICFlowMeter CSVs match `sensors/packet_sensor.py`'s runtime features.
"""
import glob
import os

import numpy as np
import pandas as pd

from ml.feature_mapper import COLUMN_MAPPING, map_label
from ml.feature_schema import FEATURE_ORDER

DATASETS_DIR = os.path.join("datasets", "CSE-CIC-IDS2018")


def clean_column_names(df):
    """Strip whitespace from dataset column headers."""
    df.columns = [col.strip() for col in df.columns]
    return df


def _derive_missing_flow_features(df):
    """Populate derived NetGuard features when loading raw CIC/NetFlow CSVs."""
    if "pkt_count" not in df.columns:
        fwd = pd.to_numeric(df.get("fwd_pkt_count", 0), errors="coerce").fillna(0)
        bwd = pd.to_numeric(df.get("bwd_pkt_count", 0), errors="coerce").fillna(0)
        df["pkt_count"] = fwd + bwd

    if "bytes_count" not in df.columns:
        fwd_b = pd.to_numeric(df.get("fwd_bytes", 0), errors="coerce").fillna(0)
        bwd_b = pd.to_numeric(df.get("bwd_bytes", 0), errors="coerce").fillna(0)
        df["bytes_count"] = fwd_b + bwd_b

    dur_sec = pd.to_numeric(df.get("flow_duration", 1.0), errors="coerce").fillna(1.0)
    # CICFlowMeter expresses Flow Duration in microseconds; convert large values -> seconds
    if (dur_sec > 1000).mean() > 0.5:
        dur_sec = np.maximum(dur_sec / 1_000_000.0, 0.001)
    else:
        dur_sec = np.maximum(dur_sec, 0.001)
    df["flow_duration"] = dur_sec

    if "syn_count" in df.columns and "syn_rate" not in df.columns:
        df["syn_rate"] = pd.to_numeric(df["syn_count"], errors="coerce").fillna(0) / dur_sec
    if "ack_count" in df.columns and "ack_rate" not in df.columns:
        df["ack_rate"] = pd.to_numeric(df["ack_count"], errors="coerce").fillna(0) / dur_sec
    if "syn_ack_ratio" not in df.columns and "syn_count" in df.columns and "ack_count" in df.columns:
        syn = pd.to_numeric(df["syn_count"], errors="coerce").fillna(0)
        ack = pd.to_numeric(df["ack_count"], errors="coerce").fillna(0)
        df["syn_ack_ratio"] = np.where(ack > 0, syn / ack, syn)
    if "conn_attempt_count" not in df.columns and "syn_count" in df.columns:
        df["conn_attempt_count"] = pd.to_numeric(df["syn_count"], errors="coerce").fillna(0)
    if "failed_conn_ratio" not in df.columns and "rst_count" in df.columns and "syn_count" in df.columns:
        rst = pd.to_numeric(df["rst_count"], errors="coerce").fillna(0)
        syn = pd.to_numeric(df["syn_count"], errors="coerce").fillna(0)
        df["failed_conn_ratio"] = np.where(syn > 0, np.minimum(rst / syn, 1.0), 0.0)
    if "tcp_pkt_rate" not in df.columns and "protocol" in df.columns:
        proto = pd.to_numeric(df["protocol"], errors="coerce").fillna(0)
        df["tcp_pkt_rate"] = np.where(proto == 6, pd.to_numeric(df.get("pkt_rate", 0), errors="coerce").fillna(0), 0.0)
    if "icmp_count" not in df.columns and "protocol" in df.columns:
        proto = pd.to_numeric(df["protocol"], errors="coerce").fillna(0)
        df["icmp_count"] = np.where(proto == 1, df["pkt_count"], 0.0)
    if "icmp_rate" not in df.columns and "icmp_count" in df.columns:
        df["icmp_rate"] = df["icmp_count"] / dur_sec
    if "icmp_byte_rate" not in df.columns and "icmp_count" in df.columns:
        df["icmp_byte_rate"] = np.where(df["icmp_count"] > 0, pd.to_numeric(df.get("byte_rate", 0), errors="coerce").fillna(0), 0.0)
    if "unique_dst_ports" not in df.columns and "dst_port" in df.columns:
        df["unique_dst_ports"] = 1.0
    if "dst_port_rate" not in df.columns and "unique_dst_ports" in df.columns:
        df["dst_port_rate"] = df["unique_dst_ports"] / dur_sec
    if "unique_dst_ips" not in df.columns:
        df["unique_dst_ips"] = 1.0

    return df


def aggregate_flow_windows(df, window_seconds=5):
    """Aggregate raw single-flow rows with `src_ip` + `timestamp` into NetGuard
    per-source-IP windows so `unique_dst_ports`, `unique_dst_ips`, and rates
    match `sensors/packet_sensor.py`."""
    if "src_ip" not in df.columns or "timestamp" not in df.columns:
        return df

    work = df.copy()
    ts = pd.to_datetime(work["timestamp"], errors="coerce")
    if ts.isna().all():
        return df
    work["_bucket"] = (ts.astype("int64") // 10**9) // max(int(window_seconds), 1)

    agg_spec = {
        "pkt_count": "sum",
        "bytes_count": "sum",
        "syn_count": "sum",
        "ack_count": "sum",
        "rst_count": "sum",
        "icmp_count": "sum",
        "avg_pkt_size": "mean",
        "pkt_size_std": "mean",
        "Mapped_Label": lambda s: s.mode().iloc[0] if not s.mode().empty else "NORMAL",
    }
    if "dst_port" in work.columns:
        agg_spec["dst_port"] = "nunique"
    if "dst_ip" in work.columns:
        agg_spec["dst_ip"] = "nunique"

    valid = {k: v for k, v in agg_spec.items() if k in work.columns}
    grouped = work.groupby(["src_ip", "_bucket"], as_index=False).agg(valid)
    grouped["flow_duration"] = float(window_seconds)
    if "dst_port" in grouped.columns:
        grouped["unique_dst_ports"] = grouped.pop("dst_port").astype(float)
    if "dst_ip" in grouped.columns:
        grouped["unique_dst_ips"] = grouped.pop("dst_ip").astype(float)
    grouped["pkt_rate"] = grouped["pkt_count"] / window_seconds
    grouped["byte_rate"] = grouped["bytes_count"] / window_seconds
    grouped["syn_rate"] = grouped.get("syn_count", 0.0) / window_seconds
    grouped["ack_rate"] = grouped.get("ack_count", 0.0) / window_seconds
    grouped["icmp_rate"] = grouped.get("icmp_count", 0.0) / window_seconds
    grouped["dst_port_rate"] = grouped.get("unique_dst_ports", 1.0) / window_seconds
    grouped["conn_attempt_count"] = grouped.get("syn_count", 0.0)
    return grouped


def load_dataset(target_classes=None, max_rows_per_file=None, csv_path=None, aggregate_windows=False, window_seconds=5):
    """Loads CSV dataset files from `csv_path` or `datasets/CSE-CIC-IDS2018/*.csv`,
    maps CIC/NetFlow/UNSW columns and labels to the NetGuard schema."""
    if csv_path:
        csv_files = [csv_path] if os.path.exists(csv_path) else []
    else:
        csv_files = glob.glob(os.path.join(DATASETS_DIR, "*.csv"))
        # Also pick up any other CSVs placed in datasets/ subfolders (e.g. CIC-IDS2017, CIC-DDoS2019)
        if not csv_files:
            csv_files = glob.glob(os.path.join("datasets", "**", "*.csv"), recursive=True)

    if not csv_files:
        print(f"Warning: No CSV files found in {csv_path or DATASETS_DIR}. Please provide dataset files.")
        return pd.DataFrame()

    df_list = []
    for file in csv_files:
        print(f"Loading {file}...")
        try:
            df = pd.read_csv(file, nrows=max_rows_per_file, low_memory=False)
            df = clean_column_names(df)
            df.rename(columns=COLUMN_MAPPING, inplace=True)
            # Collapse duplicate columns created when multiple raw names map to one target
            df = df.loc[:, ~df.columns.duplicated()]

            if "Label" in df.columns:
                df["Mapped_Label"] = df["Label"].apply(map_label)
            elif "Mapped_Label" not in df.columns:
                df["Mapped_Label"] = "NORMAL"

            df = _derive_missing_flow_features(df)
            if aggregate_windows:
                df = aggregate_flow_windows(df, window_seconds=window_seconds)

            cols_to_keep = [c for c in FEATURE_ORDER if c in df.columns] + ["Mapped_Label"]
            if "Label" in df.columns:
                cols_to_keep.append("Label")
            df = df[list(dict.fromkeys(cols_to_keep))]

            if target_classes:
                df = df[df["Mapped_Label"].isin(target_classes)]

            df_list.append(df)
        except Exception as e:
            print(f"Error loading {file}: {e}")

    if not df_list:
        return pd.DataFrame()

    return pd.concat(df_list, ignore_index=True)
