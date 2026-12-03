"""Generates a labeled synthetic dataset of flow-window features so the
ML sensor has something to train on out of the box, without requiring a
multi-GB public dataset download.

For higher-fidelity results, replace this with real CICIDS2017 / NSL-KDD
flow features re-aggregated into the same FEATURE_ORDER columns -- see
README.md "Using a real dataset" section.
"""
import random

from ml.feature_extractor import FEATURE_ORDER


def _row(pkt_count, pkt_rate, unique_dst_ports, unique_dst_ips, syn_ratio, avg_pkt_size, label):
    return {
        "pkt_count": pkt_count,
        "pkt_rate": pkt_rate,
        "unique_dst_ports": unique_dst_ports,
        "unique_dst_ips": unique_dst_ips,
        "syn_ratio": syn_ratio,
        "avg_pkt_size": avg_pkt_size,
        "label": label,
    }


def generate(n_per_class=1500, seed=42):
    rng = random.Random(seed)
    rows = []

    for _ in range(n_per_class):
        # Normal browsing: modest packet counts, touches 1-3 ports/hosts,
        # low SYN ratio, normal-sized packets.
        pkt_count = rng.randint(2, 40)
        window = 5.0
        rows.append(_row(
            pkt_count=pkt_count,
            pkt_rate=pkt_count / window,
            unique_dst_ports=rng.randint(1, 3),
            unique_dst_ips=rng.randint(1, 2),
            syn_ratio=rng.uniform(0.0, 0.15),
            avg_pkt_size=rng.uniform(300, 1200),
            label="benign",
        ))

    for _ in range(n_per_class):
        # DDoS / flood: very high packet rate at a single port/host,
        # high SYN ratio, small uniform packet size.
        pkt_count = rng.randint(500, 5000)
        window = 5.0
        rows.append(_row(
            pkt_count=pkt_count,
            pkt_rate=pkt_count / window,
            unique_dst_ports=rng.randint(1, 2),
            unique_dst_ips=rng.randint(1, 3),
            syn_ratio=rng.uniform(0.6, 1.0),
            avg_pkt_size=rng.uniform(40, 200),
            label="ddos",
        ))

    rng.shuffle(rows)
    return rows


if __name__ == "__main__":
    data = generate(5)
    for r in data:
        print(r)
