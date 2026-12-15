"""Trains the full NetGuard AI suite across Phases 1, 2, and 3."""
import os
import subprocess
import sys

scripts = [
    ["ml.train_ddos"],
    ["ml.train_bruteforce"],
    ["ml.train_syn_flood"],
    ["ml.train_icmp_flood"],
    ["ml.train_port_scan"],
    ["ml.train_normal"],
    ["ml.train_multiclass"],
    ["ml.train_anomaly_model"],
    ["ml.train_login_model"] + (
        ["--csv", "datasets/auth/login_sessions_combined.csv"]
        if os.path.exists("datasets/auth/login_sessions_combined.csv")
        else []
    ),
    ["ml.train_http_flood_model"],
    ["ml.train_sqli_model"] + (
        ["--csv", "datasets/sqli/sqli_combined.csv"]
        if os.path.exists("datasets/sqli/sqli_combined.csv")
        else []
    ),
    ["ml.train_sequence_model"],
]

print("Starting full NetGuard AI model training pipeline...")
for cmd in scripts:
    print("\n======================================")
    print(f"Running {' '.join(cmd)}...")
    print("======================================")
    subprocess.run([sys.executable, "-m", *cmd], check=True)

print("\nAll models trained and evaluated successfully!")
