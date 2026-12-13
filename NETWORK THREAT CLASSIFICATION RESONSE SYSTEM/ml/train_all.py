"""Trains the full NetGuard AI suite across Phases 1, 2, and 3."""
import subprocess
import sys

scripts = [
    "ml.train_ddos",
    "ml.train_bruteforce",
    "ml.train_syn_flood",
    "ml.train_icmp_flood",
    "ml.train_port_scan",
    "ml.train_normal",
    "ml.train_multiclass",
    "ml.train_anomaly_model",
    "ml.train_login_model",
    "ml.train_http_flood_model",
    "ml.train_sqli_model",
    "ml.train_sequence_model",
]

print("Starting full NetGuard AI model training pipeline...")
for script in scripts:
    print("\n======================================")
    print(f"Running {script}...")
    print("======================================")
    subprocess.run([sys.executable, "-m", script], check=True)

print("\nAll models trained and evaluated successfully!")
