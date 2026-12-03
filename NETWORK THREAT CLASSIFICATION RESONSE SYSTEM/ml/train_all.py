import os
import subprocess

scripts = [
    "ml.train_ddos",
    "ml.train_bruteforce",
    "ml.train_syn_flood",
    "ml.train_icmp_flood",
    "ml.train_port_scan",
    "ml.train_normal"
]

print("Starting full NetGuard AI model training pipeline...")
for script in scripts:
    print(f"\n======================================")
    print(f"Running {script}...")
    print(f"======================================")
    subprocess.run(["python", "-m", script], check=True)

print("\nAll models trained and evaluated successfully!")
