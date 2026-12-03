"""NetGuard AI - One-Command System Runner (Workspace Root).

Runs the entire project:
1. ShopNest Backend API (Flask on http://127.0.0.1:5000)
2. ShopNest Storefront (React Vite on http://localhost:5174)
3. NetGuard Core API (Flask on http://127.0.0.1:5050)
4. NetGuard Console Dashboard (React Vite on http://localhost:5173)
5. NetGuard Log Sensor (Brute Force / HTTP DDoS detection)
6. NetGuard Packet Sensor (Live SYN/ICMP/Port Scan detection)
7. Wireshark (Optional live loopback capture)

Usage:
    python run.py
    python run.py --no-wireshark
    python run.py --no-browser
"""

import importlib.util
import os
import sys
from pathlib import Path

BASE_DIR = Path(__file__).resolve().parent
NESTED_RUN = BASE_DIR / "NETWORK THREAT CLASSIFICATION RESONSE SYSTEM" / "run.py"


def main():
    if not NESTED_RUN.exists():
        print("[ERROR] Could not find nested run.py at:", NESTED_RUN)
        sys.exit(1)

    spec = importlib.util.spec_from_file_location("netguard_runner", str(NESTED_RUN))
    if spec and spec.loader:
        runner_mod = importlib.util.module_from_spec(spec)
        sys.modules["netguard_runner"] = runner_mod
        spec.loader.exec_module(runner_mod)
        
        launch_ws = "--no-wireshark" not in sys.argv
        open_br = "--no-browser" not in sys.argv
        runner_mod.run_all(launch_wireshark=launch_ws, open_browser=open_br)
    else:
        print("[ERROR] Failed to load runner module.")
        sys.exit(1)


if __name__ == "__main__":
    main()
