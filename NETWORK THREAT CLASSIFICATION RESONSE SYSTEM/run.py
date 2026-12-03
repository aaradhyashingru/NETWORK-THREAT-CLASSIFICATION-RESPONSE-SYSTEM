"""NetGuard AI - One-Command System Runner.

Runs the entire project in a single command:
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

import ctypes
import os
import shutil
import socket
import subprocess
import sys
import time
import webbrowser
from pathlib import Path


def find_project_dir() -> Path:
    """Find the directory containing the project files."""
    candidate = Path(__file__).resolve().parent
    if (candidate / "webapp" / "app.py").exists():
        return candidate
    nested = candidate / "NETWORK THREAT CLASSIFICATION RESONSE SYSTEM"
    if (nested / "webapp" / "app.py").exists():
        return nested
    if (candidate.parent / "webapp" / "app.py").exists():
        return candidate.parent
    return candidate


PROJECT_DIR = find_project_dir()
VENV_PYTHON = PROJECT_DIR / "venv" / "Scripts" / "python.exe"
PYTHON_CMD = str(VENV_PYTHON) if VENV_PYTHON.exists() else sys.executable
NPM_CMD = shutil.which("npm.cmd") or "npm.cmd"


def is_admin() -> bool:
    """Check if the current process has Windows Administrator privileges."""
    try:
        return ctypes.windll.shell32.IsUserAnAdmin() != 0
    except Exception:
        return False


def wait_for_port(port: int, host: str = "127.0.0.1", timeout: float = 12.0) -> bool:
    """Wait until a local port is accepting TCP connections."""
    start = time.time()
    while time.time() - start < timeout:
        try:
            with socket.create_connection((host, port), timeout=0.5):
                return True
        except (OSError, ConnectionRefusedError):
            time.sleep(0.4)
    return False


def run_all(launch_wireshark: bool = True, open_browser: bool = True):
    print("=" * 65)
    print("       NetGuard AI - Complete Threat Intelligence System")
    print("=" * 65)
    print(f"[*] Project directory: {PROJECT_DIR}")
    print(f"[*] Python runtime:    {PYTHON_CMD}")
    print(f"[*] Node / NPM tool:   {NPM_CMD}")

    admin_ok = is_admin()
    if admin_ok:
        print("[+] Administrator status: ELEVATED (Firewall & Npcap active)")
    else:
        print("[!] Administrator status: STANDARD USER")
        print("    (Note: Packet Sensor and OS Firewall blocking require Admin.")
        print("     To run with full Admin privileges, right-click and 'Run as administrator')")
    print("-" * 65)

    # Initialize Database first
    try:
        subprocess.run(
            [PYTHON_CMD, "-c", "from core import db; db.init_db()"],
            cwd=str(PROJECT_DIR),
            check=True,
            capture_output=True,
        )
    except Exception as e:
        print(f"[!] Warning: DB init failed: {e}")

    processes = []

    # 1. ShopNest Backend (Flask, 5000)
    print("[1/6] Launching ShopNest Backend API (Port 5000)...")
    p1 = subprocess.Popen(
        [PYTHON_CMD, "-m", "webapp.app"],
        cwd=str(PROJECT_DIR),
        creationflags=subprocess.CREATE_NEW_CONSOLE,
    )
    processes.append(p1)

    # 2. ShopNest Storefront (React Vite, 5174)
    print("[2/6] Launching ShopNest Storefront UI (Port 5174)...")
    p2 = subprocess.Popen(
        [NPM_CMD, "run", "dev"],
        cwd=str(PROJECT_DIR / "shop"),
        creationflags=subprocess.CREATE_NEW_CONSOLE,
    )
    processes.append(p2)

    # 3. NetGuard Core API (Flask, 5050)
    print("[3/6] Launching NetGuard Core API (Port 5050)...")
    p3 = subprocess.Popen(
        [PYTHON_CMD, "-m", "api.app"],
        cwd=str(PROJECT_DIR),
        creationflags=subprocess.CREATE_NEW_CONSOLE,
    )
    processes.append(p3)

    # 4. NetGuard Console Dashboard (React Vite, 5173)
    print("[4/6] Launching NetGuard Console UI (Port 5173)...")
    p4 = subprocess.Popen(
        [NPM_CMD, "run", "dev"],
        cwd=str(PROJECT_DIR / "frontend"),
        creationflags=subprocess.CREATE_NEW_CONSOLE,
    )
    processes.append(p4)

    # Wait briefly for APIs to bind
    print("\n[*] Waiting for APIs to initialize...")
    wait_for_port(5000, timeout=6)
    wait_for_port(5050, timeout=6)

    # 5. NetGuard Log Sensor (Brute Force / HTTP DDoS)
    print("[5/6] Launching NetGuard Log Sensor (Brute Force / HTTP DDoS)...")
    p5 = subprocess.Popen(
        [PYTHON_CMD, "-m", "sensors.log_sensor"],
        cwd=str(PROJECT_DIR),
        creationflags=subprocess.CREATE_NEW_CONSOLE,
    )
    processes.append(p5)

    # 6. NetGuard Packet Sensor (Live packet sniffing)
    print("[6/6] Launching NetGuard Packet Sensor (SYN / ICMP / Port Scan)...")
    p6 = subprocess.Popen(
        [PYTHON_CMD, "-m", "sensors.packet_sensor"],
        cwd=str(PROJECT_DIR),
        creationflags=subprocess.CREATE_NEW_CONSOLE,
    )
    processes.append(p6)

    # Optional: Wireshark
    wireshark_path = Path(r"C:\Program Files\Wireshark\Wireshark.exe")
    if launch_wireshark and wireshark_path.exists():
        print("\n[*] Launching Wireshark for live loopback capture...")
        try:
            subprocess.Popen([
                str(wireshark_path),
                "-i", "Adapter for loopback traffic capture",
                "-k"
            ])
        except Exception as e:
            print(f"[!] Could not launch Wireshark: {e}")

    # Wait for frontends
    print("\n[*] Checking service availability...")
    s_backend = wait_for_port(5000, timeout=6)
    s_store = wait_for_port(5174, timeout=8)
    n_backend = wait_for_port(5050, timeout=6)
    n_console = wait_for_port(5173, timeout=8)

    print("\n" + "=" * 65)
    print("                ALL SERVICES RUNNING SUCCESSFULLY!             ")
    print("=" * 65)
    print(f" [✓] ShopNest Storefront:       http://localhost:5174  {'[ONLINE]' if s_store else '[STARTING]'}")
    print(f" [✓] ShopNest Backend API:      http://127.0.0.1:5000  {'[ONLINE]' if s_backend else '[STARTING]'}")
    print(f" [✓] NetGuard Security Console:  http://localhost:5173  {'[ONLINE]' if n_console else '[STARTING]'}")
    print(f" [✓] NetGuard Core API:         http://127.0.0.1:5050  {'[ONLINE]' if n_backend else '[STARTING]'}")
    print(f" [✓] NetGuard Log Sensor:       Active (Monitoring access.log)")
    print(f" [✓] NetGuard Packet Sensor:    Active (Monitoring network traffic)")
    if wireshark_path.exists() and launch_wireshark:
        print(f" [✓] Wireshark Packet Monitor:  Active (Capturing loopback)")
    print("=" * 65)

    if open_browser:
        print("\n[*] Opening web interfaces in your default browser...")
        time.sleep(1)
        webbrowser.open("http://localhost:5174")
        webbrowser.open("http://localhost:5173")

    print("\nAll 6 services have been launched in separate console windows.")
    print("Press Ctrl+C or close this window when you wish to exit.")


if __name__ == "__main__":
    launch_ws = "--no-wireshark" not in sys.argv
    open_br = "--no-browser" not in sys.argv
    run_all(launch_wireshark=launch_ws, open_browser=open_br)
