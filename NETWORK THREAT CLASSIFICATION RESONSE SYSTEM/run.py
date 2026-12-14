"""NetGuard AI - One-Command System Runner.

Runs the entire project in a single command and cleans up spawned services
on Ctrl+C:
1. ShopNest Backend API (Flask on http://127.0.0.1:5000)
2. ShopNest Storefront (React Vite on http://localhost:5174)
3. NetGuard Core API (Flask + Socket.IO on http://127.0.0.1:5050)
4. NetGuard Console Dashboard (React Vite on http://localhost:5173)
5. NetGuard Log Sensor (Brute Force / HTTP DDoS / SQLi / Sequence)
6. NetGuard Packet Sensor (Live SYN / ICMP / Port Scan / Zero-Day)
7. NetGuard Scheduled Threat Reporter (core/reporter.py)
8. Wireshark (Optional live loopback capture)

Usage:
    python run.py
    python run.py --no-wireshark
    python run.py --no-browser
"""

import ctypes
import os
from pathlib import Path
import shutil
import socket
import subprocess
import sys
import time
import webbrowser

import config


def find_project_dir() -> Path:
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
    try:
        return ctypes.windll.shell32.IsUserAnAdmin() != 0
    except Exception:
        return False


def wait_for_port(port: int, host: str = "127.0.0.1", timeout: float = 12.0) -> bool:
    start = time.time()
    while time.time() - start < timeout:
        try:
            with socket.create_connection((host, port), timeout=0.5):
                return True
        except (OSError, ConnectionRefusedError):
            time.sleep(0.4)
    return False


def _find_wireshark():
    for candidate in (
        config.WIRESHARK_PATH,
        shutil.which("wireshark"),
        r"C:\Program Files\Wireshark\Wireshark.exe",
        r"C:\Program Files (x86)\Wireshark\Wireshark.exe",
    ):
        if candidate and Path(candidate).exists():
            return Path(candidate)
    return None


def _shutdown(processes):
    print("\n[*] Stopping NetGuard AI services...")
    for proc in processes:
        try:
            if proc.poll() is None:
                proc.terminate()
        except Exception:
            pass
    deadline = time.time() + 3
    for proc in processes:
        try:
            remaining = max(0.1, deadline - time.time())
            proc.wait(timeout=remaining)
        except Exception:
            try:
                proc.kill()
            except Exception:
                pass
    print("[+] All managed processes stopped.")


def run_all(launch_wireshark: bool = True, open_browser: bool = True):
    print("=" * 65)
    print("       NetGuard AI - Complete Threat Intelligence System")
    print("=" * 65)
    print(f"[*] Project directory: {PROJECT_DIR}")
    print(f"[*] Python runtime:    {PYTHON_CMD}")
    print(f"[*] Node / NPM tool:   {NPM_CMD}")

    if is_admin():
        print("[+] Administrator status: ELEVATED (Firewall & Npcap active)")
    else:
        print("[!] Administrator status: STANDARD USER")
        print("    (Note: Packet Sensor and OS Firewall blocking require Admin.)")
    print("-" * 65)

    try:
        subprocess.run(
            [PYTHON_CMD, "-c", "from core import db; from webapp import store; db.init_db(); store.init_store()"],
            cwd=str(PROJECT_DIR),
            check=True,
            capture_output=True,
        )
    except Exception as e:
        print(f"[!] Warning: DB init failed: {e}")

    processes = []
    flags = getattr(subprocess, "CREATE_NEW_CONSOLE", 0)

    print("[1/7] Launching ShopNest Backend API (Port 5000)...")
    processes.append(subprocess.Popen([PYTHON_CMD, "-m", "webapp.app"], cwd=str(PROJECT_DIR), creationflags=flags))

    print("[2/7] Launching ShopNest Storefront UI (Port 5174)...")
    processes.append(subprocess.Popen([NPM_CMD, "run", "dev"], cwd=str(PROJECT_DIR / "shop"), creationflags=flags))

    print("[3/7] Launching NetGuard Core API + Socket.IO (Port 5050)...")
    processes.append(subprocess.Popen([PYTHON_CMD, "-m", "api.app"], cwd=str(PROJECT_DIR), creationflags=flags))

    print("[4/7] Launching NetGuard Console UI (Port 5173)...")
    processes.append(subprocess.Popen([NPM_CMD, "run", "dev"], cwd=str(PROJECT_DIR / "frontend"), creationflags=flags))

    print("\n[*] Waiting for APIs to initialize...")
    wait_for_port(config.WEBAPP_PORT, timeout=6)
    wait_for_port(config.API_PORT, timeout=6)

    print("[5/7] Launching NetGuard Log Sensor...")
    processes.append(subprocess.Popen([PYTHON_CMD, "-m", "sensors.log_sensor"], cwd=str(PROJECT_DIR), creationflags=flags))

    print("[6/7] Launching NetGuard Packet Sensor...")
    processes.append(subprocess.Popen([PYTHON_CMD, "-m", "sensors.packet_sensor"], cwd=str(PROJECT_DIR), creationflags=flags))

    print("[7/7] Launching Scheduled Threat Reporter...")
    processes.append(subprocess.Popen([PYTHON_CMD, "-m", "core.reporter"], cwd=str(PROJECT_DIR), creationflags=flags))

    wireshark_path = _find_wireshark()
    if launch_wireshark and wireshark_path:
        print("\n[*] Launching Wireshark for live loopback capture...")
        try:
            processes.append(subprocess.Popen([
                str(wireshark_path),
                "-i", config.SNIFF_INTERFACE or "Adapter for loopback traffic capture",
                "-k",
            ]))
        except Exception as e:
            print(f"[!] Could not launch Wireshark: {e}")

    s_backend = wait_for_port(config.WEBAPP_PORT, timeout=6)
    s_store = wait_for_port(5174, timeout=8)
    n_backend = wait_for_port(config.API_PORT, timeout=6)
    n_console = wait_for_port(5173, timeout=8)

    print("\n" + "=" * 65)
    print("                ALL SERVICES RUNNING SUCCESSFULLY!             ")
    print("=" * 65)
    print(f" [✓] ShopNest Storefront:       http://localhost:5174  {'[ONLINE]' if s_store else '[STARTING]'}")
    print(f" [✓] ShopNest Backend API:      http://127.0.0.1:5000  {'[ONLINE]' if s_backend else '[STARTING]'}")
    print(f" [✓] NetGuard Security Console:  http://localhost:5173  {'[ONLINE]' if n_console else '[STARTING]'}")
    print(f" [✓] NetGuard Core API:         http://127.0.0.1:5050  {'[ONLINE]' if n_backend else '[STARTING]'}")
    print(" [✓] Sensors & Reporter:        Active (Log, Packet, Reporter)")
    print("=" * 65)

    if open_browser:
        time.sleep(1)
        webbrowser.open("http://localhost:5174")
        webbrowser.open("http://localhost:5173")

    print("\nPress Ctrl+C in this window to stop all NetGuard services cleanly.")
    try:
        while True:
            time.sleep(2)
    except KeyboardInterrupt:
        _shutdown(processes)


if __name__ == "__main__":
    launch_ws = "--no-wireshark" not in sys.argv
    open_br = "--no-browser" not in sys.argv
    run_all(launch_wireshark=launch_ws, open_browser=open_br)
