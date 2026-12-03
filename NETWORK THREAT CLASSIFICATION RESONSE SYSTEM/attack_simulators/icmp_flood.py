"""Simulates an ICMP flood attack against the local NetGuard test environment.
Safety constraints limit this to local IPs only.
Run with: python -m attack_simulators.icmp_flood
"""
import time
import subprocess
import threading
from attack_simulators._safety import assert_safe_target
from attack_simulators._source_ip import ATTACKER_IP

TARGET_HOST = "127.0.0.1"
# icmp_flood_model was trained on icmp_count in [100, 5000] (see
# ml/generate_multiclass_mock.py); 150 sits inside that range instead of
# far below its floor, for a fuller-looking flood in Wireshark/PCAPs even
# though the current Gradient Boosting model already hits 100% confidence
# at lower counts too.
PACKETS = 150

def _send_ping():
    try:
        subprocess.run(
            ["ping", "-n", "1", "-w", "100", TARGET_HOST],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL
        )
    except Exception:
        pass

def run():
    assert_safe_target(TARGET_HOST)
    # NOTE: Windows' raw-ICMP ping.exe refuses to source from a secondary
    # loopback alias (-S 127.0.0.2 fails outright, "General failure",
    # confirmed even when both source and destination are 127.0.0.2) --
    # only TCP/UDP sockets can bind non-primary 127.0.0.0/8 addresses on
    # this platform. So unlike the other simulators, this one is NOT
    # spoofed -- it really does appear as your own 127.0.0.1. Blocking it
    # will block your own machine too; see README/response_engine notes.
    print(f"Sending {PACKETS} ICMP Echo requests to {TARGET_HOST} "
          f"(NOT spoofed -- appears as your real IP, see note above) ...")
    threads = []
    for _ in range(PACKETS):
        t = threading.Thread(target=_send_ping, daemon=True)
        t.start()
        threads.append(t)
        time.sleep(0.01)
        
    for t in threads:
        t.join()
        
    print("ICMP Flood complete. Check dashboard for alert.")

if __name__ == "__main__":
    run()
