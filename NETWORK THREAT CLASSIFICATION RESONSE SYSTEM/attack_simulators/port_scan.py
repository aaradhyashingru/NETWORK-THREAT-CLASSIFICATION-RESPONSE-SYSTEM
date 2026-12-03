"""Simulates a Port Scan attack against the local NetGuard test environment.
Safety constraints limit this to local IPs only.
Run with: python -m attack_simulators.port_scan
"""
import time
import socket
from attack_simulators._safety import assert_safe_target
from attack_simulators._source_ip import ATTACKER_IP

TARGET_HOST = "127.0.0.1"

def run():
    assert_safe_target(TARGET_HOST)
    # port_scan_model was trained on unique_dst_ports in [20, 500] (see
    # ml/generate_multiclass_mock.py) -- a narrower scan sits near the
    # bottom of that range and only gets modest model confidence. 300
    # ports lands solidly in the middle of what the model was shown as
    # "obviously a scan", and clears the risk engine's own dst-port bonus
    # tier (unique_dst_ports > 50) outright.
    ports = range(1, 301)
    print(f"Scanning {len(ports)} ports on {TARGET_HOST} (appearing as source IP {ATTACKER_IP}) ...")
    for port in ports:
        try:
            s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            s.settimeout(0.01)  # some low/well-known ports don't RST immediately -- keep the worst case cheap
            s.bind((ATTACKER_IP, 0))
            s.connect_ex((TARGET_HOST, port))
            s.close()
        except Exception:
            pass
        time.sleep(0.002)
    print("Port Scan complete. Check dashboard for alert.")

if __name__ == "__main__":
    run()
