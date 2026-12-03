"""Simulates a TCP SYN flood attack against the local NetGuard test environment.
Safety constraints limit this to local IPs only.
Run with: python -m attack_simulators.syn_flood
"""
import time
import socket
import threading
import config
from attack_simulators._safety import assert_safe_target
from attack_simulators._source_ip import ATTACKER_IP

TARGET_HOST = "127.0.0.1"
TARGET_PORT = config.WEBAPP_PORT  # ShopNest itself -- so a block is visible: try a real request from
                                   # the blocked IP afterward and watch it stop getting a response,
                                   # same proof used for the DDoS scenario (port 80 has nothing
                                   # listening, so blocking it there was never visibly provable)
# syn_flood_model was trained on syn_count/pkt_count in [100, 5000] (see
# ml/generate_multiclass_mock.py) -- 100 packets sat at the very floor of
# that range and was indistinguishable from normal traffic to the model
# (it scored 99% NORMAL in testing). 1500 lands solidly mid-range.
PACKETS = 1500

def _send_syn():
    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        s.settimeout(0.02)  # closed port replies fast on loopback; don't let stragglers eat time
        s.bind((ATTACKER_IP, 0))
        s.connect_ex((TARGET_HOST, TARGET_PORT))
        s.close()
    except Exception:
        pass

def run():
    assert_safe_target(TARGET_HOST)
    print(f"Sending {PACKETS} SYN-like connect attempts to {TARGET_HOST}:{TARGET_PORT} "
          f"(appearing as source IP {ATTACKER_IP}) ...")
    threads = []
    for _ in range(PACKETS):
        t = threading.Thread(target=_send_syn, daemon=True)
        t.start()
        threads.append(t)
        time.sleep(0.002)
    
    for t in threads:
        t.join()
        
    print("SYN Flood complete. Check dashboard for alert.")

if __name__ == "__main__":
    run()
