"""Simulates a brute-force login attack (one username, many passwords,
fast/scripted timing) against the local ShopNest webapp, to trigger the
login-behavior ML engine.

Run with:  python -m attack_simulators.brute_force
"""
import config
from attack_simulators._safety import assert_safe_target
from attack_simulators._source_ip import session_from, ATTACKER_IP

TARGET_HOST = "127.0.0.1"
ATTEMPTS = 15


def run():
    assert_safe_target(TARGET_HOST)
    url = f"http://{TARGET_HOST}:{config.WEBAPP_PORT}/api/login"
    session = session_from()  # appears as a distinct IP from your browser -- see _source_ip.py
    print(f"Sending {ATTEMPTS} bad login attempts (username=admin) to {url} "
          f"(appearing as source IP {ATTACKER_IP}) ...")
    for i in range(ATTEMPTS):
        try:
            resp = session.post(url, data={"username": "admin", "password": f"wrong{i}"}, timeout=5)
            print(f"  attempt {i+1}: status={resp.status_code}")
        except Exception as e:
            print(f"  attempt {i+1} failed: {e}")
    print("Done. Check the log_sensor console / dashboard for a brute_force alert.")


if __name__ == "__main__":
    run()
