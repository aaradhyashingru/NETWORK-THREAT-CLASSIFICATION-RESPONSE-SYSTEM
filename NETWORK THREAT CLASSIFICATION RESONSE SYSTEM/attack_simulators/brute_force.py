"""Simulates a brute-force login attack (one username, many passwords,
fast/scripted timing) against ShopNest's login and /admin login endpoints,
triggering the login-behavior ML engine.

Run with:  python -m attack_simulators.brute_force [--admin]
"""
import sys
import config
from attack_simulators._safety import assert_safe_target
from attack_simulators._source_ip import ATTACKER_IP, session_from

TARGET_HOST = "127.0.0.1"
ATTEMPTS = 15


def run(admin_target=False):
    assert_safe_target(TARGET_HOST)
    endpoint = "/api/admin/login" if admin_target else "/api/login"
    url = f"http://{TARGET_HOST}:{config.WEBAPP_PORT}{endpoint}"
    session = session_from()
    print(f"Sending {ATTEMPTS} bad login attempts (username=admin) to {url} "
          f"(appearing as source IP {ATTACKER_IP}) ...")
    for i in range(ATTEMPTS):
        try:
            resp = session.post(url, data={"username": "admin", "password": f"wrong{i}"}, timeout=5)
            print(f"  attempt {i+1}: status={resp.status_code}")
            if resp.status_code == 403:
                print("  blocked by NetGuard (403) -- stopping early.")
                break
        except Exception as e:
            print(f"  attempt {i+1} failed: {e}")
    print("Done. Check the log_sensor console / dashboard for a BRUTE_FORCE alert.")


if __name__ == "__main__":
    run(admin_target="--admin" in sys.argv)
