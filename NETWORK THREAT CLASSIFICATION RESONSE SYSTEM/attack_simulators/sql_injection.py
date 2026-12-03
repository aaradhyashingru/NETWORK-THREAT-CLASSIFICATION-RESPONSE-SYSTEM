"""Simulates SQL-injection attempts against ShopNest's search and login
endpoints -- real HTTP requests carrying classic injection payloads, to
trigger the log-based SQLi detection model (sensors/log_sensor.py).

webapp/store.py already uses parameterized queries, so none of these
payloads can actually manipulate the database. This demonstrates NetGuard
recognizing the malicious PATTERN in the input, the same way a real
WAF/IDS does -- it can't know in advance whether a given backend happens
to be vulnerable either.

Run with:  python -m attack_simulators.sql_injection
"""
import config
from attack_simulators._safety import assert_safe_target
from attack_simulators._source_ip import session_from, ATTACKER_IP

TARGET_HOST = "127.0.0.1"

PAYLOADS = [
    "' OR '1'='1",
    "' OR 1=1--",
    "admin'--",
    "'; DROP TABLE users;--",
    "' UNION SELECT username, password FROM users--",
    "1' AND SLEEP(5)--",
]


def run():
    assert_safe_target(TARGET_HOST)
    session = session_from()  # appears as a distinct IP from your browser -- see _source_ip.py
    search_url = f"http://{TARGET_HOST}:{config.WEBAPP_PORT}/api/products/search"
    login_url = f"http://{TARGET_HOST}:{config.WEBAPP_PORT}/api/login"

    print(f"Sending {len(PAYLOADS)} SQL-injection payloads to ShopNest's search and login "
          f"endpoints (appearing as source IP {ATTACKER_IP}) ...")

    for i, payload in enumerate(PAYLOADS):
        try:
            r = session.get(search_url, params={"q": payload}, timeout=5)
            print(f"  [{i + 1}/{len(PAYLOADS)}] search q={payload!r} -> status={r.status_code}")
        except Exception as e:
            print(f"  search attempt failed: {e}")

        try:
            r = session.post(login_url, data={"username": payload, "password": "irrelevant"}, timeout=5)
            print(f"  [{i + 1}/{len(PAYLOADS)}] login username={payload!r} -> status={r.status_code}")
        except Exception as e:
            print(f"  login attempt failed: {e}")

    print("Done. Check the log_sensor console / dashboard for a SQL_INJECTION alert "
          "(and possibly a brute_force one too -- these also look like repeated failed logins).")


if __name__ == "__main__":
    run()
