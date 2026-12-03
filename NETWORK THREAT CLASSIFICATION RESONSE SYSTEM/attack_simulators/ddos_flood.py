"""Simulates a (small, local-only) DDoS-style request flood against the
NetGuard webapp, to trigger either (or both) of NetGuard's DDoS detection
methods: the log-based HTTP-flood engine (sensors/log_sensor.py, no
privileges needed) and the packet-flow engine (sensors/packet_sensor.py,
needs admin/Npcap). Also callable directly from api/app.py's
POST /api/attack/ddos so the Attacker Control Panel can launch it.

Run with:  python -m attack_simulators.ddos_flood
"""
import threading
import time

import requests

import config
from attack_simulators._safety import assert_safe_target
from attack_simulators._source_ip import session_from, ATTACKER_IP

TARGET_HOST = "127.0.0.1"
THREADS = 80  # empirically the point where Flask's dev server visibly queues (~1s+ per request)
DURATION_SECONDS = 6  # detection only needs 10 reqs in a 10s window (~0.25s at this throughput), so this just caps the worst-case (unblocked) demo runtime

_stop_event = threading.Event()


def _flood_worker(url):
    session = session_from()  # appears as a distinct IP from your browser -- see _source_ip.py
    while not _stop_event.is_set():
        try:
            resp = session.get(url, timeout=2)
            if resp.status_code == 403:
                # NetGuard has blocked this source IP -- every further
                # request is just a rejected connection that still costs
                # the single-threaded dev server real work to process, so
                # grinding on for the rest of DURATION_SECONDS would keep
                # degrading legitimate traffic for no reason. Stop the
                # whole flood as soon as any worker notices the block.
                _stop_event.set()
        except requests.RequestException:
            pass


def run():
    _stop_event.clear()  # reset in case run() was already called once in this process
    assert_safe_target(TARGET_HOST)
    url = f"http://{TARGET_HOST}:{config.WEBAPP_PORT}/api/products"
    print(f"Flooding {url} with {THREADS} threads for up to {DURATION_SECONDS}s "
          f"(appearing as source IP {ATTACKER_IP}) ...")

    workers = [threading.Thread(target=_flood_worker, args=(url,), daemon=True)
               for _ in range(THREADS)]
    for w in workers:
        w.start()

    stopped_early = _stop_event.wait(timeout=DURATION_SECONDS)
    _stop_event.set()

    # Give workers a single shared 1s budget to notice the stop and finish
    # their current in-flight request -- NOT 1s each. With THREADS=80,
    # joining sequentially with a per-thread timeout could otherwise take
    # up to 80x that long before run() returns.
    deadline = time.time() + 1
    for w in workers:
        remaining = max(0, deadline - time.time())
        w.join(timeout=remaining)

    reason = "NetGuard blocked the attacker" if stopped_early else "duration elapsed"
    print(f"Done ({reason}). Check sensors/packet_sensor.py console / dashboard for a ddos alert "
          "(requires packet_sensor.py running as admin with Npcap installed).")


if __name__ == "__main__":
    run()
