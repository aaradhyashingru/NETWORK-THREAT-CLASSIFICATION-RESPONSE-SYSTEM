"""NetGuard backend API: plain JSON, consumed by the React frontend in
frontend/. Replaces the old server-rendered dashboard/. Also exposes the
two attack-trigger endpoints the Attacker Control Panel page uses to
launch a real DDoS flood or brute-force run against the local webapp.

Run with:  python -m api.app
"""
import threading
import time

from flask import Flask, jsonify, request

import config
from core import db
from core.response_engine import unblock
from attack_simulators import ddos_flood, brute_force

app = Flask(__name__)

# Tracks whether a triggered attack is still running, so a double-click
# from the UI doesn't launch overlapping runs (ddos_flood.py in particular
# uses one shared "stop" flag per process -- see its module docstring).
_attack_state = {
    "ddos": {"running": False, "started_at": None},
    "brute_force": {"running": False, "started_at": None},
    "syn_flood": {"running": False, "started_at": None},
    "icmp_flood": {"running": False, "started_at": None},
    "port_scan": {"running": False, "started_at": None},
    "sql_injection": {"running": False, "started_at": None},
}
_attack_lock = threading.Lock()


@app.after_request
def add_cors_headers(response):
    response.headers["Access-Control-Allow-Origin"] = "*"
    response.headers["Access-Control-Allow-Methods"] = "GET,POST,OPTIONS"
    response.headers["Access-Control-Allow-Headers"] = "Content-Type"
    return response


@app.route("/api/<path:_unused>", methods=["OPTIONS"])
def cors_preflight(_unused):
    return "", 204


@app.route("/api/alerts")
def api_alerts():
    limit = request.args.get("limit", 50, type=int)
    return jsonify(db.list_recent_alerts(limit))


@app.route("/api/blocks")
def api_blocks():
    return jsonify(db.list_active_blocks())


@app.route("/api/summary")
def api_summary():
    since_ts = time.time() - 24 * 3600
    return jsonify(db.alert_counts_by_type(since_ts=since_ts))


@app.route("/api/unblock/<ip>", methods=["POST"])
def api_unblock(ip):
    unblock(ip)
    return jsonify({"status": "unblocked", "ip": ip})


@app.route("/api/unblock_all", methods=["POST"])
def api_unblock_all():
    ips = [b["ip"] for b in db.list_active_blocks()]
    for ip in ips:
        unblock(ip)
    return jsonify({"status": "unblocked", "ips": ips})


@app.route("/api/attack/config")
def api_attack_config():
    return jsonify({
        "ddos": {"duration_seconds": ddos_flood.DURATION_SECONDS, "threads": ddos_flood.THREADS},
        "brute_force": {"attempts": brute_force.ATTEMPTS},
    })


@app.route("/api/attack/status")
def api_attack_status():
    return jsonify(_attack_state)



def _run_attack(name, target_fn):
    with _attack_lock:
        if _attack_state[name]["running"]:
            return False
        _attack_state[name] = {"running": True, "started_at": time.time()}

    def _worker():
        try:
            target_fn()
        finally:
            with _attack_lock:
                _attack_state[name]["running"] = False

    threading.Thread(target=_worker, daemon=True).start()
    return True


@app.route("/api/attack/ddos", methods=["POST"])
def api_attack_ddos():
    data = request.get_json(silent=True) or {}
    if "severity" in data:
        db.set_attack_override("DDOS", data["severity"])
    started = _run_attack("ddos", ddos_flood.run)
    if not started:
        return jsonify({"status": "already_running"}), 409
    return jsonify({"status": "started", "duration_seconds": ddos_flood.DURATION_SECONDS})


@app.route("/api/attack/brute_force", methods=["POST"])
def api_attack_brute_force():
    data = request.get_json(silent=True) or {}
    if "severity" in data:
        db.set_attack_override("BRUTE_FORCE", data["severity"])
    started = _run_attack("brute_force", brute_force.run)
    if not started:
        return jsonify({"status": "already_running"}), 409
    return jsonify({"status": "started", "attempts": brute_force.ATTEMPTS})


@app.route("/api/attack/syn_flood", methods=["POST"])
def api_attack_syn_flood():
    from attack_simulators import syn_flood
    data = request.get_json(silent=True) or {}
    if "severity" in data:
        db.set_attack_override("SYN_FLOOD", data["severity"])
    started = _run_attack("syn_flood", syn_flood.run)
    if not started:
        return jsonify({"status": "already_running"}), 409
    return jsonify({"status": "started"})

@app.route("/api/attack/icmp_flood", methods=["POST"])
def api_attack_icmp_flood():
    from attack_simulators import icmp_flood
    data = request.get_json(silent=True) or {}
    if "severity" in data:
        db.set_attack_override("ICMP_FLOOD", data["severity"])
    started = _run_attack("icmp_flood", icmp_flood.run)
    if not started:
        return jsonify({"status": "already_running"}), 409
    return jsonify({"status": "started"})

@app.route("/api/attack/port_scan", methods=["POST"])
def api_attack_port_scan():
    from attack_simulators import port_scan
    data = request.get_json(silent=True) or {}
    if "severity" in data:
        db.set_attack_override("PORT_SCAN", data["severity"])
    started = _run_attack("port_scan", port_scan.run)
    if not started:
        return jsonify({"status": "already_running"}), 409
    return jsonify({"status": "started"})

@app.route("/api/attack/sql_injection", methods=["POST"])
def api_attack_sql_injection():
    from attack_simulators import sql_injection
    data = request.get_json(silent=True) or {}
    if "severity" in data:
        db.set_attack_override("SQL_INJECTION", data["severity"])
    started = _run_attack("sql_injection", sql_injection.run)
    if not started:
        return jsonify({"status": "already_running"}), 409
    return jsonify({"status": "started"})

@app.route("/api/models/metadata")
def api_models_metadata():
    import json
    import os
    path = os.path.join("ml", "models", "model_metadata.json")
    if os.path.exists(path):
        with open(path) as f:
            return jsonify(json.load(f))
    return jsonify({})



@app.route("/api/wireshark/live/<ip>", methods=["POST"])
def api_wireshark_live(ip):
    import subprocess
    import config
    interface = config.SNIFF_INTERFACE or "Adapter for loopback traffic capture"
    try:
        subprocess.Popen([
            r"C:\Program Files\Wireshark\Wireshark.exe", 
            "-i", interface, 
            "-k", 
            "-f", f"host {ip}"
        ])
        return jsonify({"status": "started"})
    except Exception as e:
        return jsonify({"status": "error", "message": str(e)}), 500

if __name__ == "__main__":
    db.init_db()
    app.run(host="127.0.0.1", port=config.API_PORT, debug=False)
