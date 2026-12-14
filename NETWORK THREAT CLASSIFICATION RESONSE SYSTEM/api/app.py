"""NetGuard backend API: JSON + Socket.IO real-time alert stream consumed by
the React console in frontend/.

Security hardened:
  - Restricts CORS to trusted console origins (instead of wildcard `*`)
  - Enforces Origin-based CSRF protection on mutating endpoints
  - Supports optional NETGUARD_API_KEY (`X-API-Key` header)
  - Strictly validates IP addresses before unblock or Wireshark invocation
"""
import ipaddress
import json
import os
import shutil
import subprocess
import threading
import time

from flask import Flask, jsonify, request
try:
    from flask_socketio import SocketIO
except ImportError:
    SocketIO = None

import config
from core import db
from core.incident_manager import get_mitre_mapping
from core.reporter import generate_report
from core.response_engine import cleanup_expired_blocks, unblock
from attack_simulators import brute_force, ddos_flood

app = Flask(__name__)
app.secret_key = config.SECRET_KEY

_ALLOWED_ORIGINS = {
    config.CONSOLE_FRONTEND_ORIGIN,
    "http://localhost:5173",
    "http://127.0.0.1:5173",
    f"http://127.0.0.1:{config.API_PORT}",
    f"http://localhost:{config.API_PORT}",
}

socketio = (
    SocketIO(app, cors_allowed_origins=list(_ALLOWED_ORIGINS), async_mode="threading")
    if SocketIO
    else None
)

_attack_state = {
    "ddos": {"running": False, "started_at": None},
    "brute_force": {"running": False, "started_at": None},
    "syn_flood": {"running": False, "started_at": None},
    "icmp_flood": {"running": False, "started_at": None},
    "port_scan": {"running": False, "started_at": None},
    "sql_injection": {"running": False, "started_at": None},
}
_attack_lock = threading.Lock()


def _valid_ip(ip_str):
    try:
        return str(ipaddress.ip_address(str(ip_str).strip()))
    except ValueError:
        return None


def _find_wireshark():
    candidates = [
        config.WIRESHARK_PATH,
        shutil.which("wireshark"),
        r"C:\Program Files\Wireshark\Wireshark.exe",
        r"C:\Program Files (x86)\Wireshark\Wireshark.exe",
    ]
    for c in candidates:
        if c and os.path.exists(c):
            return c
    return None


@app.before_request
def enforce_api_security():
    if request.method == "OPTIONS":
        return None

    origin = request.headers.get("Origin")
    if origin and origin not in _ALLOWED_ORIGINS:
        return jsonify({"error": "Forbidden: untrusted origin."}), 403

    if request.method in ("POST", "PUT", "DELETE") and config.NETGUARD_API_KEY:
        provided = request.headers.get("X-API-Key") or request.args.get("api_key", "")
        if provided != config.NETGUARD_API_KEY:
            return jsonify({"error": "Unauthorized: invalid or missing API key."}), 401


@app.after_request
def add_cors_headers(response):
    origin = request.headers.get("Origin")
    if origin and origin in _ALLOWED_ORIGINS:
        response.headers["Access-Control-Allow-Origin"] = origin
        response.headers["Vary"] = "Origin"
        response.headers["Access-Control-Allow-Methods"] = "GET,POST,OPTIONS"
        response.headers["Access-Control-Allow-Headers"] = "Content-Type,X-API-Key"
    return response


@app.route("/api/<path:_unused>", methods=["OPTIONS"])
def cors_preflight(_unused):
    return "", 204


@app.route("/api/alerts")
def api_alerts():
    limit = request.args.get("limit", 50, type=int)
    rows = db.list_recent_alerts(limit)
    for r in rows:
        r["mitre_technique"] = get_mitre_mapping(r.get("attack_type"))
    return jsonify(rows)


@app.route("/api/blocks")
def api_blocks():
    cleanup_expired_blocks()
    return jsonify(db.list_active_blocks())


@app.route("/api/summary")
def api_summary():
    since_ts = time.time() - 24 * 3600
    return jsonify(db.alert_counts_by_type(since_ts=since_ts))


@app.route("/api/unblock/<ip>", methods=["POST"])
def api_unblock(ip):
    clean_ip = _valid_ip(ip)
    if not clean_ip:
        return jsonify({"error": "Invalid IP address."}), 400
    unblock(clean_ip)
    return jsonify({"status": "unblocked", "ip": clean_ip})


@app.route("/api/unblock_all", methods=["POST"])
def api_unblock_all():
    cleanup_expired_blocks()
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
    with _attack_lock:
        snapshot = {k: dict(v) for k, v in _attack_state.items()}
    return jsonify(snapshot)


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
    path = os.path.join("ml", "models", "model_metadata.json")
    if os.path.exists(path):
        with open(path) as f:
            return jsonify(json.load(f))
    return jsonify({})


@app.route("/api/reports/generate", methods=["POST"])
def api_generate_report():
    path = generate_report()
    return jsonify({"status": "generated", "path": str(path)})


@app.route("/api/wireshark/live/<ip>", methods=["POST"])
def api_wireshark_live(ip):
    clean_ip = _valid_ip(ip)
    if not clean_ip:
        return jsonify({"status": "error", "message": "Invalid IP address."}), 400

    wireshark_bin = _find_wireshark()
    if not wireshark_bin:
        return jsonify({"status": "error", "message": "Wireshark executable not found on this machine."}), 404

    interface = config.SNIFF_INTERFACE or "Adapter for loopback traffic capture"
    try:
        subprocess.Popen([wireshark_bin, "-i", interface, "-k", "-f", f"host {clean_ip}"])
        return jsonify({"status": "started", "ip": clean_ip})
    except Exception as e:
        return jsonify({"status": "error", "message": str(e)}), 500


def _broadcast_new_alerts_forever():
    """Watches the alerts table across sensor processes and emits Socket.IO
    `new_alert` events to connected dashboard clients."""
    last_id = 0
    try:
        recent = db.list_recent_alerts(1)
        if recent:
            last_id = recent[0]["id"]
    except Exception:
        pass

    last_cleanup = time.time()
    while True:
        time.sleep(0.8)
        try:
            if time.time() - last_cleanup >= 30:
                cleanup_expired_blocks()
                last_cleanup = time.time()

            if socketio is not None:
                recent = db.list_recent_alerts(10)
                new_rows = [r for r in reversed(recent) if r["id"] > last_id]
                for row in new_rows:
                    row["mitre_technique"] = get_mitre_mapping(row.get("attack_type"))
                    socketio.emit("new_alert", row)
                    last_id = max(last_id, row["id"])
        except Exception:
            pass


if __name__ == "__main__":
    db.init_db()
    threading.Thread(target=_broadcast_new_alerts_forever, daemon=True).start()
    if socketio is not None:
        socketio.run(app, host="127.0.0.1", port=config.API_PORT, debug=False, allow_unsafe_werkzeug=True)
    else:
        app.run(host="127.0.0.1", port=config.API_PORT, debug=False)
