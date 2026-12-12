"""Tails the webapp's access log and applies two ML engines to every entry:

  - login-behavior classifier: per-IP rolling login-attempt history ->
    normal / brute_force.
  - HTTP-flood classifier: per-IP rolling ALL-request history -> normal /
    ddos. This is one of NetGuard's two DDoS detection methods -- the
    other is the packet-flow classifier in sensors/packet_sensor.py,
    which needs admin/Npcap. This one needs nothing special and detects
    within HTTP_FLOOD_WINDOW_SECONDS.

No hardcoded thresholds -- both engines are models trained by
ml/train_login_model.py and ml/train_http_flood_model.py. Run those once
before starting this sensor.

Run with:  python -m sensors.log_sensor
"""
import json
import time
from collections import defaultdict

import joblib
import pandas as pd

import config
from core import db
from core.alert_engine import raise_alert
from core.explainability import explain_login_behavior, explain_http_flood, explain_sqli
from ml.login_behavior_features import (
    features_from_attempts as login_features,
    feature_vector as login_vector,
    FEATURE_ORDER as LOGIN_FEATURE_ORDER,
)
from ml.http_flood_features import (
    features_from_requests as flood_features,
    feature_vector as flood_vector,
    FEATURE_ORDER as FLOOD_FEATURE_ORDER,
)
from ml.sqli_features import (
    features_from_params as sqli_features_from_params,
    feature_vector as sqli_vector,
    FEATURE_ORDER as SQLI_FEATURE_ORDER,
)

# ip -> list of {ts, username, success}, pruned to LOGIN_LOOKBACK_SECONDS
_login_attempts = defaultdict(list)
# ip -> list of {ts, path}, pruned to HTTP_FLOOD_WINDOW_SECONDS
_request_history = defaultdict(list)

# Which request params to inspect for injection payloads, per endpoint --
# ShopNest inputs an attacker would try SQLi against (login, admin login,
# registration, product search, user search, and product reviews).
_SQLI_WATCHED_PATHS = {
    "/api/login": ["username", "password"],
    "/api/admin/login": ["username", "password"],
    "/api/register": ["username", "password", "email"],
    "/api/products/search": ["q"],
    "/api/admin/users": ["q"],
}

_LOGIN_PATHS = {"/api/login", "/api/admin/login"}

_login_bundle = None
_flood_bundle = None
_sqli_bundle = None


def _load_models():
    global _login_bundle, _flood_bundle, _sqli_bundle
    if config.LOGIN_MODEL_PATH.exists():
        _login_bundle = joblib.load(config.LOGIN_MODEL_PATH)
        print(f"[log_sensor] loaded login-behavior model from {config.LOGIN_MODEL_PATH}", flush=True)
    else:
        print(f"[log_sensor] WARNING: no login model at {config.LOGIN_MODEL_PATH} -- "
              f"run `python -m ml.train_login_model` first. Brute-force detection disabled.", flush=True)

    if config.HTTP_FLOOD_MODEL_PATH.exists():
        _flood_bundle = joblib.load(config.HTTP_FLOOD_MODEL_PATH)
        print(f"[log_sensor] loaded HTTP-flood model from {config.HTTP_FLOOD_MODEL_PATH}", flush=True)
    else:
        print(f"[log_sensor] WARNING: no HTTP-flood model at {config.HTTP_FLOOD_MODEL_PATH} -- "
              f"run `python -m ml.train_http_flood_model` first. DDoS detection disabled.", flush=True)

    if config.SQLI_MODEL_PATH.exists():
        _sqli_bundle = joblib.load(config.SQLI_MODEL_PATH)
        print(f"[log_sensor] loaded SQL-injection model from {config.SQLI_MODEL_PATH}", flush=True)
    else:
        print(f"[log_sensor] WARNING: no SQLi model at {config.SQLI_MODEL_PATH} -- "
              f"run `python -m ml.train_sqli_model` first. SQL-injection detection disabled.", flush=True)


def _check_login_behavior(entry):
    if _login_bundle is None:
        return
    if entry["path"] not in _LOGIN_PATHS or entry["method"] != "POST":
        return

    ip = entry["ip"]
    now = entry["ts"]
    username = str(entry.get("params", {}).get("username", ""))
    success = entry["status"] not in (401, 403)

    history = _login_attempts[ip]
    history.append({"ts": now, "username": username, "success": success})
    cutoff = now - config.LOGIN_LOOKBACK_SECONDS
    _login_attempts[ip] = [a for a in history if a["ts"] >= cutoff]
    history = _login_attempts[ip]

    if len(history) < config.LOGIN_MIN_ATTEMPTS_TO_CLASSIFY:
        return

    model = _login_bundle["model"]
    feats = login_features(history)
    vec = pd.DataFrame([login_vector(feats)], columns=LOGIN_FEATURE_ORDER)
    pred = model.predict(vec)[0]
    if pred != "normal":
        confidence = model.predict_proba(vec)[0][list(model.classes_).index(pred)]
        reason = explain_login_behavior(feats)
        raise_alert("log_sensor", "BRUTE_FORCE", ip,
                    f"{reason} (model=login_behavior_model, conf={confidence:.2f})")


def _check_http_flood(entry):
    if _flood_bundle is None:
        return

    ip = entry["ip"]
    now = entry["ts"]

    history = _request_history[ip]
    history.append({"ts": now, "path": entry["path"]})
    cutoff = now - config.HTTP_FLOOD_WINDOW_SECONDS
    _request_history[ip] = [r for r in history if r["ts"] >= cutoff]
    history = _request_history[ip]

    if len(history) < config.HTTP_FLOOD_MIN_REQUESTS_TO_CLASSIFY:
        return

    model = _flood_bundle["model"]
    feats = flood_features(history, config.HTTP_FLOOD_WINDOW_SECONDS)
    vec = pd.DataFrame([flood_vector(feats)], columns=FLOOD_FEATURE_ORDER)
    pred = model.predict(vec)[0]
    if pred == "ddos":
        confidence = model.predict_proba(vec)[0][list(model.classes_).index(pred)]
        reason = explain_http_flood(feats)
        raise_alert("log_sensor", "DDOS", ip,
                    f"{reason} (model=http_flood_model, conf={confidence:.2f})")


def _check_sql_injection(entry):
    if _sqli_bundle is None:
        return

    path = entry["path"]
    keys = _SQLI_WATCHED_PATHS.get(path)
    if not keys and path.startswith("/api/products/") and path.endswith("/reviews"):
        keys = ["comment"]
    if not keys:
        return

    params = entry.get("params", {})
    feats = sqli_features_from_params(params, keys)
    if feats["length"] == 0:
        return  # nothing was actually submitted in the watched fields

    model = _sqli_bundle["model"]
    vec = pd.DataFrame([sqli_vector(feats)], columns=SQLI_FEATURE_ORDER)
    pred = model.predict(vec)[0]
    if pred == "sql_injection":
        proba = model.predict_proba(vec)[0]
        confidence = proba[list(model.classes_).index("sql_injection")]
        ip = entry["ip"]
        reason = explain_sqli(feats)
        raise_alert("log_sensor", "SQL_INJECTION", ip,
                    f"{reason} (model=sqli_model, conf={confidence:.2f}, field={entry['path']})")


def process_entry(entry):
    _check_login_behavior(entry)
    _check_http_flood(entry)
    _check_sql_injection(entry)


def tail_file(path, poll_interval=0.5, start_position=None):
    """Reopens the file fresh on every poll cycle and reads whatever is new
    since the last tracked byte position, instead of holding one handle
    open for the process's lifetime.

    start_position lets the caller snapshot "current end of file" BEFORE
    doing anything slow (like loading ML models), rather than this
    generator capturing it lazily on first iteration. That laziness was a
    real bug: _load_models() takes ~2s+ to unpickle two sklearn models, and
    a caller that starts an attack shortly after launching this sensor
    could have every one of those log lines land during that window --
    landing "before" the tailer's start position and getting silently
    skipped forever, even though the sensor looked fully started.
    """
    path.parent.mkdir(exist_ok=True)
    path.touch(exist_ok=True)
    position = path.stat().st_size if start_position is None else start_position

    while True:
        try:
            with open(path, "r", encoding="utf-8") as f:
                f.seek(0, 2)
                end = f.tell()
                if end < position:
                    position = 0  # file was truncated/replaced -- restart from the top
                f.seek(position)
                for line in f:
                    line = line.strip()
                    if not line:
                        continue
                    try:
                        yield json.loads(line)
                    except json.JSONDecodeError:
                        continue
                position = f.tell()
        except OSError:
            pass  # file momentarily locked/mid-write elsewhere -- just retry next cycle

        time.sleep(poll_interval)


def main():
    db.init_db()

    # Snapshot the log's current size FIRST, before the slow model-loading
    # step below -- see tail_file()'s docstring for why this ordering
    # matters (otherwise attack traffic arriving during startup gets missed).
    config.ACCESS_LOG_PATH.parent.mkdir(exist_ok=True)
    config.ACCESS_LOG_PATH.touch(exist_ok=True)
    start_position = config.ACCESS_LOG_PATH.stat().st_size

    _load_models()
    print(f"[log_sensor] watching {config.ACCESS_LOG_PATH}", flush=True)
    for entry in tail_file(config.ACCESS_LOG_PATH, start_position=start_position):
        process_entry(entry)


if __name__ == "__main__":
    main()
