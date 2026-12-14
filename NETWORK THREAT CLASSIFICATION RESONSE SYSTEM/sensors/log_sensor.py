"""Tails the webapp's access log and applies NetGuard's ML engines:

  - login-behavior classifier (Gradient Boosted Ensemble): per-IP rolling
    login history -> normal / brute_force.
  - temporal sequence classifier (MLP neural net): detects low-and-slow
    stealth brute force & burst floods over attempt inter-arrival patterns.
  - HTTP-flood classifier (Gradient Boosted Ensemble): per-IP rolling
    ALL-request history -> normal / ddos.
  - SQL-injection classifier (Hybrid Char N-Gram TF-IDF + lexical stats):
    inspects user input across login, admin login, signup, search, and reviews.

Run with:  python -m sensors.log_sensor
"""
from collections import defaultdict
import json
import time

import joblib
import pandas as pd

import config
from core import db
from core.alert_engine import raise_alert
from core.explainability import (
    explain_http_flood,
    explain_login_behavior,
    explain_sequence_attack,
    explain_sqli,
)
from ml.http_flood_features import (
    FEATURE_ORDER as FLOOD_FEATURE_ORDER,
    feature_vector as flood_vector,
    features_from_requests as flood_features,
)
from ml.login_behavior_features import (
    FEATURE_ORDER as LOGIN_FEATURE_ORDER,
    feature_vector as login_vector,
    features_from_attempts as login_features,
)
from ml.sequence_features import (
    FEATURE_ORDER as SEQ_FEATURE_ORDER,
    feature_vector as seq_vector,
    sequence_features_from_events,
)
from ml.sqli_features import (
    FEATURE_ORDER as SQLI_FEATURE_ORDER,
    combined_param_text,
    feature_vector as sqli_vector,
    features_from_params as sqli_features_from_params,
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
_sequence_bundle = None
_processed_count = 0


def _evict_stale_ips(now):
    login_cutoff = now - config.LOGIN_LOOKBACK_SECONDS
    for key in list(_login_attempts.keys()):
        fresh = [a for a in _login_attempts[key] if a["ts"] >= login_cutoff]
        if fresh:
            _login_attempts[key] = fresh
        else:
            del _login_attempts[key]

    flood_cutoff = now - config.HTTP_FLOOD_WINDOW_SECONDS
    for key in list(_request_history.keys()):
        fresh = [r for r in _request_history[key] if r["ts"] >= flood_cutoff]
        if fresh:
            _request_history[key] = fresh
        else:
            del _request_history[key]


def _load_models():
    global _login_bundle, _flood_bundle, _sqli_bundle, _sequence_bundle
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

    if config.SEQUENCE_MODEL_PATH.exists():
        _sequence_bundle = joblib.load(config.SEQUENCE_MODEL_PATH)
        print(f"[log_sensor] loaded temporal sequence model from {config.SEQUENCE_MODEL_PATH}", flush=True)


def _check_login_behavior(entry):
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

    flagged = False
    if _login_bundle is not None and len(history) >= config.LOGIN_MIN_ATTEMPTS_TO_CLASSIFY:
        model = _login_bundle["model"]
        feats = login_features(history)
        vec = pd.DataFrame([login_vector(feats)], columns=LOGIN_FEATURE_ORDER)
        pred = model.predict(vec)[0]
        if pred != "normal":
            confidence = model.predict_proba(vec)[0][list(model.classes_).index(pred)]
            reason = explain_login_behavior(feats)
            raise_alert(
                "log_sensor",
                "BRUTE_FORCE",
                ip,
                f"{reason} (model=login_behavior_model, conf={confidence:.2f})",
                features_dict=feats,
            )
            flagged = True

    # Phase 3: Temporal Sequence Model catches low-and-slow stealth attacks
    if not flagged and _sequence_bundle is not None and len(history) >= 5:
        seq_model = _sequence_bundle["model"]
        sfeats = sequence_features_from_events(history)
        svec = pd.DataFrame([seq_vector(sfeats)], columns=SEQ_FEATURE_ORDER)
        spred = seq_model.predict(svec)[0]
        if spred == "stealth_brute_force" and sfeats["max_failure_streak"] >= 5:
            sconf = seq_model.predict_proba(svec)[0][list(seq_model.classes_).index(spred)]
            if sconf >= 0.75:
                reason = explain_sequence_attack(spred, sfeats)
                raise_alert(
                    "log_sensor",
                    "BRUTE_FORCE",
                    ip,
                    f"{reason} (model=sequence_model, conf={sconf:.2f})",
                    features_dict=sfeats,
                )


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
        raise_alert(
            "log_sensor",
            "DDOS",
            ip,
            f"{reason} (model=http_flood_model, conf={confidence:.2f})",
            features_dict=feats,
        )


def _check_sql_injection(entry):
    if _sqli_bundle is None:
        return

    path = entry["path"]
    keys = _SQLI_WATCHED_PATHS.get(path)
    if not keys and path.startswith("/api/products/") and path.endswith("/reviews"):
        keys = ["comment"]
    if not keys:
        return

    raw_params = entry.get("params", {})
    params = {k: v for k, v in raw_params.items() if v != "[REDACTED]"}
    feats = sqli_features_from_params(params, keys)
    if feats["length"] == 0:
        return

    model = _sqli_bundle["model"]
    if _sqli_bundle.get("mode") == "hybrid_tfidf":
        raw_text = combined_param_text(params, keys)
        if not raw_text:
            return
        pred = model.predict([raw_text])[0]
        proba = model.predict_proba([raw_text])[0]
    else:
        vec = pd.DataFrame([sqli_vector(feats)], columns=SQLI_FEATURE_ORDER)
        pred = model.predict(vec)[0]
        proba = model.predict_proba(vec)[0]

    if pred == "sql_injection":
        confidence = proba[list(model.classes_).index("sql_injection")]
        ip = entry["ip"]
        reason = explain_sqli(feats)
        raise_alert(
            "log_sensor",
            "SQL_INJECTION",
            ip,
            f"{reason} (model=sqli_model, conf={confidence:.2f}, field={path})",
            features_dict=feats,
        )


def process_entry(entry):
    global _processed_count
    _check_login_behavior(entry)
    _check_http_flood(entry)
    _check_sql_injection(entry)
    _processed_count += 1
    if _processed_count % 200 == 0:
        _evict_stale_ips(entry.get("ts", time.time()))


def tail_file(path, poll_interval=0.5, start_position=None):
    """Reopens the file fresh on every poll cycle and reads whatever is new
    since the last tracked byte position."""
    path.parent.mkdir(exist_ok=True)
    path.touch(exist_ok=True)
    position = path.stat().st_size if start_position is None else start_position

    while True:
        try:
            with open(path, "r", encoding="utf-8") as f:
                f.seek(0, 2)
                end = f.tell()
                if end < position:
                    position = 0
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
            pass

        time.sleep(poll_interval)


def main():
    db.init_db()

    config.ACCESS_LOG_PATH.parent.mkdir(exist_ok=True)
    config.ACCESS_LOG_PATH.touch(exist_ok=True)
    start_position = config.ACCESS_LOG_PATH.stat().st_size

    _load_models()
    print(f"[log_sensor] watching {config.ACCESS_LOG_PATH}", flush=True)
    for entry in tail_file(config.ACCESS_LOG_PATH, start_position=start_position):
        process_entry(entry)


if __name__ == "__main__":
    main()
