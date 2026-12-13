"""Turns raw feature values behind a detection into a plain-English sentence
PLUS dynamic per-prediction feature attribution (using SHAP TreeExplainer when
available, or z-score deviation against the trained NORMAL baseline).
"""
import json
import os

_BASELINE_PATH = os.path.join("ml", "models", "normal_baseline.json")
_BASELINE_CACHE = None


def _load_baseline():
    global _BASELINE_CACHE
    if _BASELINE_CACHE is not None:
        return _BASELINE_CACHE
    if os.path.exists(_BASELINE_PATH):
        try:
            with open(_BASELINE_PATH, "r") as f:
                _BASELINE_CACHE = json.load(f)
                return _BASELINE_CACHE
        except Exception:
            pass
    return {}


def top_feature_drivers(features_dict, model=None, scaled_df=None, top_k=3):
    """Compute the top quantitative drivers for a prediction.
    Uses SHAP TreeExplainer when `shap` is installed and compatible; otherwise
    falls back to baseline z-score deviation weighted by tree feature_importances_."""
    if not features_dict:
        return []

    if model is not None and scaled_df is not None:
        try:
            import shap
            explainer = shap.TreeExplainer(model)
            sv = explainer.shap_values(scaled_df)
            vals = sv[1][0] if isinstance(sv, list) and len(sv) > 1 else sv[0]
            cols = list(scaled_df.columns)
            ranked = sorted(
                zip(cols, vals),
                key=lambda item: abs(float(item[1])),
                reverse=True,
            )
            return [
                f"{name}={features_dict.get(name, 0):.1f} (shap={float(score):+.2f})"
                for name, score in ranked[:top_k]
                if name in features_dict
            ]
        except Exception:
            pass

    baseline = _load_baseline()
    importances = getattr(model, "feature_importances_", None) if model is not None else None
    names = list(features_dict.keys())
    scored = []
    for idx, name in enumerate(names):
        val = float(features_dict.get(name, 0.0) or 0.0)
        if name in baseline:
            mean = baseline[name]["mean"]
            std = max(baseline[name]["std"], 1e-6)
            z = abs(val - mean) / std
        else:
            z = abs(val)
        weight = float(importances[idx]) if importances is not None and idx < len(importances) else 1.0
        scored.append((name, val, z * (1.0 + weight)))

    scored.sort(key=lambda item: item[2], reverse=True)
    return [f"{name}={val:.1f}" for name, val, score in scored[:top_k] if score > 0]


def _with_drivers(base_msg, features_dict, model=None, scaled_df=None):
    drivers = top_feature_drivers(features_dict, model=model, scaled_df=scaled_df)
    if drivers:
        return f"{base_msg} [Top drivers: {', '.join(drivers)}]"
    return base_msg


def explain_packet_attack(attack_type, features_dict, model=None, scaled_df=None):
    """DDOS, SYN_FLOOD, ICMP_FLOOD, PORT_SCAN, BRUTE_FORCE, UNKNOWN_ANOMALY."""
    f = features_dict or {}
    window = f.get("flow_duration", 5) or 5

    if attack_type == "SYN_FLOOD":
        syn = int(f.get("syn_count", 0))
        msg = (f"{syn} new connection attempts in {window:.0f} seconds, almost none "
               f"of them completed -- a classic connection-flooding pattern, not "
               f"normal browsing traffic.")
    elif attack_type == "PORT_SCAN":
        ports = int(f.get("unique_dst_ports", 0))
        msg = (f"This address tried to connect to {ports} different ports in "
               f"{window:.0f} seconds -- a normal user only ever touches one or two.")
    elif attack_type == "ICMP_FLOOD":
        pings = int(f.get("icmp_count", 0))
        msg = (f"{pings} ping (ICMP) requests arrived in {window:.0f} seconds -- far "
               f"above the handful a normal network check would generate.")
    elif attack_type == "DDOS":
        pkts = int(f.get("pkt_count", 0))
        rate = f.get("pkt_rate", 0)
        msg = (f"{pkts} packets in {window:.0f} seconds (about {rate:.0f} per second) "
               f"-- a volume far beyond what one legitimate visitor generates.")
    elif attack_type == "BRUTE_FORCE":
        pkts = int(f.get("pkt_count", 0))
        msg = (f"A burst of {pkts} short connections to the login service in "
               f"{window:.0f} seconds -- consistent with automated credential "
               f"guessing, not a person typing.")
    elif attack_type == "UNKNOWN_ANOMALY":
        msg = ("Traffic deviated significantly from the learned NORMAL baseline "
               "(flagged by unsupervised IsolationForest + Neural Autoencoder) -- "
               "potential zero-day or novel attack pattern.")
    else:
        msg = "This traffic matched the learned pattern for this attack type."

    return _with_drivers(msg, features_dict, model=model, scaled_df=scaled_df)


def explain_login_behavior(features_dict):
    """Brute force, log-based (real primary detector for this attack)."""
    f = features_dict or {}
    attempts = int(f.get("attempt_count", 0))
    failure_pct = (f.get("failure_ratio", 0) or 0) * 100
    interval = f.get("mean_interval", 0) or 0
    return (f"{attempts} login attempts in quick succession (about {interval:.1f}s "
            f"apart), {failure_pct:.0f}% of them wrong -- consistent with a script "
            f"guessing passwords, not someone retyping a forgotten one.")


def explain_sequence_attack(label, features_dict):
    f = features_dict or {}
    streak = int(f.get("max_failure_streak", 0))
    p50 = f.get("inter_arrival_p50", 0) or 0
    cv = f.get("periodicity_cv", 0) or 0
    if label == "stealth_brute_force":
        return (f"Low-and-slow automated login pattern: {streak} consecutive failures "
                f"spaced evenly (~{p50:.1f}s median gap, CV={cv:.2f}) -- paced to evade "
                f"simple rate limits.")
    return (f"High-velocity temporal burst detected (median gap {p50:.2f}s, "
            f"burst ratio {f.get('burst_ratio', 0):.0%}).")


def explain_http_flood(features_dict):
    """DDoS, log-based (real primary detector for this attack)."""
    f = features_dict or {}
    reqs = int(f.get("request_count", 0))
    rps = f.get("requests_per_second", 0) or 0
    paths = int(f.get("unique_paths", 0))
    return (f"{reqs} requests in a few seconds (about {rps:.1f} per second), almost "
            f"all to the same page ({paths} distinct page{'s' if paths != 1 else ''}) "
            f"-- faster than a person could click, consistent with an automated flood.")


def explain_sqli(features_dict):
    f = features_dict or {}
    reasons = []
    if f.get("quote_count", 0) >= 1:
        reasons.append("stray quote characters")
    if f.get("sql_keyword_count", 0) >= 1:
        reasons.append("SQL keywords such as OR, UNION, or SELECT")
    if f.get("comment_marker_count", 0) >= 1:
        reasons.append("a comment marker (like -- or /*) used to cut off a query")
    if f.get("semicolon_count", 0) >= 1:
        reasons.append("a semicolon, often used to chain in a second query")
    if f.get("boolean_pattern_hit", 0) >= 1:
        reasons.append("an always-true pattern (like 1=1) used to bypass a check")
    if not reasons:
        reasons.append("suspicious character n-gram patterns learned from SQLi payloads")
    return (f"The submitted text contained {', '.join(reasons)} -- patterns used to "
            f"manipulate a database query, not normal search or login text.")
