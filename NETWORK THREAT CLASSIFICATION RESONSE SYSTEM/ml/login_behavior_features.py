"""Turns a per-IP rolling history of login attempts into the fixed feature
vector the login-behavior model was trained on. Shared by train_login_model.py
(on synthetic sessions) and sensors/log_sensor.py (on live attempt history).
"""
import statistics

FEATURE_ORDER = [
    "attempt_count",
    "unique_usernames",
    "mean_interval",
    "std_interval",
    "failure_ratio",
]

LABELS = ["normal", "brute_force"]


def features_from_attempts(attempts):
    """attempts: list of dicts with keys ts, username, success (bool),
    ordered oldest -> newest, already restricted to the lookback window."""
    n = len(attempts)
    if n == 0:
        return {f: 0.0 for f in FEATURE_ORDER}

    usernames = {a["username"] for a in attempts}
    failures = sum(1 for a in attempts if not a["success"])

    if n >= 2:
        intervals = [
            attempts[i]["ts"] - attempts[i - 1]["ts"] for i in range(1, n)
        ]
        mean_interval = statistics.mean(intervals)
        std_interval = statistics.pstdev(intervals) if len(intervals) > 1 else 0.0
    else:
        mean_interval = 0.0
        std_interval = 0.0

    return {
        "attempt_count": n,
        "unique_usernames": len(usernames),
        "mean_interval": mean_interval,
        "std_interval": std_interval,
        "failure_ratio": failures / n,
    }


def feature_vector(features_dict):
    return [features_dict[f] for f in FEATURE_ORDER]
