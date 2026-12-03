"""Turns a per-IP rolling history of HTTP requests into the fixed feature
vector the HTTP-flood (log-based DDoS) model was trained on. Shared by
train_http_flood_model.py (on synthetic sessions) and
sensors/log_sensor.py (on live request history).
"""
import statistics

FEATURE_ORDER = [
    "request_count",
    "requests_per_second",
    "unique_paths",
    "mean_interval",
    "std_interval",
]

LABELS = ["normal", "ddos"]


def features_from_requests(requests, window_seconds):
    """requests: list of dicts with keys ts, path, ordered oldest -> newest,
    already restricted to the lookback window."""
    n = len(requests)
    if n == 0:
        return {f: 0.0 for f in FEATURE_ORDER}

    unique_paths = len({r["path"] for r in requests})

    if n >= 2:
        intervals = [requests[i]["ts"] - requests[i - 1]["ts"] for i in range(1, n)]
        mean_interval = statistics.mean(intervals)
        std_interval = statistics.pstdev(intervals) if len(intervals) > 1 else 0.0
    else:
        mean_interval = 0.0
        std_interval = 0.0

    return {
        "request_count": n,
        "requests_per_second": n / max(window_seconds, 0.001),
        "unique_paths": unique_paths,
        "mean_interval": mean_interval,
        "std_interval": std_interval,
    }


def feature_vector(features_dict):
    return [features_dict[f] for f in FEATURE_ORDER]
