"""Temporal sequence feature extractor for sliding event histories.

Captures inter-arrival timing distribution, periodicity, burst acceleration,
and consecutive failure streaks -- enabling detection of low-and-slow attacks
that look benign when collapsed into simple window averages.
"""
import statistics

FEATURE_ORDER = [
    "seq_len",
    "window_span",
    "inter_arrival_min",
    "inter_arrival_p50",
    "inter_arrival_p90",
    "periodicity_cv",
    "burst_ratio",
    "max_failure_streak",
]

LABELS = ["normal", "stealth_brute_force", "burst_flood"]


def sequence_features_from_events(events):
    """events: list of dicts with keys `ts` and optional `success` (bool),
    ordered oldest -> newest."""
    n = len(events)
    if n < 2:
        return {f: 0.0 for f in FEATURE_ORDER}

    span = max(float(events[-1]["ts"] - events[0]["ts"]), 0.001)
    gaps = [max(float(events[i]["ts"] - events[i - 1]["ts"]), 0.0) for i in range(1, n)]
    sorted_gaps = sorted(gaps)
    m = len(sorted_gaps)

    p50 = sorted_gaps[m // 2]
    p90 = sorted_gaps[min(int(0.9 * (m - 1)), m - 1)]
    mean_gap = statistics.mean(gaps)
    std_gap = statistics.pstdev(gaps) if m > 1 else 0.0
    cv = (std_gap / mean_gap) if mean_gap > 1e-6 else 0.0

    fast_count = sum(1 for g in gaps if g < 0.5)
    burst_ratio = fast_count / m

    max_streak = 0
    cur_streak = 0
    for ev in events:
        if ev.get("success", True):
            cur_streak = 0
        else:
            cur_streak += 1
            if cur_streak > max_streak:
                max_streak = cur_streak

    return {
        "seq_len": float(n),
        "window_span": span,
        "inter_arrival_min": sorted_gaps[0],
        "inter_arrival_p50": p50,
        "inter_arrival_p90": p90,
        "periodicity_cv": cv,
        "burst_ratio": burst_ratio,
        "max_failure_streak": float(max_streak),
    }


def feature_vector(features_dict):
    return [features_dict[f] for f in FEATURE_ORDER]
