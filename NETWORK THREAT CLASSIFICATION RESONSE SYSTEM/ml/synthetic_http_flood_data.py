"""Generates labeled synthetic per-IP request-session feature rows for the
HTTP-flood (log-based DDoS) ML engine: normal browsing vs. a flood -- a
burst of requests, heavily concentrated on one or two paths, far faster
and more regular than any human clicking through pages.

For higher fidelity, swap in real access-log-derived sessions with the
same columns (see README "Using a real dataset for the HTTP-flood model").
"""
import random


def _row(request_count, requests_per_second, unique_paths, mean_interval, std_interval, label):
    return {
        "request_count": request_count,
        "requests_per_second": requests_per_second,
        "unique_paths": unique_paths,
        "mean_interval": mean_interval,
        "std_interval": std_interval,
        "label": label,
    }


def generate(n_per_class=1500, seed=42, window_seconds=10.0):
    rng = random.Random(seed)
    rows = []

    for _ in range(n_per_class):
        # A person clicking around the site: a handful of requests across
        # a handful of different pages, human-paced clicking.
        request_count = rng.randint(1, 6)
        rows.append(_row(
            request_count=request_count,
            requests_per_second=request_count / window_seconds,
            unique_paths=rng.randint(1, request_count),
            mean_interval=rng.uniform(1.0, 8.0),
            std_interval=rng.uniform(0.5, 4.0),
            label="normal",
        ))

    for _ in range(n_per_class):
        # A flood: dozens to thousands of requests in the same window,
        # hammering one or two endpoints, fast and metronomic timing --
        # spans naive scripts through slightly-throttled ones.
        request_count = rng.randint(50, 2000)
        rows.append(_row(
            request_count=request_count,
            requests_per_second=request_count / window_seconds,
            unique_paths=rng.randint(1, 2),
            mean_interval=rng.uniform(0.005, 0.5),
            std_interval=rng.uniform(0.001, 0.2),
            label="ddos",
        ))

    rng.shuffle(rows)
    return rows


if __name__ == "__main__":
    for r in generate(3):
        print(r)
