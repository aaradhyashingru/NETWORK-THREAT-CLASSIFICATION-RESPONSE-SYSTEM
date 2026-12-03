"""Generates labeled synthetic login-session feature rows for the
login-behavior ML engine: normal human logins vs. brute_force (many
passwords against one username, timing ranging from scripted-fast to
deliberately-throttled).

For higher fidelity, swap in real auth-log-derived sessions with the same
columns (see README "Using a real dataset for the login-behavior model").
"""
import random


def _row(attempt_count, unique_usernames, mean_interval, std_interval, failure_ratio, label):
    return {
        "attempt_count": attempt_count,
        "unique_usernames": unique_usernames,
        "mean_interval": mean_interval,
        "std_interval": std_interval,
        "failure_ratio": failure_ratio,
        "label": label,
    }


def generate(n_per_class=1500, seed=42):
    rng = random.Random(seed)
    rows = []

    for _ in range(n_per_class):
        # A human retrying their own password a few times, or logging in
        # cleanly -- slow, irregular timing, one username, and critically
        # a LOW attempt count: real users very rarely retry a password
        # more than ~5 times before giving up, requesting a reset, etc.
        attempt_count = rng.randint(1, 5)
        rows.append(_row(
            attempt_count=attempt_count,
            unique_usernames=1,
            mean_interval=rng.uniform(4, 45),
            std_interval=rng.uniform(1, 20),
            failure_ratio=rng.uniform(0.0, 0.5),
            label="normal",
        ))

    for _ in range(n_per_class):
        # A script hammering one known username with many passwords.
        # Timing spans fast/naive scripts through deliberately-throttled
        # ones that pace themselves to evade simple rate limiting --
        # attempt_count and failure_ratio, not just speed, are what give
        # it away, since no real human retries a password 8-150 times.
        attempt_count = rng.randint(8, 150)
        rows.append(_row(
            attempt_count=attempt_count,
            unique_usernames=1,
            mean_interval=rng.uniform(0.05, 12.0),
            std_interval=rng.uniform(0.01, 6.0),
            failure_ratio=rng.uniform(0.85, 1.0),
            label="brute_force",
        ))

    rng.shuffle(rows)
    return rows


if __name__ == "__main__":
    for r in generate(3):
        print(r)
