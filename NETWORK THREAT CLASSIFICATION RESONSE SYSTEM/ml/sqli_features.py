"""Turns a raw user-supplied string (a search query, a username, a
password field, a product review, ...) into both engineered numeric features
and decoded text for the hybrid TF-IDF + stats SQL-injection detector.

Shared by train_sqli_model.py and sensors/log_sensor.py so training and
live inference decode and extract features identically.
"""
import re
from urllib.parse import unquote

import numpy as np
from sklearn.base import BaseEstimator, TransformerMixin

FEATURE_ORDER = [
    "length",
    "quote_count",
    "special_char_ratio",
    "sql_keyword_count",
    "comment_marker_count",
    "semicolon_count",
    "digit_ratio",
    "boolean_pattern_hit",
]

LABELS = ["normal", "sql_injection"]

_SQL_KEYWORDS = [
    "select", "union", "insert", "update", "delete", "drop", "alter",
    "exec", "execute", "xp_cmdshell", "sleep", "benchmark", "waitfor",
    "having", "convert", "cast", "information_schema", " or ", " and ",
    "--", "#", "/*", "char(", "concat(", "0x",
]

# Catches classic "always true" tautologies: 1=1, '='', "="", OR 1
_BOOLEAN_PATTERN = re.compile(
    r"(\d+\s*=\s*\d+)|('\s*=\s*')|(\"\s*=\s*\")|(\bor\b\s+\d)|(\bor\b\s+true\b)",
    re.IGNORECASE,
)


def _fully_decode(text, max_rounds=5):
    """Iteratively URL-decode until it stabilizes (or max_rounds is hit)."""
    for _ in range(max_rounds):
        decoded = unquote(text)
        if decoded == text:
            break
        text = decoded
    return text


def normalize_text(text):
    """Decode layered URL-encoding and collapse inline SQL block comments."""
    decoded = _fully_decode(text or "")
    return decoded


def features_from_text(text):
    text = normalize_text(text)
    n = len(text)
    if n == 0:
        return {f: 0.0 for f in FEATURE_ORDER}

    lower = text.lower()
    quote_count = text.count("'") + text.count('"')
    special_chars = sum(1 for c in text if not c.isalnum() and not c.isspace())
    sql_keyword_count = sum(1 for kw in _SQL_KEYWORDS if kw in lower)
    comment_marker_count = lower.count("--") + lower.count("#") + lower.count("/*")
    semicolon_count = text.count(";")
    digit_count = sum(1 for c in text if c.isdigit())
    boolean_hit = 1.0 if _BOOLEAN_PATTERN.search(text) else 0.0

    return {
        "length": float(n),
        "quote_count": float(quote_count),
        "special_char_ratio": special_chars / n,
        "sql_keyword_count": float(sql_keyword_count),
        "comment_marker_count": float(comment_marker_count),
        "semicolon_count": float(semicolon_count),
        "digit_ratio": digit_count / n,
        "boolean_pattern_hit": boolean_hit,
    }


def feature_vector(features_dict):
    return [features_dict[f] for f in FEATURE_ORDER]


def combined_param_text(params, keys):
    """Combine watched request fields into a single normalized string for TF-IDF."""
    texts = [normalize_text(str(params.get(k, ""))) for k in keys if params.get(k)]
    return " ".join(t for t in texts if t)


def features_from_params(params, keys):
    """Combine several request fields (e.g. username + password, or just
    the search query) into one feature vector -- the strongest signal
    from any single field, so a payload split across fields still shows up."""
    texts = [str(params.get(k, "")) for k in keys if params.get(k)]
    if not texts:
        return {f: 0.0 for f in FEATURE_ORDER}
    per_field = [features_from_text(t) for t in texts]
    combined = {}
    for f in FEATURE_ORDER:
        combined[f] = max(feats[f] for feats in per_field)
    return combined


class SqliStatsTransformer(BaseEstimator, TransformerMixin):
    """Scikit-learn transformer converting raw strings to numeric SQLi stats."""

    def fit(self, X, y=None):
        return self

    def transform(self, X):
        rows = [feature_vector(features_from_text(str(text))) for text in X]
        return np.asarray(rows, dtype=float)


class SqliTextNormalizer(BaseEstimator, TransformerMixin):
    """Scikit-learn transformer normalizing raw strings for TF-IDF."""

    def fit(self, X, y=None):
        return self

    def transform(self, X):
        return [normalize_text(str(x)) for x in X]
