"""Turns a raw user-supplied string (a search query, a username, a
password field, ...) into the fixed feature vector the SQL-injection
model was trained on. Shared by train_sqli_model.py (on synthetic
payloads) and sensors/log_sensor.py (on live request parameters).

This looks at the shape of the text, not whether it would actually work
against ShopNest's database -- webapp/store.py already uses parameterized
queries, so nothing here is exploitable. Flagging malicious-looking input
regardless of whether the backend happens to be vulnerable is exactly how
a real WAF/IDS behaves, since it can't know that in advance either.
"""
import re
from urllib.parse import unquote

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
    "--", "#",
]

# Catches classic "always true" tautologies: 1=1, '='', "="", OR 1
_BOOLEAN_PATTERN = re.compile(
    r"(\d+\s*=\s*\d+)|('\s*=\s*')|(\"\s*=\s*\")|(\bor\b\s+\d)",
    re.IGNORECASE,
)


def _fully_decode(text, max_rounds=5):
    """Iteratively URL-decode until it stabilizes (or max_rounds is hit).
    Flask already decodes request params once, so a plain single-encoded
    payload (%27 -> ') already arrives decoded -- but a *double*-encoded
    one (%2527 -> %27 after Flask's pass, needing a second decode to
    reach ') survives that single pass and would otherwise look like
    harmless text. Iterating catches any encoding depth without having
    to guess how many layers an attacker used. Safe on ordinary text:
    unquote leaves anything without valid %XX sequences unchanged, so
    this is a no-op for normal input (including literal '%' like "50% off")."""
    for _ in range(max_rounds):
        decoded = unquote(text)
        if decoded == text:
            break
        text = decoded
    return text


def features_from_text(text):
    text = _fully_decode(text or "")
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


def features_from_params(params, keys):
    """Combine several request fields (e.g. username + password, or just
    the search query) into one feature vector -- the strongest signal
    from any single field, plus totals, so a payload split across fields
    still shows up."""
    texts = [str(params.get(k, "")) for k in keys if params.get(k)]
    if not texts:
        return {f: 0.0 for f in FEATURE_ORDER}
    per_field = [features_from_text(t) for t in texts]
    combined = {}
    for f in FEATURE_ORDER:
        combined[f] = max(feats[f] for feats in per_field)
    return combined


def feature_vector(features_dict):
    return [features_dict[f] for f in FEATURE_ORDER]
