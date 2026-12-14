def calculate_risk_score(attack_type, confidence, features_dict=None):
    """
    Calculates a 0-100 risk score combining ML confidence with domain signals
    from both packet_sensor and log_sensor features.
    """
    score = confidence * 50  # Base score from ML confidence (up to 50)

    # 1. Attack Type Weights (Max +30)
    severity_weights = {
        "PORT_SCAN": 10,
        "BRUTE_FORCE": 20,
        "ICMP_FLOOD": 20,
        "UNKNOWN_ANOMALY": 25,
        "SYN_FLOOD": 30,
        "DDOS": 30,
        "SQL_INJECTION": 30,
        "NORMAL": 0,
    }
    score += severity_weights.get(attack_type, 0)

    # 2. Volume / Persistence Signals (Max +25)
    if features_dict:
        pkt_rate = features_dict.get("pkt_rate", 0)
        if pkt_rate > 1000:
            score += 20
        elif pkt_rate > 500:
            score += 10
        elif pkt_rate > 100:
            score += 5

        # Log-based HTTP flood persistence
        rps = features_dict.get("requests_per_second", 0)
        if attack_type == "DDOS":
            if rps >= 10:
                score += 15
            elif rps >= 3:
                score += 8

        # Brute force persistence (supports both packet failed_conn_ratio and log failure_ratio)
        failed_ratio = max(
            features_dict.get("failed_conn_ratio", 0),
            features_dict.get("failure_ratio", 0),
        )
        attempts = max(
            features_dict.get("attempt_count", 0),
            features_dict.get("max_failure_streak", 0),
        )
        if attack_type == "BRUTE_FORCE":
            if failed_ratio > 0.8 and (attempts >= 5 or features_dict.get("failed_conn_ratio", 0) > 0.8):
                score += 15
            elif failed_ratio > 0.6:
                score += 8

        # Port scan diversity
        if attack_type == "PORT_SCAN":
            dst_ports = features_dict.get("unique_dst_ports", 0)
            if dst_ports > 50:
                score += 25
            elif dst_ports > 20:
                score += 12
            elif dst_ports > 5:
                score += 5

        # SQL injection high-risk payload signals
        if attack_type == "SQL_INJECTION":
            if features_dict.get("sql_keyword_count", 0) >= 1 or features_dict.get("boolean_pattern_hit", 0) >= 1:
                score += 10

    score = min(score, 100)

    if score >= 90:
        severity = "CRITICAL"
    elif score >= 75:
        severity = "HIGH"
    elif score >= 50:
        severity = "MEDIUM"
    else:
        severity = "LOW"

    return score, severity
