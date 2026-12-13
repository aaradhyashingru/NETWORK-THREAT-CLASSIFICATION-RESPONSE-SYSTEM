def calculate_risk_score(attack_type, confidence, features_dict=None):
    """
    Calculates a 0-100 risk score.
    Instead of relying purely on ML confidence, we inject domain knowledge.
    """
    score = confidence * 50  # Base score from ML confidence (up to 50)
    
    # 1. Attack Type Multipliers (Max +30)
    severity_weights = {
        "PORT_SCAN": 10,
        "BRUTE_FORCE": 20,
        "ICMP_FLOOD": 20,
        "UNKNOWN_ANOMALY": 25,
        "SYN_FLOOD": 30,
        "DDOS": 30,
        "SQL_INJECTION": 30,  # a successful one means real data exposure -- treated as seriously as a flood
        "NORMAL": 0
    }
    score += severity_weights.get(attack_type, 0)
    
    # 2. Volume / Persistence Multipliers (Max +20)
    if features_dict:
        pkt_rate = features_dict.get("pkt_rate", 0)
        if pkt_rate > 1000:
            score += 20
        elif pkt_rate > 500:
            score += 10
        elif pkt_rate > 100:
            score += 5
            
        # Brute force relies on connection attempts, not just packet rate
        failed_conns = features_dict.get("failed_conn_ratio", 0)
        if attack_type == "BRUTE_FORCE" and failed_conns > 0.8:
            score += 10

        # Port scans spread packets across many ports rather than sending
        # them fast, so pkt_rate rarely earns them the volume bonus above --
        # port diversity is their actual "how big is this" signal instead.
        if attack_type == "PORT_SCAN":
            dst_ports = features_dict.get("unique_dst_ports", 0)
            if dst_ports > 50:
                score += 25
            elif dst_ports > 20:
                score += 12
            elif dst_ports > 5:
                score += 5

    # Cap at 100
    score = min(score, 100)
    
    # Determine string severity
    if score >= 90:
        severity = "CRITICAL"
    elif score >= 75:
        severity = "HIGH"
    elif score >= 50:
        severity = "MEDIUM"
    else:
        severity = "LOW"
        
    return score, severity
