def get_mitre_mapping(attack_type):
    mapping = {
        "BRUTE_FORCE": "T1110 - Brute Force",
        "DDOS": "T1498 - Network Denial of Service",
        "SYN_FLOOD": "T1498.001 - Direct Network Flood",
        "ICMP_FLOOD": "T1498.001 - Direct Network Flood",
        "PORT_SCAN": "T1046 - Network Service Discovery",
        "SQL_INJECTION": "T1190 - Exploit Public-Facing Application",
        "UNKNOWN_ANOMALY": "T1071 - Anomalous / Zero-Day Activity",
    }
    return mapping.get(attack_type, "Unknown Technique")
