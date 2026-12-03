"""Turns the raw feature values behind a detection into a plain-English
sentence explaining WHY that traffic was flagged -- shown directly to the
operator in the dashboard's alert detail column, in place of a raw
feature dump. Each function is specific to one detection path, since
"why" means something different for a packet flood than for a suspicious
search query.
"""


def explain_packet_attack(attack_type, features_dict):
    """DDOS, SYN_FLOOD, ICMP_FLOOD, PORT_SCAN, BRUTE_FORCE (packet-based)."""
    f = features_dict or {}
    window = f.get("flow_duration", 5) or 5

    if attack_type == "SYN_FLOOD":
        syn = int(f.get("syn_count", 0))
        return (f"{syn} new connection attempts in {window:.0f} seconds, almost none "
                f"of them completed -- a classic connection-flooding pattern, not "
                f"normal browsing traffic.")

    if attack_type == "PORT_SCAN":
        ports = int(f.get("unique_dst_ports", 0))
        return (f"This address tried to connect to {ports} different ports in "
                f"{window:.0f} seconds -- a normal user only ever touches one or two.")

    if attack_type == "ICMP_FLOOD":
        pings = int(f.get("icmp_count", 0))
        return (f"{pings} ping (ICMP) requests arrived in {window:.0f} seconds -- far "
                f"above the handful a normal network check would generate.")

    if attack_type == "DDOS":
        pkts = int(f.get("pkt_count", 0))
        rate = f.get("pkt_rate", 0)
        return (f"{pkts} packets in {window:.0f} seconds (about {rate:.0f} per second) "
                f"-- a volume far beyond what one legitimate visitor generates.")

    if attack_type == "BRUTE_FORCE":
        pkts = int(f.get("pkt_count", 0))
        return (f"A burst of {pkts} short connections to the login service in "
                f"{window:.0f} seconds -- consistent with automated credential "
                f"guessing, not a person typing.")

    return "This traffic matched the learned pattern for this attack type."


def explain_login_behavior(features_dict):
    """Brute force, log-based (real primary detector for this attack)."""
    f = features_dict or {}
    attempts = int(f.get("attempt_count", 0))
    failure_pct = (f.get("failure_ratio", 0) or 0) * 100
    interval = f.get("mean_interval", 0) or 0
    return (f"{attempts} login attempts in quick succession (about {interval:.1f}s "
            f"apart), {failure_pct:.0f}% of them wrong -- consistent with a script "
            f"guessing passwords, not someone retyping a forgotten one.")


def explain_http_flood(features_dict):
    """DDoS, log-based (real primary detector for this attack)."""
    f = features_dict or {}
    reqs = int(f.get("request_count", 0))
    rps = f.get("requests_per_second", 0) or 0
    paths = int(f.get("unique_paths", 0))
    return (f"{reqs} requests in a few seconds (about {rps:.1f} per second), almost "
            f"all to the same page ({paths} distinct page{'s' if paths != 1 else ''}) "
            f"-- faster than a person could click, consistent with an automated flood.")


def explain_sqli(features_dict):
    f = features_dict or {}
    reasons = []
    if f.get("quote_count", 0) >= 1:
        reasons.append("stray quote characters")
    if f.get("sql_keyword_count", 0) >= 1:
        reasons.append("SQL keywords such as OR, UNION, or SELECT")
    if f.get("comment_marker_count", 0) >= 1:
        reasons.append("a comment marker (like --) used to cut off the rest of a query")
    if f.get("semicolon_count", 0) >= 1:
        reasons.append("a semicolon, often used to chain in a second query")
    if f.get("boolean_pattern_hit", 0) >= 1:
        reasons.append("an always-true pattern (like 1=1) used to bypass a check")
    if not reasons:
        reasons.append("an unusual mix of special characters for this kind of field")
    return (f"The submitted text contained {', '.join(reasons)} -- patterns used to "
            f"manipulate a database query, not normal search or login text.")
