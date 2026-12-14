import time
"""Central place sensors report detections to.

Every sensor calls raise_alert(...) instead of writing to the DB or
sending notifications directly. This is what dedupes repeated detections,
triggers the response engine (blocking) and the notifier (email/Slack).
"""
import re
from core import db
from core.incident_manager import get_mitre_mapping
from core import response_engine
from core import notifier
from core.risk_engine import calculate_risk_score

DEDUPE_WINDOW_SECONDS = 30
_sio = None

def raise_alert(source, attack_type, src_ip, detail="", features_dict=None, scaler=None, feature_order=None):
    # scaler/feature_order are accepted but unused -- kept only so the
    # (currently unused, Kafka-based) workers/detection_worker.py doesn't
    # break on an unexpected keyword; the human-readable "why" is now
    # built by the caller itself (see core/explainability.py's per-attack
    # functions) and passed in directly as `detail`, rather than generated
    # here from raw feature statistics.

    # Parse confidence/model_name from detail if passed as string (for backwards compatibility with log sensors)
    confidence = 0.5
    model_name = None

    conf_match = re.search(r"conf=([0-9.]+)", detail)
    if conf_match:
        confidence = float(conf_match.group(1))

    model_match = re.search(r"model=([\w]+)", detail)
    if model_match:
        model_name = model_match.group(1)

    # Phase 2: Calculate explicit Risk Score instead of arbitrary confidence thresholds
    risk_score, severity = calculate_risk_score(attack_type, confidence, features_dict)

    # Check for active simulated attack overrides from UI
    override = db.get_attack_override(attack_type)
    if override:
        severity = override

    db.insert_event(source, attack_type, src_ip, detail, confidence, severity, model_name)

    from core.redis_client import is_recent_alert
    
    if src_ip:
        if is_recent_alert(attack_type, src_ip, DEDUPE_WINDOW_SECONDS):
            return None
        if db.recent_alert_exists(attack_type, src_ip, source, DEDUPE_WINDOW_SECONDS):
            return None

    # Handle responses based on user requirements for severity:
    blocked = False
    if severity in ["HIGH", "CRITICAL"]:
        blocked = response_engine.handle_detection(attack_type, src_ip, detail)

    alert_id = db.insert_alert(attack_type, src_ip, detail, blocked=blocked, source=source, 
                               confidence=confidence, severity=severity, model_name=model_name)
                               
    mitre_technique = get_mitre_mapping(attack_type)
    alert_data = {
        "id": alert_id,
        "attack_type": attack_type,
        "src_ip": src_ip,
        "detail": detail,
        "blocked": blocked,
        "severity": severity,
        "risk_score": risk_score,
        "mitre_technique": mitre_technique,
        "ts": time.time()
    }
    if _sio:
        _sio.emit('new_alert', alert_data)

    notifier.notify(attack_type, src_ip, f"[{severity}] [{mitre_technique}] Risk: {risk_score:.1f}/100 - {detail}", blocked)

    print(f"[ALERT] {attack_type} ({mitre_technique}) from {src_ip} (source={source}, risk={risk_score:.1f}, sev={severity}) -- {detail} "
          f"(blocked={blocked})")
    return alert_id




