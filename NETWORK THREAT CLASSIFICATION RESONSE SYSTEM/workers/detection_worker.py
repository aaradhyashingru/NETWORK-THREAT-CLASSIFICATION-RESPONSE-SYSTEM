import sys
import os
sys.path.append(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from core.kafka_client import get_consumer
from core.detection_engine import get_engine
from core.alert_engine import raise_alert
from ml.feature_schema import FEATURE_ORDER

def run_worker():
    print("[Detection Worker] Starting...")
    consumer = get_consumer("sensor_events", group_id="ml_detection_group")
    if not consumer:
        print("[Detection Worker] Cannot start, Kafka is unavailable.")
        return

    engine = get_engine()
    print("[Detection Worker] Listening for packet features on Kafka topic 'sensor_events'...")

    for message in consumer:
        data = message.value
        src_ip = data.get("src_ip")
        feats = data.get("features")
        source = data.get("source", "packet_sensor")
        
        if not src_ip or not feats:
            continue

        attack_type, confidence, model_name = engine.predict(feats)
        
        if attack_type != "NORMAL":
            raise_alert(
                source, 
                attack_type, 
                src_ip, 
                detail=f"model={model_name} conf={confidence:.2f}",
                features_dict=feats,
                scaler=engine.scaler,
                feature_order=FEATURE_ORDER
            )

if __name__ == "__main__":
    run_worker()
