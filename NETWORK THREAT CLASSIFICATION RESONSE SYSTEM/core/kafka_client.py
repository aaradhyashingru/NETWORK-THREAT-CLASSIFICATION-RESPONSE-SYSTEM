import json
import config
from kafka import KafkaProducer, KafkaConsumer

def get_producer():
    try:
        return KafkaProducer(
            bootstrap_servers=['localhost:9092'],
            value_serializer=lambda v: json.dumps(v).encode('utf-8'),
            retries=3
        )
    except Exception as e:
        print(f"[Kafka] Failed to connect producer: {e}")
        return None

def get_consumer(topic, group_id='netguard_group'):
    try:
        return KafkaConsumer(
            topic,
            bootstrap_servers=['localhost:9092'],
            group_id=group_id,
            auto_offset_reset='latest',
            value_deserializer=lambda m: json.loads(m.decode('utf-8'))
        )
    except Exception as e:
        print(f"[Kafka] Failed to connect consumer: {e}")
        return None
