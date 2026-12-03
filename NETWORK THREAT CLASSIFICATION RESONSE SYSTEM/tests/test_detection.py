import pytest
from core.detection_engine import DetectionEngine
from ml.feature_schema import get_default_features

@pytest.fixture
def engine():
    return DetectionEngine()

def test_engine_loads(engine):
    assert engine.model is not None, "Model failed to load"
    assert engine.scaler is not None, "Scaler failed to load"

def test_predict_port_scan(engine):
    features = get_default_features()
    features["syn_count"] = 200
    features["syn_rate"] = 100
    features["pkt_count"] = 200
    features["pkt_rate"] = 100
    features["unique_dst_ports"] = 150  # Key differentiator for Port Scan
    features["bytes_count"] = 10000
    
    pred, conf, name = engine.predict(features)
    assert pred == "PORT_SCAN", f"Expected PORT_SCAN but got {pred}"
    assert conf > 0.5
