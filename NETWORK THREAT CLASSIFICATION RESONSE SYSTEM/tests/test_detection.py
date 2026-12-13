from pathlib import Path
import tempfile
import unittest

import joblib
import pandas as pd

import config
from core.detection_engine import DetectionEngine
from core.explainability import explain_packet_attack, top_feature_drivers
from ml.dataset_loader import load_dataset
from ml.feature_schema import get_default_features
from ml.sequence_features import FEATURE_ORDER as SEQ_FEATURE_ORDER, sequence_features_from_events


class TestDetectionPipeline(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.engine = DetectionEngine()

    def test_engine_loads(self):
        self.assertIsNotNone(self.engine.model, "Model failed to load")
        self.assertIsNotNone(self.engine.scaler, "Scaler failed to load")
        self.assertIsNotNone(self.engine.multiclass_model, "Multiclass model failed to load")
        self.assertIsNotNone(self.engine.anomaly_model, "IsolationForest anomaly model failed to load")
        self.assertIsNotNone(self.engine.autoencoder_bundle, "Autoencoder model failed to load")

    def test_predict_port_scan(self):
        features = get_default_features()
        features["syn_count"] = 200
        features["syn_rate"] = 100
        features["pkt_count"] = 200
        features["pkt_rate"] = 100
        features["unique_dst_ports"] = 150
        features["bytes_count"] = 10000

        pred, conf, _ = self.engine.predict(features)
        self.assertEqual(pred, "PORT_SCAN", f"Expected PORT_SCAN but got {pred}")
        self.assertGreater(conf, 0.5)

    def test_zero_day_anomaly_detector(self):
        features = get_default_features()
        features["flow_duration"] = 5.0
        features["pkt_count"] = 45.0
        features["pkt_rate"] = 9.0
        features["bytes_count"] = 9999999.0
        features["byte_rate"] = 2000000.0
        features["avg_pkt_size"] = 9500.0
        features["pkt_size_std"] = 4200.0
        features["rst_count"] = 40.0
        features["failed_conn_ratio"] = 0.95

        scaled = self.engine.scaler.transform(
            pd.DataFrame([[features[k] for k in features]], columns=list(features.keys()))
        )
        is_anom, conf, model_name = self.engine._check_anomaly(scaled)
        self.assertTrue(is_anom)
        self.assertGreater(conf, 0.5)
        self.assertIn(model_name, ("iforest_autoencoder", "autoencoder_model", "isolation_forest"))

    def test_hybrid_tfidf_sqli_model(self):
        bundle = joblib.load(config.SQLI_MODEL_PATH)
        self.assertEqual(bundle.get("mode"), "hybrid_tfidf")
        model = bundle["model"]

        self.assertEqual(model.predict(["'/**/UNION/**/ALL/**/SELECT/**/1,2,3--"])[0], "sql_injection")
        self.assertEqual(model.predict(["%27%20OR%201%3D1--"])[0], "sql_injection")
        self.assertEqual(
            model.predict(["Crystal clear audio and very comfortable ear cushions on long calls."])[0],
            "normal",
        )
        self.assertEqual(model.predict(["women's running shoes size 9"])[0], "normal")

    def test_multidataset_loader_and_window_aggregation(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            csv_file = Path(tmpdir) / "cic2017_sample.csv"
            df_in = pd.DataFrame([
                {
                    "Src IP": "10.0.0.5",
                    "Dst IP": "10.0.0.1",
                    "Timestamp": "2026-01-01 00:00:01",
                    "Dst Port": 22,
                    "Flow Duration": 100000,
                    "Total Fwd Packets": 12,
                    "Total Backward Packets": 0,
                    "Total Length of Fwd Packets": 720,
                    "Total Length of Bwd Packets": 0,
                    "Flow Packets/s": 120.0,
                    "Flow Bytes/s": 7200.0,
                    "SYN Flag Count": 12,
                    "ACK Flag Count": 0,
                    "RST Flag Count": 12,
                    "Protocol": 6,
                    "Label": "PortScan",
                },
                {
                    "Src IP": "10.0.0.5",
                    "Dst IP": "10.0.0.1",
                    "Timestamp": "2026-01-01 00:00:02",
                    "Dst Port": 80,
                    "Flow Duration": 100000,
                    "Total Fwd Packets": 10,
                    "Total Backward Packets": 0,
                    "Total Length of Fwd Packets": 600,
                    "Total Length of Bwd Packets": 0,
                    "Flow Packets/s": 100.0,
                    "Flow Bytes/s": 6000.0,
                    "SYN Flag Count": 10,
                    "ACK Flag Count": 0,
                    "RST Flag Count": 10,
                    "Protocol": 6,
                    "Label": "PortScan",
                },
            ])
            df_in.to_csv(csv_file, index=False)
            df_out = load_dataset(csv_path=str(csv_file), aggregate_windows=True, window_seconds=5)
            self.assertEqual(len(df_out), 1)
            self.assertEqual(df_out.iloc[0]["Mapped_Label"], "PORT_SCAN")
            self.assertEqual(df_out.iloc[0]["unique_dst_ports"], 2.0)

    def test_sequence_model_catches_stealth_bruteforce(self):
        bundle = joblib.load(config.SEQUENCE_MODEL_PATH)
        model = bundle["model"]

        events = [{"ts": i * 8.0, "success": False} for i in range(10)]
        feats = sequence_features_from_events(events)
        df = pd.DataFrame([[feats[k] for k in SEQ_FEATURE_ORDER]], columns=SEQ_FEATURE_ORDER)
        self.assertEqual(model.predict(df)[0], "stealth_brute_force")

    def test_dynamic_explainability_drivers(self):
        features = get_default_features()
        features["unique_dst_ports"] = 250.0
        features["syn_count"] = 250.0
        drivers = top_feature_drivers(features, top_k=2)
        self.assertEqual(len(drivers), 2)
        msg = explain_packet_attack("UNKNOWN_ANOMALY", features)
        self.assertIn("Top drivers:", msg)


if __name__ == "__main__":
    unittest.main()
