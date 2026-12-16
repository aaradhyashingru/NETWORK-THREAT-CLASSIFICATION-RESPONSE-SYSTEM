import os
import joblib
import numpy as np
import pandas as pd

from ml.feature_schema import FEATURE_ORDER, dict_to_vector

MODELS_DIR = "ml/models"


class DetectionEngine:
    def __init__(self):
        self.models = {}
        self.scaler = None
        self.multiclass_model = None
        self.anomaly_model = None       # Phase 1: IsolationForest
        self.autoencoder_bundle = None  # Phase 3: Neural Autoencoder (MLPRegressor)
        self.model = None               # Legacy alias for compatibility
        self.load_models()

    def load_models(self):
        scaler_path = os.path.join(MODELS_DIR, "scaler.joblib")
        if os.path.exists(scaler_path):
            self.scaler = joblib.load(scaler_path)

        model_files = {
            "DDOS": "ddos_model.joblib",
            "BRUTE_FORCE": "brute_force_model.joblib",
            "SYN_FLOOD": "syn_flood_model.joblib",
            "ICMP_FLOOD": "icmp_flood_model.joblib",
            "PORT_SCAN": "port_scan_model.joblib",
            "NORMAL": "normal_model.joblib",
        }
        for name, filename in model_files.items():
            path = os.path.join(MODELS_DIR, filename)
            if os.path.exists(path):
                self.models[name] = joblib.load(path)
            else:
                print(f"Warning: Model {name} not found at {path}.")

        mc_path = os.path.join(MODELS_DIR, "multiclass_model.joblib")
        if os.path.exists(mc_path):
            self.multiclass_model = joblib.load(mc_path)

        if_path = os.path.join(MODELS_DIR, "anomaly_model.joblib")
        if os.path.exists(if_path):
            self.anomaly_model = joblib.load(if_path)

        ae_path = os.path.join(MODELS_DIR, "autoencoder_model.joblib")
        if os.path.exists(ae_path):
            self.autoencoder_bundle = joblib.load(ae_path)

        self.model = self.multiclass_model or self.models.get("NORMAL")

    def _route_traffic(self, features_dict):
        """Fallback heuristic router for specialized binary models."""
        icmp_count = features_dict.get("icmp_count", 0)
        syn_count = features_dict.get("syn_count", 0)
        dst_ports = features_dict.get("unique_dst_ports", 0)
        pkt_count = features_dict.get("pkt_count", 0)

        if icmp_count > 0:
            return "ICMP_FLOOD"
        if dst_ports > 5:
            return "PORT_SCAN"
        if syn_count > pkt_count * 0.5:
            return "SYN_FLOOD"
        if syn_count < pkt_count * 0.05:
            return "NORMAL"
        return "DDOS"

    def _check_anomaly(self, scaled_vec):
        """Phase 1 (IsolationForest) + Phase 3 (Autoencoder) zero-day check."""
        if_anomaly = False
        ae_anomaly = False
        scores = []

        if self.anomaly_model is not None:
            pred = self.anomaly_model.predict(scaled_vec)[0]
            if pred == -1:
                if_anomaly = True
                # decision_function < 0 means anomalous; map smoothly to [0.55, 0.98]
                raw = -float(self.anomaly_model.decision_function(scaled_vec)[0])
                scores.append(min(0.98, max(0.55, 0.65 + raw)))

        if self.autoencoder_bundle is not None:
            ae = self.autoencoder_bundle["model"]
            threshold = self.autoencoder_bundle["threshold"]
            recon = ae.predict(scaled_vec)
            mse = float(np.mean((scaled_vec - recon) ** 2))
            if mse > threshold:
                ae_anomaly = True
                ratio = mse / max(threshold, 1e-6)
                scores.append(min(0.99, max(0.60, 0.55 + 0.15 * min(ratio, 3.0))))

        # Require agreement when both detectors are loaded to avoid false positives,
        # unless reconstruction error is > 3x the 99th-percentile threshold.
        if self.anomaly_model is not None and self.autoencoder_bundle is not None:
            if if_anomaly and ae_anomaly:
                return True, float(sum(scores) / len(scores)), "iforest_autoencoder"
            ae = self.autoencoder_bundle["model"]
            threshold = self.autoencoder_bundle["threshold"]
            mse = float(np.mean((scaled_vec - ae.predict(scaled_vec)) ** 2))
            if mse > threshold * 3.0:
                return True, min(0.99, 0.70 + 0.05 * min(mse / threshold, 5.0)), "autoencoder_model"
            return False, 0.0, None

        if if_anomaly:
            return True, scores[0], "isolation_forest"
        if ae_anomaly:
            return True, scores[0], "autoencoder_model"
        return False, 0.0, None

    def predict(self, features_dict):
        """Returns (attack_type, confidence, model_name)."""
        if not self.scaler:
            return "NORMAL", 1.0, "no_model_fallback"

        # Reply-only traffic filter: a server answering incoming attacks sends
        # ACKs/RSTs/SYN-ACKs with virtually zero initiated bare SYNs and zero ICMP.
        pkt_count = features_dict.get("pkt_count", 0) or 0
        syn_count = features_dict.get("syn_count", 0) or 0
        ack_count = features_dict.get("ack_count", 0) or 0
        icmp_count = features_dict.get("icmp_count", 0) or 0
        if pkt_count > 0 and icmp_count == 0 and ack_count > 0 and syn_count < max(1.0, pkt_count * 0.05):
            return "NORMAL", 0.99, "reply_traffic_filter"

        vector = dict_to_vector(features_dict)
        vec_df = pd.DataFrame([vector], columns=FEATURE_ORDER)
        scaled_vec = self.scaler.transform(vec_df)
        scaled_df = pd.DataFrame(scaled_vec, columns=FEATURE_ORDER)

        normal_prob = 0.0
        if "NORMAL" in self.models:
            normal_model = self.models["NORMAL"]
            normal_probs = normal_model.predict_proba(scaled_df)[0]
            if len(normal_model.classes_) > 1 and 1 in normal_model.classes_:
                class_idx = list(normal_model.classes_).index(1)
                normal_prob = float(normal_probs[class_idx])
            if normal_prob > 0.9:
                return "NORMAL", normal_prob, "normal_model"

        # Phase 2: Unified Multiclass Gradient-Boosted Ensemble
        if self.multiclass_model is not None:
            mc_probs = self.multiclass_model.predict_proba(scaled_vec)[0]
            best_idx = int(np.argmax(mc_probs))
            mc_label = str(self.multiclass_model.classes_[best_idx])
            mc_conf = float(mc_probs[best_idx])
            unique_ports = features_dict.get("unique_dst_ports", 0) or 0
            # Guard against classifying single-port traffic as PORT_SCAN or completed-handshake floods as SYN_FLOOD
            if mc_label == "PORT_SCAN" and unique_ports <= 5:
                mc_label = "NORMAL"
            if mc_label == "ICMP_FLOOD" and icmp_count == 0:
                mc_label = "NORMAL"
            if mc_label == "SYN_FLOOD" and syn_count <= pkt_count * 0.5:
                mc_label = "NORMAL"
            if mc_label != "NORMAL" and mc_conf >= 0.75:
                return mc_label, mc_conf, "multiclass_model"

        # Specialized routed binary models
        model_name = self._route_traffic(features_dict)
        if model_name in self.models:
            specialized_model = self.models[model_name]
            probs = specialized_model.predict_proba(scaled_df)[0]
            if len(specialized_model.classes_) > 1 and 1 in specialized_model.classes_:
                class_idx = list(specialized_model.classes_).index(1)
                attack_prob = float(probs[class_idx])
                if attack_prob > 0.5:
                    return model_name, attack_prob, f"{model_name.lower()}_model"

        # Phase 1 + Phase 3: Zero-Day Anomaly Fallback (IsolationForest + Autoencoder)
        # Skip anomaly fallback for modest, normal-port HTTP interaction windows
        # (e.g., 15 brute-force or 12 SQLi requests handled by log_sensor.py)
        if pkt_count < 300 and (features_dict.get("unique_dst_ports", 0) or 0) <= 5 and icmp_count == 0 and syn_count <= pkt_count * 0.5:
            return "NORMAL", normal_prob if normal_prob > 0 else 0.95, "normal_model"

        is_anom, anom_conf, anom_name = self._check_anomaly(scaled_vec)
        if is_anom:
            return "UNKNOWN_ANOMALY", anom_conf, anom_name

        return "NORMAL", normal_prob if normal_prob > 0 else 0.99, "normal_model"


engine = None


def get_engine():
    global engine
    if engine is None:
        engine = DetectionEngine()
    return engine
