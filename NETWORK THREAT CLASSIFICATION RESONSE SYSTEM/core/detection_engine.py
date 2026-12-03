import os
import joblib
import numpy as np

from ml.feature_schema import dict_to_vector
import config

MODELS_DIR = "ml/models"

class DetectionEngine:
    def __init__(self):
        self.models = {}
        self.scaler = None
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
            "NORMAL": "normal_model.joblib"
        }
        
        for name, filename in model_files.items():
            path = os.path.join(MODELS_DIR, filename)
            if os.path.exists(path):
                self.models[name] = joblib.load(path)
            else:
                print(f"Warning: Model {name} not found at {path}.")

    def _route_traffic(self, features_dict):
        """Determine which model should evaluate this traffic"""
        icmp_count = features_dict.get("icmp_count", 0)
        syn_count = features_dict.get("syn_count", 0)
        dst_ports = features_dict.get("unique_dst_ports", 0)
        pkt_count = features_dict.get("pkt_count", 0)
        
        if icmp_count > 0:
            return "ICMP_FLOOD"
        elif dst_ports > 5:
            # Checked before the SYN-ratio rule below: a port scan's packets
            # are almost all SYNs too (every connect() attempt starts with
            # one), so syn_count > pkt_count * 0.5 is true for scans as well
            # as floods. Port diversity is the more specific signature --
            # many *different* ports means scan, few ports means flood --
            # so it has to be checked first or a scan never reaches this line.
            return "PORT_SCAN"
        elif syn_count > pkt_count * 0.5:
            return "SYN_FLOOD"
        elif features_dict.get("dst_port") in [80, 443] and pkt_count < 100:
            return "BRUTE_FORCE"
        elif syn_count < pkt_count * 0.05:
            # This IP barely initiated any new connections itself -- under
            # 5% of its traffic is its own SYNs, the rest is reply/data
            # traffic (ACKs, RSTs, responses) plus whatever small amount of
            # unrelated background activity happens to share this window.
            # A server genuinely under attack legitimately generates huge
            # pkt_count just answering it -- volume alone can't be trusted
            # to mean "attacking" unless a real share of it is this IP
            # opening new connections, not just replying to others'.
            return "NORMAL"
        elif pkt_count > 1000:
            return "DDOS"
            
        return "DDOS"

    def predict(self, features_dict):
        """Returns (attack_type, confidence, model_name)"""
        if not self.scaler:
            return "NORMAL", 1.0, "no_model_fallback"

        vector = dict_to_vector(features_dict)
        
        # Use pandas DataFrame to avoid sklearn Feature Name warnings
        import pandas as pd
        from ml.feature_schema import FEATURE_ORDER
        vec_df = pd.DataFrame([vector], columns=FEATURE_ORDER)
        
        scaled_vec = self.scaler.transform(vec_df)
        
        # The model also expects a DataFrame with feature names
        scaled_df = pd.DataFrame(scaled_vec, columns=FEATURE_ORDER)

        normal_prob = 0.0
        if "NORMAL" in self.models:
            normal_model = self.models["NORMAL"]
            normal_probs = normal_model.predict_proba(scaled_df)[0]
            if len(normal_model.classes_) > 1 and 1 in normal_model.classes_:
                class_idx = list(normal_model.classes_).index(1)
                normal_prob = normal_probs[class_idx]
            
            if normal_prob > 0.9:
                return "NORMAL", normal_prob, "normal_model"

        model_name = self._route_traffic(features_dict)
        if model_name not in self.models:
            return "NORMAL", 1.0, "no_model_fallback"
            
        specialized_model = self.models[model_name]
        probs = specialized_model.predict_proba(scaled_df)[0]
        
        if len(specialized_model.classes_) > 1 and 1 in specialized_model.classes_:
            class_idx = list(specialized_model.classes_).index(1)
            attack_prob = probs[class_idx]
            
            if attack_prob > 0.5:
                return model_name, attack_prob, f"{model_name.lower()}_model"
                
        return "NORMAL", normal_prob if normal_prob > 0 else 0.99, "normal_model"

engine = None

def get_engine():
    global engine
    if engine is None:
        engine = DetectionEngine()
    return engine
