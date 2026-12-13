"""Trains a neural sequence-behavior classifier (MLPClassifier over temporal
inter-arrival and streak features) to detect low-and-slow stealth brute force
and burst floods. Saves to ml/sequence_model.joblib.

Run with:  python -m ml.train_sequence_model [--csv sequence_sessions.csv]
"""
import argparse
import json
import os
import random

import joblib
import pandas as pd
from sklearn.metrics import accuracy_score, classification_report, f1_score, precision_score, recall_score
from sklearn.model_selection import train_test_split
from sklearn.neural_network import MLPClassifier
from sklearn.pipeline import Pipeline
from sklearn.preprocessing import StandardScaler

import config
from ml.sequence_features import FEATURE_ORDER, feature_vector, sequence_features_from_events

METADATA_FILE = os.path.join("ml", "models", "model_metadata.json")


def _generate_synthetic_sequences(n_per_class=1200, seed=42):
    rng = random.Random(seed)
    rows = []

    # 1. Normal human browsing / occasional login retry
    for _ in range(n_per_class):
        n = rng.randint(3, 8)
        ts = 0.0
        events = []
        for _ in range(n):
            ts += rng.uniform(3.0, 40.0)
            events.append({"ts": ts, "success": rng.random() > 0.25})
        feats = sequence_features_from_events(events)
        feats["label"] = "normal"
        rows.append(feats)

    # 2. Low-and-slow stealth brute force (paced every 4-15s with regular script timing + high failure streak)
    for _ in range(n_per_class):
        n = rng.randint(6, 20)
        ts = 0.0
        base_gap = rng.uniform(4.0, 14.0)
        events = []
        for _ in range(n):
            ts += max(0.5, base_gap + rng.uniform(-0.4, 0.4))
            events.append({"ts": ts, "success": False})
        feats = sequence_features_from_events(events)
        feats["label"] = "stealth_brute_force"
        rows.append(feats)

    # 3. Rapid automated burst flood
    for _ in range(n_per_class):
        n = rng.randint(10, 40)
        ts = 0.0
        events = []
        for _ in range(n):
            ts += rng.uniform(0.01, 0.25)
            events.append({"ts": ts, "success": rng.random() > 0.9})
        feats = sequence_features_from_events(events)
        feats["label"] = "burst_flood"
        rows.append(feats)

    rng.shuffle(rows)
    return pd.DataFrame(rows)


def train(csv_path=None):
    if csv_path:
        df = pd.read_csv(csv_path)
        missing = set(FEATURE_ORDER + ["label"]) - set(df.columns)
        if missing:
            raise ValueError(f"CSV is missing required columns: {missing}")
    else:
        df = _generate_synthetic_sequences()

    X = df[FEATURE_ORDER]
    y = df["label"]

    X_train, X_test, y_train, y_test = train_test_split(
        X, y, test_size=0.2, random_state=42, stratify=y
    )

    pipe = Pipeline([
        ("scaler", StandardScaler()),
        ("clf", MLPClassifier(hidden_layer_sizes=(32, 16), max_iter=500, early_stopping=True, random_state=42)),
    ])
    pipe.fit(X_train, y_train)

    y_pred = pipe.predict(X_test)
    print(classification_report(y_test, y_pred))

    joblib.dump({"model": pipe, "feature_order": FEATURE_ORDER}, config.SEQUENCE_MODEL_PATH)
    print(f"Saved temporal sequence model to {config.SEQUENCE_MODEL_PATH}")

    os.makedirs(os.path.dirname(METADATA_FILE), exist_ok=True)
    meta = {}
    if os.path.exists(METADATA_FILE):
        try:
            with open(METADATA_FILE, "r") as f:
                meta = json.load(f)
        except Exception:
            pass

    meta["temporal_sequence"] = {
        "algorithm": "Neural Sequence Classifier (MLP 32-16)",
        "target_class": "SEQUENCE_BEHAVIOR",
        "dataset": os.path.basename(csv_path) if csv_path else "Synthetic Temporal Sequences",
        "metrics": {
            "accuracy": float(accuracy_score(y_test, y_pred)),
            "precision": float(precision_score(y_test, y_pred, average="weighted", zero_division=0)),
            "recall": float(recall_score(y_test, y_pred, average="weighted", zero_division=0)),
            "f1": float(f1_score(y_test, y_pred, average="weighted", zero_division=0)),
        },
    }
    with open(METADATA_FILE, "w") as f:
        json.dump(meta, f, indent=2)


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--csv", default=None, help="Optional path to labeled sequence-feature CSV")
    args = parser.parse_args()
    train(args.csv)
