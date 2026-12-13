"""Trains the login-behavior classifier (normal / brute_force) using a
Gradient Boosted Ensemble and saves it to ml/login_behavior_model.joblib.

Run with:  python -m ml.train_login_model [--csv real_sessions.csv]
"""
import argparse
import json
import os

import joblib
import pandas as pd
from sklearn.metrics import accuracy_score, classification_report, f1_score, precision_score, recall_score
from sklearn.model_selection import train_test_split

import config
from ml.login_behavior_features import FEATURE_ORDER
from ml.model_factory import build_classifier
from ml.synthetic_login_data import generate

METADATA_FILE = os.path.join("ml", "models", "model_metadata.json")


def load_dataframe(csv_path=None):
    if csv_path:
        df = pd.read_csv(csv_path)
        missing = set(FEATURE_ORDER + ["label"]) - set(df.columns)
        if missing:
            raise ValueError(f"CSV is missing required columns: {missing}")
        return df
    return pd.DataFrame(generate())


def train(csv_path=None):
    df = load_dataframe(csv_path)
    X = df[FEATURE_ORDER]
    y = df["label"]

    X_train, X_test, y_train, y_test = train_test_split(
        X, y, test_size=0.2, random_state=42, stratify=y
    )

    clf, algo_name = build_classifier(kind="auto", multiclass=False)
    clf.fit(X_train, y_train)

    y_pred = clf.predict(X_test)
    print(classification_report(y_test, y_pred))

    joblib.dump({"model": clf, "feature_order": FEATURE_ORDER, "algorithm": algo_name}, config.LOGIN_MODEL_PATH)
    print(f"Saved model to {config.LOGIN_MODEL_PATH}")

    os.makedirs(os.path.dirname(METADATA_FILE), exist_ok=True)
    meta = {}
    if os.path.exists(METADATA_FILE):
        try:
            with open(METADATA_FILE, "r") as f:
                meta = json.load(f)
        except Exception:
            pass
    meta["login_behavior"] = {
        "algorithm": algo_name,
        "target_class": "BRUTE_FORCE",
        "dataset": os.path.basename(csv_path) if csv_path else "Synthetic Login Sessions",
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
    parser.add_argument("--csv", default=None, help="Optional path to a real labeled login-session CSV")
    args = parser.parse_args()
    train(args.csv)
