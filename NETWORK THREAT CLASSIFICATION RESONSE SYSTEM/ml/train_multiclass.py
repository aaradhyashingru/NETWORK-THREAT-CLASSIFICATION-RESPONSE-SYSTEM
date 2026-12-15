"""Trains the unified multiclass network-attack classifier using a Gradient
Boosted Ensemble (or XGBoost/LightGBM if installed) on the shared scaler.joblib.

Run with:
  python -m ml.train_multiclass
  python -m ml.train_multiclass --csv datasets/CIC-IDS2017/combined.csv --aggregate
"""
import argparse
import json
import os

import joblib
from sklearn.metrics import accuracy_score, confusion_matrix, f1_score, precision_score, recall_score
from sklearn.model_selection import train_test_split
from sklearn.preprocessing import StandardScaler

from ml.dataset_loader import load_dataset
from ml.model_factory import build_classifier
from ml.preprocessing import MODELS_DIR, preprocess_data

MODEL_FILE = os.path.join(MODELS_DIR, "multiclass_model.joblib")
SCALER_FILE = os.path.join(MODELS_DIR, "scaler.joblib")
MULTICLASS_SCALER_FILE = os.path.join(MODELS_DIR, "multiclass_scaler.joblib")
METADATA_FILE = os.path.join(MODELS_DIR, "model_metadata.json")


def train_and_evaluate(csv_path=None, aggregate_windows=False, backend="auto"):
    print("Loading datasets for multiclass training...")
    df = load_dataset(csv_path=csv_path, aggregate_windows=aggregate_windows)
    if df.empty:
        print("No data found. Aborting.")
        return

    X, y = preprocess_data(df, target_column="Mapped_Label")
    classes = sorted(y.unique())
    print(f"Training on classes: {classes}")

    X_train, X_test, y_train, y_test = train_test_split(
        X, y, test_size=0.2, random_state=42, stratify=y
    )

    os.makedirs(MODELS_DIR, exist_ok=True)
    if os.path.exists(SCALER_FILE):
        scaler = joblib.load(SCALER_FILE)
        X_train_s = scaler.transform(X_train)
    else:
        scaler = StandardScaler()
        X_train_s = scaler.fit_transform(X_train)
        joblib.dump(scaler, SCALER_FILE)
    X_test_s = scaler.transform(X_test)
    joblib.dump(scaler, MULTICLASS_SCALER_FILE)

    model, algo_name = build_classifier(kind=backend, multiclass=True)
    print(f"Training Multiclass {algo_name}...")
    model.fit(X_train_s, y_train)

    y_pred = model.predict(X_test_s)
    acc = accuracy_score(y_test, y_pred)
    prec = precision_score(y_test, y_pred, average="weighted", zero_division=0)
    rec = recall_score(y_test, y_pred, average="weighted", zero_division=0)
    f1 = f1_score(y_test, y_pred, average="weighted", zero_division=0)
    cm = confusion_matrix(y_test, y_pred, labels=model.classes_).tolist()

    print(f"Accuracy: {acc:.4f} | Precision: {prec:.4f} | Recall: {rec:.4f} | F1: {f1:.4f}")

    joblib.dump(model, MODEL_FILE)
    print(f"Saved {MODEL_FILE}")

    metadata = {}
    if os.path.exists(METADATA_FILE):
        try:
            with open(METADATA_FILE, "r") as f:
                metadata = json.load(f)
        except Exception:
            pass

    metadata["multiclass"] = {
        "algorithm": algo_name,
        "target_class": "MULTICLASS_ALL",
        "dataset": os.path.basename(csv_path) if csv_path else "CIC-IDS2017 + CIC-DDoS2019",
        "metrics": {
            "accuracy": float(acc),
            "precision": float(prec),
            "recall": float(rec),
            "f1": float(f1),
            "confusion_matrix": cm,
            "classes": model.classes_.tolist(),
        },
    }
    with open(METADATA_FILE, "w") as f:
        json.dump(metadata, f, indent=2)


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--csv", default=None, help="Optional path to a CIC/NetFlow CSV")
    parser.add_argument("--aggregate", action="store_true", help="Aggregate raw flows into 5s per-IP windows")
    parser.add_argument("--backend", default="auto", choices=["auto", "ensemble", "hgb", "xgb", "lgbm"])
    args = parser.parse_args()
    train_and_evaluate(args.csv, args.aggregate, args.backend)
