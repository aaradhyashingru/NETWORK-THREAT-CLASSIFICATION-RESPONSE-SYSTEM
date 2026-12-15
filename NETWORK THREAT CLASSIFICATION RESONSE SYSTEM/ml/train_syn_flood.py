"""Trains the SYN_FLOOD detector using Gradient Boosting (upgraded from LogisticRegression)."""
import argparse
import json
import os

import joblib

from ml.dataset_loader import load_dataset
from ml.evaluate_models import evaluate_model
from ml.model_factory import build_classifier
from ml.preprocessing import MODELS_DIR, preprocess_data, scale_and_split

TARGET_CLASS = "SYN_FLOOD"
MODEL_FILENAME = "syn_flood_model.joblib"


def main(csv_path=None):
    print(f"Loading dataset for {TARGET_CLASS}...")
    df = load_dataset(csv_path=csv_path)
    if df.empty:
        print("No data found. Exiting.")
        return

    X, y = preprocess_data(df)
    y_binary = (y == TARGET_CLASS).astype(int)

    X_train, X_test, y_train, y_test, _ = scale_and_split(
        X, y_binary, save_scaler_name="scaler.joblib"
    )

    model, algo_name = build_classifier(kind="hgb", multiclass=False)
    print(f"Training {algo_name} for {TARGET_CLASS}...")
    model.fit(X_train, y_train)

    y_pred = model.predict(X_test)
    metrics = evaluate_model(TARGET_CLASS, y_test, y_pred)

    os.makedirs(MODELS_DIR, exist_ok=True)
    model_path = os.path.join(MODELS_DIR, MODEL_FILENAME)
    joblib.dump(model, model_path)
    print(f"Saved {MODEL_FILENAME}")

    metadata_path = os.path.join(MODELS_DIR, "model_metadata.json")
    meta = {}
    if os.path.exists(metadata_path):
        try:
            with open(metadata_path, "r") as f:
                meta = json.load(f)
        except Exception:
            pass

    meta[TARGET_CLASS.lower()] = {
        "algorithm": algo_name,
        "target_class": TARGET_CLASS,
        "dataset": os.path.basename(csv_path) if csv_path else "CIC-IDS2017 + CIC-DDoS2019",
        "metrics": metrics,
    }
    with open(metadata_path, "w") as f:
        json.dump(meta, f, indent=2)


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--csv", default=None, help="Optional path to a labeled flow CSV")
    args = parser.parse_args()
    main(args.csv)
