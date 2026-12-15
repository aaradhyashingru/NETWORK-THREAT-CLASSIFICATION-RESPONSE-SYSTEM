"""Trains unsupervised zero-day anomaly detectors exclusively on NORMAL traffic:
  1. Phase 1: IsolationForest (ml/models/anomaly_model.joblib)
  2. Phase 3: Neural Autoencoder via MLPRegressor reconstruction error
     (ml/models/autoencoder_model.joblib)
  3. Baseline feature statistics (ml/models/normal_baseline.json) for
     dynamic per-prediction feature attribution in core/explainability.py.

Run with:
  python -m ml.train_anomaly_model
  python -m ml.train_anomaly_model --csv path/to/dataset.csv
"""
import argparse
import json
import os

import joblib
import numpy as np
from sklearn.ensemble import IsolationForest
from sklearn.metrics import accuracy_score, f1_score, precision_score, recall_score
from sklearn.model_selection import train_test_split
from sklearn.neural_network import MLPRegressor
from sklearn.preprocessing import StandardScaler

from ml.dataset_loader import load_dataset
from ml.feature_schema import FEATURE_ORDER
from ml.preprocessing import MODELS_DIR, preprocess_data

IFOREST_FILE = os.path.join(MODELS_DIR, "anomaly_model.joblib")
AE_FILE = os.path.join(MODELS_DIR, "autoencoder_model.joblib")
SCALER_FILE = os.path.join(MODELS_DIR, "scaler.joblib")
BASELINE_FILE = os.path.join(MODELS_DIR, "normal_baseline.json")
METADATA_FILE = os.path.join(MODELS_DIR, "model_metadata.json")


def _load_or_fit_scaler(X):
    os.makedirs(MODELS_DIR, exist_ok=True)
    if os.path.exists(SCALER_FILE):
        return joblib.load(SCALER_FILE)
    scaler = StandardScaler()
    scaler.fit(X)
    joblib.dump(scaler, SCALER_FILE)
    return scaler


def train(csv_path=None):
    df = load_dataset(csv_path=csv_path)
    if df.empty:
        print("No dataset rows found. Aborting anomaly training.")
        return

    X, y = preprocess_data(df)
    normal_mask = (y == "NORMAL")
    X_normal = X[normal_mask]
    X_attack = X[~normal_mask]

    if X_normal.empty:
        print("No NORMAL rows available to fit anomaly baseline.")
        return

    scaler = _load_or_fit_scaler(X)

    # Save raw baseline stats for dynamic feature attribution
    baseline = {
        col: {
            "mean": float(X_normal[col].mean()),
            "std": float(max(X_normal[col].std(ddof=0), 1e-6)),
        }
        for col in FEATURE_ORDER
    }
    with open(BASELINE_FILE, "w") as f:
        json.dump(baseline, f, indent=2)
    print(f"Saved normal baseline statistics to {BASELINE_FILE}")

    X_norm_train, X_norm_val = train_test_split(X_normal, test_size=0.2, random_state=42)
    X_norm_train_s = scaler.transform(X_norm_train)
    X_norm_val_s = scaler.transform(X_norm_val)

    # Build combined evaluation set (held-out normal + sample of attacks)
    if not X_attack.empty:
        sample_n = min(len(X_attack), max(len(X_norm_val), 5000))
        X_att_eval = X_attack.sample(n=sample_n, random_state=42)
        X_att_eval_s = scaler.transform(X_att_eval)
        X_eval_s = np.vstack([X_norm_val_s, X_att_eval_s])
        y_eval = np.array([0] * len(X_norm_val_s) + [1] * len(X_att_eval_s))
    else:
        X_eval_s = X_norm_val_s
        y_eval = np.zeros(len(X_norm_val_s), dtype=int)

    # --- Phase 1: IsolationForest ---
    print("Training IsolationForest on NORMAL traffic...")
    iforest = IsolationForest(
        n_estimators=150,
        contamination=0.02,
        max_samples=min(10000, len(X_norm_train_s)),
        random_state=42,
        n_jobs=-1,
    )
    iforest.fit(X_norm_train_s)
    joblib.dump(iforest, IFOREST_FILE)
    print(f"Saved {IFOREST_FILE}")

    if_pred = (iforest.predict(X_eval_s) == -1).astype(int)
    if_metrics = {
        "accuracy": float(accuracy_score(y_eval, if_pred)),
        "precision": float(precision_score(y_eval, if_pred, zero_division=0)),
        "recall": float(recall_score(y_eval, if_pred, zero_division=0)),
        "f1": float(f1_score(y_eval, if_pred, zero_division=0)),
    }
    print(f"IsolationForest eval -> acc={if_metrics['accuracy']:.4f}, f1={if_metrics['f1']:.4f}")

    # --- Phase 3: Neural Autoencoder (MLPRegressor bottleneck) ---
    print("Training Neural Autoencoder (MLPRegressor 16->6->16) on NORMAL traffic...")
    ae = MLPRegressor(
        hidden_layer_sizes=(16, 6, 16),
        activation="relu",
        max_iter=250,
        early_stopping=True,
        random_state=42,
    )
    ae.fit(X_norm_train_s, X_norm_train_s)

    val_recon = ae.predict(X_norm_val_s)
    val_mse = np.mean((X_norm_val_s - val_recon) ** 2, axis=1)
    threshold = float(max(np.percentile(val_mse, 99.0), 0.75))

    joblib.dump(
        {"model": ae, "threshold": threshold, "val_p95": float(np.percentile(val_mse, 95.0))},
        AE_FILE,
    )
    print(f"Saved {AE_FILE} (reconstruction MSE threshold={threshold:.4f})")

    eval_recon = ae.predict(X_eval_s)
    eval_mse = np.mean((X_eval_s - eval_recon) ** 2, axis=1)
    ae_pred = (eval_mse > threshold).astype(int)
    ae_metrics = {
        "accuracy": float(accuracy_score(y_eval, ae_pred)),
        "precision": float(precision_score(y_eval, ae_pred, zero_division=0)),
        "recall": float(recall_score(y_eval, ae_pred, zero_division=0)),
        "f1": float(f1_score(y_eval, ae_pred, zero_division=0)),
    }
    print(f"Autoencoder eval -> acc={ae_metrics['accuracy']:.4f}, f1={ae_metrics['f1']:.4f}")

    # Update metadata
    dataset_name = os.path.basename(csv_path) if csv_path else "CIC-IDS2017 + CIC-DDoS2019 (NORMAL baseline)"
    meta = {}
    if os.path.exists(METADATA_FILE):
        try:
            with open(METADATA_FILE, "r") as f:
                meta = json.load(f)
        except Exception:
            pass

    meta["anomaly_iforest"] = {
        "algorithm": "Isolation Forest (Unsupervised Zero-Day)",
        "target_class": "UNKNOWN_ANOMALY",
        "dataset": dataset_name,
        "metrics": if_metrics,
    }
    meta["autoencoder"] = {
        "algorithm": "Neural Autoencoder (MLPRegressor 16-6-16)",
        "target_class": "UNKNOWN_ANOMALY",
        "dataset": dataset_name,
        "metrics": ae_metrics,
    }
    with open(METADATA_FILE, "w") as f:
        json.dump(meta, f, indent=2)


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--csv", default=None, help="Optional path to a labeled flow CSV")
    args = parser.parse_args()
    train(args.csv)
