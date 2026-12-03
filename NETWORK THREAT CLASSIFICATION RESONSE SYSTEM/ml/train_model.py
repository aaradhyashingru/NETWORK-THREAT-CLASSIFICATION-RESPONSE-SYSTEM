"""Trains the packet-flow DDoS classifier (one of NetGuard's two DDoS
detection methods -- the other is the log-based HTTP-flood engine in
ml/train_http_flood_model.py) and saves it to ml/model.joblib.

Two algorithms are available:
  mlp (default) -- a feed-forward neural network (MLPClassifier), the
                    project's "deep learning" component. Ships in
                    scikit-learn, so no heavyweight torch/tensorflow
                    install is required.
  rf             -- RandomForestClassifier, kept as a fast, strong
                    classical-ML baseline to compare against.

Default: trains on synthetic_data.generate() so the project works out of
the box. To train on a real dataset instead, produce a CSV with columns
matching ml.feature_extractor.FEATURE_ORDER plus a "label" column
(values: benign/ddos) and pass --csv path/to/file.csv.

Run with:  python -m ml.train_model [--algo mlp|rf] [--csv real_flows.csv]
"""
import argparse

import joblib
import pandas as pd
from sklearn.ensemble import RandomForestClassifier
from sklearn.neural_network import MLPClassifier
from sklearn.pipeline import Pipeline
from sklearn.preprocessing import StandardScaler
from sklearn.model_selection import train_test_split
from sklearn.metrics import classification_report

import config
from ml.feature_extractor import FEATURE_ORDER
from ml.synthetic_data import generate


def load_dataframe(csv_path=None):
    if csv_path:
        df = pd.read_csv(csv_path)
        missing = set(FEATURE_ORDER + ["label"]) - set(df.columns)
        if missing:
            raise ValueError(f"CSV is missing required columns: {missing}")
        return df
    return pd.DataFrame(generate())


def build_model(algo):
    if algo == "mlp":
        return Pipeline([
            ("scaler", StandardScaler()),
            ("clf", MLPClassifier(hidden_layer_sizes=(32, 16), max_iter=2000, random_state=42)),
        ])
    if algo == "rf":
        return RandomForestClassifier(n_estimators=150, max_depth=12, random_state=42)
    raise ValueError(f"Unknown algo: {algo}")


def train(csv_path=None, algo="mlp"):
    df = load_dataframe(csv_path)
    X = df[FEATURE_ORDER]
    y = df["label"]

    X_train, X_test, y_train, y_test = train_test_split(
        X, y, test_size=0.2, random_state=42, stratify=y
    )

    model = build_model(algo)
    model.fit(X_train, y_train)

    print(f"--- algo={algo} ---")
    print(classification_report(y_test, model.predict(X_test)))

    joblib.dump({"model": model, "feature_order": FEATURE_ORDER, "algo": algo}, config.MODEL_PATH)
    print(f"Saved model to {config.MODEL_PATH}")


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--csv", default=None, help="Optional path to a real labeled flow CSV")
    parser.add_argument("--algo", default="mlp", choices=["mlp", "rf"],
                         help="mlp = neural network (default), rf = random forest")
    args = parser.parse_args()
    train(args.csv, args.algo)
