"""Trains the hybrid SQL-injection classifier (char n-gram TF-IDF + numeric
lexical features) and saves it to ml/sqli_model.joblib.

Default: trains on ml/synthetic_sqli_data.generate(). For higher fidelity,
pass a real SQLi CSV (e.g. Kaggle SQL Injection Dataset) via --csv.

Run with:
  python -m ml.train_sqli_model
  python -m ml.train_sqli_model --csv datasets/sqli.csv
"""
import argparse
import json
import os

import joblib
import pandas as pd
from sklearn.ensemble import RandomForestClassifier, VotingClassifier
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.linear_model import LogisticRegression
from sklearn.metrics import accuracy_score, classification_report, f1_score, precision_score, recall_score
from sklearn.model_selection import train_test_split
from sklearn.pipeline import FeatureUnion, Pipeline

import config
from ml.sqli_features import FEATURE_ORDER, SqliStatsTransformer, SqliTextNormalizer
from ml.synthetic_sqli_data import generate

METADATA_FILE = os.path.join("ml", "models", "model_metadata.json")


def _normalize_label(val):
    s = str(val).strip().lower()
    if s in ("1", "true", "sqli", "sql_injection", "malicious", "attack"):
        return "sql_injection"
    return "normal"


def load_dataframe(csv_path=None):
    if csv_path:
        df = pd.read_csv(csv_path)
        text_col = next((c for c in ("text", "Query", "query", "Sentence", "sentence", "payload") if c in df.columns), None)
        label_col = next((c for c in ("label", "Label", "class", "is_sqli") if c in df.columns), None)
        if not text_col or not label_col:
            raise ValueError("CSV must contain a text/Query column and a label/Label column.")
        out = pd.DataFrame({
            "text": df[text_col].fillna("").astype(str),
            "label": df[label_col].apply(_normalize_label),
        })
        return out
    return pd.DataFrame(generate())


def build_pipeline():
    features = FeatureUnion([
        (
            "char_tfidf",
            Pipeline([
                ("norm", SqliTextNormalizer()),
                (
                    "tfidf",
                    TfidfVectorizer(
                        analyzer="char",
                        ngram_range=(2, 5),
                        sublinear_tf=True,
                        min_df=2,
                        max_features=12000,
                    ),
                ),
            ]),
        ),
        ("lexical_stats", SqliStatsTransformer()),
    ])

    clf = VotingClassifier(
        estimators=[
            ("lr", LogisticRegression(max_iter=1000, C=3.0, class_weight="balanced", random_state=42)),
            ("rf", RandomForestClassifier(n_estimators=150, max_depth=14, random_state=42, n_jobs=-1)),
        ],
        voting="soft",
    )

    return Pipeline([
        ("features", features),
        ("clf", clf),
    ])


def train(csv_path=None):
    df = load_dataframe(csv_path)
    X = df["text"].tolist()
    y = df["label"].tolist()

    X_train, X_test, y_train, y_test = train_test_split(
        X, y, test_size=0.2, random_state=42, stratify=y
    )

    pipeline = build_pipeline()
    pipeline.fit(X_train, y_train)

    y_pred = pipeline.predict(X_test)
    print(classification_report(y_test, y_pred))

    joblib.dump(
        {"model": pipeline, "mode": "hybrid_tfidf", "feature_order": FEATURE_ORDER},
        config.SQLI_MODEL_PATH,
    )
    print(f"Saved hybrid TF-IDF SQLi model to {config.SQLI_MODEL_PATH}")

    os.makedirs(os.path.dirname(METADATA_FILE), exist_ok=True)
    meta = {}
    if os.path.exists(METADATA_FILE):
        try:
            with open(METADATA_FILE, "r") as f:
                meta = json.load(f)
        except Exception:
            pass

    meta["sqli"] = {
        "algorithm": "Hybrid Char-TFIDF + Lexical Stats Ensemble (LR + RF)",
        "target_class": "SQL_INJECTION",
        "dataset": os.path.basename(csv_path) if csv_path else "Synthetic + Obfuscated SQLi Corpus",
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
    parser.add_argument("--csv", default=None, help="Optional path to a labeled SQL injection CSV")
    args = parser.parse_args()
    train(args.csv)
