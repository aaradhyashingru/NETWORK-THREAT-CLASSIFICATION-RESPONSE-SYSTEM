"""Trains the login-behavior classifier (normal / brute_force) and saves
it to ml/login_behavior_model.joblib.

Default: trains on ml/synthetic_login_data.generate(). For higher
fidelity, provide a real session-feature CSV with columns matching
ml.login_behavior_features.FEATURE_ORDER plus "label" and pass --csv.

Run with:  python -m ml.train_login_model [--csv real_sessions.csv]
"""
import argparse

import joblib
import pandas as pd
from sklearn.ensemble import RandomForestClassifier
from sklearn.model_selection import train_test_split
from sklearn.metrics import classification_report

import config
from ml.login_behavior_features import FEATURE_ORDER
from ml.synthetic_login_data import generate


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

    clf = RandomForestClassifier(n_estimators=150, max_depth=10, random_state=42)
    clf.fit(X_train, y_train)

    print(classification_report(y_test, clf.predict(X_test)))

    joblib.dump({"model": clf, "feature_order": FEATURE_ORDER}, config.LOGIN_MODEL_PATH)
    print(f"Saved model to {config.LOGIN_MODEL_PATH}")


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--csv", default=None, help="Optional path to a real labeled login-session CSV")
    args = parser.parse_args()
    train(args.csv)
