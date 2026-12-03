"""Trains the SQL-injection classifier (normal / sql_injection) and saves
it to ml/sqli_model.joblib.

Run with:  python -m ml.train_sqli_model
"""
import joblib
import pandas as pd
from sklearn.ensemble import RandomForestClassifier
from sklearn.model_selection import train_test_split
from sklearn.metrics import classification_report

import config
from ml.sqli_features import features_from_text, feature_vector, FEATURE_ORDER
from ml.synthetic_sqli_data import generate


def load_dataframe():
    rows = generate()
    X = pd.DataFrame(
        [feature_vector(features_from_text(r["text"])) for r in rows],
        columns=FEATURE_ORDER,
    )
    y = pd.Series([r["label"] for r in rows])
    return X, y


def train():
    X, y = load_dataframe()
    X_train, X_test, y_train, y_test = train_test_split(
        X, y, test_size=0.2, random_state=42, stratify=y
    )

    clf = RandomForestClassifier(n_estimators=150, max_depth=10, random_state=42)
    clf.fit(X_train, y_train)

    print(classification_report(y_test, clf.predict(X_test)))

    joblib.dump({"model": clf, "feature_order": FEATURE_ORDER}, config.SQLI_MODEL_PATH)
    print(f"Saved model to {config.SQLI_MODEL_PATH}")


if __name__ == "__main__":
    train()
