"""Unified classifier factory for NetGuard AI.

Uses XGBoost or LightGBM automatically when installed, and otherwise builds
a high-accuracy scikit-learn HistGradientBoostingClassifier + RandomForest
ensemble with zero external dependencies.
"""
from sklearn.ensemble import (
    HistGradientBoostingClassifier,
    RandomForestClassifier,
    VotingClassifier,
)


def _has_package(name):
    try:
        __import__(name)
        return True
    except ImportError:
        return False


def build_classifier(kind="ensemble", multiclass=False):
    """Return (estimator, human_readable_algorithm_name)."""
    if kind == "xgb" or (kind == "auto" and _has_package("xgboost")):
        try:
            from xgboost import XGBClassifier
            return (
                XGBClassifier(
                    n_estimators=200,
                    max_depth=6,
                    learning_rate=0.1,
                    subsample=0.85,
                    colsample_bytree=0.85,
                    eval_metric="mlogloss" if multiclass else "logloss",
                    random_state=42,
                    n_jobs=-1,
                ),
                "XGBoost (XGBClassifier)",
            )
        except ImportError:
            pass

    if kind == "lgbm" or (kind == "auto" and _has_package("lightgbm")):
        try:
            from lightgbm import LGBMClassifier
            return (
                LGBMClassifier(
                    n_estimators=200,
                    learning_rate=0.08,
                    num_leaves=31,
                    class_weight="balanced",
                    random_state=42,
                    n_jobs=-1,
                    verbose=-1,
                ),
                "LightGBM (LGBMClassifier)",
            )
        except ImportError:
            pass

    if kind in ("hgb", "auto"):
        return (
            HistGradientBoostingClassifier(
                max_iter=200,
                learning_rate=0.1,
                max_depth=8,
                class_weight="balanced",
                random_state=42,
            ),
            "Gradient Boosting (HistGradientBoostingClassifier)",
        )

    # Default: soft-voting ensemble of HistGradientBoosting + RandomForest
    hgb = HistGradientBoostingClassifier(
        max_iter=150,
        learning_rate=0.1,
        max_depth=8,
        class_weight="balanced",
        random_state=42,
    )
    rf = RandomForestClassifier(
        n_estimators=120,
        max_depth=14,
        class_weight="balanced",
        random_state=42,
        n_jobs=-1,
    )
    ensemble = VotingClassifier(
        estimators=[("hgb", hgb), ("rf", rf)],
        voting="soft",
    )
    return ensemble, "Gradient Boosted Ensemble (HistGB + RandomForest)"
