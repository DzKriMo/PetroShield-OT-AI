"""Supervised Multiclass OT/ICS Attack Classifiers (Random Forest & XGBoost)."""

from __future__ import annotations

import numpy as np
from sklearn.ensemble import RandomForestClassifier
from xgboost import XGBClassifier

from config import ATTACK_CLASSES


class RandomForestAttackClassifier:
    """Multiclass Random Forest classifier mapping OT telemetry to MITRE attack categories."""

    def __init__(self, n_estimators: int = 200, random_state: int = 42):
        self.classes = list(ATTACK_CLASSES)
        self.class_to_idx = {c: i for i, c in enumerate(self.classes)}
        self.idx_to_class = {i: c for i, c in enumerate(self.classes)}
        self.model = RandomForestClassifier(
            n_estimators=n_estimators,
            max_depth=16,
            min_samples_leaf=2,
            class_weight="balanced_subsample",
            random_state=random_state,
            n_jobs=1,
        )

    def encode_labels(self, labels) -> np.ndarray:
        return np.array([self.class_to_idx[str(lbl)] for lbl in labels], dtype=int)

    def decode_labels(self, indices) -> list[str]:
        return [self.idx_to_class[int(i)] for i in indices]

    def fit(self, X_train: np.ndarray, y_train_labels) -> "RandomForestAttackClassifier":
        y_enc = self.encode_labels(y_train_labels)
        self.model.fit(X_train, y_enc)
        return self

    def predict(self, X: np.ndarray) -> list[str]:
        preds = self.model.predict(X)
        return self.decode_labels(preds)

    def predict_proba(self, X: np.ndarray) -> np.ndarray:
        return self.model.predict_proba(X)


class XGBoostAttackClassifier:
    """Multiclass XGBoost classifier for high-accuracy, low-latency OT attack classification."""

    def __init__(self, n_estimators: int = 180, random_state: int = 42):
        self.classes = list(ATTACK_CLASSES)
        self.class_to_idx = {c: i for i, c in enumerate(self.classes)}
        self.idx_to_class = {i: c for i, c in enumerate(self.classes)}
        self.model = XGBClassifier(
            n_estimators=n_estimators,
            max_depth=6,
            learning_rate=0.08,
            subsample=0.85,
            colsample_bytree=0.85,
            objective="multi:softprob",
            num_class=len(self.classes),
            eval_metric="mlogloss",
            random_state=random_state,
            n_jobs=1,
        )

    def encode_labels(self, labels) -> np.ndarray:
        return np.array([self.class_to_idx[str(lbl)] for lbl in labels], dtype=int)

    def decode_labels(self, indices) -> list[str]:
        return [self.idx_to_class[int(i)] for i in indices]

    def fit(
        self,
        X_train: np.ndarray,
        y_train_labels,
        X_val: np.ndarray | None = None,
        y_val_labels=None,
    ) -> "XGBoostAttackClassifier":
        y_enc = self.encode_labels(y_train_labels)
        fit_kwargs = {}
        if X_val is not None and y_val_labels is not None:
            fit_kwargs["eval_set"] = [(X_val, self.encode_labels(y_val_labels))]
            fit_kwargs["verbose"] = False
        self.model.fit(X_train, y_enc, **fit_kwargs)
        return self

    def predict(self, X: np.ndarray) -> list[str]:
        preds = self.model.predict(X)
        return self.decode_labels(preds)

    def predict_proba(self, X: np.ndarray) -> np.ndarray:
        return self.model.predict_proba(X)
