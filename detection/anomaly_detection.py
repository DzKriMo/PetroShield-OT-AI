"""Unsupervised / Semi-Supervised OT Anomaly Detection Models.

All anomaly detectors are trained STRICTLY on normal OT traffic (`is_attack == 0`)
from the training split so they model baseline industrial behavior without
requiring labeled attack signatures. Decision thresholds are calibrated on the
validation split to control false positives.
"""

from __future__ import annotations

import numpy as np
from sklearn.ensemble import IsolationForest
from sklearn.neural_network import MLPRegressor
from sklearn.svm import OneClassSVM


def _calibrate_threshold(scores: np.ndarray, y_val: np.ndarray, max_fpr: float = 0.06) -> float:
    """Selects anomaly score threshold on validation set maximizing F1 under FPR bound."""
    normal_scores = scores[y_val == 0]
    if len(normal_scores) == 0:
        return float(np.percentile(scores, 95))

    candidates = np.unique(np.quantile(scores, np.linspace(0.50, 0.995, 80)))
    best_thr = float(np.percentile(normal_scores, 96))
    best_f1 = -1.0

    for thr in candidates:
        preds = (scores >= thr).astype(int)
        fp = int(((preds == 1) & (y_val == 0)).sum())
        tn = int(((preds == 0) & (y_val == 0)).sum())
        tp = int(((preds == 1) & (y_val == 1)).sum())
        fn = int(((preds == 0) & (y_val == 1)).sum())
        fpr = fp / max(fp + tn, 1)
        if fpr > max_fpr:
            continue
        prec = tp / max(tp + fp, 1)
        rec = tp / max(tp + fn, 1)
        f1 = (2 * prec * rec) / max(prec + rec, 1e-9)
        if f1 > best_f1:
            best_f1 = f1
            best_thr = float(thr)

    return best_thr


class IsolationForestDetector:
    """Fast tree-based anomaly detector trained strictly on normal OT traffic."""

    def __init__(self, n_estimators: int = 200, random_state: int = 42):
        self.model = IsolationForest(
            n_estimators=n_estimators,
            contamination="auto",
            max_samples=1024,
            max_features=0.85,
            random_state=random_state,
            n_jobs=1,
        )
        self.threshold: float = 0.0
        self._score_min: float = -0.3
        self._score_max: float = 0.3

    def fit(self, X_train_normal: np.ndarray, X_val: np.ndarray | None = None, y_val: np.ndarray | None = None):
        self.model.fit(X_train_normal)
        norm_scores = self.raw_anomaly_score(X_train_normal)
        self._score_min = float(np.percentile(norm_scores, 1))
        self._score_max = float(np.percentile(norm_scores, 99.5) + 0.15)
        if X_val is not None and y_val is not None:
            val_scores = self.raw_anomaly_score(X_val)
            self.threshold = _calibrate_threshold(val_scores, y_val, max_fpr=0.05)
        else:
            self.threshold = float(np.percentile(norm_scores, 97))
        return self

    def raw_anomaly_score(self, X: np.ndarray) -> np.ndarray:
        # Higher score => more anomalous (invert sklearn's score_samples)
        return -self.model.score_samples(X)

    def anomaly_probability(self, X: np.ndarray) -> np.ndarray:
        raw = self.raw_anomaly_score(X)
        # Smooth sigmoid centered at calibrated threshold
        scale = max((self._score_max - self._score_min) / 4.0, 0.02)
        logits = np.clip((raw - self.threshold) / scale, -20.0, 20.0)
        return 1.0 / (1.0 + np.exp(-logits))

    def predict(self, X: np.ndarray) -> np.ndarray:
        return (self.raw_anomaly_score(X) >= self.threshold).astype(int)


class OneClassSVMDetector:
    """Kernel One-Class SVM anomaly detector trained strictly on normal OT traffic."""

    def __init__(self, nu: float = 0.04, kernel: str = "rbf", max_train_samples: int = 2500, random_state: int = 42):
        self.model = OneClassSVM(kernel=kernel, nu=nu, gamma="scale")
        self.max_train_samples = max_train_samples
        self.random_state = random_state
        self.threshold: float = 0.0

    def fit(self, X_train_normal: np.ndarray, X_val: np.ndarray | None = None, y_val: np.ndarray | None = None):
        rng = np.random.default_rng(self.random_state)
        if len(X_train_normal) > self.max_train_samples:
            idx = rng.choice(len(X_train_normal), size=self.max_train_samples, replace=False)
            X_fit = X_train_normal[idx]
        else:
            X_fit = X_train_normal
        self.model.fit(X_fit)
        if X_val is not None and y_val is not None:
            val_scores = self.raw_anomaly_score(X_val)
            self.threshold = _calibrate_threshold(val_scores, y_val, max_fpr=0.06)
        else:
            norm_scores = self.raw_anomaly_score(X_fit)
            self.threshold = float(np.percentile(norm_scores, 96))
        return self

    def raw_anomaly_score(self, X: np.ndarray) -> np.ndarray:
        return -self.model.decision_function(X).ravel()

    def predict(self, X: np.ndarray) -> np.ndarray:
        return (self.raw_anomaly_score(X) >= self.threshold).astype(int)


class NeuralAutoencoderDetector:
    """Lightweight bottleneck Autoencoder (MLP) detecting abnormal OT feature states via reconstruction error."""

    def __init__(self, hidden_layers: tuple[int, ...] = (20, 8, 20), random_state: int = 42):
        self.model = MLPRegressor(
            hidden_layer_sizes=hidden_layers,
            activation="relu",
            solver="adam",
            alpha=1e-3,
            max_iter=80,
            early_stopping=True,
            n_iter_no_change=8,
            random_state=random_state,
        )
        self.threshold: float = 1.0

    def fit(self, X_train_normal: np.ndarray, X_val: np.ndarray | None = None, y_val: np.ndarray | None = None):
        self.model.fit(X_train_normal, X_train_normal)
        if X_val is not None and y_val is not None:
            val_scores = self.raw_anomaly_score(X_val)
            self.threshold = _calibrate_threshold(val_scores, y_val, max_fpr=0.05)
        else:
            norm_scores = self.raw_anomaly_score(X_train_normal)
            self.threshold = float(np.percentile(norm_scores, 97))
        return self

    def raw_anomaly_score(self, X: np.ndarray) -> np.ndarray:
        recon = self.model.predict(X)
        return np.mean((X - recon) ** 2, axis=1)

    def predict(self, X: np.ndarray) -> np.ndarray:
        return (self.raw_anomaly_score(X) >= self.threshold).astype(int)
