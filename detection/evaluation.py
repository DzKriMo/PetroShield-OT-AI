"""Honest Model Evaluation Suite: Precision, Recall, F1, FPR, Confusion Matrix & Latency."""

from __future__ import annotations

import time
from typing import Any

import numpy as np
from sklearn.metrics import (
    accuracy_score,
    classification_report,
    confusion_matrix,
    f1_score,
    precision_score,
    recall_score,
    roc_auc_score,
)

from config import ATTACK_CLASSES


def _binary_metrics(y_true_bin: np.ndarray, y_pred_bin: np.ndarray, scores: np.ndarray | None = None) -> dict[str, Any]:
    cm = confusion_matrix(y_true_bin, y_pred_bin, labels=[0, 1])
    tn, fp, fn, tp = int(cm[0, 0]), int(cm[0, 1]), int(cm[1, 0]), int(cm[1, 1])
    fpr = fp / max(fp + tn, 1)
    auc = None
    if scores is not None and len(np.unique(y_true_bin)) == 2:
        try:
            auc = round(float(roc_auc_score(y_true_bin, scores)), 4)
        except Exception:
            auc = None

    return {
        "accuracy": round(float(accuracy_score(y_true_bin, y_pred_bin)), 4),
        "precision": round(float(precision_score(y_true_bin, y_pred_bin, zero_division=0)), 4),
        "recall": round(float(recall_score(y_true_bin, y_pred_bin, zero_division=0)), 4),
        "f1_score": round(float(f1_score(y_true_bin, y_pred_bin, zero_division=0)), 4),
        "false_positive_rate": round(float(fpr), 4),
        "roc_auc": auc,
        "confusion_matrix": cm.tolist(),
        "labels": ["normal", "attack"],
        "counts": {"tn": tn, "fp": fp, "fn": fn, "tp": tp},
    }


def evaluate_anomaly_detector(
    name: str,
    detector: Any,
    X_test: np.ndarray,
    y_test_bin: np.ndarray,
) -> dict[str, Any]:
    """Benchmarks an unsupervised anomaly detector on held-out test sessions."""
    t0 = time.perf_counter()
    scores = detector.raw_anomaly_score(X_test)
    preds = detector.predict(X_test)
    elapsed_ms = (time.perf_counter() - t0) * 1000.0

    # Measure single-event real-time latency (median of 50 single-row calls)
    sample_times = []
    for i in range(min(50, len(X_test))):
        s0 = time.perf_counter()
        _ = detector.predict(X_test[i : i + 1])
        sample_times.append((time.perf_counter() - s0) * 1000.0)

    metrics = _binary_metrics(y_test_bin, preds, scores=scores)
    metrics.update(
        {
            "model_name": name,
            "task": "anomaly_detection",
            "batch_latency_ms": round(elapsed_ms, 3),
            "per_event_latency_ms": round(float(np.median(sample_times)) if sample_times else 0.0, 4),
            "throughput_events_per_sec": round(len(X_test) / max(elapsed_ms / 1000.0, 1e-6), 1),
        }
    )
    return metrics


def evaluate_attack_classifier(
    name: str,
    classifier: Any,
    X_test: np.ndarray,
    y_test_labels: list[str] | np.ndarray,
    y_test_bin: np.ndarray,
) -> dict[str, Any]:
    """Benchmarks a supervised multiclass classifier on both multiclass and binary detection metrics."""
    y_true = [str(v) for v in y_test_labels]

    t0 = time.perf_counter()
    y_pred = classifier.predict(X_test)
    probs = classifier.predict_proba(X_test)
    elapsed_ms = (time.perf_counter() - t0) * 1000.0

    sample_times = []
    for i in range(min(50, len(X_test))):
        s0 = time.perf_counter()
        _ = classifier.predict(X_test[i : i + 1])
        sample_times.append((time.perf_counter() - s0) * 1000.0)

    # Binary attack vs normal view (for apples-to-apples comparison with anomaly detectors!)
    y_pred_bin = np.array([0 if lbl == "normal" else 1 for lbl in y_pred], dtype=int)
    attack_prob = 1.0 - probs[:, 0]
    bin_metrics = _binary_metrics(y_test_bin, y_pred_bin, scores=attack_prob)

    mc_cm = confusion_matrix(y_true, y_pred, labels=ATTACK_CLASSES)
    report = classification_report(
        y_true,
        y_pred,
        labels=ATTACK_CLASSES,
        output_dict=True,
        zero_division=0,
    )
    per_class = {
        cls: {
            "precision": round(float(report[cls]["precision"]), 4),
            "recall": round(float(report[cls]["recall"]), 4),
            "f1_score": round(float(report[cls]["f1-score"]), 4),
            "support": int(report[cls]["support"]),
        }
        for cls in ATTACK_CLASSES
    }

    return {
        "model_name": name,
        "task": "attack_classification",
        "accuracy": round(float(accuracy_score(y_true, y_pred)), 4),
        "precision": bin_metrics["precision"],
        "recall": bin_metrics["recall"],
        "f1_score": bin_metrics["f1_score"],
        "false_positive_rate": bin_metrics["false_positive_rate"],
        "roc_auc": bin_metrics["roc_auc"],
        "macro_precision": round(float(precision_score(y_true, y_pred, average="macro", zero_division=0)), 4),
        "macro_recall": round(float(recall_score(y_true, y_pred, average="macro", zero_division=0)), 4),
        "macro_f1": round(float(f1_score(y_true, y_pred, average="macro", zero_division=0)), 4),
        "weighted_f1": round(float(f1_score(y_true, y_pred, average="weighted", zero_division=0)), 4),
        "binary_confusion_matrix": bin_metrics["confusion_matrix"],
        "confusion_matrix": mc_cm.tolist(),
        "labels": ATTACK_CLASSES,
        "per_class": per_class,
        "batch_latency_ms": round(elapsed_ms, 3),
        "per_event_latency_ms": round(float(np.median(sample_times)) if sample_times else 0.0, 4),
        "throughput_events_per_sec": round(len(X_test) / max(elapsed_ms / 1000.0, 1e-6), 1),
    }

