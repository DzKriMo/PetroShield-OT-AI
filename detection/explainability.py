"""SHAP Explainable AI Module for OT/ICS Threat Detections.

Uses `shap.TreeExplainer` on the trained XGBoost / Random Forest classifier to
produce both global feature importance rankings and human-readable per-alert
local explanations tailored for OT/ICS cybersecurity analysts.
"""

from __future__ import annotations

from typing import Any

import numpy as np
import shap

from config import ATTACK_CLASSES
from monitoring.feature_extraction import FEATURE_HUMAN_LABELS, MODEL_FEATURE_COLUMNS


class OTSHAPExplainer:
    """Computes real SHAP attributions and translates them into OT operator explanations."""

    def __init__(self, tree_model: Any, feature_names: list[str] | None = None):
        self.feature_names = list(feature_names or MODEL_FEATURE_COLUMNS)
        self.explainer = shap.TreeExplainer(tree_model)

    def _extract_class_shap(self, shap_vals: Any, class_idx: int) -> np.ndarray:
        """Handles SHAP array shapes across shap versions (list vs 3D ndarray)."""
        if isinstance(shap_vals, list):
            return np.asarray(shap_vals[class_idx], dtype=float)
        arr = np.asarray(shap_vals, dtype=float)
        if arr.ndim == 3:
            return arr[:, :, class_idx]
        return arr

    def compute_global_importance(self, X_sample: np.ndarray, max_samples: int = 350) -> list[dict[str, Any]]:
        """Computes mean |SHAP| across all classes for global explainability charts."""
        if len(X_sample) > max_samples:
            step = max(1, len(X_sample) // max_samples)
            X_sub = X_sample[::step][:max_samples]
        else:
            X_sub = X_sample

        shap_vals = self.explainer.shap_values(X_sub)
        if isinstance(shap_vals, list):
            mean_abs = np.mean([np.mean(np.abs(np.asarray(v)), axis=0) for v in shap_vals], axis=0)
        else:
            arr = np.asarray(shap_vals, dtype=float)
            if arr.ndim == 3:
                mean_abs = np.mean(np.abs(arr), axis=(0, 2))
            else:
                mean_abs = np.mean(np.abs(arr), axis=0)

        ranking = []
        for fname, imp in zip(self.feature_names, mean_abs):
            ranking.append(
                {
                    "feature": fname,
                    "label": FEATURE_HUMAN_LABELS.get(fname, fname),
                    "mean_abs_shap": round(float(imp), 5),
                }
            )
        ranking.sort(key=lambda d: d["mean_abs_shap"], reverse=True)
        return ranking

    def explain_events(
        self,
        X_scaled: np.ndarray,
        X_raw: np.ndarray,
        predicted_classes: list[str],
        top_k: int = 5,
    ) -> list[dict[str, Any]]:
        """Generates per-event SHAP feature attributions and plain-English OT summaries."""
        if len(X_scaled) == 0:
            return []

        shap_vals = self.explainer.shap_values(X_scaled)
        explanations: list[dict[str, Any]] = []

        for row_idx, pred_cls in enumerate(predicted_classes):
            cls_idx = ATTACK_CLASSES.index(pred_cls) if pred_cls in ATTACK_CLASSES else 0
            row_shap = self._extract_class_shap(shap_vals, cls_idx)[row_idx]
            order = np.argsort(np.abs(row_shap))[::-1][:top_k]

            drivers = []
            for f_idx in order:
                fname = self.feature_names[int(f_idx)]
                val = float(X_raw[row_idx, int(f_idx)])
                sv = float(row_shap[int(f_idx)])
                drivers.append(
                    {
                        "feature": fname,
                        "label": FEATURE_HUMAN_LABELS.get(fname, fname),
                        "observed_value": round(val, 3),
                        "shap_value": round(sv, 4),
                        "direction": "increases_likelihood" if sv >= 0 else "decreases_likelihood",
                    }
                )

            if pred_cls == "normal":
                summary = "Traffic cadence, source identity, and physical process variables align with baseline."
            else:
                pos_drivers = [d for d in drivers if d["shap_value"] > 0][:3] or drivers[:2]
                phrases = [f"{d['label']}={d['observed_value']} (SHAP {d['shap_value']:+.3f})" for d in pos_drivers]
                summary = f"Flagged as {pred_cls.replace('_', ' ')} primarily due to: " + "; ".join(phrases) + "."

            explanations.append(
                {
                    "predicted_class": pred_cls,
                    "summary": summary,
                    "top_drivers": drivers,
                }
            )

        return explanations

