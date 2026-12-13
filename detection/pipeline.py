"""Unified Training, Evaluation, Inference, Explainability & Correlation Pipeline."""

from __future__ import annotations

import json
import time
from pathlib import Path
from typing import Any

import joblib
import numpy as np
import pandas as pd

from config import ATTACK_CATALOG, MODELS_DIR, SYNTHETIC_DIR
from detection.anomaly_detection import (
    IsolationForestDetector,
    NeuralAutoencoderDetector,
    OneClassSVMDetector,
)
from detection.attack_classifier import RandomForestAttackClassifier, XGBoostAttackClassifier
from detection.evaluation import evaluate_anomaly_detector, evaluate_attack_classifier
from detection.explainability import OTSHAPExplainer
from detection.preprocessing import OTFeaturePreprocessor
from monitoring.event_correlation import CrossLayerCorrelationEngine
from monitoring.feature_extraction import MODEL_FEATURE_COLUMNS, extract_features


class OTSecurityPipeline:
    """End-to-end OT/ICS behavioral detection, classification, SHAP, and correlation engine."""

    def __init__(self, models_dir: Path | str = MODELS_DIR):
        self.models_dir = Path(models_dir)
        self.models_dir.mkdir(parents=True, exist_ok=True)
        self.preprocessor: OTFeaturePreprocessor | None = None
        self.iso_forest: IsolationForestDetector | None = None
        self.ocsvm: OneClassSVMDetector | None = None
        self.autoencoder: NeuralAutoencoderDetector | None = None
        self.rf_clf: RandomForestAttackClassifier | None = None
        self.xgb_clf: XGBoostAttackClassifier | None = None
        self.shap_explainer: OTSHAPExplainer | None = None
        self.correlator = CrossLayerCorrelationEngine(window_sec=45.0, min_alerts_for_incident=2)
        self.metrics: dict[str, Any] = {}

    def train_and_evaluate(self, data_dir: Path | str = SYNTHETIC_DIR, seed: int = 42) -> dict[str, Any]:
        """Trains all 5 ML models on train.csv, tunes on val.csv, and evaluates honestly on test.csv."""
        d_dir = Path(data_dir)
        train_df = pd.read_csv(d_dir / "train.csv")
        val_df = pd.read_csv(d_dir / "val.csv")
        test_df = pd.read_csv(d_dir / "test.csv")

        # Leakage check
        train_ses = set(train_df["session_id"].unique())
        val_ses = set(val_df["session_id"].unique())
        test_ses = set(test_df["session_id"].unique())
        assert train_ses.isdisjoint(val_ses) and train_ses.isdisjoint(test_ses) and val_ses.isdisjoint(test_ses), (
            "Data leakage detected: overlapping session_ids across train/val/test!"
        )

        # Fit scaler strictly on training split
        self.preprocessor = OTFeaturePreprocessor(MODEL_FEATURE_COLUMNS)
        X_train = self.preprocessor.fit_transform(train_df)
        X_val = self.preprocessor.transform(val_df)
        X_test = self.preprocessor.transform(test_df)

        y_train_bin = train_df["is_attack"].to_numpy(dtype=int)
        y_val_bin = val_df["is_attack"].to_numpy(dtype=int)
        y_test_bin = test_df["is_attack"].to_numpy(dtype=int)

        y_train_mc = train_df["attack_type"].astype(str).to_numpy()
        y_val_mc = val_df["attack_type"].astype(str).to_numpy()
        y_test_mc = test_df["attack_type"].astype(str).to_numpy()

        # Unsupervised anomaly detectors train ONLY on normal training samples!
        X_train_normal = X_train[y_train_bin == 0]

        self.iso_forest = IsolationForestDetector(n_estimators=180, random_state=seed)
        self.iso_forest.fit(X_train_normal, X_val=X_val, y_val=y_val_bin)

        self.ocsvm = OneClassSVMDetector(nu=0.04, random_state=seed)
        self.ocsvm.fit(X_train_normal, X_val=X_val, y_val=y_val_bin)

        self.autoencoder = NeuralAutoencoderDetector(hidden_layers=(20, 8, 20), random_state=seed)
        self.autoencoder.fit(X_train_normal, X_val=X_val, y_val=y_val_bin)

        # Supervised multiclass attack classifiers
        self.rf_clf = RandomForestAttackClassifier(n_estimators=200, random_state=seed)
        self.rf_clf.fit(X_train, y_train_mc)

        self.xgb_clf = XGBoostAttackClassifier(n_estimators=180, random_state=seed)
        self.xgb_clf.fit(X_train, y_train_mc, X_val=X_val, y_val_labels=y_val_mc)

        # Real SHAP explainer on XGBoost (fast exact TreeExplainer)
        self.shap_explainer = OTSHAPExplainer(self.xgb_clf.model, MODEL_FEATURE_COLUMNS)
        global_shap = self.shap_explainer.compute_global_importance(X_test, max_samples=350)

        # Rigorous held-out test evaluation
        model_results = {
            "isolation_forest": evaluate_anomaly_detector("Isolation Forest", self.iso_forest, X_test, y_test_bin),
            "one_class_svm": evaluate_anomaly_detector("One-Class SVM", self.ocsvm, X_test, y_test_bin),
            "neural_autoencoder": evaluate_anomaly_detector("Neural Autoencoder", self.autoencoder, X_test, y_test_bin),
            "random_forest": evaluate_attack_classifier("Random Forest", self.rf_clf, X_test, y_test_mc, y_test_bin),
            "xgboost": evaluate_attack_classifier("XGBoost", self.xgb_clf, X_test, y_test_mc, y_test_bin),
        }

        self.metrics = {
            "evaluated_at_utc": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
            "dataset_splits": {
                "train_rows": int(len(train_df)),
                "train_sessions": int(len(train_ses)),
                "val_rows": int(len(val_df)),
                "val_sessions": int(len(val_ses)),
                "test_rows": int(len(test_df)),
                "test_sessions": int(len(test_ses)),
                "session_leakage_verified_zero": True,
            },
            "models": model_results,
            "global_shap_importance": global_shap[:15],
        }

        self.save()
        return self.metrics

    def save(self) -> None:
        joblib.dump(self.preprocessor, self.models_dir / "preprocessor.joblib")
        joblib.dump(self.iso_forest, self.models_dir / "isolation_forest.joblib")
        joblib.dump(self.ocsvm, self.models_dir / "one_class_svm.joblib")
        joblib.dump(self.autoencoder, self.models_dir / "neural_autoencoder.joblib")
        joblib.dump(self.rf_clf, self.models_dir / "random_forest.joblib")
        joblib.dump(self.xgb_clf, self.models_dir / "xgboost.joblib")
        (self.models_dir / "metrics.json").write_text(json.dumps(self.metrics, indent=2), encoding="utf-8")

    def load(self) -> "OTSecurityPipeline":
        self.preprocessor = joblib.load(self.models_dir / "preprocessor.joblib")
        self.iso_forest = joblib.load(self.models_dir / "isolation_forest.joblib")
        self.ocsvm = joblib.load(self.models_dir / "one_class_svm.joblib")
        self.autoencoder = joblib.load(self.models_dir / "neural_autoencoder.joblib")
        self.rf_clf = joblib.load(self.models_dir / "random_forest.joblib")
        self.xgb_clf = joblib.load(self.models_dir / "xgboost.joblib")
        self.shap_explainer = OTSHAPExplainer(self.xgb_clf.model, MODEL_FEATURE_COLUMNS)
        metrics_file = self.models_dir / "metrics.json"
        if metrics_file.exists():
            self.metrics = json.loads(metrics_file.read_text(encoding="utf-8"))
        return self

    def ensure_loaded(self) -> "OTSecurityPipeline":
        if self.xgb_clf is None:
            self.load()
        return self

    def analyze_events(self, raw_events: list[dict[str, Any]] | pd.DataFrame) -> dict[str, Any]:
        """Runs feature extraction, anomaly detection, attack classification, SHAP, and correlation."""
        self.ensure_loaded()
        df_in = raw_events.copy() if isinstance(raw_events, pd.DataFrame) else pd.DataFrame(raw_events)
        if df_in.empty:
            return {"events": [], "alerts": [], "incidents": [], "latency_ms": 0.0}

        t0 = time.perf_counter()
        feat_df = extract_features(df_in)
        X_scaled = self.preprocessor.transform(feat_df)
        X_raw = self.preprocessor.raw_matrix(feat_df)

        # Dual-layer AI inference: Unsupervised Anomaly + Supervised Attack Classifier
        iso_pred = self.iso_forest.predict(X_scaled)
        iso_prob = self.iso_forest.anomaly_probability(X_scaled)
        ae_pred = self.autoencoder.predict(X_scaled)

        xgb_preds = self.xgb_clf.predict(X_scaled)
        xgb_probs = self.xgb_clf.predict_proba(X_scaled)
        rf_preds = self.rf_clf.predict(X_scaled)

        # Compute real SHAP explanations on suspicious rows (and fast summary on normal rows)
        suspicious_mask = np.array(
            [(p != "normal") or (iso == 1) for p, iso in zip(xgb_preds, iso_pred)],
            dtype=bool,
        )
        shap_map: dict[int, dict[str, Any]] = {}
        susp_indices = np.where(suspicious_mask)[0]
        if len(susp_indices) > 0:
            susp_exps = self.shap_explainer.explain_events(
                X_scaled[susp_indices],
                X_raw[susp_indices],
                [xgb_preds[i] for i in susp_indices],
                top_k=5,
            )
            for idx, exp in zip(susp_indices, susp_exps):
                shap_map[int(idx)] = exp

        latency_ms = round((time.perf_counter() - t0) * 1000.0, 2)

        enriched_events: list[dict[str, Any]] = []
        alerts: list[dict[str, Any]] = []

        for i, row in feat_df.iterrows():
            pred_attack = str(xgb_preds[i])
            cls_conf = float(np.max(xgb_probs[i]))
            is_anom = int(iso_pred[i] == 1 or ae_pred[i] == 1)
            anom_score = round(float(iso_prob[i]), 4)

            # Zero-day fallback: if classifier says normal but unsupervised detector flags strongly
            if pred_attack == "normal" and iso_pred[i] == 1 and anom_score >= 0.72:
                effective_attack = "anomaly"
                severity = "MEDIUM"
                mitre_id = "UNCLASSIFIED-ANOMALY"
                mitre_tactic = "Unknown / Behavioral Anomaly"
            elif pred_attack != "normal":
                effective_attack = pred_attack
                cat = ATTACK_CATALOG[pred_attack]
                severity = cat["severity"]
                mitre_id = cat["mitre_id"]
                mitre_tactic = cat["mitre_tactic"]
            else:
                effective_attack = "normal"
                severity = "INFO"
                mitre_id = "NONE"
                mitre_tactic = "Normal Operations"

            exp = shap_map.get(
                int(i),
                {
                    "predicted_class": effective_attack,
                    "summary": "Matches baseline OT communication and physical operating envelope.",
                    "top_drivers": [],
                },
            )

            record = {
                "timestamp": float(row["timestamp"]),
                "session_id": str(row["session_id"]),
                "src_device": str(row["src_device"]),
                "src_ip": str(row["src_ip"]),
                "dst_device": str(row["dst_device"]),
                "dst_ip": str(row["dst_ip"]),
                "unit_id": int(row.get("unit_id", 1)),
                "function_code": int(row["function_code"]),
                "register_address": int(row["register_address"]),
                "register_count": int(row["register_count"]),
                "register_value": int(row["register_value"]),
                "inter_arrival_sec": float(row["inter_arrival_sec"]),
                "wellhead_pressure_bar": float(row["wellhead_pressure_bar"]),
                "separator_pressure_bar": float(row["separator_pressure_bar"]),
                "valve_position_pct": float(row["valve_position_pct"]),
                "oil_flow_m3h": float(row["oil_flow_m3h"]),
                "pipeline_temp_c": float(row["pipeline_temp_c"]),
                "pump_rpm": float(row["pump_rpm"]),
                "tank_level_pct": float(row["tank_level_pct"]),
                "safety_interlock_active": int(row["safety_interlock_active"]),
                "relief_valve_open": int(row["relief_valve_open"]),
                "physics_flow_residual": float(row["physics_flow_residual"]),
                "process_max_zscore": float(row["process_max_zscore"]),
                "is_anomaly": is_anom,
                "anomaly_score": anom_score,
                "predicted_attack": effective_attack,
                "rf_prediction": str(rf_preds[i]),
                "confidence": round(cls_conf, 4),
                "severity": severity,
                "mitre_id": mitre_id,
                "mitre_tactic": mitre_tactic,
                "top_reason": exp["summary"],
                "shap_drivers": exp["top_drivers"],
                "ground_truth_attack": str(row["attack_type"]) if "attack_type" in row else None,
            }
            enriched_events.append(record)
            if effective_attack != "normal":
                alerts.append(record)

        incidents = [inc.to_dict() for inc in self.correlator.correlate(alerts)]
        return {
            "events": enriched_events,
            "alerts": alerts,
            "incidents": incidents,
            "latency_ms": latency_ms,
        }

