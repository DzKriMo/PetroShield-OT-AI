"""Generates reproducible Oil & Gas OT/ICS datasets and trains/evaluates all ML models."""

from __future__ import annotations

import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from detection.pipeline import OTSecurityPipeline
from simulator.dataset_generator import build_datasets


def main() -> None:
    print("[1/2] Generating reproducible Oil & Gas OT/ICS synthetic datasets (session-grouped splits)...")
    ds_meta = build_datasets(
        n_normal_sessions=45,
        n_attack_sessions_per_type=12,
        n_killchain_sessions=12,
        seed=42,
    )
    for split, stats in ds_meta["splits"].items():
        print(
            f"  - {split:5s}: {stats['rows']:5d} rows | {stats['sessions']:3d} sessions | "
            f"normal={stats['normal_rows']} | attack={stats['attack_rows']}"
        )
    print(f"  - Demo PCAP written to: {ds_meta['demo_pcap']}")

    print("\n[2/2] Training Isolation Forest, One-Class SVM, Neural Autoencoder, Random Forest, XGBoost + SHAP...")
    pipeline = OTSecurityPipeline()
    metrics = pipeline.train_and_evaluate(seed=42)

    print("\n=== HELD-OUT TEST EVALUATION RESULTS (ZERO SESSION LEAKAGE) ===")
    for key, m in metrics["models"].items():
        extra = f" | Macro-F1={m['macro_f1']:.4f}" if "macro_f1" in m else ""
        print(
            f"  {m['model_name']:20s} | Prec={m['precision']:.4f} | Rec={m['recall']:.4f} | "
            f"F1={m['f1_score']:.4f} | FPR={m['false_positive_rate']:.4f} | "
            f"Latency={m['per_event_latency_ms']:.3f} ms/ev{extra}"
        )

    print("\nTop 8 Global SHAP Features:")
    for item in metrics["global_shap_importance"][:8]:
        print(f"  - {item['label']:38s}: {item['mean_abs_shap']:.5f}")


if __name__ == "__main__":
    main()

