"""Model Evaluation Metrics, Dataset Assumptions & Executive Summary routes."""

import json
from fastapi import APIRouter, Request

from config import MODELS_DIR, SYNTHETIC_DIR

router = APIRouter(prefix="/api", tags=["Metrics & Summary"])


@router.get("/summary")
def get_summary(request: Request):
    db = request.app.state.db
    return db.get_summary_stats()


@router.get("/metrics")
def get_model_metrics(request: Request):
    metrics_path = MODELS_DIR / "metrics.json"
    if metrics_path.exists():
        return json.loads(metrics_path.read_text(encoding="utf-8"))
    return {"error": "Model metrics not found. Run scripts/train_pipeline.py first."}


@router.get("/dataset-info")
def get_dataset_info():
    meta_path = SYNTHETIC_DIR / "dataset_metadata.json"
    if meta_path.exists():
        return json.loads(meta_path.read_text(encoding="utf-8"))
    return {"error": "Dataset metadata not found."}

