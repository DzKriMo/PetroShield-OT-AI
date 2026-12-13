"""FastAPI Backend Entrypoint for the Passive OT/ICS AI Security Monitoring System."""

from __future__ import annotations

import sys
from contextlib import asynccontextmanager
from pathlib import Path

from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from backend.database import OTDatabase
from backend.routes import alerts, assets, incidents, metrics, simulation
from config import DB_PATH, MODELS_DIR
from detection.pipeline import OTSecurityPipeline
from simulator.live_lab import InteractiveOTLab


def seed_demo_if_empty(db: OTDatabase, pipeline: OTSecurityPipeline, lab: InteractiveOTLab) -> None:
    """Populates the database with realistic initial baseline + correlated demo sessions if empty."""
    stats = db.get_summary_stats()
    if stats["total_events"] > 0:
        return

    # 1. Normal baseline operation across PLCs
    for scenario, plc_id, count in [
        ("normal", "PLC-01", 28),
        ("register_scan", "PLC-02", 12),
        ("multi_stage_killchain", "PLC-01", 18),
        ("process_manipulation", "PLC-03", 12),
    ]:
        res = lab.run_scenario(scenario=scenario, target_plc=plc_id, n_events=count, export_pcap=False)
        analysis = pipeline.analyze_events(res["events"])
        db.store_analysis_result(analysis)


def create_app(db_path: Path | str = DB_PATH, auto_seed: bool = True) -> FastAPI:
    @asynccontextmanager
    async def lifespan(app: FastAPI):
        db = OTDatabase(db_path=db_path)
        pipeline = OTSecurityPipeline(models_dir=MODELS_DIR).ensure_loaded()
        lab = InteractiveOTLab(seed=2026)

        app.state.db = db
        app.state.pipeline = pipeline
        app.state.lab = lab

        if auto_seed:
            seed_demo_if_empty(db, pipeline, lab)
        yield

    app = FastAPI(
        title="Oil & Gas OT/ICS AI Security Monitoring API",
        description=(
            "Strictly passive industrial cybersecurity monitoring backend providing "
            "anomaly detection, MITRE ATT&CK for ICS classification, SHAP explainability, "
            "cross-layer incident correlation, and interactive OT lab orchestration."
        ),
        version="1.0.0",
        lifespan=lifespan,
    )

    app.add_middleware(
        CORSMiddleware,
        allow_origins=["*"],
        allow_credentials=True,
        allow_methods=["*"],
        allow_headers=["*"],
    )

    app.include_router(assets.router)
    app.include_router(alerts.router)
    app.include_router(incidents.router)
    app.include_router(metrics.router)
    app.include_router(simulation.router)

    @app.get("/health", tags=["Health"])
    def health():
        return {
            "status": "ok",
            "mode": "PASSIVE_ONLY_NO_BLOCKING",
            "models_loaded": app.state.pipeline.xgb_clf is not None,
        }

    return app


app = create_app()

