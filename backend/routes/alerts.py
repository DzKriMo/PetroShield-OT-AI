"""OT Events, Alerts, Live Ingestion, and SHAP Explanation API routes."""

from fastapi import APIRouter, HTTPException, Query, Request

from backend.schemas import IngestRequest

router = APIRouter(prefix="/api", tags=["Events & Alerts"])


@router.get("/events")
def list_events(
    request: Request,
    limit: int = Query(default=250, ge=1, le=2000),
    session_id: str | None = None,
):
    db = request.app.state.db
    return {"events": db.get_events(limit=limit, session_id=session_id)}


@router.get("/alerts")
def list_alerts(
    request: Request,
    limit: int = Query(default=200, ge=1, le=1000),
    severity: str | None = None,
    attack_type: str | None = None,
):
    db = request.app.state.db
    return {"alerts": db.get_alerts(limit=limit, severity=severity, attack_type=attack_type)}


@router.get("/alerts/{event_id}/explain")
def explain_alert(event_id: int, request: Request):
    db = request.app.state.db
    ev = db.get_event_by_id(event_id)
    if not ev:
        raise HTTPException(status_code=404, detail="Event/Alert not found")
    return {
        "event_id": event_id,
        "predicted_attack": ev["predicted_attack"],
        "severity": ev["severity"],
        "confidence": ev["confidence"],
        "anomaly_score": ev["anomaly_score"],
        "mitre_id": ev["mitre_id"],
        "summary": ev["top_reason"],
        "shap_drivers": ev["shap_drivers"],
    }


@router.post("/ingest")
def ingest_events(payload: IngestRequest, request: Request):
    pipeline = request.app.state.pipeline
    db = request.app.state.db
    raw_events = [e.model_dump() for e in payload.events]
    analysis = pipeline.analyze_events(raw_events)
    saved = db.store_analysis_result(analysis)
    return {
        "status": "analyzed_passively",
        "latency_ms": analysis["latency_ms"],
        "events_processed": len(analysis["events"]),
        "alerts_raised": len(analysis["alerts"]),
        "incidents_correlated": len(analysis["incidents"]),
        "stored": saved,
        "incidents": analysis["incidents"],
    }

