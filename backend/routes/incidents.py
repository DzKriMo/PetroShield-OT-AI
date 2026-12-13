"""Correlated Cross-Layer Security Incidents API routes."""

from fastapi import APIRouter, HTTPException, Query, Request

from backend.schemas import IncidentStatusUpdate

router = APIRouter(prefix="/api", tags=["Incidents"])


@router.get("/incidents")
def list_incidents(request: Request, limit: int = Query(default=50, ge=1, le=500)):
    db = request.app.state.db
    return {"incidents": db.get_incidents(limit=limit)}


@router.get("/incidents/{incident_id}")
def get_incident(incident_id: str, request: Request):
    db = request.app.state.db
    inc = db.get_incident_by_id(incident_id)
    if not inc:
        raise HTTPException(status_code=404, detail="Incident not found")
    return inc


@router.patch("/incidents/{incident_id}/status")
def update_incident_status(incident_id: str, payload: IncidentStatusUpdate, request: Request):
    db = request.app.state.db
    ok = db.update_incident_status(incident_id, payload.status)
    if not ok:
        raise HTTPException(status_code=404, detail="Incident not found")
    return {"incident_id": incident_id, "status": payload.status}

