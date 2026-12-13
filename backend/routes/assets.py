"""Assets and OT Network Topology API routes."""

from fastapi import APIRouter, Request

router = APIRouter(prefix="/api", tags=["Assets & Topology"])


@router.get("/assets")
def list_assets(request: Request):
    db = request.app.state.db
    return {"assets": db.get_assets()}


@router.get("/topology")
def get_topology(request: Request):
    db = request.app.state.db
    return {
        "nodes": db.get_assets(),
        "edges": db.get_topology_edges(),
    }

