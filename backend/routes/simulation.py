"""Interactive Live OT/ICS Lab Control routes (PyModbus TCP + Scapy PCAP replay)."""

from pathlib import Path
from fastapi import APIRouter, HTTPException, Request

from backend.schemas import ReplayPcapRequest, TriggerScenarioRequest
from config import RAW_DIR

router = APIRouter(prefix="/api/lab", tags=["Live OT Lab"])


@router.get("/status")
def lab_status(request: Request):
    lab = request.app.state.lab
    pcaps = sorted([p.name for p in RAW_DIR.glob("*.pcap")])
    return {
        "live_modbus_plc_running": lab.live_plc_server.running,
        "live_modbus_endpoint": f"{lab.live_plc_server.host}:{lab.live_plc_server.port}",
        "available_pcaps": pcaps,
        "telemetry": lab.get_current_telemetry(),
    }


@router.post("/start-plc")
def start_live_plc(request: Request):
    lab = request.app.state.lab
    return lab.start_live_modbus_plc()


@router.post("/trigger")
def trigger_scenario(payload: TriggerScenarioRequest, request: Request):
    lab = request.app.state.lab
    pipeline = request.app.state.pipeline
    db = request.app.state.db

    valid = {
        "normal",
        "unauthorized_write",
        "rogue_device",
        "register_scan",
        "unusual_function_code",
        "command_flood",
        "process_manipulation",
        "multi_stage_killchain",
    }
    if payload.scenario not in valid:
        raise HTTPException(status_code=400, detail=f"Unknown scenario '{payload.scenario}'. Valid: {sorted(valid)}")

    sim_result = lab.run_scenario(
        scenario=payload.scenario,
        target_plc=payload.target_plc,
        n_events=payload.n_events,
        export_pcap=True,
        use_live_modbus=payload.use_live_modbus,
    )
    analysis = pipeline.analyze_events(sim_result["events"])
    db.store_analysis_result(analysis)

    return {
        "session_id": sim_result["session_id"],
        "scenario": sim_result["scenario"],
        "target_plc": sim_result["target_plc"],
        "events_generated": sim_result["event_count"],
        "alerts_detected": len(analysis["alerts"]),
        "incidents_created": len(analysis["incidents"]),
        "latency_ms": analysis["latency_ms"],
        "pcap_path": sim_result["pcap_path"],
        "live_modbus_registers": sim_result["live_modbus_registers"],
        "incidents": analysis["incidents"],
    }


@router.post("/replay-pcap")
def replay_pcap(payload: ReplayPcapRequest, request: Request):
    lab = request.app.state.lab
    pipeline = request.app.state.pipeline
    db = request.app.state.db

    # Prevent path traversal; only replay PCAPs inside data/raw/
    safe_name = Path(payload.pcap_filename).name
    pcap_path = RAW_DIR / safe_name
    if not pcap_path.exists():
        raise HTTPException(status_code=404, detail=f"PCAP file not found: {safe_name}")

    parsed_events = lab.replay_pcap_file(pcap_path)
    analysis = pipeline.analyze_events(parsed_events)
    db.store_analysis_result(analysis)
    return {
        "pcap_file": safe_name,
        "packets_parsed": len(parsed_events),
        "alerts_detected": len(analysis["alerts"]),
        "incidents_created": len(analysis["incidents"]),
        "latency_ms": analysis["latency_ms"],
        "incidents": analysis["incidents"],
    }


@router.post("/reset")
def reset_database(request: Request):
    db = request.app.state.db
    db.clear_telemetry()
    return {"status": "cleared"}

