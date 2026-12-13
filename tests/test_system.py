"""End-to-end automated pytest suite for PetroShield OT-AI."""

from __future__ import annotations

import sys
from pathlib import Path

import pandas as pd
import pytest
from fastapi.testclient import TestClient

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from backend.main import create_app
from config import MODELS_DIR, SYNTHETIC_DIR
from detection.pipeline import OTSecurityPipeline
from monitoring.event_correlation import CrossLayerCorrelationEngine
from monitoring.packet_capture import (
    decode_modbus_mbap_pdu,
    encode_modbus_mbap_pdu,
    parse_pcap_passive,
    write_events_to_pcap,
)
from simulator.live_lab import InteractiveOTLab
from simulator.plc import LivePyModbusPLCServer
from simulator.process import OilGasProcessSimulator


def test_process_physics_normal_vs_attack():
    sim = OilGasProcessSimulator(seed=7)
    sim.reset(seed=7)
    for _ in range(30):
        state = sim.step(dt=1.0)
    assert 35.0 <= state.separator_pressure_bar <= 49.0
    normal_residual = sim.compute_physics_residual(
        state.valve_position_pct,
        state.pump_rpm,
        state.separator_pressure_bar,
        state.oil_flow_m3h,
    )
    assert normal_residual < 20.0

    # Inject valve spoofing & verify physics conservation residual spikes
    sim.inject_process_attack(mode="valve_spoof", intensity=1.2)
    for _ in range(8):
        state = sim.step(dt=1.0)
    spoof_residual = sim.compute_physics_residual(
        state.valve_position_pct,
        state.pump_rpm,
        state.separator_pressure_bar,
        state.oil_flow_m3h,
    )
    assert spoof_residual > 45.0


def test_dataset_splits_zero_session_leakage():
    train_df = pd.read_csv(SYNTHETIC_DIR / "train.csv")
    val_df = pd.read_csv(SYNTHETIC_DIR / "val.csv")
    test_df = pd.read_csv(SYNTHETIC_DIR / "test.csv")

    assert len(train_df) > 1000
    assert len(val_df) > 300
    assert len(test_df) > 300

    s_train = set(train_df["session_id"].unique())
    s_val = set(val_df["session_id"].unique())
    s_test = set(test_df["session_id"].unique())

    assert s_train.isdisjoint(s_val)
    assert s_train.isdisjoint(s_test)
    assert s_val.isdisjoint(s_test)


def test_scapy_modbus_pcap_roundtrip(tmp_path: Path):
    mb = encode_modbus_mbap_pdu(transaction_id=9, unit_id=1, function_code=6, register_address=40003, register_value=550)
    decoded = decode_modbus_mbap_pdu(mb)
    assert decoded is not None
    assert decoded["function_code"] == 6
    assert decoded["register_address"] == 40003
    assert decoded["register_value"] == 550

    sample_events = [
        {
            "timestamp": 1765641601.0,
            "src_ip": "10.10.20.21",
            "dst_ip": "10.10.10.11",
            "unit_id": 1,
            "function_code": 3,
            "register_address": 40001,
            "register_count": 4,
            "register_value": 620,
        },
        {
            "timestamp": 1765641601.5,
            "src_ip": "10.10.20.99",
            "dst_ip": "10.10.10.11",
            "unit_id": 1,
            "function_code": 6,
            "register_address": 40009,
            "register_count": 1,
            "register_value": 0,
        },
    ]
    pcap_out = tmp_path / "test_modbus.pcap"
    write_events_to_pcap(sample_events, pcap_out)
    assert pcap_out.exists()

    parsed = parse_pcap_passive(pcap_out)
    assert len(parsed) == 2
    assert parsed[1]["src_ip"] == "10.10.20.99"
    assert parsed[1]["function_code"] == 6
    assert parsed[1]["register_address"] == 40009


def test_live_pymodbus_plc_read_write():
    server = LivePyModbusPLCServer(host="127.0.0.1", port=15029)
    assert server.start() is True
    server.update_live_registers()
    regs = server.read_holding_registers_via_client(address=0, count=6)
    assert len(regs) == 6
    assert regs[0] > 400  # Wellhead pressure scaled x10 (~620)
    assert server.write_register_via_client(address=7, value=430) is True


def test_ml_pipeline_shap_and_killchain_correlation():
    pipeline = OTSecurityPipeline(models_dir=MODELS_DIR).ensure_loaded()
    lab = InteractiveOTLab(seed=99)
    res = lab.run_scenario(scenario="multi_stage_killchain", target_plc="PLC-01", export_pcap=False)

    analysis = pipeline.analyze_events(res["events"])
    assert len(analysis["alerts"]) >= 10
    assert len(analysis["incidents"]) >= 1

    # Verify SHAP explanations exist on flagged alerts
    first_alert = analysis["alerts"][0]
    assert len(first_alert["shap_drivers"]) >= 3
    assert "SHAP" in first_alert["top_reason"] or len(first_alert["top_reason"]) > 15

    # Verify cross-layer correlation captured multiple layers into CRITICAL incident
    inc = analysis["incidents"][0]
    assert inc["severity"] in ("CRITICAL", "HIGH")
    assert len(inc["layers_triggered"]) >= 2
    assert inc["alert_count"] >= 5


def test_correlation_engine_reduces_four_alerts_to_one_incident():
    engine = CrossLayerCorrelationEngine(window_sec=30.0)
    raw_alerts = [
        {"timestamp": 100.0, "session_id": "S1", "src_device": "ROGUE-01", "src_ip": "10.10.20.99", "dst_device": "PLC-01", "predicted_attack": "rogue_device", "severity": "HIGH", "confidence": 0.92, "function_code": 3, "register_address": 40001},
        {"timestamp": 102.0, "session_id": "S1", "src_device": "ROGUE-01", "src_ip": "10.10.20.99", "dst_device": "PLC-01", "predicted_attack": "register_scan", "severity": "MEDIUM", "confidence": 0.91, "function_code": 3, "register_address": 40020},
        {"timestamp": 104.0, "session_id": "S1", "src_device": "ROGUE-01", "src_ip": "10.10.20.99", "dst_device": "PLC-01", "predicted_attack": "unauthorized_write", "severity": "HIGH", "confidence": 0.96, "function_code": 6, "register_address": 40009},
        {"timestamp": 107.0, "session_id": "S1", "src_device": "HMI-01", "src_ip": "10.10.20.21", "dst_device": "PLC-01", "predicted_attack": "process_manipulation", "severity": "CRITICAL", "confidence": 0.95, "function_code": 3, "register_address": 40002, "separator_pressure_bar": 56.4},
    ]
    incidents = engine.correlate(raw_alerts)
    assert len(incidents) == 1
    assert incidents[0].severity == "CRITICAL"
    assert len(incidents[0].layers_triggered) == 3
    assert incidents[0].alert_count == 4


def test_fastapi_backend_end_to_end(tmp_path: Path):
    test_db = tmp_path / "test_ot.db"
    app = create_app(db_path=test_db, auto_seed=False)
    with TestClient(app) as client:
        r_health = client.get("/health")
        assert r_health.status_code == 200
        assert r_health.json()["mode"] == "PASSIVE_ONLY_NO_BLOCKING"

        r_trig = client.post(
            "/api/lab/trigger",
            json={"scenario": "multi_stage_killchain", "target_plc": "PLC-02", "n_events": 16, "use_live_modbus": False},
        )
        assert r_trig.status_code == 200
        body = r_trig.json()
        assert body["alerts_detected"] >= 8
        assert body["incidents_created"] >= 1

        r_inc = client.get("/api/incidents")
        assert r_inc.status_code == 200
        assert len(r_inc.json()["incidents"]) >= 1

        r_metrics = client.get("/api/metrics")
        assert r_metrics.status_code == 200
        assert "xgboost" in r_metrics.json()["models"]

