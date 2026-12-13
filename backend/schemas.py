"""Pydantic request/response schemas for the OT/ICS Security API."""

from __future__ import annotations

from typing import Any
from pydantic import BaseModel, Field


class OTEventInput(BaseModel):
    timestamp: float
    session_id: str = "live_api"
    src_device: str = "UNKNOWN"
    src_ip: str
    dst_device: str = "PLC-01"
    dst_ip: str = "10.10.10.11"
    unit_id: int = 1
    function_code: int = 3
    register_address: int = 40001
    register_count: int = 1
    register_value: int = 0
    payload_bytes: int = 12
    inter_arrival_sec: float = 1.0
    wellhead_pressure_bar: float = 62.0
    separator_pressure_bar: float = 42.0
    valve_position_pct: float = 55.0
    oil_flow_m3h: float = 125.0
    pipeline_temp_c: float = 58.0
    pump_rpm: float = 1800.0
    tank_level_pct: float = 62.0
    safety_interlock_active: int = 1
    relief_valve_open: int = 0


class IngestRequest(BaseModel):
    events: list[OTEventInput]


class TriggerScenarioRequest(BaseModel):
    scenario: str = Field(
        default="multi_stage_killchain",
        description="Scenario name: normal, unauthorized_write, rogue_device, register_scan, unusual_function_code, command_flood, process_manipulation, multi_stage_killchain",
    )
    target_plc: str = Field(default="PLC-01")
    n_events: int = Field(default=16, ge=4, le=80)
    use_live_modbus: bool = Field(default=False)


class IncidentStatusUpdate(BaseModel):
    status: str = Field(..., pattern="^(OPEN|INVESTIGATING|RESOLVED|FALSE_POSITIVE)$")


class ReplayPcapRequest(BaseModel):
    pcap_filename: str = "oil_gas_killchain_demo.pcap"

