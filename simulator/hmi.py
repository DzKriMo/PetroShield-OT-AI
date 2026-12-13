"""Authorized HMI, SCADA Historian, and Engineering Workstation Traffic Generator."""

from __future__ import annotations

import numpy as np

from config import OT_ASSETS, PLC_IDS, VALID_REGISTERS
from simulator.plc import VirtualPLC


class AuthorizedTrafficGenerator:
    """Generates realistic normal OT/ICS Modbus TCP requests from legitimate hosts."""

    def __init__(self, seed: int = 42):
        self.rng = np.random.default_rng(seed)

    def generate_normal_event(
        self,
        timestamp: float,
        session_id: str,
        plcs: dict[str, VirtualPLC],
        prev_interval: float = 1.0,
    ) -> dict:
        """Generates one realistic authorized Modbus transaction & process snapshot."""
        # Realistic traffic mix:
        # 55% HMI periodic polling, 32% SCADA historian reads, 8% HMI authorized setpoint write, 5% Eng WS diagnostics
        actor_roll = float(self.rng.random())
        target_plc_id = str(self.rng.choice(PLC_IDS, p=[0.45, 0.35, 0.20]))
        plc = plcs[target_plc_id]

        if actor_roll < 0.55:
            src_id = "HMI-01"
            fc = int(self.rng.choice([3, 4], p=[0.80, 0.20]))
            reg_addr = int(self.rng.choice(VALID_REGISTERS[:7]))
            reg_count = int(self.rng.choice([1, 2, 4, 6], p=[0.30, 0.35, 0.25, 0.10]))
            vals = plc.handle_read(reg_addr, reg_count)
            write_val = vals[0] if vals else 0
            inter_arrival = float(np.clip(self.rng.normal(1.0, 0.15), 0.55, 1.80))
            payload_bytes = 12
        elif actor_roll < 0.87:
            src_id = "SCADA-01"
            fc = 3
            reg_addr = 40001
            reg_count = int(self.rng.choice([6, 7, 8], p=[0.3, 0.5, 0.2]))
            vals = plc.handle_read(reg_addr, reg_count)
            write_val = vals[0] if vals else 0
            inter_arrival = float(np.clip(self.rng.normal(2.0, 0.25), 1.20, 3.20))
            payload_bytes = 12
        elif actor_roll < 0.95:
            src_id = "HMI-01"
            fc = int(self.rng.choice([6, 16], p=[0.85, 0.15]))
            reg_addr = 40008  # Authorized pressure setpoint adjustment
            reg_count = 1 if fc == 6 else 2
            new_setpoint = float(np.clip(self.rng.normal(42.0, 0.8), 40.0, 44.0))
            write_val = int(round(new_setpoint * 10))
            plc.handle_write(reg_addr, write_val, authorized=True)
            inter_arrival = float(np.clip(self.rng.normal(1.4, 0.3), 0.7, 2.5))
            payload_bytes = 12 if fc == 6 else 17
        else:
            src_id = "ENG-WS-01"
            is_write = float(self.rng.random()) < 0.22
            if is_write:
                fc = 6
                reg_addr = 40008
                reg_count = 1
                write_val = int(round(float(np.clip(self.rng.normal(42.0, 0.5), 40.5, 43.5)) * 10))
                plc.handle_write(reg_addr, write_val, authorized=True)
                payload_bytes = 12
            else:
                fc = int(self.rng.choice([1, 3, 4], p=[0.2, 0.6, 0.2]))
                reg_addr = int(self.rng.choice(VALID_REGISTERS[:8]))
                reg_count = int(self.rng.choice([1, 2, 4]))
                vals = plc.handle_read(reg_addr, reg_count)
                write_val = vals[0] if vals else 0
                payload_bytes = 12
            inter_arrival = float(np.clip(self.rng.normal(1.6, 0.4), 0.6, 3.0))

        # Step physical process smoothly
        s = plc.process.step(dt=min(inter_arrival, 1.5))
        src_meta = OT_ASSETS[src_id]
        dst_meta = OT_ASSETS[target_plc_id]

        return {
            "timestamp": round(timestamp, 3),
            "session_id": session_id,
            "src_device": src_id,
            "src_ip": src_meta["ip"],
            "dst_device": target_plc_id,
            "dst_ip": dst_meta["ip"],
            "unit_id": dst_meta["unit_id"],
            "function_code": fc,
            "register_address": reg_addr,
            "register_count": reg_count,
            "register_value": int(write_val),
            "payload_bytes": payload_bytes,
            "inter_arrival_sec": round(inter_arrival, 4),
            "wellhead_pressure_bar": round(s.wellhead_pressure_bar, 3),
            "separator_pressure_bar": round(s.separator_pressure_bar, 3),
            "valve_position_pct": round(s.valve_position_pct, 3),
            "oil_flow_m3h": round(s.oil_flow_m3h, 3),
            "pipeline_temp_c": round(s.pipeline_temp_c, 3),
            "pump_rpm": round(s.pump_rpm, 2),
            "tank_level_pct": round(s.tank_level_pct, 3),
            "safety_interlock_active": int(s.safety_interlock_active),
            "relief_valve_open": int(s.relief_valve_open),
            "is_attack": 0,
            "attack_type": "normal",
            "scenario_type": "normal",
        }

