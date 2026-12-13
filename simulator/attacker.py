"""OT/ICS Threat Actor & Attack Scenario Simulator (MITRE ATT&CK for ICS)."""

from __future__ import annotations

import numpy as np

from config import OT_ASSETS, PLC_IDS, UNUSUAL_FCS, VALID_REGISTERS
from simulator.plc import VirtualPLC


ROGUE_HOSTS = [
    ("ROGUE-01", "10.10.20.99"),
    ("ROGUE-02", "10.10.99.77"),
    ("ROGUE-LAPTOP", "192.168.50.14"),
]


class OTAttackSimulator:
    """Simulates realistic single-stage and multi-stage OT/ICS attack campaigns."""

    def __init__(self, seed: int = 1337):
        self.rng = np.random.default_rng(seed)

    def _build_record(
        self,
        timestamp: float,
        session_id: str,
        src_device: str,
        src_ip: str,
        plc: VirtualPLC,
        fc: int,
        reg_addr: int,
        reg_count: int,
        reg_val: int,
        payload_bytes: int,
        inter_arrival: float,
        attack_type: str,
        scenario_type: str,
    ) -> dict:
        s = plc.process.state
        return {
            "timestamp": round(timestamp, 3),
            "session_id": session_id,
            "src_device": src_device,
            "src_ip": src_ip,
            "dst_device": plc.device_id,
            "dst_ip": plc.ip,
            "unit_id": plc.unit_id,
            "function_code": int(fc),
            "register_address": int(reg_addr),
            "register_count": int(reg_count),
            "register_value": int(reg_val),
            "payload_bytes": int(payload_bytes),
            "inter_arrival_sec": round(float(inter_arrival), 4),
            "wellhead_pressure_bar": round(s.wellhead_pressure_bar, 3),
            "separator_pressure_bar": round(s.separator_pressure_bar, 3),
            "valve_position_pct": round(s.valve_position_pct, 3),
            "oil_flow_m3h": round(s.oil_flow_m3h, 3),
            "pipeline_temp_c": round(s.pipeline_temp_c, 3),
            "pump_rpm": round(s.pump_rpm, 2),
            "tank_level_pct": round(s.tank_level_pct, 3),
            "safety_interlock_active": int(s.safety_interlock_active),
            "relief_valve_open": int(s.relief_valve_open),
            "is_attack": 1,
            "attack_type": attack_type,
            "scenario_type": scenario_type,
        }

    def generate_attack_burst(
        self,
        attack_type: str,
        start_timestamp: float,
        session_id: str,
        plcs: dict[str, VirtualPLC],
        n_events: int = 12,
        target_plc_id: str | None = None,
        scenario_type: str | None = None,
    ) -> tuple[list[dict], float]:
        """Generates a realistic sequence of events for a specific OT attack category."""
        target_id = target_plc_id or str(self.rng.choice(PLC_IDS, p=[0.5, 0.3, 0.2]))
        plc = plcs[target_id]
        scenario = scenario_type or attack_type
        events: list[dict] = []
        ts = start_timestamp

        if attack_type == "unauthorized_write":
            # Either compromised SCADA historian (read-only!) or rogue IP writing critical coils/registers
            use_compromised_scada = float(self.rng.random()) < 0.6
            if use_compromised_scada:
                src_dev, src_ip = "SCADA-01", OT_ASSETS["SCADA-01"]["ip"]
            else:
                src_dev, src_ip = ROGUE_HOSTS[int(self.rng.integers(0, len(ROGUE_HOSTS)))]

            for _ in range(n_events):
                dt = float(np.clip(self.rng.normal(0.55, 0.18), 0.12, 1.4))
                ts += dt
                fc = int(self.rng.choice([5, 6, 15, 16], p=[0.2, 0.45, 0.1, 0.25]))
                reg_addr = int(self.rng.choice([40003, 40006, 40008, 40009]))
                reg_count = 1 if fc in (5, 6) else int(self.rng.choice([2, 3, 4]))
                val = int(self.rng.choice([0, 120, 620, 950, 2400]))
                plc.handle_write(reg_addr, val, authorized=False)
                plc.process.step(dt=min(dt, 1.0))
                events.append(
                    self._build_record(
                        ts, session_id, src_dev, src_ip, plc,
                        fc, reg_addr, reg_count, val,
                        payload_bytes=12 if fc in (5, 6) else 19,
                        inter_arrival=dt, attack_type="unauthorized_write", scenario_type=scenario,
                    )
                )
            plc.process.clear_tampering()

        elif attack_type == "rogue_device":
            src_dev, src_ip = ROGUE_HOSTS[int(self.rng.integers(0, len(ROGUE_HOSTS)))]
            for _ in range(n_events):
                dt = float(np.clip(self.rng.normal(0.75, 0.25), 0.15, 1.8))
                ts += dt
                fc = int(self.rng.choice([1, 3, 4], p=[0.2, 0.6, 0.2]))
                reg_addr = int(self.rng.choice(VALID_REGISTERS))
                reg_count = int(self.rng.choice([1, 2, 4, 10]))
                vals = plc.handle_read(reg_addr, min(reg_count, 4))
                plc.process.step(dt=min(dt, 1.0))
                events.append(
                    self._build_record(
                        ts, session_id, src_dev, src_ip, plc,
                        fc, reg_addr, reg_count, vals[0] if vals else 0,
                        payload_bytes=12, inter_arrival=dt,
                        attack_type="rogue_device", scenario_type=scenario,
                    )
                )

        elif attack_type == "register_scan":
            # Sweeping contiguous registers including unmapped addresses (40001 -> 40150+)
            use_rogue = float(self.rng.random()) < 0.55
            if use_rogue:
                src_dev, src_ip = ROGUE_HOSTS[0]
            else:
                src_dev, src_ip = "ENG-WS-01", OT_ASSETS["ENG-WS-01"]["ip"]

            start_reg = int(self.rng.integers(40001, 40050))
            for i in range(n_events):
                dt = float(np.clip(self.rng.normal(0.14, 0.05), 0.03, 0.35))
                ts += dt
                reg_addr = start_reg + i * int(self.rng.choice([1, 2, 5]))
                fc = int(self.rng.choice([1, 2, 3, 4], p=[0.15, 0.15, 0.5, 0.2]))
                reg_count = int(self.rng.choice([1, 8, 16, 32]))
                plc.process.step(dt=0.2)
                events.append(
                    self._build_record(
                        ts, session_id, src_dev, src_ip, plc,
                        fc, reg_addr, reg_count, 0,
                        payload_bytes=12, inter_arrival=dt,
                        attack_type="register_scan", scenario_type=scenario,
                    )
                )

        elif attack_type == "unusual_function_code":
            use_rogue = float(self.rng.random()) < 0.45
            src_dev, src_ip = (
                ROGUE_HOSTS[1] if use_rogue else ("ENG-WS-01", OT_ASSETS["ENG-WS-01"]["ip"])
            )
            for _ in range(n_events):
                dt = float(np.clip(self.rng.normal(0.65, 0.2), 0.15, 1.5))
                ts += dt
                fc = int(self.rng.choice(sorted(UNUSUAL_FCS)))
                reg_addr = int(self.rng.choice([40001, 40008, 40010, 40099]))
                reg_count = int(self.rng.choice([1, 2, 6]))
                plc.process.step(dt=0.4)
                events.append(
                    self._build_record(
                        ts, session_id, src_dev, src_ip, plc,
                        fc, reg_addr, reg_count, int(self.rng.integers(0, 255)),
                        payload_bytes=int(self.rng.choice([14, 18, 24, 32])),
                        inter_arrival=dt,
                        attack_type="unusual_function_code", scenario_type=scenario,
                    )
                )

        elif attack_type == "command_flood":
            use_rogue = float(self.rng.random()) < 0.5
            src_dev, src_ip = (
                ROGUE_HOSTS[0] if use_rogue else ("HMI-01", OT_ASSETS["HMI-01"]["ip"])
            )
            for _ in range(n_events):
                dt = float(np.clip(self.rng.normal(0.025, 0.012), 0.005, 0.07))
                ts += dt
                fc = int(self.rng.choice([3, 4, 6], p=[0.6, 0.25, 0.15]))
                reg_addr = int(self.rng.choice(VALID_REGISTERS[:6]))
                reg_count = int(self.rng.choice([10, 20, 40, 60]))
                plc.process.step(dt=0.05)
                events.append(
                    self._build_record(
                        ts, session_id, src_dev, src_ip, plc,
                        fc, reg_addr, reg_count, int(self.rng.integers(100, 900)),
                        payload_bytes=int(self.rng.choice([12, 28, 48, 64])),
                        inter_arrival=dt,
                        attack_type="command_flood", scenario_type=scenario,
                    )
                )

        elif attack_type == "process_manipulation":
            # Subtle network appearance (sometimes even from HMI-01!) but severe physical manipulation
            mode = str(self.rng.choice(["overpressure", "valve_spoof", "runaway_pump"]))
            plc.process.inject_process_attack(mode=mode, intensity=float(self.rng.uniform(0.95, 1.45)))
            src_dev, src_ip = "HMI-01", OT_ASSETS["HMI-01"]["ip"]
            # Warm up physics for 3 steps so physical deviation is unmistakably developing
            for _ in range(3):
                plc.process.step(dt=1.0)
            for _ in range(n_events):
                dt = float(np.clip(self.rng.normal(0.95, 0.15), 0.5, 1.5))
                ts += dt
                plc.process.step(dt=1.0)
                fc = int(self.rng.choice([3, 6], p=[0.65, 0.35]))
                reg_addr = int(self.rng.choice([40002, 40003, 40005, 40006]))
                val = int(round(plc.process.state.separator_pressure_bar * 10))
                events.append(
                    self._build_record(
                        ts, session_id, src_dev, src_ip, plc,
                        fc, reg_addr, 1, val,
                        payload_bytes=12, inter_arrival=dt,
                        attack_type="process_manipulation", scenario_type=scenario,
                    )
                )
            plc.process.clear_tampering()

        return events, ts

    def generate_multi_stage_killchain(
        self,
        start_timestamp: float,
        session_id: str,
        plcs: dict[str, VirtualPLC],
        target_plc_id: str = "PLC-01",
    ) -> tuple[list[dict], float]:
        """Generates the signature cross-layer OT kill chain for correlation testing & live demo.

        Stage 1: Rogue device connects to target PLC (rogue_device)
        Stage 2: Rogue device sweeps Modbus holding registers (register_scan)
        Stage 3: Rogue device sends unauthorized writes disabling interlock / forcing valve (unauthorized_write)
        Stage 4: Separator pressure, temperature & flow deviate beyond safety envelope (process_manipulation)
        """
        plc = plcs[target_plc_id]
        src_dev, src_ip = "ROGUE-01", "10.10.20.99"
        events: list[dict] = []
        ts = start_timestamp

        # Stage 1: Rogue device initial connection & reads
        for _ in range(4):
            dt = float(self.rng.uniform(0.4, 0.8))
            ts += dt
            plc.process.step(dt=dt)
            events.append(
                self._build_record(
                    ts, session_id, src_dev, src_ip, plc,
                    fc=3, reg_addr=40001, reg_count=4,
                    reg_val=int(round(plc.process.state.wellhead_pressure_bar * 10)),
                    payload_bytes=12, inter_arrival=dt,
                    attack_type="rogue_device", scenario_type="multi_stage_killchain",
                )
            )

        # Stage 2: Register reconnaissance scan
        for i in range(6):
            dt = float(self.rng.uniform(0.08, 0.18))
            ts += dt
            plc.process.step(dt=0.2)
            events.append(
                self._build_record(
                    ts, session_id, src_dev, src_ip, plc,
                    fc=3, reg_addr=40001 + i * 5, reg_count=8, reg_val=0,
                    payload_bytes=12, inter_arrival=dt,
                    attack_type="register_scan", scenario_type="multi_stage_killchain",
                )
            )

        # Stage 3: Unauthorized writes to safety interlock & discharge valve
        plc.process.inject_process_attack(mode="overpressure", intensity=1.35)
        for reg, val in [(40009, 0), (40003, 100), (40006, 2380), (40008, 650)]:
            dt = float(self.rng.uniform(0.25, 0.55))
            ts += dt
            plc.handle_write(reg, val, authorized=False)
            plc.process.step(dt=1.0)
            events.append(
                self._build_record(
                    ts, session_id, src_dev, src_ip, plc,
                    fc=6, reg_addr=reg, reg_count=1, reg_val=val,
                    payload_bytes=12, inter_arrival=dt,
                    attack_type="unauthorized_write", scenario_type="multi_stage_killchain",
                )
            )

        # Stage 4: Physical process deviation observed across HMI/SCADA polling!
        for _ in range(8):
            dt = float(self.rng.uniform(0.85, 1.15))
            ts += dt
            plc.process.step(dt=1.2)
            events.append(
                self._build_record(
                    ts, session_id, "HMI-01", OT_ASSETS["HMI-01"]["ip"], plc,
                    fc=3, reg_addr=40002, reg_count=6,
                    reg_val=int(round(plc.process.state.separator_pressure_bar * 10)),
                    payload_bytes=12, inter_arrival=dt,
                    attack_type="process_manipulation", scenario_type="multi_stage_killchain",
                )
            )

        plc.process.clear_tampering()
        return events, ts

