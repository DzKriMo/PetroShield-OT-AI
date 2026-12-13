"""Interactive Oil & Gas OT/ICS Live Simulation Lab.

Combines:
- Real PyModbus TCP PLC Server (optional live socket mode on 127.0.0.1:5020)
- Coupled Oil & Gas separator/pipeline physical process loop
- One-click scenario injection (Normal, Register Scan, Unauthorized Write,
  Rogue Device, Unusual FC, Command Flood, Process Manipulation, or
  Full Multi-Stage Kill Chain)
- Automatic Scapy `.pcap` artifact export for every triggered lab scenario
"""

from __future__ import annotations

import time
from pathlib import Path
from typing import Any

from config import OT_ASSETS, PLC_IDS, RAW_DIR
from monitoring.packet_capture import parse_pcap_passive, write_events_to_pcap
from simulator.attacker import OTAttackSimulator
from simulator.hmi import AuthorizedTrafficGenerator
from simulator.plc import LivePyModbusPLCServer, VirtualPLC
from simulator.process import OilGasProcessSimulator


class InteractiveOTLab:
    """Stateful live Oil & Gas OT/ICS lab environment for demonstrations and testing."""

    def __init__(self, seed: int = 2026, modbus_port: int = 5020):
        self.seed = seed
        self.modbus_port = modbus_port
        self.plcs: dict[str, VirtualPLC] = {}
        for idx, plc_id in enumerate(PLC_IDS):
            proc = OilGasProcessSimulator(seed=seed + idx * 19)
            proc.reset(seed=seed + idx * 19)
            self.plcs[plc_id] = VirtualPLC(plc_id, proc)

        self.hmi_gen = AuthorizedTrafficGenerator(seed=seed + 7)
        self.atk_gen = OTAttackSimulator(seed=seed + 13)
        self.live_plc_server = LivePyModbusPLCServer(
            host="127.0.0.1",
            port=modbus_port,
            process_sim=self.plcs["PLC-01"].process,
        )
        self._scenario_counter = 0

    def start_live_modbus_plc(self) -> dict[str, Any]:
        """Starts the real PyModbus TCP server on localhost and verifies a live FC 03 read."""
        started = self.live_plc_server.start()
        regs = []
        if started:
            self.live_plc_server.update_live_registers()
            regs = self.live_plc_server.read_holding_registers_via_client(address=0, count=8)
        return {
            "running": self.live_plc_server.running,
            "host": self.live_plc_server.host,
            "port": self.live_plc_server.port,
            "sample_holding_registers": regs,
            "error": self.live_plc_server.last_error,
        }

    def run_scenario(
        self,
        scenario: str = "multi_stage_killchain",
        target_plc: str = "PLC-01",
        n_events: int = 16,
        export_pcap: bool = True,
        use_live_modbus: bool = False,
    ) -> dict[str, Any]:
        """Executes a live OT lab scenario and returns raw OT events + optional PCAP path."""
        self._scenario_counter += 1
        session_id = f"LIVE-{int(time.time())}-{self._scenario_counter:02d}-{scenario}"
        ts = time.time()
        events: list[dict[str, Any]] = []

        if target_plc not in self.plcs:
            target_plc = "PLC-01"

        # Always include a few baseline normal polling packets first for realistic context
        for _ in range(5):
            ev = self.hmi_gen.generate_normal_event(ts, session_id, self.plcs)
            ts += ev["inter_arrival_sec"]
            events.append(ev)

        if scenario == "normal":
            for _ in range(n_events):
                ev = self.hmi_gen.generate_normal_event(ts, session_id, self.plcs)
                ts += ev["inter_arrival_sec"]
                events.append(ev)
        elif scenario == "multi_stage_killchain":
            atk_events, ts = self.atk_gen.generate_multi_stage_killchain(
                start_timestamp=ts,
                session_id=session_id,
                plcs=self.plcs,
                target_plc_id=target_plc,
            )
            events.extend(atk_events)
        else:
            atk_events, ts = self.atk_gen.generate_attack_burst(
                attack_type=scenario,
                start_timestamp=ts,
                session_id=session_id,
                plcs=self.plcs,
                n_events=n_events,
                target_plc_id=target_plc,
                scenario_type=scenario,
            )
            events.extend(atk_events)

        # Optional: mirror latest state into live PyModbus TCP server & execute real socket transaction
        live_modbus_regs = None
        if use_live_modbus:
            if not self.live_plc_server.running:
                self.live_plc_server.start()
            if self.live_plc_server.running:
                self.live_plc_server.update_live_registers()
                live_modbus_regs = self.live_plc_server.read_holding_registers_via_client(0, 8)

        pcap_file = None
        if export_pcap and events:
            pcap_path = RAW_DIR / f"{session_id}.pcap"
            write_events_to_pcap(events, pcap_path)
            pcap_file = str(pcap_path)

        return {
            "session_id": session_id,
            "scenario": scenario,
            "target_plc": target_plc,
            "event_count": len(events),
            "events": events,
            "pcap_path": pcap_file,
            "live_modbus_registers": live_modbus_regs,
            "plc_snapshot": self.plcs[target_plc].process.state.to_dict(),
        }

    def replay_pcap_file(self, pcap_path: Path | str) -> list[dict[str, Any]]:
        """Passively parses a captured Modbus TCP `.pcap` file via Scapy."""
        return parse_pcap_passive(pcap_path, session_id=f"PCAP-{Path(pcap_path).stem}")

    def get_current_telemetry(self) -> dict[str, dict[str, Any]]:
        return {
            plc_id: {
                "meta": OT_ASSETS[plc_id],
                "state": plc.process.state.to_dict(),
                "registers": plc.sync_from_process(),
            }
            for plc_id, plc in self.plcs.items()
        }

