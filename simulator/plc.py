"""Modbus TCP PLC Simulator using PyModbus (Live Server + Virtual PLC Datastore).

Supports:
1. A fast in-memory VirtualPLC for deterministic synthetic dataset generation.
2. A real asynchronous PyModbus TCP Server (localhost:5020+) for the live jury lab
   demonstration where real Modbus TCP packets are exchanged and inspected passively.
"""

from __future__ import annotations

import asyncio
import threading
from typing import Any

from config import OT_ASSETS, REGISTER_MAP
from simulator.process import OilGasProcessSimulator, ProcessState


class VirtualPLC:
    """Represents a Level-1 Oil & Gas PLC backed by physical process registers."""

    def __init__(self, device_id: str, process_sim: OilGasProcessSimulator):
        self.device_id = device_id
        self.meta = OT_ASSETS[device_id]
        self.ip = self.meta["ip"]
        self.unit_id = self.meta["unit_id"]
        self.process = process_sim
        self.holding_registers: dict[int, int] = {}
        self.sync_from_process()

    def sync_from_process(self) -> dict[int, int]:
        """Encodes physical floating-point measurements into 16-bit Modbus registers (x10 scale)."""
        s: ProcessState = self.process.state
        self.holding_registers = {
            40001: int(round(s.wellhead_pressure_bar * 10)),
            40002: int(round(s.separator_pressure_bar * 10)),
            40003: int(round(s.valve_position_pct * 10)),
            40004: int(round(s.oil_flow_m3h * 10)),
            40005: int(round(s.pipeline_temp_c * 10)),
            40006: int(round(s.pump_rpm)),
            40007: int(round(s.tank_level_pct * 10)),
            40008: int(round(s.pressure_setpoint_bar * 10)),
            40009: int(s.safety_interlock_active),
            40010: int(s.relief_valve_open),
        }
        return self.holding_registers

    def handle_read(self, start_reg: int, count: int = 1) -> list[int]:
        self.sync_from_process()
        return [self.holding_registers.get(start_reg + i, 0) for i in range(count)]

    def handle_write(self, reg: int, value: int, authorized: bool = True) -> bool:
        """Applies a Modbus register write and reflects critical writes onto the physical process."""
        self.holding_registers[reg] = int(value)
        if reg == 40008:  # Pressure setpoint
            sp = value / 10.0
            if authorized:
                self.process.apply_authorized_setpoint(sp)
            else:
                self.process.state.pressure_setpoint_bar = sp
        elif reg == 40003 and not authorized:
            # Unauthorized valve write forces actuator override
            self.process.inject_process_attack(mode="overpressure", intensity=1.0)
        elif reg == 40009 and value == 0:
            # Disabling safety interlock
            self.process.state.safety_interlock_active = 0
        return True


class LivePyModbusPLCServer:
    """Runs a real PyModbus TCP server in a background thread for the interactive OT Lab."""

    def __init__(self, host: str = "127.0.0.1", port: int = 5020, process_sim: OilGasProcessSimulator | None = None):
        self.host = host
        self.port = port
        self.process = process_sim or OilGasProcessSimulator(seed=42)
        self.virtual_plc = VirtualPLC("PLC-01", self.process)
        self._thread: threading.Thread | None = None
        self._loop: asyncio.AbstractEventLoop | None = None
        self._stop_event: asyncio.Event | None = None
        self.running = False
        self.last_error: str | None = None
        self._context: Any = None

    def _build_context(self):
        from pymodbus.datastore import (
            ModbusDeviceContext,
            ModbusSequentialDataBlock,
            ModbusServerContext,
        )

        self.virtual_plc.sync_from_process()
        # PyModbus 3.16 uses 1-based address in ModbusSequentialDataBlock (address-1 => PDU offset 0)
        init_vals = [self.virtual_plc.holding_registers.get(40001 + i, 0) for i in range(20)]
        hr_block = ModbusSequentialDataBlock(1, init_vals)
        device_ctx = ModbusDeviceContext(
            di=ModbusSequentialDataBlock(1, [0] * 20),
            co=ModbusSequentialDataBlock(1, [1, 0] + [0] * 18),
            hr=hr_block,
            ir=ModbusSequentialDataBlock(1, init_vals),
        )
        self._context = ModbusServerContext(devices=device_ctx, single=True)
        return self._context

    def update_live_registers(self) -> None:
        """Pushes current physical process measurements into the live PyModbus datastore."""
        if self._context is None or self._loop is None or not self.running:
            return
        self.virtual_plc.sync_from_process()
        vals = [self.virtual_plc.holding_registers.get(40001 + i, 0) for i in range(10)]
        fut = asyncio.run_coroutine_threadsafe(
            self._context.async_setValues(1, 3, 0, vals),
            self._loop,
        )
        fut.result(timeout=2.0)

    def start(self) -> bool:
        if self.running:
            return True

        ready = threading.Event()

        def _runner():
            from pymodbus.server import StartAsyncTcpServer

            self._loop = asyncio.new_event_loop()
            asyncio.set_event_loop(self._loop)
            self._stop_event = asyncio.Event()

            async def _serve():
                try:
                    context = self._build_context()
                    self.running = True
                    # Signal readiness shortly after scheduling server bind
                    self._loop.call_later(0.15, ready.set)
                    await StartAsyncTcpServer(context=context, address=(self.host, self.port))
                except Exception as exc:
                    self.last_error = str(exc)
                    self.running = False
                    ready.set()

            try:
                self._loop.run_until_complete(_serve())
            except Exception as exc:
                self.last_error = str(exc)
            finally:
                self.running = False

        self._thread = threading.Thread(target=_runner, daemon=True, name=f"PyModbus-PLC-{self.port}")
        self._thread.start()
        ready.wait(timeout=3.0)
        return self.running

    def read_holding_registers_via_client(self, address: int = 0, count: int = 8) -> list[int]:
        """Performs a real Modbus TCP FC 03 read against the live PyModbus PLC server."""
        from pymodbus.client import ModbusTcpClient

        client = ModbusTcpClient(self.host, port=self.port, timeout=2.0)
        try:
            if not client.connect():
                return []
            resp = client.read_holding_registers(address=address, count=count)
            if resp.isError():
                return []
            return list(resp.registers)
        finally:
            client.close()

    def write_register_via_client(self, address: int, value: int) -> bool:
        """Performs a real Modbus TCP FC 06 write against the live PyModbus PLC server."""
        from pymodbus.client import ModbusTcpClient

        client = ModbusTcpClient(self.host, port=self.port, timeout=2.0)
        try:
            if not client.connect():
                return False
            resp = client.write_register(address=address, value=int(value))
            return not resp.isError()
        finally:
            client.close()


def register_name(register_addr: int) -> str:
    return REGISTER_MAP.get(register_addr, f"reg_{register_addr}")
