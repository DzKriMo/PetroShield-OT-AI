"""Coupled Oil & Gas 3-Phase Separator & Export Pipeline Physical Process Simulator.

Models realistic continuous process variables under proportional-integral-like
control so that normal operations obey physical conservation relationships
(e.g., oil flow tracks valve opening and pressure differential), while physical
attacks or unauthorized PLC writes induce realistic process deviations and
physics residual anomalies.
"""

from dataclasses import dataclass, asdict
import numpy as np


@dataclass
class ProcessState:
    wellhead_pressure_bar: float = 62.0
    separator_pressure_bar: float = 42.0
    valve_position_pct: float = 55.0
    oil_flow_m3h: float = 125.0
    pipeline_temp_c: float = 58.0
    pump_rpm: float = 1800.0
    tank_level_pct: float = 62.0
    pressure_setpoint_bar: float = 42.0
    safety_interlock_active: int = 1
    relief_valve_open: int = 0

    def to_dict(self) -> dict:
        return asdict(self)


class OilGasProcessSimulator:
    """Simulates discrete-time physics of an Oil & Gas separator & export pipeline."""

    def __init__(self, seed: int = 42):
        self.rng = np.random.default_rng(seed)
        self.state = ProcessState()
        self._step_count = 0
        # Active physical fault / attack overrides
        self._forced_valve: float | None = None
        self._forced_pump_rpm: float | None = None
        self._pressure_drift: float = 0.0
        self._temp_drift: float = 0.0
        self._sensor_spoof_flow: float | None = None

    def reset(self, seed: int | None = None) -> ProcessState:
        if seed is not None:
            self.rng = np.random.default_rng(seed)
        self.state = ProcessState(
            wellhead_pressure_bar=float(self.rng.normal(62.0, 0.8)),
            separator_pressure_bar=float(self.rng.normal(42.0, 0.5)),
            valve_position_pct=float(self.rng.normal(55.0, 1.2)),
            oil_flow_m3h=float(self.rng.normal(125.0, 2.0)),
            pipeline_temp_c=float(self.rng.normal(58.0, 0.6)),
            pump_rpm=float(self.rng.normal(1800.0, 15.0)),
            tank_level_pct=float(self.rng.normal(62.0, 1.5)),
            pressure_setpoint_bar=42.0,
            safety_interlock_active=1,
            relief_valve_open=0,
        )
        self._step_count = 0
        self.clear_tampering()
        return self.state

    def clear_tampering(self) -> None:
        self._forced_valve = None
        self._forced_pump_rpm = None
        self._pressure_drift = 0.0
        self._temp_drift = 0.0
        self._sensor_spoof_flow = None
        self.state.safety_interlock_active = 1

    def apply_authorized_setpoint(self, setpoint_bar: float) -> None:
        """Applies a bounded, authorized operator pressure setpoint adjustment."""
        self.state.pressure_setpoint_bar = float(np.clip(setpoint_bar, 39.0, 45.0))

    def inject_process_attack(
        self,
        mode: str = "overpressure",
        intensity: float = 1.0,
    ) -> None:
        """Injects a physical control attack or unsafe actuator state."""
        if mode == "overpressure":
            # Force discharge valve nearly shut & disable interlock while pump speeds up
            self._forced_valve = float(np.clip(14.0 / max(intensity, 0.5), 5.0, 22.0))
            self._forced_pump_rpm = float(2150.0 + 180.0 * intensity)
            self._pressure_drift = 2.4 * intensity
            self._temp_drift = 1.6 * intensity
            self.state.safety_interlock_active = 0
        elif mode == "valve_spoof":
            # Valve physically slammed open/closed while reporting inconsistent flow
            self._forced_valve = 92.0
            self._forced_pump_rpm = 2280.0
            self._sensor_spoof_flow = 52.0  # Decouples physical valve-flow conservation
            self._temp_drift = 1.1 * intensity
        elif mode == "runaway_pump":
            self._forced_pump_rpm = float(2350.0 + 150.0 * intensity)
            self._pressure_drift = 1.8 * intensity
            self._temp_drift = 2.2 * intensity
        elif mode == "slow_drift":
            # Stealthy gradual drift in separator pressure and temperature
            self._pressure_drift = 0.85 * intensity
            self._temp_drift = 0.75 * intensity

    def step(self, dt: float = 1.0) -> ProcessState:
        """Advances the physical plant by dt seconds."""
        self._step_count += 1
        s = self.state

        # Subtle slow natural reservoir oscillation (normal operational variation)
        diurnal = 0.7 * np.sin(self._step_count / 35.0)
        s.wellhead_pressure_bar = float(
            np.clip(
                0.92 * s.wellhead_pressure_bar
                + 0.08 * (62.0 + diurnal)
                + self.rng.normal(0.0, 0.35),
                42.0,
                88.0,
            )
        )

        # Control loop for discharge valve unless tampered
        if self._forced_valve is not None:
            s.valve_position_pct = float(
                np.clip(
                    0.5 * s.valve_position_pct + 0.5 * self._forced_valve + self.rng.normal(0.0, 0.8),
                    0.0,
                    100.0,
                )
            )
        else:
            # Proportional control keeping separator pressure near setpoint
            err = s.separator_pressure_bar - s.pressure_setpoint_bar
            target_valve = 55.0 + 2.8 * err
            s.valve_position_pct = float(
                np.clip(
                    0.80 * s.valve_position_pct + 0.20 * target_valve + self.rng.normal(0.0, 0.55),
                    25.0,
                    85.0,
                )
            )

        # Pump speed regulation unless tampered
        if self._forced_pump_rpm is not None:
            s.pump_rpm = float(
                np.clip(
                    0.55 * s.pump_rpm + 0.45 * self._forced_pump_rpm + self.rng.normal(0.0, 12.0),
                    1000.0,
                    2700.0,
                )
            )
        else:
            target_rpm = 1800.0 + 8.0 * (s.valve_position_pct - 55.0)
            s.pump_rpm = float(
                np.clip(
                    0.85 * s.pump_rpm + 0.15 * target_rpm + self.rng.normal(0.0, 9.0),
                    1550.0,
                    2050.0,
                )
            )

        # Separator pressure dynamics: rises when inflow > outflow (low valve) or high pump/drift
        valve_relief_effect = -0.18 * (s.valve_position_pct - 55.0)
        inflow_effect = 0.12 * (s.wellhead_pressure_bar - 62.0)
        reversion = -0.22 * (s.separator_pressure_bar - s.pressure_setpoint_bar)
        s.separator_pressure_bar = float(
            np.clip(
                s.separator_pressure_bar
                + (reversion + valve_relief_effect + inflow_effect + self._pressure_drift) * min(dt, 2.0) * 0.45
                + self.rng.normal(0.0, 0.32),
                24.0,
                78.0,
            )
        )

        # Relief valve opens automatically only if safety interlock is still active and pressure > 52 bar
        if s.safety_interlock_active == 1 and s.separator_pressure_bar > 52.0:
            s.relief_valve_open = 1
            s.separator_pressure_bar -= 1.8
        else:
            s.relief_valve_open = 1 if s.separator_pressure_bar > 62.0 else 0

        # Coupled physical oil flow equation: proportional to valve opening, pump RPM, and separator pressure
        expected_flow = 125.0 * (s.valve_position_pct / 55.0) * (s.pump_rpm / 1800.0) * (
            (s.separator_pressure_bar / 42.0) ** 0.35
        )
        if self._sensor_spoof_flow is not None:
            s.oil_flow_m3h = float(np.clip(self._sensor_spoof_flow + self.rng.normal(0.0, 2.5), 10.0, 240.0))
        else:
            s.oil_flow_m3h = float(
                np.clip(
                    0.75 * s.oil_flow_m3h + 0.25 * expected_flow + self.rng.normal(0.0, 1.4),
                    15.0,
                    240.0,
                )
            )

        # Pipeline temperature tracks compression work (pump RPM & pressure) + drift
        target_temp = 58.0 + 0.014 * (s.pump_rpm - 1800.0) + 0.35 * (s.separator_pressure_bar - 42.0)
        s.pipeline_temp_c = float(
            np.clip(
                0.85 * s.pipeline_temp_c + 0.15 * target_temp + self._temp_drift * 0.4 + self.rng.normal(0.0, 0.35),
                35.0,
                98.0,
            )
        )

        # Tank level slowly integrates net flow difference
        net_flow = (s.oil_flow_m3h - 125.0) * 0.015
        s.tank_level_pct = float(
            np.clip(
                s.tank_level_pct + net_flow - 0.03 * (s.tank_level_pct - 62.0) + self.rng.normal(0.0, 0.25),
                10.0,
                98.0,
            )
        )

        return s

    @staticmethod
    def compute_physics_residual(
        valve_position_pct: float,
        pump_rpm: float,
        separator_pressure_bar: float,
        oil_flow_m3h: float,
    ) -> float:
        """Measures discrepancy between measured flow and physically expected flow (m3/h)."""
        expected_flow = 125.0 * (max(valve_position_pct, 1.0) / 55.0) * (max(pump_rpm, 100.0) / 1800.0) * (
            (max(separator_pressure_bar, 5.0) / 42.0) ** 0.35
        )
        return float(abs(oil_flow_m3h - expected_flow))

