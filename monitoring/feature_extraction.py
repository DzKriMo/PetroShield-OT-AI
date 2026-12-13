"""Behavioral & Physical Process Feature Extraction for OT/ICS Modbus TCP Events.

Computes network, Modbus protocol, rolling-window behavioral, and physical
process features consistently across both batch synthetic datasets and live
real-time event streams.
"""

from __future__ import annotations

import numpy as np
import pandas as pd

from config import (
    AUTHORIZED_WRITERS,
    KNOWN_IPS,
    NORMAL_WRITE_FCS,
    PLC_IPS,
    PROCESS_NOMINAL,
    PROCESS_SAFETY_LIMITS,
    UNUSUAL_FCS,
    VALID_REGISTERS,
)
from simulator.process import OilGasProcessSimulator

VALID_REG_SET = set(VALID_REGISTERS)

MODEL_FEATURE_COLUMNS = [
    # Protocol & network features
    "function_code",
    "is_write_fc",
    "is_unusual_fc",
    "register_address",
    "register_out_of_map",
    "register_count",
    "payload_bytes",
    "inter_arrival_sec",
    "is_unknown_src_ip",
    "is_unauthorized_writer",
    "is_known_plc_dst",
    # Rolling behavioral features (per session & source host)
    "req_rate_window",
    "rolling_iat_mean",
    "rolling_iat_std",
    "rolling_unique_regs",
    "rolling_write_ratio",
    "rolling_reg_jump",
    # Physical process measurements & derived physics anomalies
    "wellhead_pressure_bar",
    "separator_pressure_bar",
    "valve_position_pct",
    "oil_flow_m3h",
    "pipeline_temp_c",
    "pump_rpm",
    "tank_level_pct",
    "safety_interlock_active",
    "relief_valve_open",
    "pressure_zscore",
    "temp_zscore",
    "flow_zscore",
    "valve_zscore",
    "pump_zscore",
    "physics_flow_residual",
    "process_max_zscore",
    "safety_limit_breach_count",
]

FEATURE_HUMAN_LABELS = {
    "function_code": "Modbus Function Code",
    "is_write_fc": "Modbus Write Operation",
    "is_unusual_fc": "Rare / Diagnostic Function Code",
    "register_address": "Target Register Address",
    "register_out_of_map": "Out-of-Map Register Access",
    "register_count": "Requested Register Count",
    "payload_bytes": "Modbus Payload Size (bytes)",
    "inter_arrival_sec": "Packet Inter-Arrival Time (s)",
    "is_unknown_src_ip": "Unrecognized Source IP on OT Subnet",
    "is_unauthorized_writer": "Unauthorized Host Issuing PLC Write",
    "is_known_plc_dst": "Target Is Level-1 PLC",
    "req_rate_window": "Burst Request Rate (req/s)",
    "rolling_iat_mean": "Rolling Mean Inter-Arrival Time (s)",
    "rolling_iat_std": "Rolling Inter-Arrival Jitter (s)",
    "rolling_unique_regs": "Unique Registers Touched (Window)",
    "rolling_write_ratio": "Rolling Write Ratio",
    "rolling_reg_jump": "Register Address Sweep Step",
    "wellhead_pressure_bar": "Wellhead Pressure (bar)",
    "separator_pressure_bar": "Separator Pressure (bar)",
    "valve_position_pct": "Discharge Valve Position (%)",
    "oil_flow_m3h": "Export Oil Flow (m3/h)",
    "pipeline_temp_c": "Pipeline Temperature (C)",
    "pump_rpm": "Booster Pump Speed (RPM)",
    "tank_level_pct": "Storage Tank Level (%)",
    "safety_interlock_active": "Safety Interlock Status",
    "relief_valve_open": "Emergency Relief Valve Open",
    "pressure_zscore": "Separator Pressure Deviation (sigma)",
    "temp_zscore": "Pipeline Temp Deviation (sigma)",
    "flow_zscore": "Oil Flow Deviation (sigma)",
    "valve_zscore": "Valve Position Deviation (sigma)",
    "pump_zscore": "Pump RPM Deviation (sigma)",
    "physics_flow_residual": "Valve-Flow Physics Residual (m3/h)",
    "process_max_zscore": "Max Physical Process Deviation (sigma)",
    "safety_limit_breach_count": "Safety Envelope Breaches Count",
}


def extract_features(df: pd.DataFrame, window: int = 8) -> pd.DataFrame:
    """Enriches raw OT/ICS event rows with behavioral and physical features.

    Strictly operates within each `session_id` to guarantee zero temporal
    leakage across independent sessions.
    """
    out = df.copy()
    if out.empty:
        for col in MODEL_FEATURE_COLUMNS:
            out[col] = pd.Series(dtype=float)
        return out

    out = out.sort_values(["session_id", "timestamp"]).reset_index(drop=True)

    # 1. Protocol & Identity Indicators
    out["is_write_fc"] = out["function_code"].isin(NORMAL_WRITE_FCS).astype(int)
    out["is_unusual_fc"] = out["function_code"].isin(UNUSUAL_FCS).astype(int)
    out["register_out_of_map"] = (~out["register_address"].isin(VALID_REG_SET)).astype(int)
    out["is_unknown_src_ip"] = (~out["src_ip"].isin(KNOWN_IPS)).astype(int)
    out["is_unauthorized_writer"] = (
        (out["is_write_fc"] == 1) & (~out["src_ip"].isin(AUTHORIZED_WRITERS))
    ).astype(int)
    out["is_known_plc_dst"] = out["dst_ip"].isin(PLC_IPS).astype(int)

    # 2. Rolling-Window Behavioral Features per (session_id, src_ip)
    req_rates = np.zeros(len(out), dtype=float)
    iat_means = np.zeros(len(out), dtype=float)
    iat_stds = np.zeros(len(out), dtype=float)
    unique_regs = np.zeros(len(out), dtype=float)
    write_ratios = np.zeros(len(out), dtype=float)
    reg_jumps = np.zeros(len(out), dtype=float)

    for _, idx in out.groupby(["session_id", "src_ip"], sort=False).groups.items():
        pos = np.asarray(idx)
        iats = out.loc[pos, "inter_arrival_sec"].to_numpy(dtype=float)
        regs = out.loc[pos, "register_address"].to_numpy(dtype=int)
        writes = out.loc[pos, "is_write_fc"].to_numpy(dtype=float)

        for k in range(len(pos)):
            lo = max(0, k - window + 1)
            win_iats = iats[lo : k + 1]
            win_regs = regs[lo : k + 1]
            win_writes = writes[lo : k + 1]

            mean_iat = float(np.mean(win_iats))
            std_iat = float(np.std(win_iats)) if len(win_iats) > 1 else 0.0
            rate = 1.0 / max(mean_iat, 0.005)
            u_regs = float(len(set(win_regs.tolist())))
            w_ratio = float(np.mean(win_writes))
            if len(win_regs) > 1:
                jumps = np.abs(np.diff(win_regs))
                mean_jump = float(np.mean(jumps))
            else:
                mean_jump = 0.0

            g_idx = pos[k]
            req_rates[g_idx] = min(rate, 250.0)
            iat_means[g_idx] = mean_iat
            iat_stds[g_idx] = std_iat
            unique_regs[g_idx] = u_regs
            write_ratios[g_idx] = w_ratio
            reg_jumps[g_idx] = mean_jump

    out["req_rate_window"] = np.round(req_rates, 4)
    out["rolling_iat_mean"] = np.round(iat_means, 4)
    out["rolling_iat_std"] = np.round(iat_stds, 4)
    out["rolling_unique_regs"] = unique_regs
    out["rolling_write_ratio"] = np.round(write_ratios, 4)
    out["rolling_reg_jump"] = np.round(reg_jumps, 4)

    # 3. Physical Process Z-Scores & Conservation Residual
    z_map = [
        ("separator_pressure_bar", "pressure_zscore"),
        ("pipeline_temp_c", "temp_zscore"),
        ("oil_flow_m3h", "flow_zscore"),
        ("valve_position_pct", "valve_zscore"),
        ("pump_rpm", "pump_zscore"),
    ]
    z_cols = []
    for raw_col, z_col in z_map:
        mu, sigma = PROCESS_NOMINAL[raw_col]
        out[z_col] = np.round(np.abs((out[raw_col] - mu) / max(sigma, 1e-6)), 4)
        z_cols.append(z_col)

    out["physics_flow_residual"] = np.round(
        [
            OilGasProcessSimulator.compute_physics_residual(v, p, sp, fl)
            for v, p, sp, fl in zip(
                out["valve_position_pct"],
                out["pump_rpm"],
                out["separator_pressure_bar"],
                out["oil_flow_m3h"],
            )
        ],
        3,
    )

    out["process_max_zscore"] = np.round(out[z_cols].max(axis=1), 4)

    breaches = np.zeros(len(out), dtype=int)
    for col, (lo, hi) in PROCESS_SAFETY_LIMITS.items():
        if col in out.columns:
            breaches += ((out[col] < lo) | (out[col] > hi)).astype(int).to_numpy()
    breaches += (out["safety_interlock_active"] == 0).astype(int).to_numpy()
    out["safety_limit_breach_count"] = breaches

    return out

