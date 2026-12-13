"""Central configuration for the Oil & Gas OT/ICS AI Security Monitoring System."""

from pathlib import Path

BASE_DIR = Path(__file__).resolve().parent
DATA_DIR = BASE_DIR / "data"
RAW_DIR = DATA_DIR / "raw"
PROCESSED_DIR = DATA_DIR / "processed"
SYNTHETIC_DIR = DATA_DIR / "synthetic"
MODELS_DIR = BASE_DIR / "models"
DB_PATH = BASE_DIR / "ot_security.db"

for _dir in (RAW_DIR, PROCESSED_DIR, SYNTHETIC_DIR, MODELS_DIR):
    _dir.mkdir(parents=True, exist_ok=True)

# ---------------------------------------------------------------------------
# Oil & Gas Purdue Model Asset Inventory (Passive Monitoring Baseline)
# ---------------------------------------------------------------------------
OT_ASSETS = {
    "PLC-01": {
        "device_id": "PLC-01",
        "name": "Wellhead & Separator PLC",
        "role": "PLC",
        "purdue_level": 1,
        "ip": "10.10.10.11",
        "mac": "00:1b:1b:01:10:11",
        "vendor": "Siemens S7-1500 (Modbus TCP Gateway)",
        "unit_id": 1,
        "zone": "Control Zone A - Wellhead",
        "criticality": "CRITICAL",
    },
    "PLC-02": {
        "device_id": "PLC-02",
        "name": "Compressor & Pipeline PLC",
        "role": "PLC",
        "purdue_level": 1,
        "ip": "10.10.10.12",
        "mac": "00:1b:1b:01:10:12",
        "vendor": "Schneider Modicon M580",
        "unit_id": 2,
        "zone": "Control Zone B - Export Pipeline",
        "criticality": "CRITICAL",
    },
    "PLC-03": {
        "device_id": "PLC-03",
        "name": "Tank Farm & Relief Interlock PLC",
        "role": "PLC",
        "purdue_level": 1,
        "ip": "10.10.10.13",
        "mac": "00:1b:1b:01:10:13",
        "vendor": "Rockwell ControlLogix (Modbus Bridge)",
        "unit_id": 3,
        "zone": "Control Zone C - Tank Farm",
        "criticality": "HIGH",
    },
    "HMI-01": {
        "device_id": "HMI-01",
        "name": "Control Room Operator HMI",
        "role": "HMI",
        "purdue_level": 2,
        "ip": "10.10.20.21",
        "mac": "00:1b:1b:02:20:21",
        "vendor": "WinCC Operator Station",
        "unit_id": 0,
        "zone": "Supervisory Zone",
        "criticality": "HIGH",
    },
    "SCADA-01": {
        "device_id": "SCADA-01",
        "name": "Site SCADA & Process Historian",
        "role": "SCADA",
        "purdue_level": 3,
        "ip": "10.10.20.30",
        "mac": "00:1b:1b:03:20:30",
        "vendor": "Ignition SCADA Server",
        "unit_id": 0,
        "zone": "Site Operations Zone",
        "criticality": "HIGH",
    },
    "ENG-WS-01": {
        "device_id": "ENG-WS-01",
        "name": "Engineering Maintenance Workstation",
        "role": "ENG_WS",
        "purdue_level": 3,
        "ip": "10.10.20.40",
        "mac": "00:1b:1b:03:20:40",
        "vendor": "Windows OT Engineering Station",
        "unit_id": 0,
        "zone": "Site Operations Zone",
        "criticality": "HIGH",
    },
    "OT-SENSOR-01": {
        "device_id": "OT-SENSOR-01",
        "name": "Passive OT Network TAP & AI Monitor",
        "role": "PASSIVE_SENSOR",
        "purdue_level": 2,
        "ip": "10.10.99.5",
        "mac": "00:1b:1b:99:00:05",
        "vendor": "Passive SPAN/TAP Collector (Read-Only)",
        "unit_id": 0,
        "zone": "Security Monitoring Span",
        "criticality": "MEDIUM",
    },
}

IP_TO_DEVICE = {meta["ip"]: dev_id for dev_id, meta in OT_ASSETS.items()}
KNOWN_IPS = set(IP_TO_DEVICE.keys())
PLC_IDS = ["PLC-01", "PLC-02", "PLC-03"]
PLC_IPS = {OT_ASSETS[p]["ip"] for p in PLC_IDS}

# Authorized Modbus communication policy (baseline whitelist learned from plant design)
AUTHORIZED_READERS = {"10.10.20.21", "10.10.20.30", "10.10.20.40"}
AUTHORIZED_WRITERS = {"10.10.20.21", "10.10.20.40"}  # SCADA historian is read-only!

# Modbus TCP Function Codes
NORMAL_READ_FCS = {1, 2, 3, 4}
NORMAL_WRITE_FCS = {5, 6, 15, 16}
NORMAL_FCS = NORMAL_READ_FCS | NORMAL_WRITE_FCS
UNUSUAL_FCS = {7, 8, 17, 22, 23, 43}  # Diagnostics, Report Server ID, Mask Write, Encapsulated Interface

# Modbus Register Map (scaled x10 in holding registers for integer representation)
REGISTER_MAP = {
    40001: "wellhead_pressure_bar",
    40002: "separator_pressure_bar",
    40003: "valve_position_pct",
    40004: "oil_flow_m3h",
    40005: "pipeline_temp_c",
    40006: "pump_rpm",
    40007: "tank_level_pct",
    40008: "pressure_setpoint_bar",
    40009: "safety_interlock_coil",
    40010: "relief_valve_state",
}
VALID_REGISTERS = sorted(REGISTER_MAP.keys())

# Normal physical operating envelope (Oil & Gas 3-Phase Separator + Pipeline)
PROCESS_NOMINAL = {
    "wellhead_pressure_bar": (62.0, 1.8),
    "separator_pressure_bar": (42.0, 1.2),
    "oil_flow_m3h": (125.0, 5.5),
    "pipeline_temp_c": (58.0, 1.5),
    "valve_position_pct": (55.0, 3.0),
    "pump_rpm": (1800.0, 35.0),
    "tank_level_pct": (62.0, 4.0),
}

PROCESS_SAFETY_LIMITS = {
    "wellhead_pressure_bar": (48.0, 76.0),
    "separator_pressure_bar": (32.0, 52.0),
    "oil_flow_m3h": (85.0, 165.0),
    "pipeline_temp_c": (44.0, 72.0),
    "valve_position_pct": (20.0, 88.0),
    "pump_rpm": (1400.0, 2200.0),
    "tank_level_pct": (25.0, 88.0),
}

# Attack taxonomy + MITRE ATT&CK for ICS mapping
ATTACK_CATALOG = {
    "normal": {
        "label_id": 0,
        "mitre_id": "NONE",
        "mitre_tactic": "Normal Operations",
        "severity": "INFO",
        "description": "Authorized periodic Modbus polling, setpoint updates, and stable physical process dynamics.",
    },
    "unauthorized_write": {
        "label_id": 1,
        "mitre_id": "T0855 / T0836",
        "mitre_tactic": "Impair Process Control",
        "severity": "HIGH",
        "description": "Unauthorized Modbus write (FC 05/06/16) attempting to alter PLC registers or control coils.",
    },
    "rogue_device": {
        "label_id": 2,
        "mitre_id": "T0886",
        "mitre_tactic": "Lateral Movement",
        "severity": "HIGH",
        "description": "Unrecognized device IP/MAC communicating directly with Level-1 PLCs on the OT subnet.",
    },
    "register_scan": {
        "label_id": 3,
        "mitre_id": "T0846",
        "mitre_tactic": "Discovery",
        "severity": "MEDIUM",
        "description": "Systematic Modbus register enumeration scanning contiguous or out-of-map register addresses.",
    },
    "unusual_function_code": {
        "label_id": 4,
        "mitre_id": "T0830 / T0868",
        "mitre_tactic": "Collection / Evasion",
        "severity": "MEDIUM",
        "description": "Rare diagnostic or administrative Modbus function codes (FC 08, 17, 22, 23, 43) outside baseline.",
    },
    "command_flood": {
        "label_id": 5,
        "mitre_id": "T0814",
        "mitre_tactic": "Inhibit Response Function",
        "severity": "HIGH",
        "description": "Abnormally high Modbus request rate saturating PLC scan cycles and network links.",
    },
    "process_manipulation": {
        "label_id": 6,
        "mitre_id": "T0831",
        "mitre_tactic": "Impair Process Control",
        "severity": "CRITICAL",
        "description": "Abnormal physical process deviation or valve-flow inconsistency indicating control tampering.",
    },
}

ATTACK_CLASSES = list(ATTACK_CATALOG.keys())

