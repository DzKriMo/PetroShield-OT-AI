# Project Specification: AI-Powered OT/ICS Threat Detection & Behavioral Analysis
## (Oil & Gas Passive Industrial Cybersecurity Monitoring System)

## 1. Project Objective & Safety Mandate
Build a **strictly passive** AI-powered industrial cybersecurity monitoring prototype for **Oil & Gas OT/ICS environments** (Purdue Levels 0–3: Sensors/Actuators, PLCs, HMIs, SCADA Historian, and Engineering Workstations) that:
- Learns baseline normal industrial network and physical process behavior.
- Detects **network & protocol-level anomalies** (Modbus TCP) without signatures.
- Detects **physical process & control-loop anomalies** (pressure, flow, temperature, valve/pump inconsistencies).
- Classifies known OT attack techniques mapped to **MITRE ATT&CK for ICS**.
- Correlates cross-layer alerts (network + protocol + physical process) into unified **Security Incidents** with confidence scoring and kill-chain stages.
- Explains every detection transparently using **SHAP (Explainable AI)** for OT/SOC analysts.
- Provides a real-time **Cybersecurity Operations Dashboard**, **REST API**, and **Live Modbus TCP + PCAP Simulation Lab** for jury demonstration.

> **Non-Interference Safety Guarantee:** The monitoring system operates exclusively via passive network TAP / SPAN mirroring and read-only telemetry ingestion. It **never** injects blocking packets, drops frames, or alters PLC control loops.

## 2. Target Oil & Gas Architecture (Purdue Model)
- **Level 0 (Physical Process):** Oil/Gas 3-phase separator & export pipeline (wellhead pressure, separator pressure, oil flow rate, pipeline temperature, control valve %, booster pump RPM, relief valve state).
- **Level 1 (Basic Control — Modbus TCP PLCs):**
  - `PLC-01` (`10.10.10.11`): Wellhead & Separator Control
  - `PLC-02` (`10.10.10.12`): Compressor & Pipeline Export
  - `PLC-03` (`10.10.10.13`): Storage Tank Farm & Safety Interlock
- **Level 2 (Supervisory Control):** `HMI-01` (`10.10.20.21`) operator station polling PLCs periodically and sending authorized setpoint changes.
- **Level 3 (Site Operations):** `SCADA-01` (`10.10.20.30`) historian & `ENG-WS-01` (`10.10.20.40`) engineering workstation for periodic diagnostics/maintenance.
- **Passive Sensor Tap:** `OT-SENSOR-01` passively inspects mirrored Modbus TCP packets (`TCP/502`) and process telemetry.

## 3. Synthetic Dataset Generation & Live Lab (Mandatory)
- **Physical + Network Simulator:** Coupled Oil & Gas process physics + Modbus TCP transaction generator with configurable seeds and session counts.
- **Normal Scenarios:** Periodic Modbus register reads (FC 01/03/04), authorized HMI/Engineering writes (FC 05/06/16), realistic polling jitter, scheduled maintenance windows, normal PID-controlled sensor/actuator dynamics.
- **Abnormal Scenarios (MITRE ATT&CK for ICS):**
  1. `unauthorized_write` (T0855 / T0836): Non-authorized host writing to PLC coils/holding registers.
  2. `rogue_device` (T0886): Unknown IP/MAC appearing on OT subnet and probing PLCs.
  3. `register_scan` (T0846): Sequential sweep across PLC register addresses.
  4. `unusual_function_code` (T0830): Rare/diagnostic Modbus function codes (FC 08, 17, 22, 23, 43).
  5. `command_flood` (T0814): High-frequency request burst exceeding baseline polling cadence.
  6. `process_manipulation` (T0831): Unsafe physical setpoint manipulation, valve-flow decoupling, or runaway overpressure sequence.
  7. `multi_stage_killchain` (Correlated Campaign): Rogue device entry -> register reconnaissance -> unauthorized write -> physical process deviation.
- **Anti-Leakage Splitting:** Strictly split Train / Validation / Test datasets **by independent session ID** so no session leaks across splits.
- **Transparency:** All simulation assumptions are explicitly documented; synthetic data is never presented as real plant captures.
- **Live Lab Mode:** Supports live **PyModbus** TCP PLC simulation and **Scapy** PCAP generation/replay for real-time demonstration.

## 4. Machine Learning & Explainability Pipeline
- **Anomaly Detection (Trained on Normal Traffic Only):**
  - Isolation Forest (primary low-latency detector)
  - One-Class SVM (kernel-based baseline comparison)
- **Attack Classification (Supervised Multiclass):**
  - Random Forest Classifier
  - XGBoost Classifier
- **Evaluation Metrics (Zero Fabricated Numbers):**
  - Precision, Recall, F1-Score (macro & weighted), False-Positive Rate (FPR), Confusion Matrix, and Detection Latency (ms).
- **Explainable AI:**
  - **SHAP (`TreeExplainer`)** global feature importance and per-alert local feature attributions translated into human-readable OT security insights.

## 5. Cross-Layer Event Correlation Engine
- Aggregates related network, Modbus protocol, and physical process anomalies targeting the same asset/session within a sliding time window.
- Converts noisy raw alerts (e.g., unknown IP + register scan + unauthorized write + pressure spike) into a single **Correlated Security Incident**.
- Outputs severity, multi-layer confidence score, kill-chain progression, evidence timeline, and cautious correlation framing (never claiming unproven causation).

## 6. Technology Stack
- **Core & ML:** Python 3.12, Pandas, NumPy, Scikit-learn, XGBoost, SHAP
- **OT Protocol & Network:** PyModbus, Scapy
- **Backend & Storage:** FastAPI, Uvicorn, SQLite
- **Dashboard & Viz:** Streamlit, Plotly
- **Testing & Presentation:** Pytest, HTTPX, Interactive HTML5 Jury Presentation Deck + 5-Student Speaker Script

## 7. Deliverables for University Jury Defense
1. Complete modular repository (`ot-ai-security/`) with reproducible training & test suite.
2. Live Oil & Gas OT/ICS simulation lab (PyModbus TCP + Scapy PCAP replay + one-click attack injection).
3. FastAPI REST backend + SQLite persistent incident store.
4. Interactive SOC Cybersecurity Dashboard (Topology, Live Lab, Alerts + SHAP, Incidents, Model Benchmarks).
5. Jury-ready interactive HTML5 slide deck populated with real experimental metrics + 5-student presentation script & Q&A prep.
