# PetroShield OT-AI — AI-Powered Passive OT/ICS Threat Detection & Behavioral Analysis

A working, reproducible **Oil & Gas OT/ICS cybersecurity monitoring prototype** built for university jury demonstration. The system operates **strictly passively** (SPAN/TAP architecture—zero packet injection or traffic blocking) to detect Modbus TCP anomalies, physical process manipulation, and multi-stage industrial kill chains with **SHAP explainability** and **cross-layer incident correlation**.

---

## Key Capabilities

1. **Oil & Gas Physical + Network Simulation Lab (`simulator/`)**
   - Coupled 3-phase separator & export pipeline physics (`process.py`): wellhead pressure, separator pressure, discharge valve, oil flow conservation equation, pipeline temperature, booster pump RPM, tank level, safety interlock, and relief valve.
   - Real **PyModbus TCP** live PLC server (`plc.py`) + fast virtual PLC datastore.
   - **7 MITRE ATT&CK for ICS scenarios** (`attacker.py`): `unauthorized_write` (T0855/T0836), `rogue_device` (T0886), `register_scan` (T0846), `unusual_function_code` (T0830), `command_flood` (T0814), `process_manipulation` (T0831), and a full **Multi-Stage Kill Chain**.
   - Reproducible, **session-disjoint** Train / Validation / Test datasets (`dataset_generator.py`) guaranteeing **zero data leakage**.
2. **Passive Monitoring & Cross-Layer Correlation (`monitoring/`)**
   - **Scapy** passive Modbus TCP MBAP/PDU encoder & `.pcap` replay parser (`packet_capture.py`).
   - 34 behavioral + physical process features including rolling burst rate, register sweep steps, and valve-flow physics residuals (`feature_extraction.py`).
   - Cross-layer **Correlation Engine** (`event_correlation.py`) linking Network + Modbus Protocol + Physical Process alerts into unified Incidents with severity, confidence, kill-chain progression, and passive-safe operator playbooks.
3. **5-Model ML Pipeline + SHAP Explainability (`detection/`)**
   - **Unsupervised Anomaly Detection (trained on normal traffic only):** Isolation Forest, One-Class SVM, Neural Autoencoder.
   - **Supervised Attack Classification:** Random Forest, XGBoost.
   - **Explainable AI:** Real `shap.TreeExplainer` global feature importance + per-alert plain-English OT explanations.
4. **FastAPI Backend + SQLite + Dark SOC Dashboard (`backend/`, `dashboard/`)**
   - REST API with Swagger docs (`/docs`), SQLite persistence, live attack injection, PyModbus PLC control, and PCAP replay.
   - 6-tab Streamlit + Plotly Cybersecurity Command Center.
5. **Jury Presentation Materials (`presentation/`)**
   - Standalone interactive HTML5 slide deck (`presentation/presentation.html`) populated with real evaluated model metrics.
   - 5-student presentation speaking script + jury Q&A cheat sheet (`presentation/speaker_notes.md`).

---

## Quick Start

### Option A — One-Click Demo Launcher
**Windows (PowerShell):**
```powershell
cd ot-ai-security
.\scripts\start_demo.ps1
```

**Linux / macOS (Bash):**
```bash
cd ot-ai-security
./scripts/start_demo.sh
```
*(Automatically creates `.venv` and installs dependencies on first run if needed, launches FastAPI + Streamlit, opens the slide deck, and stops cleanly on `Ctrl+C`.)*
This launches:
- **FastAPI Backend & OpenAPI Docs:** `http://127.0.0.1:8000/docs`
- **Streamlit SOC Dashboard:** `http://127.0.0.1:8501`
- **Interactive Presentation Deck:** `presentation/presentation.html`

### Option B — Step-by-Step Commands
```powershell
cd ot-ai-security

# 1. Regenerate synthetic dataset & retrain/evaluate all 5 ML models
.venv\Scripts\python.exe scripts\train_pipeline.py

# 2. Run automated pytest verification suite
.venv\Scripts\python.exe -m pytest -v

# 3. Start FastAPI backend
.venv\Scripts\python.exe -m uvicorn backend.main:app --host 127.0.0.1 --port 8000

# 4. In a second terminal, start Streamlit SOC dashboard
.venv\Scripts\python.exe -m streamlit run dashboard\app.py
```

---

## Repository Structure

```text
ot-ai-security/
├── config.py                    # Purdue Level 0-3 assets, Modbus register map, safety limits, MITRE catalog
├── data/
│   ├── raw/                     # Real Scapy Modbus TCP .pcap captures for passive replay
│   ├── processed/               # Intermediate artifacts
│   └── synthetic/               # Session-disjoint train.csv, val.csv, test.csv + dataset_metadata.json
├── simulator/
│   ├── process.py               # Oil & Gas separator/pipeline physical process simulator
│   ├── plc.py                   # VirtualPLC + real LivePyModbusPLCServer
│   ├── hmi.py                   # Authorized HMI / SCADA / Eng WS traffic generator
│   ├── attacker.py              # MITRE ATT&CK for ICS single & multi-stage attack generator
│   ├── dataset_generator.py     # Reproducible session-grouped dataset builder
│   └── live_lab.py              # Interactive live OT lab orchestrator
├── monitoring/
│   ├── packet_capture.py        # Passive Scapy Modbus TCP PCAP writer & decoder
│   ├── feature_extraction.py    # 34 network, behavioral, and physical process features
│   └── event_correlation.py     # Cross-layer Network + Protocol + Physical incident correlator
├── detection/
│   ├── preprocessing.py         # Train-only StandardScaler preprocessor
│   ├── anomaly_detection.py     # Isolation Forest, One-Class SVM, Neural Autoencoder
│   ├── attack_classifier.py     # Random Forest & XGBoost multiclass classifiers
│   ├── evaluation.py            # Precision, Recall, F1, FPR, Confusion Matrix, Latency benchmarks
│   ├── explainability.py        # SHAP TreeExplainer global & local OT explanations
│   └── pipeline.py              # End-to-end training & real-time inference orchestrator
├── backend/
│   ├── database.py              # SQLite persistence layer
│   ├── schemas.py               # Pydantic API schemas
│   ├── main.py                  # FastAPI entrypoint
│   └── routes/                  # Modular routes: assets, alerts, incidents, metrics, simulation
├── dashboard/
│   └── app.py                   # 6-tab Streamlit + Plotly Cybersecurity SOC Dashboard
├── presentation/
│   ├── presentation.html        # Interactive HTML5 presentation deck (Press S for speaker notes, F for fullscreen)
│   └── speaker_notes.md         # 5-student presentation script & jury Q&A guide
├── models/                      # Trained joblib models & real evaluated metrics.json
├── scripts/
│   ├── train_pipeline.py        # Dataset generation + ML training & evaluation script
│   └── start_demo.ps1           # One-click PowerShell demo launcher
└── tests/
    └── test_system.py           # End-to-end automated pytest suite
```

## Synthetic Data Disclosure
All training, validation, and testing data in this repository is **100% synthetic**, generated via our coupled Oil & Gas separator/pipeline physics and Modbus TCP behavioral simulator. Simulation assumptions are explicitly documented in `data/synthetic/dataset_metadata.json`, and synthetic data is never presented as real industrial plant captures.

