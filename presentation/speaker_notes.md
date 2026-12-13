# PetroShield OT-AI — 5-Student Presentation Script & Jury Q&A Guide

**Target Duration:** 12–15 minutes (10 minutes slides + 3 minutes live demo + Q&A)  
**How to Open Slides:** Double-click `presentation/presentation.html` (or run `.\scripts\start_demo.ps1`).  
**Slide Shortcuts:** `← / →` navigate • `S` toggle on-screen speaker notes • `F` fullscreen • `Export PDF` button to save a backup PDF.

---

## Team Speaking Split (5 Students)

### Student 1 — Introduction & Industrial Threat Context (Slides 1–2 | ~2 min)
- **Hook:** "In IT networks, blocking a suspicious IP is routine. In an Oil & Gas refinery, blocking a PLC packet can shut down a pressure control loop and trigger a physical safety disaster."
- Introduce **PetroShield OT-AI**: strictly passive SPAN/TAP monitoring for Purdue Levels 0–3.
- Highlight real-world ICS precedents (Triton/Trisis disabling safety interlocks, Oldsmar HMI setpoint tampering, unauthenticated Modbus TCP on port 502).
- State the core promise: detect both cyber intrusions and physical manipulation, explain every alert with SHAP, and correlate noisy alerts into actionable incidents—with **zero interference**.

### Student 2 — System Architecture, Physical Simulator & Zero-Leakage Data (Slides 3–4 | ~2.5 min)
- Walk through the **Purdue Model SVG diagram**: 3 PLCs (`PLC-01` Separator, `PLC-02` Pipeline, `PLC-03` Tank Farm), `HMI-01`, read-only `SCADA-01`, `ENG-WS-01`, and passive `OT-SENSOR-01`.
- Explain the **coupled physical process simulator**: oil flow obeys physical conservation with valve opening, pump RPM, and separator pressure.
- Highlight **scientific rigor**:
  - 100% synthetic data—explicitly disclosed, never presented as real plant captures.
  - **Strict session-grouped splits** (`Train: 5,805 rows / 76 sessions`, `Val: 1,780 / 23 sessions`, `Test: 2,247 / 30 sessions`) so ZERO session leaks across splits.
  - Real `PyModbus` TCP PLC + `Scapy` `.pcap` generation and passive parsing.

### Student 3 — Feature Engineering, 5 ML Models & Real Benchmarks (Slides 5–7 | ~2.5 min)
- Explain our **34 cyber-physical features** (11 network/protocol + 6 rolling behavioral + 17 physical/physics residual). Emphasize the **Valve-Flow Physics Residual**, which detects stealthy spoofing even over authorized HMI sessions.
- Explain why we implemented **both** paradigms:
  - **Unsupervised (normal-only training):** Isolation Forest, One-Class SVM, Neural Autoencoder (for zero-day anomalies).
  - **Supervised (7-class MITRE ATT&CK):** Random Forest & XGBoost.
- Present our **real held-out test metrics**:
  - **One-Class SVM:** F1 = `0.9572`, Recall = `100%`, FPR = `1.89%`, Latency = `0.70 ms/event`.
  - **Neural Autoencoder:** F1 = `0.8667`, Latency = `0.44 ms/event` (fastest).
  - **Isolation Forest:** F1 = `0.7694`, FPR = `6.25%`.
  - **XGBoost:** Macro-F1 = `0.9959`, Binary F1 = `1.0000`, FPR = `0.00%`, Latency = `1.40 ms/event`.
- **Proactive academic honesty:** Mention that high supervised F1 reflects clear separability in synthetic scenarios; real refinery noise would reduce raw accuracy, making unsupervised ensembles and SHAP human review vital.

### Student 4 — Explainable AI (SHAP) & Cross-Layer Correlation (Slides 8–9 | ~2 min)
- Explain why OT engineers reject black-box alerts—show our **real Global SHAP rankings** proving the model uses both network indicators (Inter-Arrival Time `0.770`, Unknown IP `0.455`, Unusual FC `0.397`, Unauthorized Write `0.391`) and physical indicators (Pump RPM Deviation `0.344`).
- Walk through the **4-Stage Kill Chain Correlation**:
  1. `ROGUE-01` (`10.10.20.99`) connects to `PLC-01` (Network Layer)
  2. Sweeps holding registers `40001–40030` (Protocol Layer)
  3. Issues unauthorized FC 06 writes disabling interlock `40009=0` & slamming valve shut (Control Layer)
  4. Separator pressure breaches 52 bar safety limit (Physical Layer)
- Show how ~20 raw alerts collapse into **1 CRITICAL Incident** with confidence score, kill-chain stages, honest correlation-vs-causation notice, and passive-safe operator response steps.

### Student 5 — Live Demo & Closing (Slides 10–12 | ~3–4 min)
**Live Demo Checklist (Practice once tonight!):**
1. Before entering the room, run `.\scripts\start_demo.ps1` so FastAPI (`:8000`) and Streamlit (`:8501`) are already warm.
2. **Tab 1 (`SOC Overview`)**: Point out the green `PASSIVE TAP ONLY` pill and live separator pressure/flow telemetry chart.
3. **Tab 2 (`OT Network Topology`)**: Show the Purdue Model graph (Level 3 -> Level 2 -> Level 1 + dotted passive SPAN lines).
4. **Tab 5 (`Live OT Lab`)**:
   - Click **"Start / Poll Live PyModbus TCP PLC"** — show real holding registers coming back from `127.0.0.1:5020`!
   - Select **"🔥 Multi-Stage Kill Chain"** targeting `PLC-01` and click **"Execute Live Lab Scenario"**.
   - Show instant inference latency (~15–40 ms total for full burst + SHAP + correlation) and the exported Scapy `.pcap` file!
5. **Tab 3 (`Correlated Incidents`)**: Open the newly created `CRITICAL` incident card, expand the Evidence Timeline, and point out the passive-safe playbook.
6. **Tab 4 (`Alerts & SHAP`)**: Select an `unauthorized_write` or `process_manipulation` alert and show the red/cyan **SHAP explanation bar chart**.
7. **Tab 6 (`ML Models & Metrics`)**: Briefly flash the interactive Confusion Matrix and Global SHAP chart, then switch back to Slides 11–12 for Q&A.

---

## Anticipated Tough Jury Questions & Strong Answers

1. **Q: Why don't you automatically block unauthorized Modbus writes when confidence is 99%?**  
   *A:* In OT/ICS (IEC 62443), a single false positive on an inline IPS can halt a real-time control loop, causing pressure buildup, equipment damage, or human injury. Passive monitoring with rapid human-in-the-loop alerting (and optional out-of-band switch containment approved by control room operators) is industry standard for Level 1–2 networks.

2. **Q: Isn't 99.6% Macro-F1 on XGBoost suspiciously high? Did you have data leakage?**  
   *A:* We specifically engineered against leakage: Train (76 sessions), Val (23 sessions), and Test (30 sessions) have **zero overlapping session IDs** (verified by automated `pytest`), rolling windows reset per session, and scalers fit strictly on Train. The high supervised score occurs because synthetic Modbus policy violations (like unknown IP + unauthorized FC 06) are cleanly separable—whereas our unsupervised models (Isolation Forest 76.9% F1, Autoencoder 86.7% F1, OC-SVM 95.7% F1) realistically illustrate false-positive trade-offs without attack labels.

3. **Q: How would this adapt to a real Oil & Gas refinery where operating modes change (e.g., startup, maintenance, crude blend changes)?**  
   *A:* Real plants experience concept drift and maintenance windows. In production, we would: (a) train separate operating-regime baselines (normal run vs. scheduled turnaround), (b) schedule periodic unsupervised baseline recalibration using verified operator sign-off, and (c) benchmark against public physical testbed datasets like **SWaT**, **WADI**, and **HAI**.

4. **Q: Why did Isolation Forest perform worse than One-Class SVM?**  
   *A:* Isolation Forest uses random axis-aligned cuts across all 34 features, so sparse binary protocol indicators get diluted among 17 noisy continuous sensor variables. One-Class SVM with an RBF kernel models the tight nonlinear joint manifold of coupled process variables + protocol features much more accurately (95.7% F1 vs. 76.9% F1) while also running faster per event (0.70 ms).

5. **Q: How does your correlation engine avoid false causation claims?**  
   *A:* It scores multi-layer *corroboration* (shared target PLC, narrow 45-second sliding window, progression across Network -> Protocol -> Physical layers) and explicitly attaches a **Causation Notice** reminding analysts that temporal correlation is strong investigative evidence, while causal proof requires engineer verification of PLC ladder logic and field gauges.

