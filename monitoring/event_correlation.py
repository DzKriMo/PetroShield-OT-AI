"""Cross-Layer OT/ICS Event Correlation Engine.

Connects temporally and asset-related alerts across three OT layers:
  1. Network Layer   (rogue_device, command_flood)
  2. Protocol Layer  (register_scan, unusual_function_code, unauthorized_write)
  3. Physical Layer  (process_manipulation, safety envelope breaches, physics residual)

Produces unified, high-context Security Incidents with severity, confidence,
kill-chain progression, evidence timeline, and cautious correlation framing
(explicitly avoiding claims of unproven causation).
"""

from __future__ import annotations

from dataclasses import dataclass, asdict, field
import hashlib
from typing import Any

from config import ATTACK_CATALOG

LAYER_MAP = {
    "rogue_device": "Network Layer",
    "command_flood": "Network Layer",
    "register_scan": "Modbus Protocol Layer",
    "unusual_function_code": "Modbus Protocol Layer",
    "unauthorized_write": "Modbus Protocol Layer",
    "process_manipulation": "Physical Process Layer",
    "anomaly": "Behavioral Anomaly",
}

KILL_CHAIN_STAGE_ORDER = {
    "rogue_device": (1, "Initial OT Access / Rogue Asset"),
    "register_scan": (2, "PLC Discovery & Register Enumeration"),
    "unusual_function_code": (2, "Diagnostic Probing / Protocol Evasion"),
    "command_flood": (3, "Network / PLC Scan Saturation"),
    "unauthorized_write": (3, "Unauthorized Control Command Injection"),
    "process_manipulation": (4, "Physical Process Deviation / Impact"),
    "anomaly": (2, "Unclassified Behavioral Deviation"),
}

SEVERITY_RANK = {"INFO": 0, "LOW": 1, "MEDIUM": 2, "HIGH": 3, "CRITICAL": 4}


@dataclass
class CorrelatedIncident:
    incident_id: str
    title: str
    severity: str
    confidence: float
    status: str
    target_plc: str
    source_hosts: list[str]
    session_id: str
    start_timestamp: float
    end_timestamp: float
    alert_count: int
    layers_triggered: list[str]
    kill_chain_stages: list[str]
    mitre_techniques: list[str]
    attack_categories: list[str]
    summary: str
    causation_note: str
    recommended_actions: list[str]
    evidence: list[dict[str, Any]] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


class CrossLayerCorrelationEngine:
    """Groups raw OT alerts into correlated multi-layer security incidents."""

    def __init__(self, window_sec: float = 45.0, min_alerts_for_incident: int = 2):
        self.window_sec = float(window_sec)
        self.min_alerts_for_incident = int(min_alerts_for_incident)

    def correlate(self, alerts: list[dict[str, Any]]) -> list[CorrelatedIncident]:
        """Correlates sorted alert dictionaries into unified Security Incidents."""
        if not alerts:
            return []

        # Keep only actual suspicious alerts (exclude benign/normal)
        suspicious = [
            a for a in alerts
            if a.get("predicted_attack", "normal") != "normal" or int(a.get("is_anomaly", 0)) == 1
        ]
        if not suspicious:
            return []

        suspicious.sort(key=lambda a: (str(a.get("dst_device", "")), str(a.get("session_id", "")), float(a.get("timestamp", 0.0))))

        # Cluster alerts targeting the same PLC within the sliding correlation window
        clusters: list[list[dict[str, Any]]] = []
        for alert in suspicious:
            placed = False
            for cluster in reversed(clusters):
                last = cluster[-1]
                same_target = alert.get("dst_device") == last.get("dst_device")
                same_session = alert.get("session_id") == last.get("session_id")
                within_window = abs(float(alert.get("timestamp", 0.0)) - float(last.get("timestamp", 0.0))) <= self.window_sec
                if same_target and same_session and within_window:
                    cluster.append(alert)
                    placed = True
                    break
            if not placed:
                clusters.append([alert])

        incidents: list[CorrelatedIncident] = []
        for idx, cluster in enumerate(clusters, start=1):
            if len(cluster) < self.min_alerts_for_incident:
                # Promote single CRITICAL alert (e.g. severe physical breach) into an incident
                top_sev = max(SEVERITY_RANK.get(a.get("severity", "LOW"), 1) for a in cluster)
                if top_sev < SEVERITY_RANK["CRITICAL"]:
                    continue

            incident = self._build_incident(cluster, idx)
            incidents.append(incident)

        # Sort incidents by severity (desc), confidence (desc), most recent first
        incidents.sort(
            key=lambda inc: (SEVERITY_RANK.get(inc.severity, 0), inc.confidence, inc.end_timestamp),
            reverse=True,
        )
        return incidents

    def _build_incident(self, cluster: list[dict[str, Any]], seq_num: int) -> CorrelatedIncident:
        cluster = sorted(cluster, key=lambda a: float(a.get("timestamp", 0.0)))
        target_plc = str(cluster[0].get("dst_device", "PLC-UNKNOWN"))
        session_id = str(cluster[0].get("session_id", "unknown"))
        start_ts = float(cluster[0].get("timestamp", 0.0))
        end_ts = float(cluster[-1].get("timestamp", 0.0))

        attack_cats = sorted(
            {
                str(a.get("predicted_attack", "anomaly"))
                for a in cluster
                if str(a.get("predicted_attack", "normal")) != "normal"
            }
        )
        if not attack_cats:
            attack_cats = ["anomaly"]

        layers = sorted({LAYER_MAP.get(c, "Behavioral Anomaly") for c in attack_cats})
        source_hosts = sorted({f"{a.get('src_device', 'UNKNOWN')} ({a.get('src_ip', '?')})" for a in cluster})

        # Order kill-chain stages chronologically by attack stage order
        stage_pairs = sorted(
            {KILL_CHAIN_STAGE_ORDER.get(c, (2, "Suspicious Activity")) for c in attack_cats},
            key=lambda x: x[0],
        )
        stages = [name for _, name in stage_pairs]

        mitre_ids = sorted(
            {
                ATTACK_CATALOG[c]["mitre_id"]
                for c in attack_cats
                if c in ATTACK_CATALOG and ATTACK_CATALOG[c]["mitre_id"] != "NONE"
            }
        )

        # Confidence & Severity grounded in multi-layer corroboration + model scores
        mean_score = sum(float(a.get("confidence", a.get("anomaly_score", 0.65))) for a in cluster) / len(cluster)
        has_network = "Network Layer" in layers
        has_protocol = "Modbus Protocol Layer" in layers
        has_physical = "Physical Process Layer" in layers
        layer_count = len(layers)

        if layer_count >= 3 or (has_physical and ("unauthorized_write" in attack_cats or "rogue_device" in attack_cats)):
            severity = "CRITICAL"
            confidence = min(0.98, 0.72 + 0.08 * layer_count + 0.12 * mean_score)
            title = f"Multi-Stage Cross-Layer OT Attack Targeting {target_plc}"
        elif has_physical or "unauthorized_write" in attack_cats:
            severity = "HIGH"
            confidence = min(0.93, 0.62 + 0.08 * layer_count + 0.15 * mean_score)
            title = f"Control & Process Manipulation Activity on {target_plc}"
        elif layer_count >= 2 or len(cluster) >= 5:
            severity = "HIGH" if "command_flood" in attack_cats or "rogue_device" in attack_cats else "MEDIUM"
            confidence = min(0.89, 0.58 + 0.07 * layer_count + 0.15 * mean_score)
            title = f"Correlated OT Network & Protocol Anomaly on {target_plc}"
        else:
            severity = "MEDIUM"
            confidence = min(0.84, 0.55 + 0.18 * mean_score)
            title = f"Repeated {attack_cats[0].replace('_', ' ').title()} Targeting {target_plc}"

        # Deterministic readable Incident ID
        raw_key = f"{session_id}:{target_plc}:{int(start_ts)}:{seq_num}"
        digest = hashlib.sha1(raw_key.encode("utf-8")).hexdigest()[:6].upper()
        incident_id = f"INC-{digest}"

        duration = max(0.0, end_ts - start_ts)
        summary = (
            f"Correlated {len(cluster)} related OT alerts targeting {target_plc} over {duration:.1f}s "
            f"spanning {layer_count} layer(s) ({', '.join(layers)}). "
            f"Observed categories: {', '.join(attack_cats)} from {', '.join(source_hosts)}."
        )

        causation_note = (
            "Correlation Notice: Temporal proximity, shared target PLC, and cross-layer evidence "
            "strongly indicate a potentially linked security incident. Direct causal proof requires "
            "manual OT engineer verification of PLC ladder logic, physical field gauges, and switch logs."
        )

        # Strictly PASSIVE-SAFE operator guidance (never auto-blocking PLC control loops!)
        actions = [
            f"Alert Control Room Operator immediately to verify physical gauges on {target_plc} (pressure, valve, flow).",
            "Do NOT deploy automated inline blocking on the OT VLAN (risk of safety trip).",
            f"Inspect switch port & ARP table for source host(s): {', '.join(source_hosts)}.",
            "Preserve mirrored PCAP evidence and compare PLC holding register values against golden engineering backup.",
        ]
        if has_physical:
            actions.insert(
                1,
                "Switch affected separator/pipeline loop to verified local manual safety control if physical pressure exceeds 52 bar.",
            )

        # Compact chronological evidence timeline (up to 12 representative events)
        step = max(1, len(cluster) // 12)
        evidence = []
        for ev in cluster[::step][:12]:
            evidence.append(
                {
                    "timestamp": float(ev.get("timestamp", 0.0)),
                    "src_device": ev.get("src_device"),
                    "src_ip": ev.get("src_ip"),
                    "dst_device": ev.get("dst_device"),
                    "function_code": ev.get("function_code"),
                    "register_address": ev.get("register_address"),
                    "predicted_attack": ev.get("predicted_attack"),
                    "layer": LAYER_MAP.get(str(ev.get("predicted_attack", "anomaly")), "Behavioral Anomaly"),
                    "separator_pressure_bar": ev.get("separator_pressure_bar"),
                    "valve_position_pct": ev.get("valve_position_pct"),
                    "explanation": ev.get("top_reason", ""),
                }
            )

        return CorrelatedIncident(
            incident_id=incident_id,
            title=title,
            severity=severity,
            confidence=round(float(confidence), 3),
            status="OPEN",
            target_plc=target_plc,
            source_hosts=source_hosts,
            session_id=session_id,
            start_timestamp=round(start_ts, 3),
            end_timestamp=round(end_ts, 3),
            alert_count=len(cluster),
            layers_triggered=layers,
            kill_chain_stages=stages,
            mitre_techniques=mitre_ids,
            attack_categories=attack_cats,
            summary=summary,
            causation_note=causation_note,
            recommended_actions=actions,
            evidence=evidence,
        )

