"""SQLite persistence layer for OT assets, telemetry events, alerts, and correlated incidents."""

from __future__ import annotations

import json
import sqlite3
from pathlib import Path
from typing import Any

from config import DB_PATH, OT_ASSETS


class OTDatabase:
    """Thread-safe lightweight SQLite store for OT security monitoring data."""

    def __init__(self, db_path: Path | str = DB_PATH):
        self.db_path = Path(db_path)
        self.init_db()

    def _connect(self) -> sqlite3.Connection:
        conn = sqlite3.connect(str(self.db_path), check_same_thread=False)
        conn.row_factory = sqlite3.Row
        return conn

    def init_db(self) -> None:
        with self._connect() as conn:
            conn.executescript(
                """
                CREATE TABLE IF NOT EXISTS assets (
                    device_id TEXT PRIMARY KEY,
                    name TEXT NOT NULL,
                    role TEXT NOT NULL,
                    purdue_level INTEGER NOT NULL,
                    ip TEXT NOT NULL,
                    mac TEXT,
                    vendor TEXT,
                    zone TEXT,
                    criticality TEXT,
                    is_authorized INTEGER NOT NULL DEFAULT 1,
                    status TEXT NOT NULL DEFAULT 'ONLINE'
                );

                CREATE TABLE IF NOT EXISTS events (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    timestamp REAL NOT NULL,
                    session_id TEXT NOT NULL,
                    src_device TEXT NOT NULL,
                    src_ip TEXT NOT NULL,
                    dst_device TEXT NOT NULL,
                    dst_ip TEXT NOT NULL,
                    function_code INTEGER NOT NULL,
                    register_address INTEGER NOT NULL,
                    register_count INTEGER NOT NULL,
                    register_value INTEGER NOT NULL,
                    inter_arrival_sec REAL NOT NULL,
                    wellhead_pressure_bar REAL,
                    separator_pressure_bar REAL,
                    valve_position_pct REAL,
                    oil_flow_m3h REAL,
                    pipeline_temp_c REAL,
                    pump_rpm REAL,
                    tank_level_pct REAL,
                    safety_interlock_active INTEGER,
                    relief_valve_open INTEGER,
                    physics_flow_residual REAL,
                    process_max_zscore REAL,
                    is_anomaly INTEGER NOT NULL,
                    anomaly_score REAL NOT NULL,
                    predicted_attack TEXT NOT NULL,
                    rf_prediction TEXT,
                    confidence REAL NOT NULL,
                    severity TEXT NOT NULL,
                    mitre_id TEXT,
                    mitre_tactic TEXT,
                    top_reason TEXT,
                    shap_drivers_json TEXT
                );

                CREATE TABLE IF NOT EXISTS incidents (
                    incident_id TEXT PRIMARY KEY,
                    title TEXT NOT NULL,
                    severity TEXT NOT NULL,
                    confidence REAL NOT NULL,
                    status TEXT NOT NULL DEFAULT 'OPEN',
                    target_plc TEXT NOT NULL,
                    source_hosts_json TEXT NOT NULL,
                    session_id TEXT NOT NULL,
                    start_timestamp REAL NOT NULL,
                    end_timestamp REAL NOT NULL,
                    alert_count INTEGER NOT NULL,
                    layers_json TEXT NOT NULL,
                    stages_json TEXT NOT NULL,
                    mitre_json TEXT NOT NULL,
                    categories_json TEXT NOT NULL,
                    summary TEXT NOT NULL,
                    causation_note TEXT NOT NULL,
                    actions_json TEXT NOT NULL,
                    evidence_json TEXT NOT NULL
                );

                CREATE INDEX IF NOT EXISTS idx_events_ts ON events(timestamp DESC);
                CREATE INDEX IF NOT EXISTS idx_events_attack ON events(predicted_attack);
                CREATE INDEX IF NOT EXISTS idx_events_session ON events(session_id);
                """
            )
            # Seed known Purdue assets if missing
            for dev_id, meta in OT_ASSETS.items():
                conn.execute(
                    """
                    INSERT OR IGNORE INTO assets
                    (device_id, name, role, purdue_level, ip, mac, vendor, zone, criticality, is_authorized, status)
                    VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, 1, 'ONLINE')
                    """,
                    (
                        dev_id,
                        meta["name"],
                        meta["role"],
                        meta["purdue_level"],
                        meta["ip"],
                        meta["mac"],
                        meta["vendor"],
                        meta["zone"],
                        meta["criticality"],
                    ),
                )

    def clear_telemetry(self) -> None:
        with self._connect() as conn:
            conn.execute("DELETE FROM events")
            conn.execute("DELETE FROM incidents")
            conn.execute("DELETE FROM assets WHERE is_authorized = 0")

    def store_analysis_result(self, analysis: dict[str, Any]) -> dict[str, int]:
        events = analysis.get("events", [])
        incidents = analysis.get("incidents", [])
        stored_events = 0
        stored_incidents = 0

        with self._connect() as conn:
            for ev in events:
                # Register any unrecognized rogue host dynamically in assets table
                src_dev = str(ev["src_device"])
                src_ip = str(ev["src_ip"])
                if src_dev not in OT_ASSETS:
                    conn.execute(
                        """
                        INSERT OR IGNORE INTO assets
                        (device_id, name, role, purdue_level, ip, mac, vendor, zone, criticality, is_authorized, status)
                        VALUES (?, ?, 'ROGUE', 2, ?, 'UNKNOWN', 'Unverified Host', 'Unauthorized / OT VLAN', 'CRITICAL', 0, 'ALERT')
                        """,
                        (src_dev, f"Unrecognized Host {src_dev}", src_ip),
                    )

                conn.execute(
                    """
                    INSERT INTO events (
                        timestamp, session_id, src_device, src_ip, dst_device, dst_ip,
                        function_code, register_address, register_count, register_value,
                        inter_arrival_sec, wellhead_pressure_bar, separator_pressure_bar,
                        valve_position_pct, oil_flow_m3h, pipeline_temp_c, pump_rpm,
                        tank_level_pct, safety_interlock_active, relief_valve_open,
                        physics_flow_residual, process_max_zscore, is_anomaly, anomaly_score,
                        predicted_attack, rf_prediction, confidence, severity,
                        mitre_id, mitre_tactic, top_reason, shap_drivers_json
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        ev["timestamp"],
                        ev["session_id"],
                        src_dev,
                        src_ip,
                        ev["dst_device"],
                        ev["dst_ip"],
                        ev["function_code"],
                        ev["register_address"],
                        ev["register_count"],
                        ev["register_value"],
                        ev["inter_arrival_sec"],
                        ev["wellhead_pressure_bar"],
                        ev["separator_pressure_bar"],
                        ev["valve_position_pct"],
                        ev["oil_flow_m3h"],
                        ev["pipeline_temp_c"],
                        ev["pump_rpm"],
                        ev["tank_level_pct"],
                        ev["safety_interlock_active"],
                        ev["relief_valve_open"],
                        ev["physics_flow_residual"],
                        ev["process_max_zscore"],
                        ev["is_anomaly"],
                        ev["anomaly_score"],
                        ev["predicted_attack"],
                        ev.get("rf_prediction"),
                        ev["confidence"],
                        ev["severity"],
                        ev.get("mitre_id"),
                        ev.get("mitre_tactic"),
                        ev.get("top_reason"),
                        json.dumps(ev.get("shap_drivers", [])),
                    ),
                )
                stored_events += 1

            for inc in incidents:
                conn.execute(
                    """
                    INSERT OR REPLACE INTO incidents (
                        incident_id, title, severity, confidence, status, target_plc,
                        source_hosts_json, session_id, start_timestamp, end_timestamp,
                        alert_count, layers_json, stages_json, mitre_json, categories_json,
                        summary, causation_note, actions_json, evidence_json
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        inc["incident_id"],
                        inc["title"],
                        inc["severity"],
                        inc["confidence"],
                        inc.get("status", "OPEN"),
                        inc["target_plc"],
                        json.dumps(inc["source_hosts"]),
                        inc["session_id"],
                        inc["start_timestamp"],
                        inc["end_timestamp"],
                        inc["alert_count"],
                        json.dumps(inc["layers_triggered"]),
                        json.dumps(inc["kill_chain_stages"]),
                        json.dumps(inc["mitre_techniques"]),
                        json.dumps(inc["attack_categories"]),
                        inc["summary"],
                        inc["causation_note"],
                        json.dumps(inc["recommended_actions"]),
                        json.dumps(inc["evidence"]),
                    ),
                )
                stored_incidents += 1

        return {"stored_events": stored_events, "stored_incidents": stored_incidents}

    def get_assets(self) -> list[dict[str, Any]]:
        with self._connect() as conn:
            rows = conn.execute("SELECT * FROM assets ORDER BY purdue_level DESC, device_id ASC").fetchall()
            return [dict(r) for r in rows]

    def get_topology_edges(self) -> list[dict[str, Any]]:
        with self._connect() as conn:
            rows = conn.execute(
                """
                SELECT
                    src_device, src_ip, dst_device, dst_ip,
                    COUNT(*) AS packet_count,
                    SUM(CASE WHEN predicted_attack != 'normal' THEN 1 ELSE 0 END) AS alert_count,
                    MAX(anomaly_score) AS max_anomaly_score
                FROM events
                GROUP BY src_device, src_ip, dst_device, dst_ip
                ORDER BY packet_count DESC
                """
            ).fetchall()
            return [dict(r) for r in rows]

    def _row_to_event(self, row: sqlite3.Row) -> dict[str, Any]:
        d = dict(row)
        raw_shap = d.pop("shap_drivers_json", "[]")
        try:
            d["shap_drivers"] = json.loads(raw_shap) if raw_shap else []
        except Exception:
            d["shap_drivers"] = []
        return d

    def get_events(self, limit: int = 300, session_id: str | None = None) -> list[dict[str, Any]]:
        with self._connect() as conn:
            if session_id:
                rows = conn.execute(
                    "SELECT * FROM events WHERE session_id = ? ORDER BY timestamp DESC, id DESC LIMIT ?",
                    (session_id, limit),
                ).fetchall()
            else:
                rows = conn.execute(
                    "SELECT * FROM events ORDER BY timestamp DESC, id DESC LIMIT ?",
                    (limit,),
                ).fetchall()
            return [self._row_to_event(r) for r in rows]

    def get_alerts(
        self,
        limit: int = 200,
        severity: str | None = None,
        attack_type: str | None = None,
    ) -> list[dict[str, Any]]:
        clauses = ["predicted_attack != 'normal'"]
        params: list[Any] = []
        if severity and severity != "ALL":
            clauses.append("severity = ?")
            params.append(severity)
        if attack_type and attack_type != "ALL":
            clauses.append("predicted_attack = ?")
            params.append(attack_type)
        params.append(limit)
        sql = f"SELECT * FROM events WHERE {' AND '.join(clauses)} ORDER BY timestamp DESC, id DESC LIMIT ?"
        with self._connect() as conn:
            rows = conn.execute(sql, params).fetchall()
            return [self._row_to_event(r) for r in rows]

    def get_event_by_id(self, event_id: int) -> dict[str, Any] | None:
        with self._connect() as conn:
            row = conn.execute("SELECT * FROM events WHERE id = ?", (event_id,)).fetchone()
            return self._row_to_event(row) if row else None

    def _row_to_incident(self, row: sqlite3.Row) -> dict[str, Any]:
        d = dict(row)
        return {
            "incident_id": d["incident_id"],
            "title": d["title"],
            "severity": d["severity"],
            "confidence": d["confidence"],
            "status": d["status"],
            "target_plc": d["target_plc"],
            "source_hosts": json.loads(d["source_hosts_json"]),
            "session_id": d["session_id"],
            "start_timestamp": d["start_timestamp"],
            "end_timestamp": d["end_timestamp"],
            "alert_count": d["alert_count"],
            "layers_triggered": json.loads(d["layers_json"]),
            "kill_chain_stages": json.loads(d["stages_json"]),
            "mitre_techniques": json.loads(d["mitre_json"]),
            "attack_categories": json.loads(d["categories_json"]),
            "summary": d["summary"],
            "causation_note": d["causation_note"],
            "recommended_actions": json.loads(d["actions_json"]),
            "evidence": json.loads(d["evidence_json"]),
        }

    def get_incidents(self, limit: int = 50) -> list[dict[str, Any]]:
        with self._connect() as conn:
            rows = conn.execute(
                "SELECT * FROM incidents ORDER BY end_timestamp DESC LIMIT ?",
                (limit,),
            ).fetchall()
            return [self._row_to_incident(r) for r in rows]

    def get_incident_by_id(self, incident_id: str) -> dict[str, Any] | None:
        with self._connect() as conn:
            row = conn.execute("SELECT * FROM incidents WHERE incident_id = ?", (incident_id,)).fetchone()
            return self._row_to_incident(row) if row else None

    def update_incident_status(self, incident_id: str, status: str) -> bool:
        with self._connect() as conn:
            cur = conn.execute("UPDATE incidents SET status = ? WHERE incident_id = ?", (status, incident_id))
            return cur.rowcount > 0

    def get_summary_stats(self) -> dict[str, Any]:
        with self._connect() as conn:
            total_events = conn.execute("SELECT COUNT(*) FROM events").fetchone()[0]
            total_alerts = conn.execute("SELECT COUNT(*) FROM events WHERE predicted_attack != 'normal'").fetchone()[0]
            critical_alerts = conn.execute("SELECT COUNT(*) FROM events WHERE severity = 'CRITICAL'").fetchone()[0]
            total_incidents = conn.execute("SELECT COUNT(*) FROM incidents").fetchone()[0]
            open_incidents = conn.execute("SELECT COUNT(*) FROM incidents WHERE status = 'OPEN'").fetchone()[0]
            total_assets = conn.execute("SELECT COUNT(*) FROM assets").fetchone()[0]
            rogue_assets = conn.execute("SELECT COUNT(*) FROM assets WHERE is_authorized = 0").fetchone()[0]

            by_attack = {
                r[0]: r[1]
                for r in conn.execute(
                    "SELECT predicted_attack, COUNT(*) FROM events WHERE predicted_attack != 'normal' GROUP BY predicted_attack"
                ).fetchall()
            }
            by_severity = {
                r[0]: r[1]
                for r in conn.execute(
                    "SELECT severity, COUNT(*) FROM events WHERE predicted_attack != 'normal' GROUP BY severity"
                ).fetchall()
            }

            return {
                "monitoring_mode": "PASSIVE_TAP_READ_ONLY",
                "traffic_blocking_enabled": False,
                "total_assets": total_assets,
                "rogue_assets_detected": rogue_assets,
                "total_events": total_events,
                "total_alerts": total_alerts,
                "critical_alerts": critical_alerts,
                "total_incidents": total_incidents,
                "open_incidents": open_incidents,
                "alerts_by_attack": by_attack,
                "alerts_by_severity": by_severity,
            }

