"""Reproducible Synthetic Oil & Gas OT/ICS Dataset Generator.

Generates realistic normal and attack sessions with:
- Independent physical process instances per session
- Strictly session-grouped Train / Validation / Test splits (ZERO data leakage)
- Ground-truth binary & multiclass labels, MITRE ATT&CK for ICS IDs, and session IDs
- Explicit simulation assumptions metadata JSON + sample Scapy PCAP artifact
"""

from __future__ import annotations

import argparse
import json
from pathlib import Path
import time

import numpy as np
import pandas as pd

from config import ATTACK_CATALOG, PLC_IDS, RAW_DIR, SYNTHETIC_DIR
from monitoring.feature_extraction import extract_features
from monitoring.packet_capture import write_events_to_pcap
from simulator.attacker import OTAttackSimulator
from simulator.hmi import AuthorizedTrafficGenerator
from simulator.plc import VirtualPLC
from simulator.process import OilGasProcessSimulator

SINGLE_ATTACK_TYPES = [
    "unauthorized_write",
    "rogue_device",
    "register_scan",
    "unusual_function_code",
    "command_flood",
    "process_manipulation",
]


def _create_fresh_plcs(seed: int) -> dict[str, VirtualPLC]:
    plcs: dict[str, VirtualPLC] = {}
    for offset, plc_id in enumerate(PLC_IDS):
        proc = OilGasProcessSimulator(seed=seed + offset * 31)
        proc.reset(seed=seed + offset * 31)
        plcs[plc_id] = VirtualPLC(plc_id, proc)
    return plcs


def generate_session(
    session_index: int,
    session_kind: str,
    base_timestamp: float,
    seed: int,
    normal_events_count: int = 85,
) -> list[dict]:
    """Generates one complete, self-contained OT monitoring session."""
    session_id = f"SES-{session_index:04d}-{session_kind}"
    plcs = _create_fresh_plcs(seed=seed)
    hmi_gen = AuthorizedTrafficGenerator(seed=seed + 101)
    atk_gen = OTAttackSimulator(seed=seed + 202)
    rng = np.random.default_rng(seed + 303)

    events: list[dict] = []
    ts = base_timestamp

    if session_kind == "normal":
        for _ in range(normal_events_count):
            ev = hmi_gen.generate_normal_event(ts, session_id, plcs)
            ts += ev["inter_arrival_sec"]
            events.append(ev)
        return events

    # Attack sessions start with realistic normal baseline traffic before attack onset
    pre_normal = int(rng.integers(24, 40))
    for _ in range(pre_normal):
        ev = hmi_gen.generate_normal_event(ts, session_id, plcs)
        ts += ev["inter_arrival_sec"]
        events.append(ev)

    if session_kind == "multi_stage_killchain":
        target_plc = str(rng.choice(PLC_IDS))
        atk_events, ts = atk_gen.generate_multi_stage_killchain(
            start_timestamp=ts,
            session_id=session_id,
            plcs=plcs,
            target_plc_id=target_plc,
        )
        events.extend(atk_events)
    else:
        burst_len = int(rng.integers(14, 24))
        atk_events, ts = atk_gen.generate_attack_burst(
            attack_type=session_kind,
            start_timestamp=ts,
            session_id=session_id,
            plcs=plcs,
            n_events=burst_len,
            scenario_type=session_kind,
        )
        events.extend(atk_events)

    # Recovery / post-attack normal polling
    post_normal = int(rng.integers(15, 28))
    for _ in range(post_normal):
        ev = hmi_gen.generate_normal_event(ts, session_id, plcs)
        ts += ev["inter_arrival_sec"]
        events.append(ev)

    return events


def build_datasets(
    n_normal_sessions: int = 45,
    n_attack_sessions_per_type: int = 12,
    n_killchain_sessions: int = 12,
    seed: int = 42,
    output_dir: Path | str = SYNTHETIC_DIR,
) -> dict:
    """Generates session-disjoint train, validation, and test datasets + sample PCAP."""
    out_dir = Path(output_dir)
    out_dir.mkdir(parents=True, exist_ok=True)
    rng = np.random.default_rng(seed)

    # Build balanced session schedule across splits (60% train / 20% val / 20% test)
    split_records: dict[str, list[dict]] = {"train": [], "val": [], "test": []}
    split_sessions: dict[str, list[str]] = {"train": [], "val": [], "test": []}

    session_specs: list[tuple[str, str]] = []  # (split, session_kind)

    def _assign_kind(kind: str, count: int):
        n_train = max(1, int(round(count * 0.60)))
        n_val = max(1, int(round(count * 0.20)))
        n_test = max(1, count - n_train - n_val)
        for _ in range(n_train):
            session_specs.append(("train", kind))
        for _ in range(n_val):
            session_specs.append(("val", kind))
        for _ in range(n_test):
            session_specs.append(("test", kind))

    _assign_kind("normal", n_normal_sessions)
    for atk in SINGLE_ATTACK_TYPES:
        _assign_kind(atk, n_attack_sessions_per_type)
    _assign_kind("multi_stage_killchain", n_killchain_sessions)

    # Shuffle order deterministically for realistic timestamps
    perm = rng.permutation(len(session_specs))
    session_specs = [session_specs[i] for i in perm]

    base_ts = 1765641600.0  # Fixed reproducible epoch baseline
    killchain_sample_for_pcap: list[dict] = []

    for idx, (split_name, kind) in enumerate(session_specs, start=1):
        ses_seed = int(seed * 1000 + idx * 17)
        ses_events = generate_session(
            session_index=idx,
            session_kind=kind,
            base_timestamp=base_ts + idx * 600.0,
            seed=ses_seed,
        )
        split_records[split_name].extend(ses_events)
        split_sessions[split_name].append(ses_events[0]["session_id"])

        if kind == "multi_stage_killchain" and split_name == "test" and not killchain_sample_for_pcap:
            killchain_sample_for_pcap = ses_events

    # Verify strict session disjointness (anti-leakage invariant)
    assert set(split_sessions["train"]).isdisjoint(split_sessions["val"])
    assert set(split_sessions["train"]).isdisjoint(split_sessions["test"])
    assert set(split_sessions["val"]).isdisjoint(split_sessions["test"])

    summary_stats = {}
    for split_name in ("train", "val", "test"):
        raw_df = pd.DataFrame(split_records[split_name])
        raw_df["mitre_id"] = raw_df["attack_type"].map(lambda k: ATTACK_CATALOG[k]["mitre_id"])
        feat_df = extract_features(raw_df)
        csv_path = out_dir / f"{split_name}.csv"
        feat_df.to_csv(csv_path, index=False)
        summary_stats[split_name] = {
            "rows": int(len(feat_df)),
            "sessions": int(feat_df["session_id"].nunique()),
            "attack_rows": int(feat_df["is_attack"].sum()),
            "normal_rows": int((feat_df["is_attack"] == 0).sum()),
            "class_distribution": {k: int(v) for k, v in feat_df["attack_type"].value_counts().items()},
            "path": str(csv_path),
        }

    # Export a real Scapy Modbus TCP PCAP of a test multi-stage kill chain for lab replay
    pcap_path = RAW_DIR / "oil_gas_killchain_demo.pcap"
    if killchain_sample_for_pcap:
        write_events_to_pcap(killchain_sample_for_pcap, pcap_path)

    metadata = {
        "generated_at_utc": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        "random_seed": seed,
        "synthetic_disclosure": (
            "100% synthetic OT/ICS dataset generated via coupled Oil & Gas separator/pipeline "
            "physics and Modbus TCP behavioral simulation. Never presented as real plant captures."
        ),
        "anti_leakage_policy": "Strict session-grouped Train/Val/Test splitting; rolling windows reset per session_id.",
        "assumptions": [
            "Oil & Gas plant modeled as Purdue Levels 0-3 with 3 PLCs, 1 HMI, 1 read-only SCADA Historian, and 1 Engineering Workstation.",
            "Normal polling intervals follow Gaussian distributions around 1.0s (HMI) and 2.0s (SCADA) with bounded jitter.",
            "Authorized Modbus writes originate exclusively from HMI-01 and ENG-WS-01 to approved setpoint registers.",
            "Physical oil flow obeys a nonlinear coupling to discharge valve opening, booster pump RPM, and separator pressure.",
            "Monitoring is strictly passive (SPAN/TAP architecture); zero traffic blocking or control-loop interference.",
        ],
        "splits": summary_stats,
        "demo_pcap": str(pcap_path),
    }

    meta_path = out_dir / "dataset_metadata.json"
    meta_path.write_text(json.dumps(metadata, indent=2), encoding="utf-8")
    return metadata


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="Generate synthetic Oil & Gas OT/ICS datasets.")
    parser.add_argument("--seed", type=int, default=42)
    parser.add_argument("--normal-sessions", type=int, default=45)
    parser.add_argument("--attack-sessions", type=int, default=12)
    parser.add_argument("--killchain-sessions", type=int, default=12)
    args = parser.parse_args()

    meta = build_datasets(
        n_normal_sessions=args.normal_sessions,
        n_attack_sessions_per_type=args.attack_sessions,
        n_killchain_sessions=args.killchain_sessions,
        seed=args.seed,
    )
    print(json.dumps(meta["splits"], indent=2))

