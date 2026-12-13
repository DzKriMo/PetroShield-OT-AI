"""Passive Scapy Modbus TCP Packet Builder & PCAP Analyzer.

Strictly passive: reads mirrored SPAN/TAP PCAP files or generates synthetic
Modbus TCP PCAP captures for offline analysis and live lab replay.
Never transmits blocking frames, RST packets, or industrial control commands.
"""

from __future__ import annotations

import struct
from pathlib import Path
from typing import Iterable

from scapy.all import Ether, IP, Raw, TCP, rdpcap, wrpcap

from config import IP_TO_DEVICE, OT_ASSETS, PROCESS_NOMINAL

MODBUS_TCP_PORT = 502


def encode_modbus_mbap_pdu(
    transaction_id: int,
    unit_id: int,
    function_code: int,
    register_address: int,
    register_count: int = 1,
    register_value: int = 0,
) -> bytes:
    """Encodes a valid Modbus TCP MBAP header + PDU payload."""
    # Convert 40001-based address to 0-based Modbus PDU offset
    pdu_addr = max(0, int(register_address) - 40001) & 0xFFFF
    fc = int(function_code) & 0xFF

    if fc in (1, 2, 3, 4):
        pdu = struct.pack(">BHH", fc, pdu_addr, max(1, int(register_count)) & 0xFFFF)
    elif fc in (5, 6):
        pdu = struct.pack(">BHH", fc, pdu_addr, int(register_value) & 0xFFFF)
    elif fc in (15, 16):
        qty = max(1, min(int(register_count), 16))
        byte_count = qty * 2
        vals = b"".join(struct.pack(">H", int(register_value) & 0xFFFF) for _ in range(qty))
        pdu = struct.pack(">BHHB", fc, pdu_addr, qty, byte_count) + vals
    else:
        # Rare / diagnostic function codes (e.g. FC 08, 17, 22, 43)
        pdu = struct.pack(">BHH", fc, pdu_addr, int(register_value) & 0xFFFF)

    # MBAP Header: Transaction ID (2B), Protocol ID=0 (2B), Length (2B), Unit ID (1B)
    length = len(pdu) + 1
    mbap = struct.pack(">HHHB", int(transaction_id) & 0xFFFF, 0, length, int(unit_id) & 0xFF)
    return mbap + pdu


def decode_modbus_mbap_pdu(payload: bytes) -> dict | None:
    """Passively decodes a Modbus TCP MBAP header + PDU from raw TCP bytes."""
    if len(payload) < 8:
        return None
    tx_id, proto_id, length, unit_id = struct.unpack(">HHHB", payload[:7])
    if proto_id != 0:
        return None

    fc = payload[7]
    pdu_addr = 0
    reg_count = 1
    reg_value = 0

    if len(payload) >= 12:
        pdu_addr, second_field = struct.unpack(">HH", payload[8:12])
        if fc in (1, 2, 3, 4):
            reg_count = second_field
        elif fc in (5, 6):
            reg_value = second_field
        elif fc in (15, 16) and len(payload) >= 15:
            reg_count = second_field
            reg_value = struct.unpack(">H", payload[13:15])[0]
        else:
            reg_value = second_field

    return {
        "transaction_id": tx_id,
        "unit_id": unit_id,
        "function_code": fc,
        "register_address": 40001 + pdu_addr,
        "register_count": reg_count,
        "register_value": reg_value,
        "payload_bytes": len(payload),
    }


def write_events_to_pcap(events: Iterable[dict], output_pcap: Path | str) -> Path:
    """Converts OT event dictionaries into a genuine Scapy Modbus TCP `.pcap` file."""
    output_path = Path(output_pcap)
    output_path.parent.mkdir(parents=True, exist_ok=True)
    packets = []

    for i, ev in enumerate(events, start=1):
        src_ip = str(ev["src_ip"])
        dst_ip = str(ev["dst_ip"])
        src_dev = IP_TO_DEVICE.get(src_ip)
        dst_dev = IP_TO_DEVICE.get(dst_ip)
        src_mac = OT_ASSETS[src_dev]["mac"] if src_dev else "de:ad:be:ef:99:01"
        dst_mac = OT_ASSETS[dst_dev]["mac"] if dst_dev else "00:1b:1b:01:10:11"

        mb_bytes = encode_modbus_mbap_pdu(
            transaction_id=i,
            unit_id=int(ev.get("unit_id", 1)),
            function_code=int(ev["function_code"]),
            register_address=int(ev["register_address"]),
            register_count=int(ev.get("register_count", 1)),
            register_value=int(ev.get("register_value", 0)),
        )
        pkt = (
            Ether(src=src_mac, dst=dst_mac)
            / IP(src=src_ip, dst=dst_ip)
            / TCP(sport=49152 + (i % 1000), dport=MODBUS_TCP_PORT, flags="PA", seq=i * 100, ack=1)
            / Raw(load=mb_bytes)
        )
        pkt.time = float(ev.get("timestamp", 1700000000.0 + i))
        packets.append(pkt)

    wrpcap(str(output_path), packets)
    return output_path


def parse_pcap_passive(pcap_path: Path | str, session_id: str = "pcap_replay") -> list[dict]:
    """Passively parses a Modbus TCP `.pcap` file into structured OT event dicts."""
    packets = rdpcap(str(pcap_path))
    events: list[dict] = []
    last_ts_by_src: dict[str, float] = {}

    for pkt in packets:
        if not (pkt.haslayer(IP) and pkt.haslayer(TCP) and pkt.haslayer(Raw)):
            continue
        tcp = pkt[TCP]
        if tcp.dport != MODBUS_TCP_PORT and tcp.sport != MODBUS_TCP_PORT:
            continue
        # Only parse client->PLC requests (dport == 502)
        if tcp.dport != MODBUS_TCP_PORT:
            continue

        decoded = decode_modbus_mbap_pdu(bytes(pkt[Raw].load))
        if decoded is None:
            continue

        src_ip = str(pkt[IP].src)
        dst_ip = str(pkt[IP].dst)
        ts = float(pkt.time)
        prev_ts = last_ts_by_src.get(src_ip)
        iat = max(0.005, ts - prev_ts) if prev_ts is not None else 1.0
        last_ts_by_src[src_ip] = ts

        events.append(
            {
                "timestamp": round(ts, 3),
                "session_id": session_id,
                "src_device": IP_TO_DEVICE.get(src_ip, f"UNKNOWN({src_ip})"),
                "src_ip": src_ip,
                "dst_device": IP_TO_DEVICE.get(dst_ip, f"UNKNOWN({dst_ip})"),
                "dst_ip": dst_ip,
                "unit_id": decoded["unit_id"],
                "function_code": decoded["function_code"],
                "register_address": decoded["register_address"],
                "register_count": decoded["register_count"],
                "register_value": decoded["register_value"],
                "payload_bytes": decoded["payload_bytes"],
                "inter_arrival_sec": round(iat, 4),
                # When pure network PCAP lacks historian telemetry, populate nominal baseline
                "wellhead_pressure_bar": PROCESS_NOMINAL["wellhead_pressure_bar"][0],
                "separator_pressure_bar": PROCESS_NOMINAL["separator_pressure_bar"][0],
                "valve_position_pct": PROCESS_NOMINAL["valve_position_pct"][0],
                "oil_flow_m3h": PROCESS_NOMINAL["oil_flow_m3h"][0],
                "pipeline_temp_c": PROCESS_NOMINAL["pipeline_temp_c"][0],
                "pump_rpm": PROCESS_NOMINAL["pump_rpm"][0],
                "tank_level_pct": PROCESS_NOMINAL["tank_level_pct"][0],
                "safety_interlock_active": 1,
                "relief_valve_open": 0,
            }
        )

    return events

