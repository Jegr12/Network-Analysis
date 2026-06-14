"""Network anomaly detection: retransmissions, latency, handshake failures, RST loops, DNS."""
from __future__ import annotations

from dataclasses import dataclass, field
from enum import Enum, auto
from typing import Sequence

import pandas as pd
from scapy.all import Packet
from scapy.layers.dns import DNS, DNSQR
from scapy.layers.inet import IP, TCP, UDP

from parsers.stream_tracker import StreamKey, StreamRecord


class AnomalyType(Enum):
    TCP_RETRANSMISSION = auto()
    HIGH_LATENCY = auto()
    TCP_HANDSHAKE_FAILURE = auto()
    RST_LOOP = auto()
    DNS_FAILURE = auto()


@dataclass
class AnomalyEvent:
    type: AnomalyType
    stream_key: StreamKey | None
    description: str
    evidence: list[str] = field(default_factory=list)
    packet_indices: list[int] = field(default_factory=list)


def detect_retransmissions(
    streams: dict[StreamKey, StreamRecord],
) -> list[AnomalyEvent]:
    events: list[AnomalyEvent] = []

    for key, rec in streams.items():
        if key[4] != "TCP":
            continue
        seen_seqs: set[int] = set()
        retrans_count = 0
        for pkt in rec.packets:
            if not pkt.haslayer(TCP):
                continue
            seq = pkt.getlayer(TCP).seq
            payload_len = len(bytes(pkt.getlayer(TCP).payload))
            if payload_len == 0:
                continue
            if seq in seen_seqs:
                retrans_count += 1
            else:
                seen_seqs.add(seq)

        if retrans_count > 0:
            events.append(AnomalyEvent(
                type=AnomalyType.TCP_RETRANSMISSION,
                stream_key=key,
                description=f"TCP retransmissions detected on stream {key[0]}:{key[2]} → {key[1]}:{key[3]}",
                evidence=[f"{retrans_count} duplicate sequence numbers observed"],
            ))

    return events


def detect_high_latency(
    streams: dict[StreamKey, StreamRecord],
    threshold_ms: float = 150.0,
) -> list[AnomalyEvent]:
    events: list[AnomalyEvent] = []

    for key, rec in streams.items():
        if len(rec.packets) < 2:
            continue
        timestamps = sorted(
            float(getattr(p, "time", 0.0)) for p in rec.packets
        )
        spikes: list[float] = []
        for i in range(1, len(timestamps)):
            delta_ms = (timestamps[i] - timestamps[i - 1]) * 1000
            if delta_ms > threshold_ms:
                spikes.append(delta_ms)

        if spikes:
            worst = max(spikes)
            events.append(AnomalyEvent(
                type=AnomalyType.HIGH_LATENCY,
                stream_key=key,
                description=f"High inter-packet latency on stream {key[0]}:{key[2]} → {key[1]}:{key[3]}",
                evidence=[
                    f"{len(spikes)} spike(s) above {threshold_ms} ms threshold",
                    f"Worst spike: {worst:.1f} ms",
                ],
            ))

    return events


def detect_handshake_failures(
    streams: dict[StreamKey, StreamRecord],
    timeout_s: float = 3.0,
) -> list[AnomalyEvent]:
    events: list[AnomalyEvent] = []

    for key, rec in streams.items():
        if key[4] != "TCP":
            continue
        if not rec.syn_seen:
            continue
        if rec.syn_ack_seen:
            continue
        # SYN sent but no SYN-ACK within the stream window
        duration_s = (rec.end_ts - rec.start_ts)
        if duration_s >= timeout_s or not rec.syn_ack_seen:
            events.append(AnomalyEvent(
                type=AnomalyType.TCP_HANDSHAKE_FAILURE,
                stream_key=key,
                description=f"TCP handshake failure: SYN sent with no SYN-ACK ({key[0]}:{key[2]} → {key[1]}:{key[3]})",
                evidence=[
                    f"SYN observed at stream start; no SYN-ACK in {duration_s:.2f}s window",
                    f"Total packets in stream: {rec.pkt_count}",
                ],
            ))

    return events


def detect_reset_loops(
    streams: dict[StreamKey, StreamRecord],
    min_rsts: int = 3,
    window_s: float = 10.0,
) -> list[AnomalyEvent]:
    events: list[AnomalyEvent] = []

    for key, rec in streams.items():
        if key[4] != "TCP":
            continue
        if rec.rst_count < min_rsts:
            continue
        duration_s = max(rec.end_ts - rec.start_ts, 0.001)
        if duration_s <= window_s:
            events.append(AnomalyEvent(
                type=AnomalyType.RST_LOOP,
                stream_key=key,
                description=f"RST loop detected on stream {key[0]}:{key[2]} → {key[1]}:{key[3]}",
                evidence=[
                    f"{rec.rst_count} RST packets within {duration_s:.1f}s",
                    f"Threshold: {min_rsts} RSTs in {window_s}s window",
                ],
            ))

    return events


def detect_dns_failures(packets: Sequence[Packet]) -> list[AnomalyEvent]:
    """Detect DNS NXDOMAIN, SERVFAIL, and other non-zero RCODEs."""
    events: list[AnomalyEvent] = []
    rcode_names = {
        1: "FORMERR", 2: "SERVFAIL", 3: "NXDOMAIN",
        4: "NOTIMP", 5: "REFUSED",
    }

    for pkt in packets:
        if not pkt.haslayer(DNS):
            continue
        dns = pkt.getlayer(DNS)
        rcode = getattr(dns, "rcode", 0)
        if rcode == 0:
            continue

        qname = ""
        if pkt.haslayer(DNSQR):
            qname = pkt.getlayer(DNSQR).qname.decode("ascii", errors="replace").rstrip(".")

        src = pkt.getlayer(IP).src if pkt.haslayer(IP) else "?"
        rcode_label = rcode_names.get(rcode, f"RCODE_{rcode}")

        events.append(AnomalyEvent(
            type=AnomalyType.DNS_FAILURE,
            stream_key=None,
            description=f"DNS failure: {rcode_label} for query '{qname}' from {src}",
            evidence=[
                f"RCODE: {rcode} ({rcode_label})",
                f"Query name: {qname or 'unknown'}",
                f"Responder: {src}",
            ],
        ))

    return events


def run_all_detectors(
    streams: dict[StreamKey, StreamRecord],
    packets: Sequence[Packet],
    latency_threshold_ms: float = 150.0,
) -> list[AnomalyEvent]:
    anomalies: list[AnomalyEvent] = []
    anomalies.extend(detect_retransmissions(streams))
    anomalies.extend(detect_high_latency(streams, latency_threshold_ms))
    anomalies.extend(detect_handshake_failures(streams))
    anomalies.extend(detect_reset_loops(streams))
    anomalies.extend(detect_dns_failures(packets))
    return anomalies
