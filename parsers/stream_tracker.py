"""TCP/UDP conversation reassembly and stream tracking."""
from __future__ import annotations

from dataclasses import dataclass, field
from typing import Sequence

import pandas as pd
from scapy.all import Packet
from scapy.layers.inet import IP, TCP, UDP


StreamKey = tuple[str, str, int, int, str]  # (src_ip, dst_ip, src_port, dst_port, proto)


@dataclass
class StreamRecord:
    key: StreamKey
    packets: list[Packet] = field(default_factory=list)
    start_ts: float = 0.0
    end_ts: float = 0.0
    byte_count: int = 0
    syn_seen: bool = False
    syn_ack_seen: bool = False
    fin_seen: bool = False
    rst_count: int = 0

    @property
    def duration_ms(self) -> float:
        return (self.end_ts - self.start_ts) * 1000

    @property
    def pkt_count(self) -> int:
        return len(self.packets)


def _stream_key(pkt: Packet) -> StreamKey | None:
    if not pkt.haslayer(IP):
        return None
    ip = pkt.getlayer(IP)
    src, dst = ip.src, ip.dst

    if pkt.haslayer(TCP):
        tcp = pkt.getlayer(TCP)
        return (src, dst, tcp.sport, tcp.dport, "TCP")
    if pkt.haslayer(UDP):
        udp = pkt.getlayer(UDP)
        return (src, dst, udp.sport, udp.dport, "UDP")
    return None


def _canonical_key(key: StreamKey) -> StreamKey:
    """Normalise bidirectional streams to a single key."""
    src_ip, dst_ip, src_port, dst_port, proto = key
    fwd = (src_ip, dst_ip, src_port, dst_port, proto)
    rev = (dst_ip, src_ip, dst_port, src_port, proto)
    return min(fwd, rev)


def build_conversations(packets: Sequence[Packet]) -> dict[StreamKey, StreamRecord]:
    streams: dict[StreamKey, StreamRecord] = {}

    for pkt in packets:
        raw_key = _stream_key(pkt)
        if raw_key is None:
            continue
        key = _canonical_key(raw_key)
        ts = float(getattr(pkt, "time", 0.0))

        if key not in streams:
            streams[key] = StreamRecord(key=key, start_ts=ts, end_ts=ts)
        rec = streams[key]
        rec.packets.append(pkt)
        rec.end_ts = max(rec.end_ts, ts)
        rec.byte_count += len(pkt)

        if pkt.haslayer(TCP):
            flags = pkt.getlayer(TCP).flags
            if flags & 0x02:  # SYN
                rec.syn_seen = True
            if flags & 0x12:  # SYN-ACK
                rec.syn_ack_seen = True
            if flags & 0x01:  # FIN
                rec.fin_seen = True
            if flags & 0x04:  # RST
                rec.rst_count += 1

    return streams


def streams_to_dataframe(streams: dict[StreamKey, StreamRecord]) -> pd.DataFrame:
    rows = []
    for key, rec in streams.items():
        rows.append({
            "src_ip": key[0],
            "dst_ip": key[1],
            "src_port": key[2],
            "dst_port": key[3],
            "proto": key[4],
            "pkt_count": rec.pkt_count,
            "byte_count": rec.byte_count,
            "duration_ms": rec.duration_ms,
            "syn_seen": rec.syn_seen,
            "syn_ack_seen": rec.syn_ack_seen,
            "fin_seen": rec.fin_seen,
            "rst_count": rec.rst_count,
        })
    return pd.DataFrame(rows)
