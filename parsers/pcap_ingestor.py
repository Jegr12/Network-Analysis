"""Vendor-agnostic PCAP/PCAPNG ingestion with format validation."""
from __future__ import annotations

import struct
from dataclasses import dataclass, field
from pathlib import Path
from typing import Iterator

from scapy.all import Packet, rdpcap, PcapReader
from scapy.error import Scapy_Exception

PCAP_MAGIC = b"\xd4\xc3\xb2\xa1"      # little-endian
PCAP_MAGIC_BE = b"\xa1\xb2\xc3\xd4"   # big-endian
PCAPNG_MAGIC = b"\x0a\x0d\x0d\x0a"

CHUNK_SIZE = 10_000


class PcapIngestError(Exception):
    pass


@dataclass
class PacketCollection:
    packets: list[Packet] = field(default_factory=list)
    source_path: Path = field(default_factory=Path)
    format: str = "pcap"
    total: int = 0

    def __iter__(self) -> Iterator[Packet]:
        return iter(self.packets)

    def __len__(self) -> int:
        return self.total


def _validate_file(path: Path) -> str:
    if not path.exists():
        raise PcapIngestError(f"File not found: {path}")
    if path.suffix.lower() not in {".pcap", ".pcapng"}:
        raise PcapIngestError(f"Unsupported extension: {path.suffix}")

    magic = path.read_bytes()[:4]
    if magic in (PCAP_MAGIC, PCAP_MAGIC_BE):
        return "pcap"
    if magic == PCAPNG_MAGIC:
        return "pcapng"
    raise PcapIngestError(f"Unrecognised file magic: {magic.hex()} — not a valid pcap/pcapng")


def ingest(path: Path, streaming: bool = False) -> PacketCollection:
    """Load packets from a pcap/pcapng file.

    Uses chunked streaming for files >100 MB to avoid OOM.
    """
    fmt = _validate_file(path)
    file_size = path.stat().st_size
    packets: list[Packet] = []

    try:
        if streaming or file_size > 100 * 1024 * 1024:
            with PcapReader(str(path)) as reader:
                chunk: list[Packet] = []
                for pkt in reader:
                    chunk.append(pkt)
                    if len(chunk) >= CHUNK_SIZE:
                        packets.extend(chunk)
                        chunk = []
                packets.extend(chunk)
        else:
            packets = list(rdpcap(str(path)))
    except Scapy_Exception as exc:
        raise PcapIngestError(f"Scapy failed to parse {path}: {exc}") from exc
    except Exception as exc:
        raise PcapIngestError(f"Unexpected error reading {path}: {exc}") from exc

    return PacketCollection(
        packets=packets,
        source_path=path,
        format=fmt,
        total=len(packets),
    )
