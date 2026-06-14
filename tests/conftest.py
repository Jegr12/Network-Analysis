"""Shared fixtures: synthetic pcap, ISO 8583 frames, EMV TLV blobs."""
from __future__ import annotations

import io
import struct
import tempfile
from pathlib import Path

import pytest
from scapy.all import Ether, IP, TCP, UDP, DNS, DNSQR, DNSRR, wrpcap, GRE
from scapy.layers.dns import DNS


# ---------------------------------------------------------------------------
# PCAP helpers
# ---------------------------------------------------------------------------

def _write_pcap(packets, tmp_path: Path, name: str = "test.pcap") -> Path:
    out = tmp_path / name
    wrpcap(str(out), packets)
    return out


@pytest.fixture
def tmp_path_pcap(tmp_path):
    return tmp_path


@pytest.fixture
def simple_tcp_pcap(tmp_path):
    """Three-way handshake + data + FIN."""
    pkts = [
        Ether() / IP(src="10.0.0.1", dst="10.0.0.2") / TCP(sport=12345, dport=80, flags="S", seq=100),
        Ether() / IP(src="10.0.0.2", dst="10.0.0.1") / TCP(sport=80, dport=12345, flags="SA", seq=200, ack=101),
        Ether() / IP(src="10.0.0.1", dst="10.0.0.2") / TCP(sport=12345, dport=80, flags="A", seq=101, ack=201),
        Ether() / IP(src="10.0.0.1", dst="10.0.0.2") / TCP(sport=12345, dport=80, flags="PA", seq=101, ack=201) / b"GET / HTTP/1.1\r\n",
        Ether() / IP(src="10.0.0.2", dst="10.0.0.1") / TCP(sport=80, dport=12345, flags="FA", seq=201, ack=116),
    ]
    return _write_pcap(pkts, tmp_path)


@pytest.fixture
def retransmission_pcap(tmp_path):
    """TCP stream with a duplicate sequence number (retransmission)."""
    pkts = [
        Ether() / IP(src="10.0.0.1", dst="10.0.0.2") / TCP(sport=5000, dport=443, flags="S", seq=1000),
        Ether() / IP(src="10.0.0.2", dst="10.0.0.1") / TCP(sport=443, dport=5000, flags="SA", seq=2000, ack=1001),
        Ether() / IP(src="10.0.0.1", dst="10.0.0.2") / TCP(sport=5000, dport=443, flags="PA", seq=1001, ack=2001) / b"HELLO",
        # Retransmission: same seq=1001 with payload
        Ether() / IP(src="10.0.0.1", dst="10.0.0.2") / TCP(sport=5000, dport=443, flags="PA", seq=1001, ack=2001) / b"HELLO",
    ]
    return _write_pcap(pkts, tmp_path)


@pytest.fixture
def rst_loop_pcap(tmp_path):
    """TCP stream with 4 RST packets."""
    pkts = [
        Ether() / IP(src="192.168.1.1", dst="192.168.1.2") / TCP(sport=6000, dport=8080, flags="S", seq=500),
        Ether() / IP(src="192.168.1.2", dst="192.168.1.1") / TCP(sport=8080, dport=6000, flags="R"),
        Ether() / IP(src="192.168.1.1", dst="192.168.1.2") / TCP(sport=6000, dport=8080, flags="S", seq=500),
        Ether() / IP(src="192.168.1.2", dst="192.168.1.1") / TCP(sport=8080, dport=6000, flags="R"),
        Ether() / IP(src="192.168.1.1", dst="192.168.1.2") / TCP(sport=6000, dport=8080, flags="S", seq=500),
        Ether() / IP(src="192.168.1.2", dst="192.168.1.1") / TCP(sport=8080, dport=6000, flags="R"),
    ]
    return _write_pcap(pkts, tmp_path)


@pytest.fixture
def dns_fail_pcap(tmp_path):
    """DNS response with NXDOMAIN (rcode=3)."""
    pkts = [
        Ether() / IP(src="8.8.8.8", dst="10.0.0.1") / UDP(sport=53, dport=12000) /
        DNS(qr=1, rcode=3, qd=DNSQR(qname="notexist.example.com")),
    ]
    return _write_pcap(pkts, tmp_path)


@pytest.fixture
def erspan_pcap(tmp_path):
    """Packet with GRE/ERSPAN type II proto (Cisco FMC marker)."""
    pkts = [
        Ether() / IP(src="172.16.0.1", dst="172.16.0.2") /
        GRE(proto=0x88BE) /
        IP(src="10.1.1.1", dst="10.1.1.2") /
        TCP(sport=1234, dport=80, flags="S"),
    ]
    return _write_pcap(pkts, tmp_path)


# ---------------------------------------------------------------------------
# ISO 8583 raw bytes
# ---------------------------------------------------------------------------

def _build_iso8583_auth_request() -> bytes:
    """Build a minimal ISO 8583 0200 authorization request."""
    mti = b"0200"

    # Bitmap: DE 2, 3, 4, 11 set (bits 2,3,4,11 = bytes 0x60, 0x20, 0x00, 0x04, 0x00, ...)
    # Bit positions (1-indexed): 2→byte0 bit6, 3→byte0 bit5, 4→byte0 bit4, 11→byte1 bit5
    # byte0: bits 2,3,4 → 0b01110000 = 0x70
    # byte1: bit 11 → bit 3 in byte 1 (11-8=3, so bit position 3 from left = 0b00100000) = 0x20
    # remaining 6 bytes: 0x00
    primary_bitmap = bytes([0x70, 0x20, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00])

    # DE2: PAN LLVAR — length=16, value=4111111111111111
    de2 = b"164111111111111111"
    # DE3: proc code fixed 6
    de3 = b"000000"
    # DE4: amount fixed 12
    de4 = b"000000010000"
    # DE11: STAN fixed 6
    de11 = b"000001"

    return mti + primary_bitmap + de2 + de3 + de4 + de11


@pytest.fixture
def iso8583_auth_bytes() -> bytes:
    return _build_iso8583_auth_request()


@pytest.fixture
def iso8583_with_track2() -> bytes:
    """ISO 8583 0200 with DE2 and DE35."""
    mti = b"0200"
    # Bits 2 and 35: byte0 bit2=0x40, byte4 bit3 (35-32=3→0x20) = byte4=0x20
    # byte0: bit2 → 0b01000000 = 0x40
    # byte4: bit 35 → 35-32=3 → 0b00100000 = 0x20
    primary_bitmap = bytes([0x40, 0x00, 0x00, 0x00, 0x20, 0x00, 0x00, 0x00])
    de2 = b"164111111111111111"
    de35 = b"294111111111111111=251210100000"  # length prefix 29 (actual track2 length)
    return mti + primary_bitmap + de2 + de35


# ---------------------------------------------------------------------------
# EMV TLV blobs
# ---------------------------------------------------------------------------

def _build_emv_tlv() -> bytes:
    """Minimal TLV blob containing 9F26 (AC), 9F36 (ATC), 95 (TVR), 82 (AIP)."""
    def tlv(tag_bytes: bytes, value: bytes) -> bytes:
        return tag_bytes + bytes([len(value)]) + value

    ac = tlv(b"\x9f\x26", b"\x01\x23\x45\x67\x89\xab\xcd\xef")   # 9F26: 8 bytes
    atc = tlv(b"\x9f\x36", b"\x00\x42")                             # 9F36: 2 bytes
    tvr = tlv(b"\x95", b"\x00\x00\x00\x00\x00")                    # 95:   5 bytes
    aip = tlv(b"\x82", b"\x19\x00")                                 # 82:   2 bytes
    return ac + atc + tvr + aip


@pytest.fixture
def emv_tlv_blob() -> bytes:
    return _build_emv_tlv()
