"""Vendor-specific network marker detection: Cisco FMC/ERSPAN and Fortigate SSL-VPN."""
from __future__ import annotations

from enum import Flag, auto
from typing import Sequence

from scapy.all import Packet
from scapy.layers.inet import IP, UDP, TCP
from scapy.layers.l2 import GRE

ERSPAN_TYPE2_PROTO = 0x88BE
ERSPAN_TYPE3_PROTO = 0x22EB

FORTIGATE_SSLVPN_PORT = 10443
FORTIGATE_DTLS_PORT = 4433
FORTIGATE_PPP_MAGIC = b"\xff\x03\x00\x57"  # FortiGate PPP-over-DTLS magic


class VendorFlag(Flag):
    NONE = 0
    CISCO_FMC = auto()
    FORTIGATE_SSLVPN = auto()


def _is_cisco_fmc(pkt: Packet) -> bool:
    if not pkt.haslayer(GRE):
        return False
    gre = pkt.getlayer(GRE)
    proto = getattr(gre, "proto", None)
    return proto in (ERSPAN_TYPE2_PROTO, ERSPAN_TYPE3_PROTO)


def _is_fortigate_sslvpn(pkt: Packet) -> bool:
    if pkt.haslayer(UDP):
        layer = pkt.getlayer(UDP)
        if getattr(layer, "dport", None) in (FORTIGATE_SSLVPN_PORT, FORTIGATE_DTLS_PORT):
            payload = bytes(layer.payload)
            if payload[:4] == FORTIGATE_PPP_MAGIC:
                return True
            if getattr(layer, "dport", None) == FORTIGATE_SSLVPN_PORT:
                return True
    if pkt.haslayer(TCP):
        layer = pkt.getlayer(TCP)
        if getattr(layer, "dport", None) == FORTIGATE_SSLVPN_PORT:
            return True
    return False


def detect_vendor(pkt: Packet) -> VendorFlag:
    flag = VendorFlag.NONE
    if _is_cisco_fmc(pkt):
        flag |= VendorFlag.CISCO_FMC
    if _is_fortigate_sslvpn(pkt):
        flag |= VendorFlag.FORTIGATE_SSLVPN
    return flag


def detect_vendors(packets: Sequence[Packet]) -> dict[VendorFlag, int]:
    """Return a count of each vendor flag detected across all packets."""
    counts: dict[VendorFlag, int] = {}
    for pkt in packets:
        flag = detect_vendor(pkt)
        if flag != VendorFlag.NONE:
            counts[flag] = counts.get(flag, 0) + 1
    return counts
