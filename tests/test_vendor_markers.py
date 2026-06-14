"""Tests for vendor-specific network marker detection."""
import pytest
from scapy.all import Ether, IP, TCP, UDP, GRE
from parsers.vendor_markers import detect_vendor, detect_vendors, VendorFlag


class TestDetectVendor:
    def test_erspan_type2_detected_as_cisco_fmc(self):
        pkt = Ether() / IP() / GRE(proto=0x88BE) / IP() / TCP()
        assert detect_vendor(pkt) == VendorFlag.CISCO_FMC

    def test_erspan_type3_detected_as_cisco_fmc(self):
        pkt = Ether() / IP() / GRE(proto=0x22EB) / IP() / TCP()
        assert detect_vendor(pkt) == VendorFlag.CISCO_FMC

    def test_other_gre_proto_not_fmc(self):
        pkt = Ether() / IP() / GRE(proto=0x0800) / IP()
        assert VendorFlag.CISCO_FMC not in detect_vendor(pkt)

    def test_fortigate_ssl_vpn_port_10443_tcp(self):
        pkt = Ether() / IP(src="1.2.3.4", dst="5.6.7.8") / TCP(dport=10443)
        result = detect_vendor(pkt)
        assert VendorFlag.FORTIGATE_SSLVPN in result

    def test_fortigate_dtls_port_4433_udp(self):
        pkt = Ether() / IP() / UDP(dport=4433) / b"\xff\x03\x00\x57\x00"
        result = detect_vendor(pkt)
        assert VendorFlag.FORTIGATE_SSLVPN in result

    def test_plain_http_traffic_is_none(self):
        pkt = Ether() / IP(src="10.0.0.1", dst="10.0.0.2") / TCP(sport=54321, dport=80)
        assert detect_vendor(pkt) == VendorFlag.NONE

    def test_plain_dns_traffic_is_none(self):
        pkt = Ether() / IP() / UDP(sport=5353, dport=53)
        assert detect_vendor(pkt) == VendorFlag.NONE


class TestDetectVendors:
    def test_erspan_pcap_has_cisco_fmc_count(self, erspan_pcap):
        from parsers.pcap_ingestor import ingest
        col = ingest(erspan_pcap)
        counts = detect_vendors(col.packets)
        assert VendorFlag.CISCO_FMC in counts
        assert counts[VendorFlag.CISCO_FMC] >= 1

    def test_empty_list_returns_empty(self):
        assert detect_vendors([]) == {}
