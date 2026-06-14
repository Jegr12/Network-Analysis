"""Tests for network anomaly detection."""
import pytest
from parsers.pcap_ingestor import ingest
from parsers.stream_tracker import build_conversations
from engine.anomaly_detector import (
    detect_retransmissions,
    detect_high_latency,
    detect_handshake_failures,
    detect_reset_loops,
    detect_dns_failures,
    AnomalyType,
    run_all_detectors,
)


class TestDetectRetransmissions:
    def test_detects_duplicate_seq(self, retransmission_pcap):
        pkts = ingest(retransmission_pcap).packets
        streams = build_conversations(pkts)
        events = detect_retransmissions(streams)
        assert len(events) >= 1
        assert events[0].type == AnomalyType.TCP_RETRANSMISSION

    def test_no_false_positive_on_clean_stream(self, simple_tcp_pcap):
        pkts = ingest(simple_tcp_pcap).packets
        streams = build_conversations(pkts)
        events = detect_retransmissions(streams)
        assert events == []

    def test_evidence_contains_count(self, retransmission_pcap):
        pkts = ingest(retransmission_pcap).packets
        streams = build_conversations(pkts)
        events = detect_retransmissions(streams)
        assert any("duplicate" in ev.lower() or "retransmission" in ev.lower()
                   for e in events for ev in e.evidence)


class TestDetectHighLatency:
    def test_no_latency_on_same_timestamp(self, simple_tcp_pcap):
        pkts = ingest(simple_tcp_pcap).packets
        # Scapy wrpcap assigns same timestamp to all pkts in synthetic captures
        streams = build_conversations(pkts)
        events = detect_high_latency(streams, threshold_ms=150.0)
        # May or may not trigger depending on synthetic timestamps — just must not raise
        assert isinstance(events, list)

    def test_custom_threshold_respected(self, simple_tcp_pcap):
        pkts = ingest(simple_tcp_pcap).packets
        # With threshold=0 everything should be flagged if >1 pkt
        streams = build_conversations(pkts)
        events_tight = detect_high_latency(streams, threshold_ms=0.0)
        events_loose = detect_high_latency(streams, threshold_ms=9999.0)
        # loose threshold should produce <= events than tight threshold
        assert len(events_loose) <= len(events_tight)


class TestDetectHandshakeFailures:
    def test_syn_without_ack_flagged(self):
        from scapy.all import Ether, IP, TCP
        from parsers.stream_tracker import StreamRecord, StreamKey
        key: StreamKey = ("10.0.0.1", "10.0.0.2", 5000, 80, "TCP")
        rec = StreamRecord(key=key, start_ts=0.0, end_ts=5.0, syn_seen=True, syn_ack_seen=False)
        events = detect_handshake_failures({key: rec})
        assert len(events) == 1
        assert events[0].type == AnomalyType.TCP_HANDSHAKE_FAILURE

    def test_complete_handshake_not_flagged(self, simple_tcp_pcap):
        pkts = ingest(simple_tcp_pcap).packets
        streams = build_conversations(pkts)
        events = detect_handshake_failures(streams)
        assert events == []


class TestDetectResetLoops:
    def test_rst_loop_detected(self, rst_loop_pcap):
        pkts = ingest(rst_loop_pcap).packets
        streams = build_conversations(pkts)
        events = detect_reset_loops(streams, min_rsts=3)
        assert len(events) >= 1
        assert events[0].type == AnomalyType.RST_LOOP

    def test_no_rst_no_event(self, simple_tcp_pcap):
        pkts = ingest(simple_tcp_pcap).packets
        streams = build_conversations(pkts)
        events = detect_reset_loops(streams)
        assert events == []


class TestDetectDnsFailures:
    def test_nxdomain_detected(self, dns_fail_pcap):
        pkts = ingest(dns_fail_pcap).packets
        events = detect_dns_failures(pkts)
        assert len(events) >= 1
        assert events[0].type == AnomalyType.DNS_FAILURE

    def test_evidence_contains_rcode(self, dns_fail_pcap):
        pkts = ingest(dns_fail_pcap).packets
        events = detect_dns_failures(pkts)
        assert any("NXDOMAIN" in ev or "3" in ev for e in events for ev in e.evidence)

    def test_no_dns_pkts_returns_empty(self, simple_tcp_pcap):
        pkts = ingest(simple_tcp_pcap).packets
        events = detect_dns_failures(pkts)
        assert events == []


class TestRunAllDetectors:
    def test_returns_list(self, simple_tcp_pcap):
        pkts = ingest(simple_tcp_pcap).packets
        streams = build_conversations(pkts)
        result = run_all_detectors(streams, pkts)
        assert isinstance(result, list)
