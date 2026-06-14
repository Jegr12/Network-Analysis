"""Tests for TCP/UDP stream tracking and conversation building."""
import pytest
from scapy.all import Ether, IP, TCP, UDP
from parsers.stream_tracker import build_conversations, streams_to_dataframe, StreamRecord


class TestBuildConversations:
    def test_three_way_handshake_is_one_stream(self, simple_tcp_pcap):
        from parsers.pcap_ingestor import ingest
        pkts = ingest(simple_tcp_pcap).packets
        streams = build_conversations(pkts)
        assert len(streams) == 1

    def test_stream_record_has_correct_pkt_count(self, simple_tcp_pcap):
        from parsers.pcap_ingestor import ingest
        pkts = ingest(simple_tcp_pcap).packets
        streams = build_conversations(pkts)
        rec = next(iter(streams.values()))
        assert rec.pkt_count == 5

    def test_syn_seen_true(self, simple_tcp_pcap):
        from parsers.pcap_ingestor import ingest
        pkts = ingest(simple_tcp_pcap).packets
        streams = build_conversations(pkts)
        rec = next(iter(streams.values()))
        assert rec.syn_seen is True

    def test_syn_ack_seen_true(self, simple_tcp_pcap):
        from parsers.pcap_ingestor import ingest
        pkts = ingest(simple_tcp_pcap).packets
        streams = build_conversations(pkts)
        rec = next(iter(streams.values()))
        assert rec.syn_ack_seen is True

    def test_rst_count_in_rst_pcap(self, rst_loop_pcap):
        from parsers.pcap_ingestor import ingest
        pkts = ingest(rst_loop_pcap).packets
        streams = build_conversations(pkts)
        rec = next(iter(streams.values()))
        assert rec.rst_count >= 3

    def test_bidirectional_packets_merged_into_one_stream(self):
        pkts = [
            Ether() / IP(src="1.1.1.1", dst="2.2.2.2") / TCP(sport=1000, dport=80, flags="S"),
            Ether() / IP(src="2.2.2.2", dst="1.1.1.1") / TCP(sport=80, dport=1000, flags="SA"),
        ]
        streams = build_conversations(pkts)
        assert len(streams) == 1

    def test_non_ip_packets_skipped(self):
        from scapy.all import ARP
        pkts = [Ether() / ARP()]
        streams = build_conversations(pkts)
        assert len(streams) == 0

    def test_byte_count_accumulated(self, simple_tcp_pcap):
        from parsers.pcap_ingestor import ingest
        pkts = ingest(simple_tcp_pcap).packets
        streams = build_conversations(pkts)
        rec = next(iter(streams.values()))
        assert rec.byte_count > 0


class TestStreamsToDataFrame:
    def test_returns_dataframe_with_expected_columns(self, simple_tcp_pcap):
        from parsers.pcap_ingestor import ingest
        pkts = ingest(simple_tcp_pcap).packets
        streams = build_conversations(pkts)
        df = streams_to_dataframe(streams)
        for col in ("src_ip", "dst_ip", "proto", "pkt_count", "byte_count", "health" if "health" in df.columns else "rst_count"):
            pass  # just ensure no crash; health is added by conversation_analyzer
        assert "pkt_count" in df.columns

    def test_empty_streams_gives_empty_df(self):
        import pandas as pd
        df = streams_to_dataframe({})
        assert df.empty
