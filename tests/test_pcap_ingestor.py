"""Tests for PCAP ingestion and validation."""
import pytest
from pathlib import Path
from parsers.pcap_ingestor import ingest, PcapIngestError, PacketCollection


class TestIngest:
    def test_returns_packet_collection(self, simple_tcp_pcap):
        result = ingest(simple_tcp_pcap)
        assert isinstance(result, PacketCollection)

    def test_correct_packet_count(self, simple_tcp_pcap):
        result = ingest(simple_tcp_pcap)
        assert result.total == 5

    def test_len_matches_total(self, simple_tcp_pcap):
        result = ingest(simple_tcp_pcap)
        assert len(result) == result.total

    def test_iterable(self, simple_tcp_pcap):
        result = ingest(simple_tcp_pcap)
        pkts = list(result)
        assert len(pkts) == 5

    def test_format_detected_as_pcap(self, simple_tcp_pcap):
        result = ingest(simple_tcp_pcap)
        assert result.format == "pcap"

    def test_source_path_set(self, simple_tcp_pcap):
        result = ingest(simple_tcp_pcap)
        assert result.source_path == simple_tcp_pcap

    def test_file_not_found_raises(self, tmp_path):
        with pytest.raises(PcapIngestError, match="File not found"):
            ingest(tmp_path / "nonexistent.pcap")

    def test_wrong_extension_raises(self, tmp_path):
        f = tmp_path / "capture.txt"
        f.write_bytes(b"garbage")
        with pytest.raises(PcapIngestError, match="Unsupported extension"):
            ingest(f)

    def test_bad_magic_raises(self, tmp_path):
        f = tmp_path / "bad.pcap"
        f.write_bytes(b"\xDE\xAD\xBE\xEF" + b"\x00" * 20)
        with pytest.raises(PcapIngestError, match="Unrecognised file magic"):
            ingest(f)

    def test_streaming_mode(self, simple_tcp_pcap):
        result = ingest(simple_tcp_pcap, streaming=True)
        assert result.total == 5
