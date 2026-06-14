"""Tests for EMV BER-TLV parser."""
import pytest
from parsers.emv_tlv_parser import parse_tlv, describe_tlv, EMVParseError


class TestParseTLV:
    def test_parses_ac_tag_9f26(self, emv_tlv_blob):
        result = parse_tlv(emv_tlv_blob)
        assert "9F26" in result
        assert len(result["9F26"]) == 16  # 8 bytes = 16 hex chars

    def test_parses_atc_tag_9f36(self, emv_tlv_blob):
        result = parse_tlv(emv_tlv_blob)
        assert "9F36" in result
        assert result["9F36"] == "0042"

    def test_parses_tvr_tag_95(self, emv_tlv_blob):
        result = parse_tlv(emv_tlv_blob)
        assert "95" in result
        assert len(result["95"]) == 10  # 5 bytes = 10 hex chars

    def test_parses_aip_tag_82(self, emv_tlv_blob):
        result = parse_tlv(emv_tlv_blob)
        assert "82" in result
        assert result["82"] == "1900"

    def test_ac_value_correct(self, emv_tlv_blob):
        result = parse_tlv(emv_tlv_blob)
        assert result["9F26"] == "0123456789ABCDEF"

    def test_empty_bytes_returns_empty(self):
        assert parse_tlv(b"") == {}

    def test_unknown_tags_ignored(self):
        # Tag 0x01 (not in TAGS_OF_INTEREST) should not appear in result
        data = b"\x01\x02\xFF\xFF"  # tag 01, length 2, value FFFF
        result = parse_tlv(data)
        assert "01" not in result

    def test_multi_byte_tag_parsed(self, emv_tlv_blob):
        result = parse_tlv(emv_tlv_blob)
        # 9F26 is a two-byte tag (0x9F 0x26) — must be present
        assert "9F26" in result

    def test_truncated_data_does_not_raise(self):
        # Partial TLV — should stop gracefully
        result = parse_tlv(b"\x9f\x26\x08\x01\x02")
        assert result == {}


class TestDescribeTLV:
    def test_annotates_known_tags(self, emv_tlv_blob):
        parsed = parse_tlv(emv_tlv_blob)
        described = describe_tlv(parsed)
        assert "9F26" in described
        assert described["9F26"]["name"] == "Application Cryptogram (AC)"

    def test_preserves_value(self, emv_tlv_blob):
        parsed = parse_tlv(emv_tlv_blob)
        described = describe_tlv(parsed)
        assert described["9F26"]["value"] == parsed["9F26"]
