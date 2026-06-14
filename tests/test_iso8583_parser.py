"""Tests for ISO 8583 parser."""
import pytest
from parsers.iso8583_parser import parse_iso8583, ISO8583ParseError, ISO8583Message


class TestParseISO8583:
    def test_mti_correct(self, iso8583_auth_bytes):
        msg = parse_iso8583(iso8583_auth_bytes)
        assert msg.mti == "0200"

    def test_pan_is_masked(self, iso8583_auth_bytes):
        msg = parse_iso8583(iso8583_auth_bytes)
        assert msg.de2_pan == "411111******1111"

    def test_pan_raw_not_present(self, iso8583_auth_bytes):
        msg = parse_iso8583(iso8583_auth_bytes)
        assert "4111111111111111" not in msg.de2_pan

    def test_proc_code_extracted(self, iso8583_auth_bytes):
        msg = parse_iso8583(iso8583_auth_bytes)
        assert msg.de3_proc_code == "000000"

    def test_amount_extracted(self, iso8583_auth_bytes):
        msg = parse_iso8583(iso8583_auth_bytes)
        assert msg.de4_amount == "000000010000"

    def test_stan_extracted(self, iso8583_auth_bytes):
        msg = parse_iso8583(iso8583_auth_bytes)
        assert msg.de11_stan == "000001"

    def test_active_des_populated(self, iso8583_auth_bytes):
        msg = parse_iso8583(iso8583_auth_bytes)
        assert 2 in msg.active_des
        assert 3 in msg.active_des
        assert 4 in msg.active_des
        assert 11 in msg.active_des

    def test_track2_masked(self, iso8583_with_track2):
        msg = parse_iso8583(iso8583_with_track2)
        assert msg.de35_track2 != ""
        raw_pan = "4111111111111111"
        assert raw_pan not in msg.de35_track2

    def test_to_dict_has_all_keys(self, iso8583_auth_bytes):
        msg = parse_iso8583(iso8583_auth_bytes)
        d = msg.to_dict()
        assert "MTI" in d
        assert "DE2_PAN" in d
        assert "DE4_Amount" in d

    def test_too_short_raises(self):
        with pytest.raises(ISO8583ParseError):
            parse_iso8583(b"\x02\x00")

    def test_invalid_mti_raises(self):
        with pytest.raises(ISO8583ParseError):
            parse_iso8583(b"ABCD" + b"\x00" * 20)

    def test_truncated_bitmap_raises(self):
        with pytest.raises(ISO8583ParseError):
            parse_iso8583(b"0200" + b"\x00" * 3)  # bitmap needs 8 bytes
