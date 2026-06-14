"""Tests for PAN and Track 2 masking guardrail."""
import pytest
from parsers.pii_masker import mask_pan, mask_track2, mask_iso8583_fields


class TestMaskPan:
    def test_standard_16_digit_visa(self):
        assert mask_pan("4111111111111111") == "411111******1111"

    def test_amex_15_digit(self):
        result = mask_pan("378282246310005")
        assert result.startswith("378282")
        assert result.endswith("0005")
        assert "*" in result

    def test_short_12_digit(self):
        result = mask_pan("123456789012")
        assert result.startswith("123456")
        assert result.endswith("9012")

    def test_preserves_first_6_last_4(self):
        pan = "4111111111111111"
        result = mask_pan(pan)
        assert result[:6] == pan[:6]
        assert result[-4:] == pan[-4:]

    def test_middle_is_all_stars(self):
        result = mask_pan("4111111111111111")
        middle = result[6:-4]
        assert all(c == "*" for c in middle)

    def test_invalid_pan_returns_sentinel(self):
        assert mask_pan("not-a-pan") == "INVALID_PAN"

    def test_too_short_pan_masked(self):
        result = mask_pan("12345678901")  # 11 digits — below minimum
        assert result == "INVALID_PAN"

    def test_whitespace_stripped(self):
        assert mask_pan("  4111111111111111  ") == "411111******1111"


class TestMaskTrack2:
    def test_masks_after_separator(self):
        result = mask_track2("4111111111111111=251210100000")
        assert "=" in result
        after_sep = result.split("=", 1)[1]
        assert all(c == "*" for c in after_sep)

    def test_pan_portion_also_masked(self):
        result = mask_track2("4111111111111111=251210100000")
        pan_portion = result.split("=", 1)[0]
        assert pan_portion == "411111******1111"

    def test_no_separator_falls_back_to_pan_masking(self):
        result = mask_track2("4111111111111111")
        assert result == "411111******1111"

    def test_garbage_without_separator_returns_masked(self):
        result = mask_track2("nottrack2data")
        assert result == "MASKED"


class TestMaskISO8583Fields:
    def test_masks_de2_and_de35(self):
        fields = {
            "DE2": "4111111111111111",
            "DE3": "000000",
            "DE35": "4111111111111111=251210100000",
        }
        result = mask_iso8583_fields(fields)
        assert result["DE2"] == "411111******1111"
        assert "=" in result["DE35"]
        assert result["DE3"] == "000000"  # untouched

    def test_missing_sensitive_fields_no_error(self):
        fields = {"DE3": "000000"}
        result = mask_iso8583_fields(fields)
        assert result == {"DE3": "000000"}
