"""EMV BER-TLV parser for key Application Cryptogram tags."""
from __future__ import annotations

EMV_TAG_NAMES: dict[str, str] = {
    "9F26": "Application Cryptogram (AC)",
    "9F36": "Application Transaction Counter (ATC)",
    "95":   "Terminal Verification Results (TVR)",
    "82":   "Application Interchange Profile (AIP)",
    "9F10": "Issuer Application Data",
    "9F37": "Unpredictable Number",
    "9F02": "Amount Authorised",
    "5A":   "Application PAN",
    "57":   "Track 2 Equivalent Data",
}

TAGS_OF_INTEREST = frozenset(EMV_TAG_NAMES.keys())


class EMVParseError(Exception):
    pass


def _read_tag(data: bytes, offset: int) -> tuple[str, int]:
    """Read a BER-TLV tag (1 or 2 bytes). Returns (tag_hex_upper, new_offset)."""
    if offset >= len(data):
        raise EMVParseError("Unexpected end of data reading tag")
    first = data[offset]
    offset += 1
    if (first & 0x1F) == 0x1F:
        # Multi-byte tag
        if offset >= len(data):
            raise EMVParseError("Unexpected end of data in multi-byte tag")
        second = data[offset]
        offset += 1
        tag = f"{first:02X}{second:02X}"
    else:
        tag = f"{first:02X}"
    return tag, offset


def _read_length(data: bytes, offset: int) -> tuple[int, int]:
    """Read a BER-TLV length field. Returns (length, new_offset)."""
    if offset >= len(data):
        raise EMVParseError("Unexpected end of data reading length")
    first = data[offset]
    offset += 1
    if first & 0x80:
        num_bytes = first & 0x7F
        if num_bytes == 0 or num_bytes > 4:
            raise EMVParseError(f"Unsupported length encoding: 0x{first:02X}")
        if offset + num_bytes > len(data):
            raise EMVParseError("Truncated multi-byte length")
        length = int.from_bytes(data[offset:offset + num_bytes], "big")
        offset += num_bytes
    else:
        length = first
    return length, offset


def parse_tlv(data: bytes) -> dict[str, str]:
    """Parse BER-TLV bytes into {TAG_HEX: VALUE_HEX} for all recognised EMV tags."""
    result: dict[str, str] = {}
    offset = 0

    while offset < len(data):
        try:
            tag, offset = _read_tag(data, offset)
            length, offset = _read_length(data, offset)
        except EMVParseError:
            break

        if offset + length > len(data):
            break

        value = data[offset:offset + length]
        offset += length

        if tag in TAGS_OF_INTEREST:
            result[tag] = value.hex().upper()

    return result


def describe_tlv(parsed: dict[str, str]) -> dict[str, dict[str, str]]:
    """Annotate parsed TLV with human-readable names."""
    return {
        tag: {"name": EMV_TAG_NAMES.get(tag, "Unknown"), "value": value}
        for tag, value in parsed.items()
    }
