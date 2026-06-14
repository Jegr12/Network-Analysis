"""ISO 8583 financial message parser with PII masking."""
from __future__ import annotations

import struct
from dataclasses import dataclass, field

from parsers.pii_masker import mask_pan, mask_track2


class ISO8583ParseError(Exception):
    pass


@dataclass
class ISO8583Message:
    mti: str = ""
    de2_pan: str = ""            # PAN — always masked
    de3_proc_code: str = ""
    de4_amount: str = ""
    de11_stan: str = ""
    de35_track2: str = ""        # Track 2 — always masked
    de39_response_code: str = ""
    raw_bitmap: bytes = field(default=b"", repr=False)
    active_des: list[int] = field(default_factory=list)

    def to_dict(self) -> dict:
        return {
            "MTI": self.mti,
            "DE2_PAN": self.de2_pan,
            "DE3_ProcCode": self.de3_proc_code,
            "DE4_Amount": self.de4_amount,
            "DE11_STAN": self.de11_stan,
            "DE35_Track2": self.de35_track2,
            "DE39_ResponseCode": self.de39_response_code,
            "ActiveDEs": self.active_des,
        }


def _parse_bitmap(data: bytes, offset: int) -> tuple[list[int], int]:
    """Parse primary (and optional secondary) bitmap. Returns (active DEs, new offset)."""
    if offset + 8 > len(data):
        raise ISO8583ParseError("Truncated bitmap")
    primary = data[offset:offset + 8]
    offset += 8
    active: list[int] = []

    has_secondary = (primary[0] & 0x80) != 0
    bitmap_bytes = primary
    if has_secondary:
        if offset + 8 > len(data):
            raise ISO8583ParseError("Truncated secondary bitmap")
        bitmap_bytes = primary + data[offset:offset + 8]
        offset += 8

    for byte_idx, byte in enumerate(bitmap_bytes):
        for bit_idx in range(8):
            if byte & (0x80 >> bit_idx):
                de = byte_idx * 8 + bit_idx + 1
                active.append(de)

    return active, offset


def _read_llvar(data: bytes, offset: int) -> tuple[str, int]:
    """Read a 2-digit length prefix + value field."""
    if offset + 2 > len(data):
        raise ISO8583ParseError("Truncated LLVAR length")
    try:
        length = int(data[offset:offset + 2].decode("ascii"))
    except (ValueError, UnicodeDecodeError) as e:
        raise ISO8583ParseError(f"Invalid LLVAR length at offset {offset}") from e
    offset += 2
    if offset + length > len(data):
        raise ISO8583ParseError("Truncated LLVAR value")
    value = data[offset:offset + length].decode("ascii", errors="replace")
    return value, offset + length


def _read_fixed(data: bytes, offset: int, length: int) -> tuple[str, int]:
    if offset + length > len(data):
        raise ISO8583ParseError(f"Truncated fixed field (need {length} bytes at {offset})")
    value = data[offset:offset + length].decode("ascii", errors="replace")
    return value, offset + length


def parse_iso8583(raw: bytes) -> ISO8583Message:
    """Parse an ISO 8583 message from raw bytes."""
    if len(raw) < 10:
        raise ISO8583ParseError("Message too short to be ISO 8583")

    offset = 0

    # MTI — 4 ASCII digits
    try:
        mti = raw[offset:offset + 4].decode("ascii")
        if not mti.isdigit():
            raise ISO8583ParseError(f"Invalid MTI: {mti!r}")
    except UnicodeDecodeError as e:
        raise ISO8583ParseError("Non-ASCII MTI") from e
    offset += 4

    active_des, offset = _parse_bitmap(raw, offset)

    msg = ISO8583Message(mti=mti, active_des=active_des)

    for de in active_des:
        if de == 1:
            continue  # secondary bitmap indicator, already consumed

        if de == 2:
            pan, offset = _read_llvar(raw, offset)
            msg.de2_pan = mask_pan(pan)

        elif de == 3:
            proc, offset = _read_fixed(raw, offset, 6)
            msg.de3_proc_code = proc

        elif de == 4:
            amount, offset = _read_fixed(raw, offset, 12)
            msg.de4_amount = amount

        elif de == 11:
            stan, offset = _read_fixed(raw, offset, 6)
            msg.de11_stan = stan

        elif de == 35:
            track2, offset = _read_llvar(raw, offset)
            msg.de35_track2 = mask_track2(track2)

        elif de == 39:
            rc, offset = _read_fixed(raw, offset, 2)
            msg.de39_response_code = rc

        # Unknown/unimplemented DEs: we cannot skip without knowing their length.
        # In a real implementation we'd carry a full DE length table.
        # For the scope of this tool we stop at the first unknown active DE.
        else:
            break

    return msg
