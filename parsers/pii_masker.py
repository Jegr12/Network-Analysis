"""PAN and Track 2 masking guardrail — applied before any data leaves the parser layer."""
from __future__ import annotations

import re

_PAN_RE = re.compile(r"^\d{12,19}$")
_TRACK2_SEPARATOR = "="


def mask_pan(pan: str) -> str:
    """Mask PAN keeping first 6 and last 4 digits: 411111******1111."""
    pan = pan.strip()
    if not _PAN_RE.match(pan):
        return "INVALID_PAN"
    if len(pan) <= 10:
        return "*" * len(pan)
    return pan[:6] + "*" * (len(pan) - 10) + pan[-4:]


def mask_track2(track2: str) -> str:
    """Mask Track 2 data: keep PAN portion masked, blank everything after '='."""
    if _TRACK2_SEPARATOR not in track2:
        return mask_pan(track2) if _PAN_RE.match(track2.strip()) else "MASKED"

    parts = track2.split(_TRACK2_SEPARATOR, maxsplit=1)
    masked_pan = mask_pan(parts[0])
    masked_rest = "=" + "*" * len(parts[1])
    return masked_pan + masked_rest


def mask_iso8583_fields(fields: dict[str, str]) -> dict[str, str]:
    """Apply PII masking to DE-2 and DE-35 in an ISO 8583 field dict."""
    result = dict(fields)
    if "DE2" in result:
        result["DE2"] = mask_pan(result["DE2"])
    if "DE35" in result:
        result["DE35"] = mask_track2(result["DE35"])
    return result
