"""Per-stream statistical analysis producing a summary DataFrame."""
from __future__ import annotations

import pandas as pd

from parsers.stream_tracker import StreamKey, StreamRecord, streams_to_dataframe


def analyze_conversations(streams: dict[StreamKey, StreamRecord]) -> pd.DataFrame:
    """Produce a summary DataFrame with per-stream health metrics."""
    df = streams_to_dataframe(streams)
    if df.empty:
        return df

    df["handshake_ok"] = df["syn_seen"] & df["syn_ack_seen"]
    df["has_rsts"] = df["rst_count"] > 0
    df["health"] = "OK"
    df.loc[~df["handshake_ok"] & df["syn_seen"], "health"] = "HANDSHAKE_FAIL"
    df.loc[df["rst_count"] >= 3, "health"] = "RST_LOOP"
    df.loc[df["has_rsts"] & (df["health"] == "OK"), "health"] = "RST_OBSERVED"

    return df.sort_values("byte_count", ascending=False).reset_index(drop=True)


def top_talkers(df: pd.DataFrame, n: int = 10) -> pd.DataFrame:
    if df.empty:
        return df
    return df.nlargest(n, "byte_count")[["src_ip", "dst_ip", "proto", "byte_count", "pkt_count", "health"]]
