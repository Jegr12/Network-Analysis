"""Structured JSON export for forensics reports."""
from __future__ import annotations

import json
from datetime import datetime
from pathlib import Path

import pandas as pd

from engine.heuristics_engine import FindingSchema
from parsers.iso8583_parser import ISO8583Message


def _findings_to_dicts(findings: list[FindingSchema]) -> list[dict]:
    return [
        {
            "severity": f.severity,
            "problem": f.problem,
            "evidence": f.evidence,
            "remediation": f.remediation,
            "anomaly_type": f.anomaly_type.name,
        }
        for f in findings
    ]


def _iso_to_dicts(messages: list[ISO8583Message]) -> list[dict]:
    return [m.to_dict() for m in messages]


def _df_to_records(df: pd.DataFrame) -> list[dict]:
    if df.empty:
        return []
    return json.loads(df.to_json(orient="records"))


def export_json(
    conversations_df: pd.DataFrame,
    findings: list[FindingSchema],
    iso_messages: list[ISO8583Message],
    vendor_counts: dict,
    source_file: Path,
    output_path: Path,
) -> None:
    payload = {
        "meta": {
            "tool": "netforensics",
            "version": "0.1.0",
            "source_file": str(source_file),
            "generated_at": datetime.now().isoformat(),
        },
        "vendor_markers": {
            flag.name: count for flag, count in vendor_counts.items()
        },
        "network_health": {
            "conversations": _df_to_records(conversations_df),
            "total_streams": len(conversations_df),
        },
        "anomalies": {
            "findings": _findings_to_dicts(findings),
            "total": len(findings),
        },
        "financial_transactions": {
            "messages": _iso_to_dicts(iso_messages),
            "total": len(iso_messages),
        },
    }

    output_path.parent.mkdir(parents=True, exist_ok=True)
    with open(output_path, "w", encoding="utf-8") as fh:
        json.dump(payload, fh, indent=2, default=str)
