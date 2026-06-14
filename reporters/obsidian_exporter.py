"""Obsidian-compatible Markdown report exporter."""
from __future__ import annotations

from datetime import datetime
from pathlib import Path

import pandas as pd

from engine.heuristics_engine import FindingSchema
from parsers.iso8583_parser import ISO8583Message

_SEVERITY_EMOJI = {"CRITICAL": "🔴", "HIGH": "🟠", "MEDIUM": "🟡", "LOW": "🟢"}


def _frontmatter(source_file: Path, findings: list[FindingSchema]) -> str:
    today = datetime.now().strftime("%Y-%m-%d")
    severities = [f.severity for f in findings]
    worst = (
        "CRITICAL" if "CRITICAL" in severities else
        "HIGH" if "HIGH" in severities else
        "MEDIUM" if "MEDIUM" in severities else
        "LOW" if severities else "NONE"
    )
    tags = ["network-forensics", "security", f"severity/{worst.lower()}"]
    tag_list = "\n".join(f"  - {t}" for t in tags)
    return (
        "---\n"
        f"date: {today}\n"
        f"source: {source_file.name}\n"
        f"severity: {worst}\n"
        f"findings_count: {len(findings)}\n"
        "tags:\n"
        f"{tag_list}\n"
        "---\n\n"
    )


def _network_health_section(df: pd.DataFrame) -> str:
    lines = ["## Network Health\n"]
    if df.empty:
        lines.append("_No conversations found._\n")
        return "\n".join(lines)

    lines.append("| src_ip | dst_ip | proto | pkts | bytes | duration_ms | health |")
    lines.append("|--------|--------|-------|------|-------|-------------|--------|")
    for _, row in df.head(20).iterrows():
        lines.append(
            f"| {row['src_ip']} | {row['dst_ip']} | {row['proto']} "
            f"| {row['pkt_count']} | {row['byte_count']} "
            f"| {row['duration_ms']:.1f} | {row['health']} |"
        )
    return "\n".join(lines) + "\n"


def _findings_section(findings: list[FindingSchema]) -> str:
    lines = ["## Anomalies & Findings\n"]
    if not findings:
        lines.append("> [!NOTE]\n> No anomalies detected.\n")
        return "\n".join(lines)

    for i, f in enumerate(findings, start=1):
        emoji = _SEVERITY_EMOJI.get(f.severity, "⚪")
        lines.append(f"### Finding {i}: {emoji} {f.problem}\n")
        lines.append(f"> [!WARNING] {f.severity}")
        lines.append(f"> **Type**: `{f.anomaly_type.name}`\n")

        lines.append("**Evidence**")
        for ev in f.evidence:
            lines.append(f"- {ev}")

        lines.append("\n**Remediation**")
        for rem in f.remediation:
            lines.append(f"- {rem}")
        lines.append("")

    return "\n".join(lines) + "\n"


def _financial_section(messages: list[ISO8583Message]) -> str:
    lines = ["## Financial Transaction Log\n"]
    if not messages:
        lines.append("_No ISO 8583 messages found._\n")
        return "\n".join(lines)

    lines.append("| MTI | PAN (masked) | Proc Code | Amount | STAN | Response |")
    lines.append("|-----|-------------|-----------|--------|------|----------|")
    for msg in messages:
        lines.append(
            f"| {msg.mti} | {msg.de2_pan or '—'} | {msg.de3_proc_code or '—'} "
            f"| {msg.de4_amount or '—'} | {msg.de11_stan or '—'} "
            f"| {msg.de39_response_code or '—'} |"
        )
    return "\n".join(lines) + "\n"


def export_obsidian(
    conversations_df: pd.DataFrame,
    findings: list[FindingSchema],
    iso_messages: list[ISO8583Message],
    vendor_counts: dict,
    source_file: Path,
    output_path: Path,
) -> None:
    date_link = f"[[{datetime.now().strftime('%Y-%m-%d')}]]"
    vendor_lines = "\n".join(
        f"- **{flag.name}**: {count} packet(s)" for flag, count in vendor_counts.items()
    ) or "_None detected._"

    content = (
        _frontmatter(source_file, findings)
        + f"# NetForensics Report — {date_link}\n\n"
        + f"**Source**: `{source_file}`\n\n"
        + "## Vendor Markers\n\n"
        + vendor_lines + "\n\n"
        + _network_health_section(conversations_df) + "\n"
        + _findings_section(findings) + "\n"
        + _financial_section(iso_messages)
    )

    output_path.parent.mkdir(parents=True, exist_ok=True)
    output_path.write_text(content, encoding="utf-8")
