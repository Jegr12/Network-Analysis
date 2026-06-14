"""NetForensics CLI — Network Forensics & Transaction Analysis."""
from __future__ import annotations

import sys
from enum import Enum
from pathlib import Path
from typing import Optional

import typer
from rich.console import Console

from engine.anomaly_detector import run_all_detectors
from engine.conversation_analyzer import analyze_conversations
from engine.heuristics_engine import analyze_anomalies
from parsers.emv_tlv_parser import parse_tlv, describe_tlv
from parsers.iso8583_parser import parse_iso8583, ISO8583ParseError
from parsers.pcap_ingestor import ingest, PcapIngestError
from parsers.stream_tracker import build_conversations
from parsers.vendor_markers import detect_vendors
from reporters.json_exporter import export_json
from reporters.obsidian_exporter import export_obsidian
from reporters.terminal_reporter import render_terminal

app = typer.Typer(
    name="netforensics",
    help="Modular Network Forensics & Transaction Analysis CLI.",
    no_args_is_help=True,
)
console = Console()
err_console = Console(stderr=True)


class OutputFormat(str, Enum):
    terminal = "terminal"
    json = "json"
    md = "md"


def _check_tshark() -> bool:
    import shutil
    return shutil.which("tshark") is not None


def _extract_iso8583_from_stream(payload: bytes) -> list:
    """Heuristically scan a TCP payload for ISO 8583 messages."""
    messages = []
    offset = 0
    while offset < len(payload) - 4:
        candidate = payload[offset:]
        try:
            msg = parse_iso8583(candidate)
            if msg.mti and msg.mti.isdigit():
                messages.append(msg)
                break
        except ISO8583ParseError:
            pass
        offset += 1
    return messages


@app.command()
def analyze(
    file: Path = typer.Option(..., "--file", "-f", help="Path to .pcap or .pcapng file.", exists=True),
    output: Optional[Path] = typer.Option(None, "--output", "-o", help="Output file path."),
    format: OutputFormat = typer.Option(OutputFormat.terminal, "--format", help="Output format: terminal | json | md"),
    latency_threshold: float = typer.Option(150.0, "--latency-ms", help="Latency spike threshold in ms."),
    streaming: bool = typer.Option(False, "--streaming", help="Force streaming mode for large files."),
) -> None:
    """Analyse a pcap/pcapng file for network anomalies and financial transactions."""

    if not _check_tshark():
        console.print(
            "[yellow]Warning:[/yellow] tshark not found — running in scapy-only mode. "
            "Some protocol dissections may be limited.",
            highlight=False,
        )

    # --- Phase 1: Ingest ---
    try:
        collection = ingest(file, streaming=streaming)
    except PcapIngestError as exc:
        err_console.print(f"[red]Ingestion error:[/red] {exc}")
        raise typer.Exit(code=1)

    console.print(f"[dim]Loaded {collection.total} packets from {file.name}[/dim]")

    # --- Phase 2: Vendor triage ---
    vendor_counts = detect_vendors(collection.packets)

    # --- Phase 3: Stream tracking ---
    streams = build_conversations(collection.packets)
    conversations_df = analyze_conversations(streams)

    # --- Phase 4: Anomaly detection ---
    anomaly_events = run_all_detectors(streams, collection.packets, latency_threshold)
    findings = analyze_anomalies(anomaly_events)

    # --- Phase 5: ISO 8583 extraction ---
    iso_messages = []
    for key, rec in streams.items():
        if key[4] != "TCP":
            continue
        for pkt in rec.packets:
            from scapy.layers.inet import TCP as ScapyTCP
            if not pkt.haslayer(ScapyTCP):
                continue
            payload = bytes(pkt.getlayer(ScapyTCP).payload)
            if len(payload) < 10:
                continue
            iso_messages.extend(_extract_iso8583_from_stream(payload))

    # --- Phase 6: Output ---
    if format == OutputFormat.terminal or output is None:
        render_terminal(conversations_df, findings, iso_messages, vendor_counts, file)

    if output is not None:
        if format == OutputFormat.json:
            export_json(conversations_df, findings, iso_messages, vendor_counts, file, output)
            console.print(f"[green]JSON report written to:[/green] {output}")
        elif format == OutputFormat.md:
            export_obsidian(conversations_df, findings, iso_messages, vendor_counts, file, output)
            console.print(f"[green]Obsidian Markdown report written to:[/green] {output}")
        else:
            render_terminal(conversations_df, findings, iso_messages, vendor_counts, file)


@app.command()
def decode_tlv(
    data: str = typer.Argument(..., help="Hex-encoded EMV TLV data string."),
) -> None:
    """Decode a hex EMV TLV blob and display tag descriptions."""
    try:
        raw = bytes.fromhex(data.replace(" ", "").replace(":", ""))
    except ValueError as exc:
        err_console.print(f"[red]Invalid hex input:[/red] {exc}")
        raise typer.Exit(code=2)

    parsed = parse_tlv(raw)
    described = describe_tlv(parsed)

    if not described:
        console.print("[dim]No recognised EMV tags found in input.[/dim]")
        return

    from rich.table import Table
    from rich import box
    table = Table(box=box.SIMPLE_HEAVY, show_header=True, header_style="bold green")
    table.add_column("Tag")
    table.add_column("Name")
    table.add_column("Value (hex)")
    for tag, info in described.items():
        table.add_column if False else None
        table.add_row(tag, info["name"], info["value"])
    console.print(table)


@app.command()
def decode_iso8583(
    data: str = typer.Argument(..., help="Hex-encoded ISO 8583 message."),
) -> None:
    """Decode a hex ISO 8583 message and display its data elements."""
    try:
        raw = bytes.fromhex(data.replace(" ", "").replace(":", ""))
    except ValueError as exc:
        err_console.print(f"[red]Invalid hex input:[/red] {exc}")
        raise typer.Exit(code=2)

    try:
        msg = parse_iso8583(raw)
    except ISO8583ParseError as exc:
        err_console.print(f"[red]ISO 8583 parse error:[/red] {exc}")
        raise typer.Exit(code=2)

    from rich.table import Table
    from rich import box
    table = Table(box=box.SIMPLE_HEAVY, header_style="bold cyan")
    table.add_column("Field")
    table.add_column("Value")
    for k, v in msg.to_dict().items():
        table.add_row(str(k), str(v))
    console.print(table)


if __name__ == "__main__":
    app()
