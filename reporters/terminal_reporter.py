"""Rich terminal renderer for forensics reports."""
from __future__ import annotations

from datetime import datetime
from pathlib import Path

import pandas as pd
from rich.console import Console
from rich.markdown import Markdown
from rich.panel import Panel
from rich.table import Table
from rich import box

from engine.heuristics_engine import FindingSchema, Severity
from parsers.iso8583_parser import ISO8583Message

_SEVERITY_COLORS: dict[Severity, str] = {
    "CRITICAL": "bold red",
    "HIGH": "yellow",
    "MEDIUM": "cyan",
    "LOW": "white",
}

console = Console()


def _severity_badge(sev: Severity) -> str:
    color = _SEVERITY_COLORS.get(sev, "white")
    return f"[{color}][{sev}][/{color}]"


def render_network_health(df: pd.DataFrame) -> None:
    console.rule("[bold blue]Network Health[/bold blue]")
    if df.empty:
        console.print("[dim]No TCP/UDP conversations found.[/dim]")
        return

    table = Table(box=box.SIMPLE_HEAVY, show_header=True, header_style="bold magenta")
    for col in ("src_ip", "dst_ip", "proto", "pkt_count", "byte_count", "duration_ms", "health"):
        table.add_column(col)

    for _, row in df.head(20).iterrows():
        health_color = "green" if row["health"] == "OK" else "red"
        table.add_row(
            str(row["src_ip"]),
            str(row["dst_ip"]),
            str(row["proto"]),
            str(row["pkt_count"]),
            str(row["byte_count"]),
            f"{row['duration_ms']:.1f}",
            f"[{health_color}]{row['health']}[/{health_color}]",
        )
    console.print(table)


def render_findings(findings: list[FindingSchema]) -> None:
    console.rule("[bold red]Anomalies & Findings[/bold red]")
    if not findings:
        console.print("[green]No anomalies detected.[/green]")
        return

    for i, f in enumerate(findings, start=1):
        badge = _severity_badge(f.severity)
        console.print(f"\n{badge} **Finding {i}: {f.problem}**")
        console.print("  [bold]Evidence:[/bold]")
        for ev in f.evidence:
            console.print(f"    • {ev}")
        console.print("  [bold]Remediation:[/bold]")
        for rem in f.remediation:
            console.print(f"    → {rem}")


def render_financial_log(messages: list[ISO8583Message]) -> None:
    console.rule("[bold green]Financial Transaction Log[/bold green]")
    if not messages:
        console.print("[dim]No ISO 8583 messages found.[/dim]")
        return

    table = Table(box=box.SIMPLE_HEAVY, show_header=True, header_style="bold green")
    for col in ("MTI", "PAN (masked)", "Proc Code", "Amount", "STAN", "Response"):
        table.add_column(col)

    for msg in messages:
        table.add_row(
            msg.mti,
            msg.de2_pan or "—",
            msg.de3_proc_code or "—",
            msg.de4_amount or "—",
            msg.de11_stan or "—",
            msg.de39_response_code or "—",
        )
    console.print(table)


def render_vendor_flags(vendor_counts: dict) -> None:
    if not vendor_counts:
        return
    console.rule("[bold yellow]Vendor Markers Detected[/bold yellow]")
    for flag, count in vendor_counts.items():
        console.print(f"  • [yellow]{flag.name}[/yellow]: {count} packet(s)")


def render_terminal(
    conversations_df: pd.DataFrame,
    findings: list[FindingSchema],
    iso_messages: list[ISO8583Message],
    vendor_counts: dict,
    source_file: Path,
) -> None:
    ts = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    console.print(Panel(
        f"[bold]NetForensics Report[/bold]\nSource: [cyan]{source_file}[/cyan]\nGenerated: {ts}",
        style="blue",
    ))
    render_vendor_flags(vendor_counts)
    render_network_health(conversations_df)
    render_findings(findings)
    render_financial_log(iso_messages)
