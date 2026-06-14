"""Root-cause and remediation heuristics engine."""
from __future__ import annotations

from dataclasses import dataclass, field
from typing import Literal

from engine.anomaly_detector import AnomalyEvent, AnomalyType

Severity = Literal["CRITICAL", "HIGH", "MEDIUM", "LOW"]


@dataclass
class FindingSchema:
    problem: str
    evidence: list[str]
    remediation: list[str]
    severity: Severity
    anomaly_type: AnomalyType


_RULES: dict[AnomalyType, dict] = {
    AnomalyType.TCP_RETRANSMISSION: {
        "severity": "HIGH",
        "problem": "TCP Retransmissions Detected",
        "remediation": [
            "Check intermediate network path for packet loss (>0.1% triggers retransmissions at scale).",
            "Review NIC driver and offload settings on sender/receiver (`ethtool -k <iface>`).",
            "Examine duplex mismatch — half-duplex links cause consistent retransmission storms.",
            "Consider TCP window scaling and buffer tuning (`/proc/sys/net/ipv4/tcp_rmem`).",
        ],
    },
    AnomalyType.HIGH_LATENCY: {
        "severity": "MEDIUM",
        "problem": "Elevated Inter-Packet Latency",
        "remediation": [
            "Profile the network path with `mtr` or `traceroute` to identify the high-latency hop.",
            "Check for bufferbloat on the egress interface — consider FQ-CoDel or CAKE qdisc.",
            "Review QoS policies: low-priority traffic queuing may be starving critical flows.",
            "Inspect application-layer delays (e.g., Nagle algorithm enabled — set TCP_NODELAY for latency-sensitive sockets).",
        ],
    },
    AnomalyType.TCP_HANDSHAKE_FAILURE: {
        "severity": "CRITICAL",
        "problem": "TCP Handshake Failure (SYN without SYN-ACK)",
        "remediation": [
            "Verify the destination host is reachable and the service is listening (`ss -tlnp`).",
            "Check firewall rules on both endpoints and any stateful middleboxes (ACL drops SYN silently).",
            "Inspect SYN cookie settings if the server is under SYN-flood conditions.",
            "Confirm routing symmetry — asymmetric paths can cause stateful firewall drops on return SYN-ACK.",
        ],
    },
    AnomalyType.RST_LOOP: {
        "severity": "HIGH",
        "problem": "TCP RST Loop Detected",
        "remediation": [
            "Identify which side is sending RST packets — the initiating side typically indicates application rejection.",
            "Check load balancer health-check misconfiguration causing repeated failed connection attempts.",
            "Review firewall session timeout settings — expired stateful entries cause RST injection.",
            "Inspect TLS handshake failures that may be presenting as immediate RST after TCP establishment.",
        ],
    },
    AnomalyType.DNS_FAILURE: {
        "severity": "MEDIUM",
        "problem": "DNS Resolution Failure",
        "remediation": [
            "For NXDOMAIN: Confirm the DNS record exists in the authoritative zone — check for typos in FQDN.",
            "For SERVFAIL: Inspect the resolver and authoritative server for zone transfer issues or DNSSEC validation failures.",
            "For REFUSED: Verify the DNS client is in the allowed query ACL on the resolver.",
            "Consider DNS redundancy — single-resolver deployments cause cascading failures on resolver outage.",
        ],
    },
}


def analyze_anomalies(anomalies: list[AnomalyEvent]) -> list[FindingSchema]:
    findings: list[FindingSchema] = []

    for event in anomalies:
        rule = _RULES.get(event.type)
        if rule is None:
            continue
        findings.append(FindingSchema(
            problem=rule["problem"],
            evidence=event.evidence,
            remediation=rule["remediation"],
            severity=rule["severity"],
            anomaly_type=event.type,
        ))

    return findings
