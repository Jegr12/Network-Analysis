"""Tests for heuristics engine root-cause and remediation output."""
import pytest
from engine.anomaly_detector import AnomalyEvent, AnomalyType
from engine.heuristics_engine import analyze_anomalies, FindingSchema


def _make_event(anomaly_type: AnomalyType) -> AnomalyEvent:
    return AnomalyEvent(
        type=anomaly_type,
        stream_key=("10.0.0.1", "10.0.0.2", 1234, 80, "TCP"),
        description="test event",
        evidence=["test evidence"],
    )


class TestAnalyzeAnomalies:
    def test_handshake_failure_produces_finding(self):
        events = [_make_event(AnomalyType.TCP_HANDSHAKE_FAILURE)]
        findings = analyze_anomalies(events)
        assert len(findings) == 1
        assert findings[0].severity == "CRITICAL"

    def test_retransmission_produces_high_severity(self):
        events = [_make_event(AnomalyType.TCP_RETRANSMISSION)]
        findings = analyze_anomalies(events)
        assert findings[0].severity == "HIGH"

    def test_high_latency_produces_medium_severity(self):
        events = [_make_event(AnomalyType.HIGH_LATENCY)]
        findings = analyze_anomalies(events)
        assert findings[0].severity == "MEDIUM"

    def test_rst_loop_produces_high_severity(self):
        events = [_make_event(AnomalyType.RST_LOOP)]
        findings = analyze_anomalies(events)
        assert findings[0].severity == "HIGH"

    def test_dns_failure_produces_finding_with_remediation(self):
        events = [_make_event(AnomalyType.DNS_FAILURE)]
        findings = analyze_anomalies(events)
        assert len(findings[0].remediation) > 0

    def test_finding_evidence_carried_from_event(self):
        events = [_make_event(AnomalyType.TCP_RETRANSMISSION)]
        events[0].evidence = ["1 duplicate seq observed"]
        findings = analyze_anomalies(events)
        assert "1 duplicate seq observed" in findings[0].evidence

    def test_finding_problem_is_nonempty_string(self):
        for atype in AnomalyType:
            events = [_make_event(atype)]
            findings = analyze_anomalies(events)
            if findings:
                assert isinstance(findings[0].problem, str)
                assert len(findings[0].problem) > 0

    def test_remediation_is_list_of_strings(self):
        events = [_make_event(AnomalyType.TCP_HANDSHAKE_FAILURE)]
        findings = analyze_anomalies(events)
        for rem in findings[0].remediation:
            assert isinstance(rem, str)

    def test_empty_input_returns_empty(self):
        assert analyze_anomalies([]) == []

    def test_multiple_events_multiple_findings(self):
        events = [
            _make_event(AnomalyType.TCP_RETRANSMISSION),
            _make_event(AnomalyType.DNS_FAILURE),
        ]
        findings = analyze_anomalies(events)
        assert len(findings) == 2
