"""Tests for JSON report exporter."""
import json
from pathlib import Path

import pandas as pd
import pytest

from engine.heuristics_engine import FindingSchema
from engine.anomaly_detector import AnomalyType
from parsers.iso8583_parser import ISO8583Message
from parsers.vendor_markers import VendorFlag
from reporters.json_exporter import export_json


def _sample_finding() -> FindingSchema:
    return FindingSchema(
        problem="Test Problem",
        evidence=["evidence A"],
        remediation=["do X", "do Y"],
        severity="HIGH",
        anomaly_type=AnomalyType.TCP_RETRANSMISSION,
    )


def _sample_iso_msg() -> ISO8583Message:
    msg = ISO8583Message()
    msg.mti = "0200"
    msg.de2_pan = "411111******1111"
    msg.de4_amount = "000000010000"
    return msg


def _sample_df() -> pd.DataFrame:
    return pd.DataFrame([{
        "src_ip": "10.0.0.1", "dst_ip": "10.0.0.2",
        "proto": "TCP", "pkt_count": 5, "byte_count": 1024,
        "duration_ms": 10.5, "health": "OK",
    }])


class TestExportJSON:
    def test_creates_output_file(self, tmp_path):
        out = tmp_path / "report.json"
        export_json(_sample_df(), [_sample_finding()], [_sample_iso_msg()],
                    {VendorFlag.CISCO_FMC: 1}, Path("test.pcap"), out)
        assert out.exists()

    def test_valid_json(self, tmp_path):
        out = tmp_path / "report.json"
        export_json(_sample_df(), [], [], {}, Path("test.pcap"), out)
        data = json.loads(out.read_text())
        assert isinstance(data, dict)

    def test_meta_section_present(self, tmp_path):
        out = tmp_path / "report.json"
        export_json(_sample_df(), [], [], {}, Path("test.pcap"), out)
        data = json.loads(out.read_text())
        assert "meta" in data
        assert data["meta"]["tool"] == "netforensics"

    def test_findings_in_output(self, tmp_path):
        out = tmp_path / "report.json"
        export_json(_sample_df(), [_sample_finding()], [], {}, Path("test.pcap"), out)
        data = json.loads(out.read_text())
        assert data["anomalies"]["total"] == 1
        assert data["anomalies"]["findings"][0]["severity"] == "HIGH"

    def test_iso_messages_in_output(self, tmp_path):
        out = tmp_path / "report.json"
        export_json(_sample_df(), [], [_sample_iso_msg()], {}, Path("test.pcap"), out)
        data = json.loads(out.read_text())
        assert data["financial_transactions"]["total"] == 1
        assert data["financial_transactions"]["messages"][0]["MTI"] == "0200"

    def test_pan_remains_masked_in_json(self, tmp_path):
        out = tmp_path / "report.json"
        export_json(_sample_df(), [], [_sample_iso_msg()], {}, Path("test.pcap"), out)
        content = out.read_text()
        assert "4111111111111111" not in content
        assert "411111******1111" in content

    def test_creates_parent_dirs(self, tmp_path):
        out = tmp_path / "subdir" / "deep" / "report.json"
        export_json(_sample_df(), [], [], {}, Path("test.pcap"), out)
        assert out.exists()

    def test_vendor_markers_serialised(self, tmp_path):
        out = tmp_path / "report.json"
        export_json(_sample_df(), [], [], {VendorFlag.CISCO_FMC: 2}, Path("test.pcap"), out)
        data = json.loads(out.read_text())
        assert "CISCO_FMC" in data["vendor_markers"]
