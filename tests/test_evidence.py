"""
Unit Tests for Evidence Preservation, Timeline, Chain of Custody, and Report Generation.
"""
import os
import tempfile
import time
from evidence.timeline import ForensicTimeline
from evidence.evidence_hasher import EvidenceHasher
from evidence.chain_of_custody import ChainOfCustodyManager
from evidence.evidence_collector import EvidenceCollector
from reports.report_generator import ForensicReportGenerator

def test_forensic_timeline():
    timeline = ForensicTimeline()
    events = [
        {
            "timestamp": time.time(),
            "filename": "payroll.xlsx",
            "user": "bob",
            "destination_type": "USB",
            "event_type": "COPIED",
            "severity": "HIGH",
            "risk_score": 75,
            "hash_after": "1234567890abcdef" * 4,
            "detection_reasons": ["USB transfer", "Confidential classification"]
        }
    ]
    timeline.build_from_events(events)
    all_results = timeline.filter()
    assert len(all_results) >= 2

    user_results = timeline.filter(user="bob")
    assert len(user_results) == 1

    csv_out = timeline.export_csv(all_results)
    assert "payroll.xlsx" in csv_out
    assert "USB" in csv_out

def test_evidence_collector_package_generation():
    with tempfile.TemporaryDirectory() as tmpdir:
        config = {
            "system": {
                "evidence_vault": tmpdir
            }
        }
        collector = EvidenceCollector(config)
        incident = {
            "id": "INC-2026-TEST",
            "title": "USB Sensitive Transfer",
            "severity": "CRITICAL",
            "risk_score": 90,
            "user": "alice",
            "source": "/tmp/source",
            "destination": "/media/usb",
            "affected_files_count": 1,
            "status": "NEW"
        }
        events = [
            {
                "filename": "passwords.txt",
                "extension": ".txt",
                "size_bytes": 1024,
                "sensitivity": "CRITICAL",
                "source_path": "/tmp/source/passwords.txt",
                "destination_path": "/media/usb/passwords.txt",
                "hash_before": "a" * 64,
                "hash_after": "a" * 64,
                "integrity_status": "MATCH",
                "severity": "CRITICAL",
                "risk_score": 90,
                "detection_reasons": ["Critical file to USB"]
            }
        ]

        pkg_dir = collector.create_evidence_package(incident, events)
        assert os.path.exists(pkg_dir)

        # Check required forensic files
        required_files = [
            "incident.json",
            "events.json",
            "timeline.csv",
            "affected_files.csv",
            "hashes.txt",
            "process_info.json",
            "usb_info.json",
            "chain_of_custody.json",
            "manifest_sha256.txt"
        ]
        for rf in required_files:
            assert os.path.exists(os.path.join(pkg_dir, rf)), f"Missing {rf}"

        # Verify manifest hash
        manifest_path = os.path.join(pkg_dir, "manifest_sha256.txt")
        manifest_digest = EvidenceHasher.hash_evidence_file(manifest_path)
        assert manifest_digest is not None
        assert len(manifest_digest) == 64

def test_pdf_report_generator():
    with tempfile.TemporaryDirectory() as tmpdir:
        generator = ForensicReportGenerator(output_dir=tmpdir)
        incident = {
            "id": "INC-2026-REPORT-TEST",
            "title": "Mass File Movement Alert",
            "severity": "HIGH",
            "risk_score": 78,
            "user": "carol",
            "source": "/home/carol/work",
            "destination": "Removable USB",
            "affected_files_count": 2,
            "status": "INVESTIGATING",
            "detection_reasons": ["Mass transfer rate exceeded", "Sensitive directory access"]
        }
        events = [
            {
                "filename": "financial_report.csv",
                "sensitivity": "CONFIDENTIAL",
                "size_bytes": 5000,
                "hash_before": "e" * 64,
                "hash_after": "e" * 64,
                "integrity_status": "MATCH",
                "severity": "HIGH",
                "risk_score": 78,
                "event_type": "COPIED",
                "user": "carol"
            },
            {
                "filename": "client_records.xlsx",
                "sensitivity": "RESTRICTED",
                "size_bytes": 12000,
                "hash_before": "f" * 64,
                "hash_after": "f" * 64,
                "integrity_status": "MATCH",
                "severity": "HIGH",
                "risk_score": 82,
                "event_type": "COPIED",
                "user": "carol"
            }
        ]

        pdf_path = generator.generate_incident_report(incident, events)
        assert os.path.exists(pdf_path)
        assert os.path.getsize(pdf_path) > 1000  # Non-trivial PDF file
