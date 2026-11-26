"""
Unit Tests for Database and Repositories.
"""
import os
import tempfile
import time
from core.constants import Severity, Sensitivity, DestinationType, IntegrityStatus, EventType, IncidentStatus
from core.event import FileSecurityEvent
from database.database import Database
from database.repositories import (
    EventRepository,
    IncidentRepository,
    AlertRepository,
    USBRepository,
    EvidenceRepository,
    SettingsRepository
)

def test_database_crud_operations():
    with tempfile.TemporaryDirectory() as tmpdir:
        db_path = os.path.join(tmpdir, "test.db")
        db = Database(db_path)

        event_repo = EventRepository(db)
        incident_repo = IncidentRepository(db)
        alert_repo = AlertRepository(db)
        usb_repo = USBRepository(db)
        evidence_repo = EvidenceRepository(db)
        settings_repo = SettingsRepository(db)

        # 1. Test Event Save & Retrieve
        evt = FileSecurityEvent(
            source_path="/tmp/test.txt",
            destination_path="/mnt/usb/test.txt",
            filename="test.txt",
            extension=".txt",
            size_bytes=1024,
            user="analyst",
            destination_type=DestinationType.USB,
            sensitivity=Sensitivity.RESTRICTED,
            risk_score=75,
            severity=Severity.CRITICAL,
            detection_reasons=["Transferred to USB", "Restricted sensitivity"]
        )
        event_repo.save(evt)

        recent = event_repo.get_recent(limit=10)
        assert len(recent) == 1
        assert recent[0]["id"] == evt.id
        assert recent[0]["user"] == "analyst"
        assert recent[0]["severity"] == "CRITICAL"
        assert len(recent[0]["detection_reasons"]) == 2

        stats = event_repo.get_stats()
        assert stats["total_events"] == 1
        assert stats["critical_events"] == 1
        assert stats["usb_transfers"] == 1

        # 2. Test Incident Save & Update
        inc_id = incident_repo.save({
            "title": "Unauthorized USB Exfiltration",
            "severity": "CRITICAL",
            "risk_score": 85,
            "user": "analyst",
            "source": "/tmp/test.txt",
            "destination": "/mnt/usb/test.txt",
            "affected_files_count": 1,
            "processes": ["explorer.exe"],
            "detection_reasons": ["USB transfer", "Restricted file"],
            "status": "NEW"
        })
        assert inc_id.startswith("INC-")

        inc = incident_repo.get_by_id(inc_id)
        assert inc is not None
        assert inc["title"] == "Unauthorized USB Exfiltration"
        assert inc["status"] == "NEW"

        incident_repo.update_status(inc_id, "FALSE_POSITIVE", notes="Approved test")
        updated_inc = incident_repo.get_by_id(inc_id)
        assert updated_inc["status"] == "FALSE_POSITIVE"
        assert updated_inc["notes"] == "Approved test"

        # 3. Test Alert Save & Retrieve
        alt_id = alert_repo.save({
            "incident_id": inc_id,
            "severity": "CRITICAL",
            "title": "USB Exfiltration Alert",
            "message": "Sensitive file detected moving to USB",
            "recipients": ["soc@company.local"]
        })
        alerts = alert_repo.get_recent(limit=5)
        assert len(alerts) == 1
        assert alerts[0]["id"] == alt_id

        # 4. Test Settings
        settings_repo.set_setting("alert_email", "soc@corp.local")
        val = settings_repo.get_setting("alert_email")
        assert val == "soc@corp.local"
