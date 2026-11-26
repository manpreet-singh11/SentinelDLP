"""
Unit Tests for Alert Management Subsystem.
"""
import os
import tempfile
import time
from core.constants import Severity, Sensitivity, DestinationType
from core.event import FileSecurityEvent
from core.event_bus import EventBus
from database.database import Database
from database.repositories import AlertRepository
from alerts.alert_templates import AlertTemplates
from alerts.email_alert import EmailAlertService
from alerts.alert_manager import AlertManager

def test_alert_templates():
    incident = {
        "id": "INC-2026-0001",
        "title": "USB Exfiltration Incident",
        "severity": "CRITICAL",
        "risk_score": 92,
        "user": "developer",
        "source": "/home/user/docs",
        "destination": "/media/usb",
        "affected_files_count": 2,
        "detection_reasons": ["Transferred to USB", "Critical file classification"]
    }
    events = [
        {"filename": "keys.pem", "sensitivity": "CRITICAL", "hash_after": "a" * 64},
        {"filename": "passwords.txt", "sensitivity": "CRITICAL", "hash_after": "b" * 64}
    ]

    text = AlertTemplates.render_incident_email_text(incident, events)
    assert "INC-2026-0001" in text
    assert "CRITICAL" in text
    assert "keys.pem" in text

    html = AlertTemplates.render_incident_email_html(incident, events)
    assert "<html>" in html
    assert "INC-2026-0001" in html
    assert "keys.pem" in html

def test_alert_manager_deduplication_and_cooldown():
    with tempfile.TemporaryDirectory() as tmpdir:
        db = Database(os.path.join(tmpdir, "test.db"))
        alert_repo = AlertRepository(db)
        event_bus = EventBus()

        config = {
            "alerts": {
                "email_enabled": False,  # Simulation mode
                "minimum_severity": "HIGH",
                "cooldown_seconds": 2.0,
                "alert_to": ["soc@company.local"]
            }
        }

        manager = AlertManager(config, alert_repo, event_bus)

        # Low severity event -> should NOT trigger alert
        low_evt = FileSecurityEvent(
            severity=Severity.LOW,
            risk_score=15,
            user="alice",
            destination_type=DestinationType.LOCAL
        )
        assert manager.dispatch_event_alert(low_evt) is False

        # High severity event -> triggers alert
        high_evt = FileSecurityEvent(
            severity=Severity.HIGH,
            risk_score=65,
            user="alice",
            destination_type=DestinationType.USB
        )
        assert manager.dispatch_event_alert(high_evt) is True

        # Second high severity event immediately -> suppressed by cooldown
        assert manager.dispatch_event_alert(high_evt) is False

        # Wait for cooldown to expire
        time.sleep(2.1)
        assert manager.dispatch_event_alert(high_evt) is True

        # Check alerts saved in DB
        alerts = alert_repo.get_recent(limit=10)
        assert len(alerts) == 2
