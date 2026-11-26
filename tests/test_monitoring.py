"""
Unit and Integration Tests for Monitoring Layer and Pipeline.
"""
import os
import json
import time
import tempfile
from core.constants import EventType, Severity, Sensitivity, DestinationType, IntegrityStatus, ConfidenceLevel
from core.event_bus import EventBus
from database.database import Database
from database.repositories import EventRepository
from monitoring.process_tracker import ProcessTracker
from monitoring.usb_monitor import USBMonitor
from monitoring.event_collector import EventCollector

def test_process_tracker():
    tracker = ProcessTracker()
    user = tracker.get_current_user()
    assert user != ""
    assert isinstance(user, str)

    # Current process PID attribution
    current_pid = os.getpid()
    proc_info, conf = tracker.attribute_process_by_pid(current_pid)
    assert conf == ConfidenceLevel.CONFIRMED
    assert proc_info["pid"] == current_pid
    assert "python" in proc_info["name"].lower() or "pytest" in proc_info["name"].lower()

def test_usb_monitor_and_session():
    event_bus = EventBus()
    config = {
        "usb": {
            "enabled": True,
            "simulation_mount_path": os.path.join(tempfile.gettempdir(), "test_usb_sim")
        }
    }
    usb_mon = USBMonitor(config, event_bus)
    session = usb_mon.register_simulated_usb("Kingston IronKey Locker")
    assert session.session_id.startswith("USB-SESSION-")
    assert session.device_name == "Kingston IronKey Locker"

    # Test transfer recording
    session.record_transfer(size_bytes=2048, is_sensitive=True, event_risk=80)
    assert session.files_transferred == 1
    assert session.total_bytes == 2048
    assert session.sensitive_files == 1
    assert session.risk_score == 80

    # Unregister
    removed_session = usb_mon.unregister_simulated_usb()
    assert removed_session is not None
    assert removed_session.disconnected_at is not None

def test_event_collector_pipeline():
    with tempfile.TemporaryDirectory() as tmpdir:
        db_path = os.path.join(tmpdir, "test.db")
        db = Database(db_path)
        event_repo = EventRepository(db)
        event_bus = EventBus()

        project_root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
        settings_path = os.path.join(project_root, "config", "settings.json")
        with open(settings_path, "r", encoding="utf-8") as f:
            config = json.load(f)

        config["usb"]["simulation_mount_path"] = os.path.join(tmpdir, "usb_sim")
        usb_mon = USBMonitor(config, event_bus)
        usb_session = usb_mon.register_simulated_usb()

        collector = EventCollector(
            config=config,
            event_bus=event_bus,
            event_repo=event_repo,
            usb_monitor=usb_mon
        )

        # Create source file containing credentials
        src_file = os.path.join(tmpdir, "sensitive_credentials.txt")
        with open(src_file, "w") as f:
            f.write("admin_api_key = abcdef1234567890abcdef1234567890\n")
            f.write("user email: admin@securecorp.example\n")

        # Simulate copy to USB
        usb_dest = os.path.join(config["usb"]["simulation_mount_path"], "sensitive_credentials.txt")
        with open(usb_dest, "w") as f:
            f.write("admin_api_key = abcdef1234567890abcdef1234567890\n")
            f.write("user email: admin@securecorp.example\n")

        # Process through pipeline
        event = collector.process_event(
            event_type=EventType.CREATED,
            src_path=src_file,
            dest_path=usb_dest,
            timestamp=time.time()
        )

        assert event is not None
        assert event.destination_type == DestinationType.USB
        assert event.sensitivity == Sensitivity.CRITICAL
        assert event.integrity_status == IntegrityStatus.MATCH
        assert event.severity in [Severity.HIGH, Severity.CRITICAL]
        assert event.risk_score >= 70
        assert len(event.detection_reasons) > 0

        # Verify saved in database
        recent_events = event_repo.get_recent(limit=5)
        assert len(recent_events) >= 1
        assert recent_events[0]["id"] == event.id

        usb_mon.unregister_simulated_usb()
