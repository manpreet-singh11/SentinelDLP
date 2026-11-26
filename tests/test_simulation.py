"""
Unit and Integration Tests for Simulation Engine and Scenarios.
"""
import os
import json
import tempfile
from core.event_bus import EventBus
from database.database import Database
from database.repositories import EventRepository, IncidentRepository, AlertRepository, EvidenceRepository
from monitoring.usb_monitor import USBMonitor
from monitoring.event_collector import EventCollector
from evidence.evidence_collector import EvidenceCollector
from evidence.incident_manager import IncidentManager
from alerts.alert_manager import AlertManager
from simulation.simulator import SimulationEngine

def test_simulation_scenarios():
    with tempfile.TemporaryDirectory() as tmpdir:
        db = Database(os.path.join(tmpdir, "sim.db"))
        event_repo = EventRepository(db)
        inc_repo = IncidentRepository(db)
        alert_repo = AlertRepository(db)
        evidence_repo = EvidenceRepository(db)
        event_bus = EventBus()

        project_root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
        settings_path = os.path.join(project_root, "config", "settings.json")
        with open(settings_path, "r", encoding="utf-8") as f:
            config = json.load(f)

        config["usb"]["simulation_mount_path"] = os.path.join(tmpdir, "sim_usb")
        config["system"]["evidence_vault"] = os.path.join(tmpdir, "vault")

        usb_mon = USBMonitor(config, event_bus)
        collector = EventCollector(config, event_bus, event_repo, usb_monitor=usb_mon)
        ev_collector = EvidenceCollector(config, evidence_repo)
        inc_manager = IncidentManager(inc_repo, event_repo, ev_collector)
        alert_manager = AlertManager(config, alert_repo, event_bus, incident_repo=inc_repo)

        sim_engine = SimulationEngine(
            event_collector=collector,
            usb_monitor=usb_mon,
            incident_manager=inc_manager,
            alert_manager=alert_manager,
            base_dir=os.path.join(tmpdir, "sim_data")
        )

        # 1. Test Scenario 1: Normal
        res1 = sim_engine.run_scenario(1)
        assert res1["scenario_number"] == 1
        assert res1["observed_severity"] == "LOW"
        assert res1["risk_score"] < 40

        # 2. Test Scenario 3: USB Transfer
        res3 = sim_engine.run_scenario(3)
        assert res3["scenario_number"] == 3
        assert res3["destination_type"] == "USB"
        assert res3["risk_score"] >= 50
        assert res3["incident_id"] is not None

        # 3. Test Scenario 5: Integrity Mismatch / Tampering
        res5 = sim_engine.run_scenario(5)
        assert res5["scenario_number"] == 5
        assert res5["integrity_status"] == "MISMATCH"
        assert res5["observed_severity"] == "CRITICAL"
        assert res5["risk_score"] >= 75
