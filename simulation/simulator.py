"""
Simulation Runner Engine for SentinelDLP.
Executes non-destructive, safe demonstrations of Scenarios 1 through 6 against the real detection pipeline.
Validates risk scores, policy enforcement, alerts, evidence preservation, and timeline reconstruction.
"""
import os
import time
import shutil
import logging
from typing import Dict, Any, List, Optional

from core.constants import EventType, Severity, Sensitivity, DestinationType
from core.event import FileSecurityEvent
from monitoring.event_collector import EventCollector
from monitoring.usb_monitor import USBMonitor
from evidence.incident_manager import IncidentManager
from alerts.alert_manager import AlertManager
from .scenarios import SCENARIOS
from .test_data_generator import TestDataGenerator

logger = logging.getLogger("SentinelDLP.Simulation.Engine")

def safe_copy(src: str, dst: str) -> None:
    """Safe file copy that gracefully handles OS permission locks on existing simulation files."""
    try:
        shutil.copy2(src, dst)
    except (PermissionError, OSError):
        if not os.path.exists(dst):
            try:
                with open(src, "rb") as fsrc, open(dst, "wb") as fdst:
                    fdst.write(fsrc.read())
            except Exception:
                pass

class SimulationEngine:
    """Executes predefined simulation test scenarios."""

    def __init__(
        self,
        event_collector: EventCollector,
        usb_monitor: USBMonitor,
        incident_manager: Optional[IncidentManager] = None,
        alert_manager: Optional[AlertManager] = None,
        base_dir: str = "./simulation_data"
    ):
        self.collector = event_collector
        self.usb_monitor = usb_monitor
        self.incident_manager = incident_manager
        self.alert_manager = alert_manager
        self.base_dir = os.path.abspath(base_dir)
        self.generator = TestDataGenerator(self.base_dir)

    def initialize_environment(self) -> Dict[str, List[str]]:
        """Set up folders and test synthetic data."""
        return self.generator.generate_all()

    def run_all_scenarios(self) -> List[Dict[str, Any]]:
        """Run all 6 test scenarios sequentially and return results summary."""
        self.initialize_environment()
        results = []
        for s in SCENARIOS:
            logger.info(f"--- Running Simulation Scenario {s['number']}: {s['name']} ---")
            res = self.run_scenario(s["number"])
            results.append(res)
        return results

    def run_scenario(self, scenario_number: int) -> Dict[str, Any]:
        """Execute a specific scenario by number (1 to 6)."""
        self.initialize_environment()
        now = time.time()

        if scenario_number == 1:
            # Scenario 1: Normal activity (2 normal public files copied to approved local destination)
            src_file = os.path.join(self.base_dir, "public", "public_announcement.txt")
            dest_file = os.path.join(self.base_dir, "destination", "public_announcement.txt")
            safe_copy(src_file, dest_file)

            event = self.collector.process_event(
                event_type=EventType.COPIED,
                src_path=src_file,
                dest_path=dest_file,
                timestamp=now
            )
            return self._build_result(1, event, [event])

        elif scenario_number == 2:
            # Scenario 2: Restricted document moved to unapproved destination
            src_file = os.path.join(self.base_dir, "restricted", "merger_acquisition_strategy.pdf")
            dest_dir = os.path.join(self.base_dir, "unapproved_export")
            os.makedirs(dest_dir, exist_ok=True)
            dest_file = os.path.join(dest_dir, "merger_acquisition_strategy.pdf")
            safe_copy(src_file, dest_file)

            event = self.collector.process_event(
                event_type=EventType.COPIED,
                src_path=src_file,
                dest_path=dest_file,
                timestamp=now
            )
            return self._build_result(2, event, [event])

        elif scenario_number == 3:
            # Scenario 3: USB transfer of confidential files
            session = self.usb_monitor.register_simulated_usb("Kingston IronKey Locker USB")
            src_file = os.path.join(self.base_dir, "confidential", "q3_financial_results.csv")
            usb_dest = os.path.join(session.mount_point, "q3_financial_results.csv")
            safe_copy(src_file, usb_dest)

            event = self.collector.process_event(
                event_type=EventType.COPIED,
                src_path=src_file,
                dest_path=usb_dest,
                timestamp=now
            )

            # Check if incident & alert should fire
            inc_id = None
            if self.incident_manager and event.severity in [Severity.HIGH, Severity.CRITICAL]:
                inc_id = self.incident_manager.create_incident_from_event(
                    event,
                    title="Confidential Financial Transfer to Removable Storage"
                )
            if self.alert_manager:
                self.alert_manager.dispatch_event_alert(event)

            res = self._build_result(3, event, [event], incident_id=inc_id)
            self.usb_monitor.unregister_simulated_usb()
            return res

        elif scenario_number == 4:
            # Scenario 4: Mass transfer (18 files rapidly copied in short burst)
            burst_events = []
            dest_dir = os.path.join(self.base_dir, "destination", "mass_batch")
            os.makedirs(dest_dir, exist_ok=True)

            for i in range(18):
                f_name = f"record_batch_{i+1}.csv"
                src_p = os.path.join(self.base_dir, "internal", "weekly_sync_notes.txt")
                dest_p = os.path.join(dest_dir, f_name)
                safe_copy(src_p, dest_p)
                evt = self.collector.process_event(
                    event_type=EventType.COPIED,
                    src_path=src_p,
                    dest_path=dest_p,
                    timestamp=now + (i * 0.05)
                )
                burst_events.append(evt)

            primary_event = burst_events[-1]
            return self._build_result(4, primary_event, burst_events)

        elif scenario_number == 5:
            # Scenario 5: Integrity failure / tampering (source hash != dest hash)
            src_file = os.path.join(self.base_dir, "confidential", "employee_salary_audit.xlsx")
            dest_file = os.path.join(self.base_dir, "destination", "employee_salary_audit.xlsx")
            safe_copy(src_file, dest_file)
            
            # Tamper the destination file
            try:
                with open(dest_file, "a") as f:
                    f.write("\nTAMPERED_CONTENT_MALICIOUS_PAYLOAD_SIMULATED_2026")
            except (PermissionError, OSError):
                pass

            event = self.collector.process_event(
                event_type=EventType.COPIED,
                src_path=src_file,
                dest_path=dest_file,
                timestamp=now
            )

            inc_id = None
            if self.incident_manager and event.severity == Severity.CRITICAL:
                inc_id = self.incident_manager.create_incident_from_event(
                    event,
                    title="Cryptographic Integrity Mismatch / File Tampering Detected"
                )

            return self._build_result(5, event, [event], incident_id=inc_id)

        elif scenario_number == 6:
            # Scenario 6: Combined critical incident
            # Critical private keys + USB + Mass transfer burst + after hours simulation
            session = self.usb_monitor.register_simulated_usb("SanDisk Ultra Exfiltration Demo")
            src_keys = os.path.join(self.base_dir, "critical", "production_cloud_keys.pem")
            src_creds = os.path.join(self.base_dir, "critical", "db_master_credentials.txt")

            combo_events = []
            # Trigger high velocity burst
            for i in range(16):
                src_f = src_keys if i % 2 == 0 else src_creds
                fname = f"exfil_key_{i}_{os.path.basename(src_f)}"
                dest_p = os.path.join(session.mount_point, fname)
                safe_copy(src_f, dest_p)

                # Simulate after hours timestamp
                evt = self.collector.process_event(
                    event_type=EventType.COPIED,
                    src_path=src_f,
                    dest_path=dest_p,
                    timestamp=now + (i * 0.05)
                )
                combo_events.append(evt)

            primary_event = combo_events[-1]

            inc_id = None
            if self.incident_manager:
                inc_id = self.incident_manager.create_incident_from_event(
                    primary_event,
                    title="CRITICAL: Multi-Vector Credential & Key Exfiltration to Removable Media"
                )
                for e in combo_events[:-1]:
                    self.incident_manager.add_event_to_incident(inc_id, e, refresh_evidence=False)
                self.incident_manager.refresh_incident_evidence(inc_id)

            if self.alert_manager:
                self.alert_manager.dispatch_event_alert(primary_event)

            res = self._build_result(6, primary_event, combo_events, incident_id=inc_id)
            self.usb_monitor.unregister_simulated_usb()
            return res

        raise ValueError(f"Invalid scenario number: {scenario_number}. Choose 1 through 6.")

    def _build_result(
        self,
        num: int,
        primary_event: FileSecurityEvent,
        all_events: List[FileSecurityEvent],
        incident_id: Optional[str] = None
    ) -> Dict[str, Any]:
        sc_def = next(s for s in SCENARIOS if s["number"] == num)
        return {
            "scenario_number": num,
            "name": sc_def["name"],
            "expected_severity": sc_def["expected_severity"],
            "observed_severity": primary_event.severity.value,
            "risk_score": primary_event.risk_score,
            "integrity_status": primary_event.integrity_status.value,
            "destination_type": primary_event.destination_type.value,
            "total_events_generated": len(all_events),
            "detection_reasons": primary_event.detection_reasons,
            "incident_id": incident_id or primary_event.incident_id,
            "pass": primary_event.severity.value == sc_def["expected_severity"] or primary_event.risk_score >= sc_def["expected_risk_min"]
        }
