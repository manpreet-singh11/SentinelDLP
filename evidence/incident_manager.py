"""
Incident Lifecycle Manager for SentinelDLP.
Tracks incident generation, status state transitions (NEW -> INVESTIGATING -> CONFIRMED / FALSE_POSITIVE / RESOLVED),
associates related events, and triggers automated forensic evidence vault collection.
"""
import time
import uuid
import logging
from typing import Dict, Any, List, Optional
from core.constants import IncidentStatus, Severity
from core.event import FileSecurityEvent
from database.repositories import IncidentRepository, EventRepository
from .evidence_collector import EvidenceCollector

logger = logging.getLogger("SentinelDLP.Evidence.IncidentManager")

class IncidentManager:
    """Orchestrates security incident creation, lifecycle, and evidence archiving."""

    def __init__(
        self,
        incident_repo: IncidentRepository,
        event_repo: EventRepository,
        evidence_collector: EvidenceCollector
    ):
        self.incident_repo = incident_repo
        self.event_repo = event_repo
        self.evidence_collector = evidence_collector

    def create_incident_from_event(
        self,
        event: FileSecurityEvent,
        title: Optional[str] = None
    ) -> str:
        """Create a new incident from a high-severity or critical security event."""
        inc_id = f"INC-{time.strftime('%Y')}-{uuid.uuid4().hex[:4].upper()}"
        event.incident_id = inc_id

        incident_dict = {
            "id": inc_id,
            "title": title or f"Unauthorized File Transfer Activity [{event.destination_type.value}]",
            "severity": event.severity.value,
            "risk_score": event.risk_score,
            "created_at": event.timestamp,
            "updated_at": time.time(),
            "user": event.user,
            "source": event.source_path,
            "destination": event.destination_path or event.destination_type.value,
            "affected_files_count": 1,
            "processes": [event.process_name] if event.process_name else [],
            "detection_reasons": event.detection_reasons,
            "status": IncidentStatus.NEW.value,
            "evidence_path": "",
            "notes": ""
        }

        # Save incident record
        self.incident_repo.save(incident_dict)
        # Update event record with incident_id
        self.event_repo.save(event)

        # Trigger initial evidence collection
        try:
            ev_path = self.evidence_collector.create_evidence_package(
                incident=incident_dict,
                events=[event.to_dict()]
            )
            incident_dict["evidence_path"] = ev_path
            self.incident_repo.save(incident_dict)
        except Exception as e:
            logger.error(f"Failed to generate evidence package for {inc_id}: {e}")

        logger.info(f"Created Incident {inc_id} (Severity: {event.severity.value}, Risk: {event.risk_score})")
        return inc_id

    def update_incident_status(
        self,
        incident_id: str,
        new_status: str,
        analyst_notes: Optional[str] = None
    ) -> bool:
        """
        Transition incident status (e.g. to FALSE_POSITIVE or RESOLVED) with optional analyst justification.
        """
        valid_statuses = {s.value for s in IncidentStatus}
        if new_status not in valid_statuses:
            logger.error(f"Invalid incident status '{new_status}'. Valid choices: {valid_statuses}")
            return False

        success = self.incident_repo.update_status(incident_id, new_status, analyst_notes)
        if success:
            logger.info(f"Incident {incident_id} transitioned to {new_status}. Notes: {analyst_notes}")
        return success

    def add_event_to_incident(self, incident_id: str, event: FileSecurityEvent, refresh_evidence: bool = True) -> None:
        """Associate another event with an existing incident and optionally refresh evidence package."""
        event.incident_id = incident_id
        self.event_repo.save(event)

        inc = self.incident_repo.get_by_id(incident_id)
        if inc:
            all_events = self.event_repo.get_by_incident(incident_id)
            inc["affected_files_count"] = len(all_events)
            inc["risk_score"] = max(inc["risk_score"], event.risk_score)
            if refresh_evidence:
                try:
                    ev_path = self.evidence_collector.create_evidence_package(
                        incident=inc,
                        events=all_events
                    )
                    inc["evidence_path"] = ev_path
                except Exception as e:
                    logger.error(f"Failed to update evidence package for {incident_id}: {e}")
            self.incident_repo.save(inc)

    def refresh_incident_evidence(self, incident_id: str) -> Optional[str]:
        """Refresh evidence package for an incident with all linked events."""
        inc = self.incident_repo.get_by_id(incident_id)
        if inc:
            all_events = self.event_repo.get_by_incident(incident_id)
            try:
                return self.evidence_collector.create_evidence_package(
                    incident=inc,
                    events=all_events
                )
            except Exception as e:
                logger.error(f"Failed to refresh evidence package for {incident_id}: {e}")
        return None
