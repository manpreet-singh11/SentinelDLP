"""
Alert Management and Deduplication Engine for SentinelDLP.
Implements intelligent alert routing, thresholding, time-based aggregation windows,
cooldown periods, and persistence to prevent notification flooding.
"""
import time
import logging
from typing import Dict, Any, List, Optional
from collections import defaultdict

from core.constants import Severity
from core.event import FileSecurityEvent
from core.event_bus import EventBus
from database.repositories import AlertRepository
from .email_alert import EmailAlertService
from .alert_templates import AlertTemplates

logger = logging.getLogger("SentinelDLP.Alerts.AlertManager")

class AlertManager:
    """Orchestrates security notifications, deduplication, and cooldowns."""

    def __init__(
        self,
        config: Dict[str, Any],
        alert_repo: AlertRepository,
        event_bus: EventBus,
        incident_repo: Optional[Any] = None,
        email_service: Optional[EmailAlertService] = None
    ):
        self.config = config.get("alerts", {})
        self.alert_repo = alert_repo
        self.incident_repo = incident_repo
        self.event_bus = event_bus
        self.email_service = email_service or EmailAlertService(config)

        self.minimum_severity = self.config.get("minimum_severity", "HIGH")
        self.cooldown_seconds = self.config.get("cooldown_seconds", 30)
        self.aggregation_window = self.config.get("aggregation_window_seconds", 15)

        # State tracking: key -> last_alert_time
        self._last_alert_times: Dict[str, float] = {}
        # Aggregation buffers: key -> list of FileSecurityEvent
        self._pending_aggregations: Dict[str, List[FileSecurityEvent]] = defaultdict(list)
        self._first_event_times: Dict[str, float] = {}

        # Subscribe to security incident events
        self.event_bus.subscribe("event:security_incident_candidate", self.on_security_incident_event)

    def on_security_incident_event(self, event: FileSecurityEvent) -> None:
        """Handle incoming high or critical security event."""
        self.dispatch_event_alert(event)

    def dispatch_event_alert(self, event: FileSecurityEvent) -> bool:
        """Evaluate event against severity thresholds and cooldown policies."""
        sev_order = {
            Severity.LOW: 1,
            Severity.MEDIUM: 2,
            Severity.HIGH: 3,
            Severity.CRITICAL: 4
        }
        min_sev_enum = Severity(self.minimum_severity)
        if sev_order.get(event.severity, 1) < sev_order.get(min_sev_enum, 3):
            logger.debug(f"Event {event.id} ({event.severity}) below minimum alert threshold ({self.minimum_severity}); logged only.")
            return False

        # Check Threat 100 criteria
        is_threat_100 = (event.risk_score >= 100)
        email_on_threat_100_only = self.config.get("email_on_threat_100_only", False)
        threat_100_bypass_cooldown = self.config.get("threat_100_bypass_cooldown", True)

        # If configured to only send emails on Threat 100
        if email_on_threat_100_only and not is_threat_100:
            logger.debug(f"Event {event.id} (Risk {event.risk_score}) skipped: 'email_on_threat_100_only' is enabled.")
            return False

        # Grouping key: user + destination_type
        group_key = f"{event.user}:{event.destination_type.value}"
        now = time.time()

        # Cooldown check (Threat 100 bypasses cooldown when threat_100_bypass_cooldown is enabled)
        last_time = self._last_alert_times.get(group_key, 0)
        cooldown_applies = not (is_threat_100 and threat_100_bypass_cooldown)
        if cooldown_applies and (now - last_time) < self.cooldown_seconds:
            logger.info(f"Alert for '{group_key}' suppressed by cooldown ({self.cooldown_seconds}s).")
            return False

        incident_id = event.incident_id
        # If an incident repository is provided and no incident exists, persist one
        if self.incident_repo and not incident_id:
            incident_id = self.incident_repo.save({
                "title": f"Potential Data Exfiltration [{event.destination_type.value}]",
                "severity": event.severity.value,
                "risk_score": event.risk_score,
                "user": event.user,
                "source": event.source_path,
                "destination": event.destination_path or event.destination_type.value,
                "affected_files_count": 1,
                "processes": [event.process_name] if event.process_name else [],
                "detection_reasons": event.detection_reasons,
                "status": "NEW"
            })
            event.incident_id = incident_id

        # Aggregate into incident data
        incident_data = {
            "id": incident_id or f"INC-{time.strftime('%Y')}-{event.id[-4:]}",
            "severity": event.severity.value,
            "risk_score": event.risk_score,
            "title": f"Potential Data Exfiltration / Policy Breach [{event.destination_type.value}]",
            "user": event.user,
            "source": event.source_path,
            "destination": event.destination_path or event.destination_type.value,
            "affected_files_count": 1,
            "detection_reasons": event.detection_reasons,
            "status": "NEW"
        }

        if is_threat_100:
            subject = f"[CRITICAL THREAT 100] SentinelDLP URGENT ALERT - {incident_data['title']}"
        else:
            subject = f"[{event.severity.value}] SentinelDLP Security Alert - {incident_data['title']}"
        body_text = AlertTemplates.render_incident_email_text(incident_data, [event.to_dict()])
        body_html = AlertTemplates.render_incident_email_html(incident_data, [event.to_dict()])

        # Send via email service
        dispatched = self.email_service.send_alert(subject, body_text, body_html)
        if dispatched:
            self._last_alert_times[group_key] = now
            # Save alert record
            self.alert_repo.save({
                "incident_id": incident_id,
                "severity": event.severity.value,
                "title": subject,
                "message": body_text,
                "recipients": self.email_service.default_recipients,
                "channel": "EMAIL",
                "status": "SENT"
            })
            self.event_bus.publish("alert:dispatched", {
                "incident_id": incident_data["id"],
                "subject": subject,
                "severity": event.severity.value,
                "timestamp": now
            })
            return True
        return False

    def dispatch_incident_alert(self, incident: Dict[str, Any], events: List[Dict[str, Any]]) -> bool:
        """Directly dispatch an alert for a multi-event incident package."""
        sev = incident.get("severity", "HIGH")
        subject = f"[{sev}] SentinelDLP Security Incident - {incident.get('title')}"
        body_text = AlertTemplates.render_incident_email_text(incident, events)
        body_html = AlertTemplates.render_incident_email_html(incident, events)

        dispatched = self.email_service.send_alert(subject, body_text, body_html)
        if dispatched:
            self.alert_repo.save({
                "incident_id": incident.get("id"),
                "severity": sev,
                "title": subject,
                "message": body_text,
                "recipients": self.email_service.default_recipients,
                "channel": "EMAIL",
                "status": "SENT"
            })
            return True
        return False
