"""
Forensic Timeline Generator for SentinelDLP.
Reconstructs chronological multi-event narratives from security events, device changes, and alerts.
Enables multi-parameter filtering by incident, user, filename, process, destination, and timestamps.
"""
import io
import csv
import time
from datetime import datetime
from typing import Dict, Any, List, Optional

class TimelineEntry:
    """Represents a discrete moment in the forensic timeline."""

    def __init__(
        self,
        timestamp: float,
        event_type: str,
        actor: str,
        resource: str,
        action_summary: str,
        details: str,
        severity: str = "INFO",
        incident_id: Optional[str] = None
    ):
        self.timestamp = timestamp
        self.event_type = event_type
        self.actor = actor
        self.resource = resource
        self.action_summary = action_summary
        self.details = details
        self.severity = severity
        self.incident_id = incident_id

    @property
    def formatted_time(self) -> str:
        return datetime.fromtimestamp(self.timestamp).strftime("%Y-%m-%d %H:%M:%S")

    def to_dict(self) -> Dict[str, Any]:
        return {
            "timestamp": self.timestamp,
            "formatted_time": self.formatted_time,
            "event_type": self.event_type,
            "actor": self.actor,
            "resource": self.resource,
            "action_summary": self.action_summary,
            "details": self.details,
            "severity": self.severity,
            "incident_id": self.incident_id
        }


class ForensicTimeline:
    """Constructs and filters forensic timelines."""

    def __init__(self):
        self._entries: List[TimelineEntry] = []

    def add_entry(
        self,
        timestamp: float,
        event_type: str,
        actor: str,
        resource: str,
        action_summary: str,
        details: str,
        severity: str = "INFO",
        incident_id: Optional[str] = None
    ) -> None:
        """Add individual timeline event."""
        entry = TimelineEntry(
            timestamp=timestamp,
            event_type=event_type,
            actor=actor,
            resource=resource,
            action_summary=action_summary,
            details=details,
            severity=severity,
            incident_id=incident_id
        )
        self._entries.append(entry)

    def build_from_events(self, events: List[Dict[str, Any]], incident: Optional[Dict[str, Any]] = None) -> None:
        """Populate timeline entries from security event dictionaries."""
        inc_id = incident.get("id") if incident else None
        
        for e in events:
            ts = e.get("timestamp", time.time())
            fname = e.get("filename", "")
            user = e.get("user", "UNKNOWN")
            proc = e.get("process_name", "UNKNOWN")
            dest = e.get("destination_path") or e.get("destination_type", "LOCAL")
            op = e.get("event_type", "EVENT")
            sev = e.get("severity", "LOW")
            h_after = e.get("hash_after") or "N/A"
            reasons = e.get("detection_reasons") or []
            reasons_str = "; ".join(reasons) if isinstance(reasons, list) else str(reasons)

            # Step 1: Operation detection
            self.add_entry(
                timestamp=ts,
                event_type=op,
                actor=user,
                resource=fname,
                action_summary=f"File {op}: '{fname}' -> {dest}",
                details=f"Process: {proc} (PID: {e.get('pid')}) | Sensitivity: {e.get('sensitivity')}",
                severity=sev,
                incident_id=inc_id
            )

            # Step 2: Integrity check
            if e.get("hash_after") or e.get("integrity_status"):
                self.add_entry(
                    timestamp=ts + 0.1,
                    event_type="HASH_VERIFY",
                    actor="IntegrityEngine",
                    resource=fname,
                    action_summary=f"SHA-256 Verification: {e.get('integrity_status')}",
                    details=f"Hash: {h_after[:16]}...",
                    severity=sev if e.get("integrity_status") == "MISMATCH" else "INFO",
                    incident_id=inc_id
                )

            # Step 3: Policy / Risk evaluation
            if reasons:
                self.add_entry(
                    timestamp=ts + 0.2,
                    event_type="RISK_EVALUATION",
                    actor="PolicyEngine",
                    resource=fname,
                    action_summary=f"Risk Score: {e.get('risk_score')}/100 ({sev})",
                    details=f"Reasons: {reasons_str}",
                    severity=sev,
                    incident_id=inc_id
                )

        # Sort chronologically
        self._entries.sort(key=lambda x: x.timestamp)

    def filter(
        self,
        incident_id: Optional[str] = None,
        user: Optional[str] = None,
        filename: Optional[str] = None,
        min_severity: Optional[str] = None,
        start_time: Optional[float] = None,
        end_time: Optional[float] = None
    ) -> List[Dict[str, Any]]:
        """Filter timeline entries according to investigation parameters."""
        results = []
        sev_rank = {"INFO": 0, "LOW": 1, "MEDIUM": 2, "HIGH": 3, "CRITICAL": 4}
        min_rank = sev_rank.get(min_severity, 0) if min_severity else 0

        for item in self._entries:
            if incident_id and item.incident_id != incident_id:
                continue
            if user and user.lower() not in item.actor.lower():
                continue
            if filename and filename.lower() not in item.resource.lower():
                continue
            if sev_rank.get(item.severity, 0) < min_rank:
                continue
            if start_time and item.timestamp < start_time:
                continue
            if end_time and item.timestamp > end_time:
                continue
            results.append(item.to_dict())

        return results

    def export_csv(self, entries: Optional[List[Dict[str, Any]]] = None) -> str:
        """Export timeline as CSV string."""
        data = entries if entries is not None else [e.to_dict() for e in self._entries]
        output = io.StringIO()
        fieldnames = ["formatted_time", "severity", "event_type", "actor", "resource", "action_summary", "details", "incident_id"]
        writer = csv.DictWriter(output, fieldnames=fieldnames, extrasaction='ignore')
        writer.writeheader()
        for r in data:
            writer.writerow(r)
        return output.getvalue()
