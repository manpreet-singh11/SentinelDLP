"""
Data Repositories for SentinelDLP.
Encapsulates CRUD operations, complex queries, filtering, and statistical aggregations.
"""
import json
import time
import uuid
import logging
from typing import List, Dict, Any, Optional
from .database import Database
try:
    from SentinelDLP.core.event import FileSecurityEvent
    from SentinelDLP.core.constants import Severity, IncidentStatus
except (ImportError, ModuleNotFoundError):
    from core.event import FileSecurityEvent
    from core.constants import Severity, IncidentStatus

logger = logging.getLogger("SentinelDLP.Database.Repositories")

class EventRepository:
    """Repository for file security events."""

    def __init__(self, db: Database):
        self.db = db

    def save(self, event: FileSecurityEvent) -> None:
        """Insert or replace a security event."""
        conn = self.db.get_connection()
        try:
            with conn:
                conn.execute("""
                INSERT OR REPLACE INTO file_events (
                    id, timestamp, event_type, source_path, destination_path,
                    filename, extension, size_bytes, user, process_name, pid,
                    process_path, hash_before, hash_after, hash_algorithm,
                    integrity_status, destination_type, sensitivity, authorization,
                    risk_score, severity, detection_reasons, confidence,
                    incident_id, is_mass_transfer, is_after_hours,
                    ml_anomaly_score, content_patterns
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """, (
                    event.id,
                    event.timestamp,
                    event.event_type.value if hasattr(event.event_type, "value") else str(event.event_type),
                    event.source_path,
                    event.destination_path,
                    event.filename,
                    event.extension,
                    event.size_bytes,
                    event.user,
                    event.process_name,
                    event.pid,
                    event.process_path,
                    event.hash_before,
                    event.hash_after,
                    event.hash_algorithm,
                    event.integrity_status.value if hasattr(event.integrity_status, "value") else str(event.integrity_status),
                    event.destination_type.value if hasattr(event.destination_type, "value") else str(event.destination_type),
                    event.sensitivity.value if hasattr(event.sensitivity, "value") else str(event.sensitivity),
                    event.authorization.value if hasattr(event.authorization, "value") else str(event.authorization),
                    event.risk_score,
                    event.severity.value if hasattr(event.severity, "value") else str(event.severity),
                    json.dumps(event.detection_reasons),
                    event.confidence.value if hasattr(event.confidence, "value") else str(event.confidence),
                    event.incident_id,
                    1 if event.is_mass_transfer else 0,
                    1 if event.is_after_hours else 0,
                    event.ml_anomaly_score,
                    json.dumps(event.content_patterns)
                ))
        except Exception as e:
            logger.error(f"Error saving event {event.id}: {e}")
        finally:
            conn.close()

    def get_recent(self, limit: int = 100, min_severity: Optional[str] = None) -> List[Dict[str, Any]]:
        """Retrieve recent events ordered by timestamp descending."""
        conn = self.db.get_connection()
        try:
            query = "SELECT * FROM file_events"
            params = []
            if min_severity:
                query += " WHERE severity = ?"
                params.append(min_severity)
            query += " ORDER BY timestamp DESC LIMIT ?"
            params.append(limit)

            cursor = conn.execute(query, params)
            rows = [dict(row) for row in cursor.fetchall()]
            for r in rows:
                if r.get("detection_reasons"):
                    try:
                        r["detection_reasons"] = json.loads(r["detection_reasons"])
                    except Exception:
                        r["detection_reasons"] = [r["detection_reasons"]]
                if r.get("content_patterns"):
                    try:
                        r["content_patterns"] = json.loads(r["content_patterns"])
                    except Exception:
                        r["content_patterns"] = {}
            return rows
        finally:
            conn.close()

    def get_by_incident(self, incident_id: str) -> List[Dict[str, Any]]:
        """Retrieve all events associated with an incident."""
        conn = self.db.get_connection()
        try:
            cursor = conn.execute("SELECT * FROM file_events WHERE incident_id = ? ORDER BY timestamp ASC", (incident_id,))
            rows = [dict(row) for row in cursor.fetchall()]
            for r in rows:
                if r.get("detection_reasons"):
                    try:
                        r["detection_reasons"] = json.loads(r["detection_reasons"])
                    except Exception:
                        r["detection_reasons"] = []
            return rows
        finally:
            conn.close()

    def get_stats(self) -> Dict[str, Any]:
        """Compute aggregated statistics for dashboard."""
        conn = self.db.get_connection()
        try:
            cursor = conn.cursor()
            total_events = cursor.execute("SELECT COUNT(*) FROM file_events").fetchone()[0]
            critical_events = cursor.execute("SELECT COUNT(*) FROM file_events WHERE severity = 'CRITICAL'").fetchone()[0]
            high_events = cursor.execute("SELECT COUNT(*) FROM file_events WHERE severity = 'HIGH'").fetchone()[0]
            usb_transfers = cursor.execute("SELECT COUNT(*) FROM file_events WHERE destination_type = 'USB'").fetchone()[0]
            sensitive_transfers = cursor.execute("SELECT COUNT(*) FROM file_events WHERE sensitivity IN ('CONFIDENTIAL', 'RESTRICTED', 'CRITICAL')").fetchone()[0]
            integrity_mismatches = cursor.execute("SELECT COUNT(*) FROM file_events WHERE integrity_status = 'MISMATCH'").fetchone()[0]

            return {
                "total_events": total_events,
                "critical_events": critical_events,
                "high_events": high_events,
                "usb_transfers": usb_transfers,
                "sensitive_transfers": sensitive_transfers,
                "integrity_mismatches": integrity_mismatches
            }
        finally:
            conn.close()


class IncidentRepository:
    """Repository for security incidents."""

    def __init__(self, db: Database):
        self.db = db

    def save(self, incident: Dict[str, Any]) -> str:
        """Create or update an incident record."""
        inc_id = incident.get("id") or f"INC-{time.strftime('%Y')}-{uuid.uuid4().hex[:4].upper()}"
        now = time.time()
        conn = self.db.get_connection()
        try:
            with conn:
                conn.execute("""
                INSERT INTO incidents (
                    id, title, severity, risk_score, created_at, updated_at,
                    user, source, destination, affected_files_count,
                    processes, detection_reasons, status, evidence_path, notes
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(id) DO UPDATE SET
                    severity = excluded.severity,
                    risk_score = excluded.risk_score,
                    updated_at = excluded.updated_at,
                    destination = excluded.destination,
                    affected_files_count = excluded.affected_files_count,
                    status = excluded.status,
                    evidence_path = CASE WHEN excluded.evidence_path != '' THEN excluded.evidence_path ELSE incidents.evidence_path END,
                    notes = excluded.notes
                """, (
                    inc_id,
                    incident.get("title", "Unauthorized File Transfer Activity"),
                    incident.get("severity", "HIGH"),
                    incident.get("risk_score", 50),
                    incident.get("created_at", now),
                    now,
                    incident.get("user", "UNKNOWN"),
                    incident.get("source", ""),
                    incident.get("destination", ""),
                    incident.get("affected_files_count", 1),
                    json.dumps(incident.get("processes", [])),
                    json.dumps(incident.get("detection_reasons", [])),
                    incident.get("status", "NEW"),
                    incident.get("evidence_path", ""),
                    incident.get("notes", "")
                ))
            return inc_id
        finally:
            conn.close()

    def get_all(self, status: Optional[str] = None) -> List[Dict[str, Any]]:
        """List all incidents ordered by creation time descending."""
        conn = self.db.get_connection()
        try:
            if status:
                cursor = conn.execute("SELECT * FROM incidents WHERE status = ? ORDER BY created_at DESC", (status,))
            else:
                cursor = conn.execute("SELECT * FROM incidents ORDER BY created_at DESC")
            rows = [dict(r) for r in cursor.fetchall()]
            for r in rows:
                if r.get("detection_reasons"):
                    try:
                        r["detection_reasons"] = json.loads(r["detection_reasons"])
                    except Exception:
                        r["detection_reasons"] = []
                if r.get("processes"):
                    try:
                        r["processes"] = json.loads(r["processes"])
                    except Exception:
                        r["processes"] = []
            return rows
        finally:
            conn.close()

    def get_by_id(self, incident_id: str) -> Optional[Dict[str, Any]]:
        """Retrieve single incident by ID."""
        conn = self.db.get_connection()
        try:
            cursor = conn.execute("SELECT * FROM incidents WHERE id = ?", (incident_id,))
            row = cursor.fetchone()
            if not row:
                return None
            res = dict(row)
            if res.get("detection_reasons"):
                try:
                    res["detection_reasons"] = json.loads(res["detection_reasons"])
                except Exception:
                    res["detection_reasons"] = []
            if res.get("processes"):
                try:
                    res["processes"] = json.loads(res["processes"])
                except Exception:
                    res["processes"] = []
            return res
        finally:
            conn.close()

    def update_status(self, incident_id: str, new_status: str, notes: Optional[str] = None) -> bool:
        """Update incident workflow status (e.g. FALSE_POSITIVE, RESOLVED)."""
        conn = self.db.get_connection()
        try:
            with conn:
                if notes:
                    conn.execute("""
                    UPDATE incidents SET status = ?, notes = ?, updated_at = ? WHERE id = ?
                    """, (new_status, notes, time.time(), incident_id))
                else:
                    conn.execute("""
                    UPDATE incidents SET status = ?, updated_at = ? WHERE id = ?
                    """, (new_status, time.time(), incident_id))
            return True
        except Exception as e:
            logger.error(f"Error updating incident status for {incident_id}: {e}")
            return False
        finally:
            conn.close()


class AlertRepository:
    """Repository for alert dispatch records."""

    def __init__(self, db: Database):
        self.db = db

    def save(self, alert: Dict[str, Any]) -> str:
        """Record dispatched alert."""
        alert_id = alert.get("id") or f"ALT-{int(time.time())}-{uuid.uuid4().hex[:4].upper()}"
        inc_id = alert.get("incident_id") or None
        conn = self.db.get_connection()
        try:
            with conn:
                if inc_id:
                    cursor = conn.execute("SELECT id FROM incidents WHERE id = ?", (inc_id,))
                    if not cursor.fetchone():
                        inc_id = None
                conn.execute("""
                INSERT INTO alerts (id, incident_id, timestamp, severity, title, message, recipients, channel, status)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                """, (
                    alert_id,
                    inc_id,
                    alert.get("timestamp", time.time()),
                    alert.get("severity", "HIGH"),
                    alert.get("title", ""),
                    alert.get("message", ""),
                    json.dumps(alert.get("recipients", [])),
                    alert.get("channel", "EMAIL"),
                    alert.get("status", "SENT")
                ))
            return alert_id
        finally:
            conn.close()

    def get_recent(self, limit: int = 50) -> List[Dict[str, Any]]:
        conn = self.db.get_connection()
        try:
            cursor = conn.execute("SELECT * FROM alerts ORDER BY timestamp DESC LIMIT ?", (limit,))
            return [dict(r) for r in cursor.fetchall()]
        finally:
            conn.close()


class USBRepository:
    """Repository for USB device sessions and statistics."""

    def __init__(self, db: Database):
        self.db = db

    def upsert_session(self, session: Dict[str, Any]) -> None:
        conn = self.db.get_connection()
        try:
            with conn:
                conn.execute("""
                INSERT INTO usb_sessions (
                    session_id, device_id, device_name, mount_point, connected_at,
                    disconnected_at, user, files_transferred, total_bytes, sensitive_files, risk_score
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(session_id) DO UPDATE SET
                    disconnected_at = excluded.disconnected_at,
                    files_transferred = excluded.files_transferred,
                    total_bytes = excluded.total_bytes,
                    sensitive_files = excluded.sensitive_files,
                    risk_score = excluded.risk_score
                """, (
                    session["session_id"],
                    session.get("device_id", "UNKNOWN_DEV"),
                    session.get("device_name", "Removable Storage"),
                    session.get("mount_point", ""),
                    session.get("connected_at", time.time()),
                    session.get("disconnected_at"),
                    session.get("user", "UNKNOWN"),
                    session.get("files_transferred", 0),
                    session.get("total_bytes", 0),
                    session.get("sensitive_files", 0),
                    session.get("risk_score", 0)
                ))
        finally:
            conn.close()

    def get_active_sessions(self) -> List[Dict[str, Any]]:
        conn = self.db.get_connection()
        try:
            cursor = conn.execute("SELECT * FROM usb_sessions WHERE disconnected_at IS NULL ORDER BY connected_at DESC")
            return [dict(r) for r in cursor.fetchall()]
        finally:
            conn.close()

    def get_all_sessions(self, limit: int = 50) -> List[Dict[str, Any]]:
        conn = self.db.get_connection()
        try:
            cursor = conn.execute("SELECT * FROM usb_sessions ORDER BY connected_at DESC LIMIT ?", (limit,))
            return [dict(r) for r in cursor.fetchall()]
        finally:
            conn.close()


class EvidenceRepository:
    """Repository for forensic evidence records and chain of custody."""

    def __init__(self, db: Database):
        self.db = db

    def save_evidence(self, item: Dict[str, Any]) -> str:
        ev_id = item.get("id") or f"EVD-{int(time.time())}-{uuid.uuid4().hex[:4].upper()}"
        conn = self.db.get_connection()
        try:
            with conn:
                conn.execute("""
                INSERT INTO evidence_records (id, incident_id, file_name, file_path, sha256_hash, description, collected_by, created_at)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                """, (
                    ev_id,
                    item["incident_id"],
                    item["file_name"],
                    item["file_path"],
                    item["sha256_hash"],
                    item.get("description", ""),
                    item.get("collected_by", "SentinelDLP Forensic Engine"),
                    item.get("created_at", time.time())
                ))
            return ev_id
        finally:
            conn.close()

    def add_chain_of_custody(self, evidence_id: str, action: str, actor: str, details: str) -> None:
        conn = self.db.get_connection()
        try:
            with conn:
                conn.execute("""
                INSERT INTO chain_of_custody (id, evidence_id, action, actor, timestamp, details)
                VALUES (?, ?, ?, ?, ?, ?)
                """, (
                    f"COC-{uuid.uuid4().hex[:6].upper()}",
                    evidence_id,
                    action,
                    actor,
                    time.time(),
                    details
                ))
        finally:
            conn.close()

    def get_evidence_for_incident(self, incident_id: str) -> List[Dict[str, Any]]:
        conn = self.db.get_connection()
        try:
            cursor = conn.execute("SELECT * FROM evidence_records WHERE incident_id = ? ORDER BY created_at ASC", (incident_id,))
            return [dict(r) for r in cursor.fetchall()]
        finally:
            conn.close()


class SettingsRepository:
    """Repository for dynamic configuration settings."""

    def __init__(self, db: Database):
        self.db = db

    def get_setting(self, key: str, default: Optional[str] = None) -> Optional[str]:
        conn = self.db.get_connection()
        try:
            cursor = conn.execute("SELECT value FROM system_settings WHERE key = ?", (key,))
            row = cursor.fetchone()
            return row["value"] if row else default
        finally:
            conn.close()

    def set_setting(self, key: str, value: str) -> None:
        conn = self.db.get_connection()
        try:
            with conn:
                conn.execute("""
                INSERT INTO system_settings (key, value, updated_at) VALUES (?, ?, ?)
                ON CONFLICT(key) DO UPDATE SET value = excluded.value, updated_at = excluded.updated_at
                """, (key, value, time.time()))
        finally:
            conn.close()
