"""
Event Data Model for SentinelDLP.
Represents a normalized security event with full metadata, attribution, integrity, and risk metrics.
"""
import uuid
import time
from datetime import datetime
from typing import Dict, List, Optional, Any
from dataclasses import dataclass, field, asdict

from .constants import (
    Severity,
    Sensitivity,
    DestinationType,
    AuthorizationStatus,
    IntegrityStatus,
    ConfidenceLevel,
    EventType
)

@dataclass
class FileSecurityEvent:
    """Normalized file security event model."""
    id: str = field(default_factory=lambda: f"EVT-{int(time.time())}-{uuid.uuid4().hex[:6].upper()}")
    timestamp: float = field(default_factory=time.time)
    event_type: EventType = EventType.CREATED
    source_path: str = ""
    destination_path: Optional[str] = None
    filename: str = ""
    extension: str = ""
    size_bytes: int = 0
    user: str = "UNKNOWN"
    process_name: str = "UNKNOWN"
    pid: Optional[int] = None
    process_path: Optional[str] = None
    hash_before: Optional[str] = None
    hash_after: Optional[str] = None
    hash_algorithm: str = "sha256"
    integrity_status: IntegrityStatus = IntegrityStatus.NOT_VERIFIED
    destination_type: DestinationType = DestinationType.LOCAL
    sensitivity: Sensitivity = Sensitivity.PUBLIC
    authorization: AuthorizationStatus = AuthorizationStatus.AUTHORIZED
    risk_score: int = 0
    severity: Severity = Severity.LOW
    detection_reasons: List[str] = field(default_factory=list)
    confidence: ConfidenceLevel = ConfidenceLevel.MEDIUM
    incident_id: Optional[str] = None
    content_patterns: Dict[str, int] = field(default_factory=dict)
    is_mass_transfer: bool = False
    is_after_hours: bool = False
    ml_anomaly_score: Optional[float] = None
    raw_metadata: Dict[str, Any] = field(default_factory=dict)

    @property
    def formatted_time(self) -> str:
        """Return human-readable ISO-like timestamp."""
        return datetime.fromtimestamp(self.timestamp).strftime("%Y-%m-%d %H:%M:%S")

    def to_dict(self) -> Dict[str, Any]:
        """Convert dataclass to serializable dictionary."""
        data = asdict(self)
        data["event_type"] = self.event_type.value if hasattr(self.event_type, "value") else str(self.event_type)
        data["integrity_status"] = self.integrity_status.value if hasattr(self.integrity_status, "value") else str(self.integrity_status)
        data["destination_type"] = self.destination_type.value if hasattr(self.destination_type, "value") else str(self.destination_type)
        data["sensitivity"] = self.sensitivity.value if hasattr(self.sensitivity, "value") else str(self.sensitivity)
        data["authorization"] = self.authorization.value if hasattr(self.authorization, "value") else str(self.authorization)
        data["severity"] = self.severity.value if hasattr(self.severity, "value") else str(self.severity)
        data["confidence"] = self.confidence.value if hasattr(self.confidence, "value") else str(self.confidence)
        data["formatted_time"] = self.formatted_time
        return data

    @classmethod
    def from_dict(cls, data: Dict[str, Any]) -> "FileSecurityEvent":
        """Recreate event instance from dictionary."""
        clean_data = dict(data)
        clean_data.pop("formatted_time", None)
        
        if "event_type" in clean_data and isinstance(clean_data["event_type"], str):
            clean_data["event_type"] = EventType(clean_data["event_type"])
        if "integrity_status" in clean_data and isinstance(clean_data["integrity_status"], str):
            clean_data["integrity_status"] = IntegrityStatus(clean_data["integrity_status"])
        if "destination_type" in clean_data and isinstance(clean_data["destination_type"], str):
            clean_data["destination_type"] = DestinationType(clean_data["destination_type"])
        if "sensitivity" in clean_data and isinstance(clean_data["sensitivity"], str):
            clean_data["sensitivity"] = Sensitivity(clean_data["sensitivity"])
        if "authorization" in clean_data and isinstance(clean_data["authorization"], str):
            clean_data["authorization"] = AuthorizationStatus(clean_data["authorization"])
        if "severity" in clean_data and isinstance(clean_data["severity"], str):
            clean_data["severity"] = Severity(clean_data["severity"])
        if "confidence" in clean_data and isinstance(clean_data["confidence"], str):
            clean_data["confidence"] = ConfidenceLevel(clean_data["confidence"])
            
        return cls(**clean_data)
