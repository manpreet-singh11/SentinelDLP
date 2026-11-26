"""
SentinelDLP Core Package
Defines foundational data structures, constants, event bus, and exceptions.
"""
from .constants import (
    Severity,
    Sensitivity,
    DestinationType,
    AuthorizationStatus,
    IntegrityStatus,
    IncidentStatus,
    ConfidenceLevel,
    EventType,
    PolicyAction
)
from .event import FileSecurityEvent
from .event_bus import EventBus
from .exceptions import (
    SentinelDLPError,
    MonitoringError,
    IntegrityError,
    PolicyViolationError,
    AlertError,
    StorageError,
    MLError
)

__all__ = [
    "Severity",
    "Sensitivity",
    "DestinationType",
    "AuthorizationStatus",
    "IntegrityStatus",
    "IncidentStatus",
    "ConfidenceLevel",
    "EventType",
    "PolicyAction",
    "FileSecurityEvent",
    "EventBus",
    "SentinelDLPError",
    "MonitoringError",
    "IntegrityError",
    "PolicyViolationError",
    "AlertError",
    "StorageError",
    "MLError"
]
