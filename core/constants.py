"""
Constants and Enums for SentinelDLP.
Standardizes system classifications, severities, destination types, and statuses.
"""
from enum import Enum

class Severity(str, Enum):
    LOW = "LOW"
    MEDIUM = "MEDIUM"
    HIGH = "HIGH"
    CRITICAL = "CRITICAL"

class Sensitivity(str, Enum):
    PUBLIC = "PUBLIC"
    INTERNAL = "INTERNAL"
    CONFIDENTIAL = "CONFIDENTIAL"
    RESTRICTED = "RESTRICTED"
    CRITICAL = "CRITICAL"

class DestinationType(str, Enum):
    LOCAL = "LOCAL"
    USB = "USB"
    NETWORK_SHARE = "NETWORK_SHARE"
    CLOUD_FOLDER = "CLOUD_FOLDER"
    UNKNOWN = "UNKNOWN"

class AuthorizationStatus(str, Enum):
    AUTHORIZED = "AUTHORIZED"
    UNAUTHORIZED = "UNAUTHORIZED"
    SUSPICIOUS = "SUSPICIOUS"
    EXCEPTION = "EXCEPTION"

class IntegrityStatus(str, Enum):
    MATCH = "MATCH"
    MISMATCH = "MISMATCH"
    SOURCE_UNAVAILABLE = "SOURCE_UNAVAILABLE"
    DESTINATION_UNAVAILABLE = "DESTINATION_UNAVAILABLE"
    NOT_VERIFIED = "NOT_VERIFIED"

class IncidentStatus(str, Enum):
    NEW = "NEW"
    INVESTIGATING = "INVESTIGATING"
    CONFIRMED = "CONFIRMED"
    FALSE_POSITIVE = "FALSE_POSITIVE"
    RESOLVED = "RESOLVED"

class ConfidenceLevel(str, Enum):
    CONFIRMED = "CONFIRMED"
    HIGH = "HIGH"
    MEDIUM = "MEDIUM"
    LOW = "LOW"
    UNKNOWN = "UNKNOWN"

class EventType(str, Enum):
    CREATED = "CREATED"
    MODIFIED = "MODIFIED"
    DELETED = "DELETED"
    MOVED = "MOVED"
    COPIED = "COPIED"
    ACCESSED = "ACCESSED"
    USB_CONNECTED = "USB_CONNECTED"
    USB_DISCONNECTED = "USB_DISCONNECTED"

class PolicyAction(str, Enum):
    ALLOW = "ALLOW"
    WARN = "WARN"
    ALERT = "ALERT"
    BLOCK = "BLOCK"
