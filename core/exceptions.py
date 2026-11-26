"""
Custom Exceptions for SentinelDLP.
Ensures explainable, categorized error propagation.
"""

class SentinelDLPError(Exception):
    """Base exception for all SentinelDLP errors."""
    pass

class MonitoringError(SentinelDLPError):
    """Raised when filesystem or USB monitoring encounters an operational failure."""
    pass

class IntegrityError(SentinelDLPError):
    """Raised when hashing or file integrity verification encounters an error."""
    pass

class PolicyViolationError(SentinelDLPError):
    """Raised when an operation violates mandatory security policy."""
    pass

class AlertError(SentinelDLPError):
    """Raised when email or alert dispatch encounters an error."""
    pass

class StorageError(SentinelDLPError):
    """Raised when database or evidence vault storage fails."""
    pass

class MLError(SentinelDLPError):
    """Raised when machine learning feature extraction or prediction fails."""
    pass

class ClassificationError(SentinelDLPError):
    """Raised when classification fails."""
    pass
