"""
Authorization Engine for SentinelDLP.
Determines whether file transfer is AUTHORIZED, UNAUTHORIZED, SUSPICIOUS, or an EXCEPTION.
"""
from typing import List, Dict, Any
try:
    from SentinelDLP.core.constants import AuthorizationStatus, PolicyAction, Severity
except (ImportError, ModuleNotFoundError):
    from core.constants import AuthorizationStatus, PolicyAction, Severity

class AuthorizationEngine:
    """Determines final authorization verdict for an event."""

    @staticmethod
    def determine_status(
        policy_action: PolicyAction,
        severity: Severity,
        violations: List[Dict[str, Any]]
    ) -> AuthorizationStatus:
        """Derive authorization status based on policy actions and severity."""
        if not violations and severity == Severity.LOW:
            return AuthorizationStatus.AUTHORIZED

        if policy_action in [PolicyAction.BLOCK, PolicyAction.ALERT] and severity in [Severity.HIGH, Severity.CRITICAL]:
            return AuthorizationStatus.UNAUTHORIZED

        if policy_action == PolicyAction.WARN or severity == Severity.MEDIUM:
            return AuthorizationStatus.SUSPICIOUS

        return AuthorizationStatus.AUTHORIZED
