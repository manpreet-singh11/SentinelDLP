"""
Policy Engine for SentinelDLP.
Translates rules engine violations into actionable decisions (ALLOW, WARN, ALERT, BLOCK).
Safely defaults to MONITOR + ALERT to prevent accidental user disruption.
"""
import logging
from typing import Dict, List, Any, Tuple
try:
    from SentinelDLP.core.constants import PolicyAction, Severity
except (ImportError, ModuleNotFoundError):
    from core.constants import PolicyAction, Severity

logger = logging.getLogger("SentinelDLP.Policy.Engine")

class PolicyEngine:
    """Manages policy evaluation and action resolution."""

    def __init__(self, enforcement_mode: str = "MONITOR_ALERT"):
        self.enforcement_mode = enforcement_mode  # MONITOR_ALERT or ENFORCE_BLOCK

    def resolve_action(self, violations: List[Dict[str, Any]]) -> Tuple[PolicyAction, int, List[str]]:
        """
        Evaluate policy violations and resolve highest-priority action and risk boost.
        Returns (PolicyAction, cumulative_risk_boost, reasons).
        """
        if not violations:
            return PolicyAction.ALLOW, 0, []

        max_action = PolicyAction.ALLOW
        total_risk_boost = 0
        reasons = []

        action_weights = {
            PolicyAction.ALLOW: 0,
            PolicyAction.WARN: 1,
            PolicyAction.ALERT: 2,
            PolicyAction.BLOCK: 3
        }

        for v in violations:
            act_str = v.get("action", "ALERT")
            try:
                action = PolicyAction(act_str)
            except ValueError:
                action = PolicyAction.ALERT

            if action_weights[action] > action_weights[max_action]:
                max_action = action

            boost = v.get("risk_boost", 0)
            total_risk_boost += boost
            reasons.append(f"Policy '{v.get('policy_name')}' triggered: {v.get('description')}")

        # In educational defensive mode, BLOCK is treated as ALERT with critical flag
        if max_action == PolicyAction.BLOCK and self.enforcement_mode != "ENFORCE_BLOCK":
            logger.info("Policy indicated BLOCK; non-destructive MONITOR_ALERT mode converted action to ALERT.")
            max_action = PolicyAction.ALERT

        return max_action, total_risk_boost, reasons
