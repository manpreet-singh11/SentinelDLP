"""
Rules Engine for SentinelDLP.
Evaluates normalized security events against declarative policy rules.
"""
import json
import os
import logging
from typing import Dict, List, Any, Tuple
try:
    from SentinelDLP.core.constants import PolicyAction, Severity, Sensitivity, DestinationType, IntegrityStatus
except (ImportError, ModuleNotFoundError):
    from core.constants import PolicyAction, Severity, Sensitivity, DestinationType, IntegrityStatus

logger = logging.getLogger("SentinelDLP.Detection.RulesEngine")

class RulesEngine:
    """Evaluates declarative DLP policies and rules."""

    def __init__(self, policy_path: str = "./config/policies.json"):
        if not os.path.exists(policy_path):
            proj_root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
            candidate = os.path.join(proj_root, "config", "policies.json")
            if os.path.exists(candidate):
                policy_path = candidate
        self.policy_path = policy_path
        self.policies: List[Dict[str, Any]] = []
        self.load_policies()

    def load_policies(self) -> None:
        """Load policies from JSON file."""
        if os.path.exists(self.policy_path):
            try:
                with open(self.policy_path, "r", encoding="utf-8") as f:
                    data = json.load(f)
                    self.policies = [p for p in data.get("policies", []) if p.get("enabled", True)]
                logger.info(f"Loaded {len(self.policies)} active DLP policies.")
            except Exception as e:
                logger.error(f"Failed to load policies from {self.policy_path}: {e}")
                self.policies = []
        else:
            logger.warning(f"Policies configuration not found at {self.policy_path}")
            self.policies = []

    def evaluate(self, event_data: Dict[str, Any]) -> List[Dict[str, Any]]:
        """
        Evaluate event against all active policies.
        Returns list of matched policies with violations.
        """
        violations = []
        for policy in self.policies:
            cond = policy.get("condition", {})
            matched = True

            # Condition: sensitivities
            if "sensitivities" in cond:
                evt_sens = event_data.get("sensitivity")
                sens_val = evt_sens.value if hasattr(evt_sens, "value") else str(evt_sens)
                if sens_val not in cond["sensitivities"]:
                    matched = False

            # Condition: destination_type
            if matched and "destination_type" in cond:
                evt_dest = event_data.get("destination_type")
                dest_val = evt_dest.value if hasattr(evt_dest, "value") else str(evt_dest)
                if dest_val != cond["destination_type"]:
                    matched = False

            # Condition: destination_not_local
            if matched and cond.get("destination_not_local"):
                evt_dest = event_data.get("destination_type")
                dest_val = evt_dest.value if hasattr(evt_dest, "value") else str(evt_dest)
                if dest_val == "LOCAL":
                    matched = False

            # Condition: is_after_hours
            if matched and "is_after_hours" in cond:
                if bool(event_data.get("is_after_hours")) != cond["is_after_hours"]:
                    matched = False

            # Condition: is_mass_transfer
            if matched and "is_mass_transfer" in cond:
                if bool(event_data.get("is_mass_transfer")) != cond["is_mass_transfer"]:
                    matched = False

            # Condition: integrity_status
            if matched and "integrity_status" in cond:
                evt_integ = event_data.get("integrity_status")
                integ_val = evt_integ.value if hasattr(evt_integ, "value") else str(evt_integ)
                if integ_val != cond["integrity_status"]:
                    matched = False

            # Condition: has_sensitive_content
            if matched and cond.get("has_sensitive_content"):
                if not event_data.get("content_patterns") and not event_data.get("has_high_risk_secrets"):
                    matched = False

            # Condition: is_suspicious_process
            if matched and cond.get("is_suspicious_process"):
                proc = str(event_data.get("process_name", "")).lower()
                suspicious_procs = ["powershell", "cmd.exe", "bash", "sh", "python", "curl", "wget", "nc"]
                if not any(sp in proc for sp in suspicious_procs):
                    matched = False

            if matched:
                violations.append({
                    "policy_id": policy.get("id"),
                    "policy_name": policy.get("name"),
                    "action": policy.get("action", "ALERT"),
                    "severity_override": policy.get("severity_override"),
                    "risk_boost": policy.get("risk_boost", 20),
                    "description": policy.get("description")
                })
        return violations
