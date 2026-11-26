"""
Unit Tests for Rules Engine and Policy Engine.
"""
import os
from core.constants import PolicyAction, Severity, Sensitivity, DestinationType, IntegrityStatus, AuthorizationStatus
from detection.rules_engine import RulesEngine
from policy.policy_engine import PolicyEngine
from policy.authorization import AuthorizationEngine

def test_policy_and_rules_evaluation():
    project_root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    policy_path = os.path.join(project_root, "config", "policies.json")
    rules_engine = RulesEngine(policy_path=policy_path)
    policy_engine = PolicyEngine(enforcement_mode="MONITOR_ALERT")

    # Event 1: Critical file to USB
    event_data = {
        "sensitivity": Sensitivity.CRITICAL,
        "destination_type": DestinationType.USB,
        "is_after_hours": False,
        "is_mass_transfer": False,
        "integrity_status": IntegrityStatus.MATCH
    }

    violations = rules_engine.evaluate(event_data)
    assert len(violations) > 0
    assert any("POL-001" == v["policy_id"] for v in violations)

    action, boost, reasons = policy_engine.resolve_action(violations)
    assert action in [PolicyAction.ALERT, PolicyAction.BLOCK]
    assert boost > 0

    auth_status = AuthorizationEngine.determine_status(action, Severity.CRITICAL, violations)
    assert auth_status == AuthorizationStatus.UNAUTHORIZED
