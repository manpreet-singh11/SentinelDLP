"""
Unit Tests for Transparent Risk Engine.
"""
import os
import json
from core.constants import Severity, Sensitivity, DestinationType, IntegrityStatus
from detection.risk_engine import RiskEngine

def test_risk_scoring_engine():
    project_root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    settings_path = os.path.join(project_root, "config", "settings.json")
    with open(settings_path, "r", encoding="utf-8") as f:
        config = json.load(f)

    risk_engine = RiskEngine(config)

    # Low risk normal file
    score, sev, reasons = risk_engine.calculate_risk(
        sensitivity=Sensitivity.PUBLIC,
        destination_type=DestinationType.LOCAL,
        integrity_status=IntegrityStatus.MATCH,
        is_mass_transfer=False,
        is_after_hours=False,
        process_name="bash",
        content_patterns={}
    )
    # Even if process is bash (+20), score should be LOW
    assert sev in [Severity.LOW, Severity.MEDIUM]
    assert score <= 35

    # Critical risk: Critical file + USB + Mass transfer + Integrity mismatch
    score_crit, sev_crit, reasons_crit = risk_engine.calculate_risk(
        sensitivity=Sensitivity.CRITICAL,
        destination_type=DestinationType.USB,
        integrity_status=IntegrityStatus.MISMATCH,
        is_mass_transfer=True,
        is_after_hours=True,
        process_name="powershell.exe",
        content_patterns={"api_key": 2}
    )
    assert sev_crit == Severity.CRITICAL
    assert score_crit >= 80
    assert len(reasons_crit) >= 4
