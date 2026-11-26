"""
Simulation Scenarios for SentinelDLP.
Declares standardized test scenarios demonstrating the entire detection, verification, and alerting lifecycle.
"""
from typing import Dict, Any, List

SCENARIOS: List[Dict[str, Any]] = [
    {
        "id": "scenario_1_normal",
        "number": 1,
        "name": "Normal File Activity",
        "description": "Copy standard public/internal notes to approved local destination.",
        "expected_severity": "LOW",
        "expected_risk_min": 0,
        "expected_risk_max": 24,
        "action_type": "LOG_ONLY",
        "explanation": "Routine file transfer of non-sensitive public file within business hours."
    },
    {
        "id": "scenario_2_restricted",
        "number": 2,
        "name": "Restricted Document Access & Movement",
        "description": "Move internal restricted strategy/financial report to an unapproved destination.",
        "expected_severity": "MEDIUM",
        "expected_risk_min": 25,
        "expected_risk_max": 49,
        "action_type": "ALERT",
        "explanation": "File classified as RESTRICTED moved to an unapproved local folder."
    },
    {
        "id": "scenario_3_usb_transfer",
        "number": 3,
        "name": "Confidential Exfiltration to USB",
        "description": "Transfer confidential financial reports and PII to simulated removable storage.",
        "expected_severity": "HIGH",
        "expected_risk_min": 50,
        "expected_risk_max": 74,
        "action_type": "EMAIL_ALERT",
        "explanation": "Confidential data movement to removable media triggers high-severity policy alert."
    },
    {
        "id": "scenario_4_mass_transfer",
        "number": 4,
        "name": "Mass File Velocity Anomaly",
        "description": "Rapid burst transfer of 20+ files in seconds exceeding velocity thresholds.",
        "expected_severity": "HIGH",
        "expected_risk_min": 50,
        "expected_risk_max": 74,
        "action_type": "BEHAVIORAL_ALERT",
        "explanation": "Mass file transfer velocity breach indicates bulk exfiltration behavior."
    },
    {
        "id": "scenario_5_integrity_mismatch",
        "number": 5,
        "name": "Cryptographic Integrity Failure / Tampering",
        "description": "File modified during transit: source hash != destination hash.",
        "expected_severity": "CRITICAL",
        "expected_risk_min": 75,
        "expected_risk_max": 100,
        "action_type": "IMMEDIATE_INCIDENT",
        "explanation": "Pre/Post transfer SHA-256 mismatch signifies in-transit modification, corruption, or tampering."
    },
    {
        "id": "scenario_6_combined_critical",
        "number": 6,
        "name": "Multi-Vector Critical Exfiltration Incident",
        "description": "Critical private keys + USB destination + after-hours + ML anomaly + mass velocity.",
        "expected_severity": "CRITICAL",
        "expected_risk_min": 80,
        "expected_risk_max": 100,
        "action_type": "CRITICAL_EVIDENCE_SEAL",
        "explanation": "Compounded critical threat vectors trigger automated evidence vault packaging and priority incident creation."
    }
]
