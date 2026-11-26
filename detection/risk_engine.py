"""
Transparent and Explainable Risk Scoring Engine for SentinelDLP.
Computes a deterministic score from 0 to 100 based on weighted security dimensions:
Sensitivity, Destination, Integrity, Behavioral Velocity, Process Attribution, and ML Anomaly.
Categorizes scores into LOW (0-24), MEDIUM (25-49), HIGH (50-74), and CRITICAL (75-100).
"""
import logging
from typing import Dict, List, Any, Tuple
try:
    from SentinelDLP.core.constants import Severity, Sensitivity, DestinationType, IntegrityStatus
except (ImportError, ModuleNotFoundError):
    from core.constants import Severity, Sensitivity, DestinationType, IntegrityStatus

logger = logging.getLogger("SentinelDLP.Detection.RiskEngine")

class RiskEngine:
    """Calculates risk score and provides itemized human-readable explanations."""

    def __init__(self, config: Dict[str, Any]):
        risk_cfg = config.get("risk_scoring", {})
        self.weights = risk_cfg.get("weights", {
            "sensitive_file_confidential": 15,
            "sensitive_file_restricted": 25,
            "sensitive_file_critical": 35,
            "usb_destination": 25,
            "unknown_destination": 20,
            "network_share_destination": 15,
            "mass_transfer": 20,
            "unusual_user_behavior": 15,
            "after_hours_activity": 15,
            "integrity_mismatch": 35,
            "suspicious_process": 20,
            "ml_anomaly": 20,
            "content_secrets_found": 25
        })
        self.thresholds = risk_cfg.get("thresholds", {
            "low_max": 24,
            "medium_max": 49,
            "high_max": 74,
            "critical_min": 75
        })

    def calculate_risk(
        self,
        sensitivity: Sensitivity,
        destination_type: DestinationType,
        integrity_status: IntegrityStatus,
        is_mass_transfer: bool,
        is_after_hours: bool,
        process_name: str,
        content_patterns: Dict[str, int],
        ml_anomaly_score: float = 0.0,
        policy_boost: int = 0
    ) -> Tuple[int, Severity, List[str]]:
        """
        Calculate total risk score (0-100), severity, and list of detection reasons.
        """
        score = 0
        reasons = []

        # 1. Sensitivity Contribution
        if sensitivity == Sensitivity.CRITICAL:
            weight = self.weights.get("sensitive_file_critical", 35)
            score += weight
            reasons.append(f"CRITICAL classification file (+{weight})")
        elif sensitivity == Sensitivity.RESTRICTED:
            weight = self.weights.get("sensitive_file_restricted", 25)
            score += weight
            reasons.append(f"RESTRICTED classification file (+{weight})")
        elif sensitivity == Sensitivity.CONFIDENTIAL:
            weight = self.weights.get("sensitive_file_confidential", 15)
            score += weight
            reasons.append(f"CONFIDENTIAL classification file (+{weight})")

        # 2. Destination Contribution
        if destination_type == DestinationType.USB:
            weight = self.weights.get("usb_destination", 25)
            score += weight
            reasons.append(f"Target destination is Removable Storage / USB (+{weight})")
        elif destination_type == DestinationType.UNKNOWN:
            weight = self.weights.get("unknown_destination", 20)
            score += weight
            reasons.append(f"Target destination is Unverified / Unknown (+{weight})")
        elif destination_type == DestinationType.NETWORK_SHARE:
            weight = self.weights.get("network_share_destination", 15)
            score += weight
            reasons.append(f"Target destination is Remote Network Share (+{weight})")

        # 3. Integrity Check
        if integrity_status == IntegrityStatus.MISMATCH:
            weight = self.weights.get("integrity_mismatch", 35)
            score += weight
            reasons.append(f"CRYPTOGRAPHIC INTEGRITY MISMATCH - Pre/Post transfer SHA-256 mismatch / Tampering (+{weight})")

        # 4. Behavioral & Velocity Anomaly
        if is_mass_transfer:
            weight = self.weights.get("mass_transfer", 20)
            score += weight
            reasons.append(f"Mass transfer velocity threshold breached (+{weight})")

        if is_after_hours:
            weight = self.weights.get("after_hours_activity", 15)
            score += weight
            reasons.append(f"Operation performed outside standard business hours (+{weight})")

        # 5. Process Attribution Heuristics
        proc = str(process_name or "").lower()
        suspicious_interpreters = ["powershell", "cmd.exe", "bash", "sh", "python", "curl", "wget", "nc"]
        if any(si in proc for si in suspicious_interpreters):
            weight = self.weights.get("suspicious_process", 20)
            score += weight
            reasons.append(f"Transferred by script interpreter or CLI process '{process_name}' (+{weight})")

        # 6. Sensitive Content Inspection Findings
        if content_patterns:
            weight = self.weights.get("content_secrets_found", 25)
            score += weight
            patterns_summary = ", ".join([f"{k} ({v})" for k, v in content_patterns.items()])
            reasons.append(f"Sensitive content discovered inside file: {patterns_summary} (+{weight})")

        # 7. Machine Learning Anomaly Score Contribution
        if ml_anomaly_score > 0.6:
            weight = self.weights.get("ml_anomaly", 20)
            score += weight
            reasons.append(f"Isolation Forest ML behavioral anomaly detected (Score: {ml_anomaly_score:.2f}) (+{weight})")

        # 8. Policy Boost (if any policy triggered an explicit boost)
        if policy_boost > 0:
            score += policy_boost
            reasons.append(f"Security policy violation boost (+{policy_boost})")

        # Cap score at 100
        final_score = min(100, max(0, score))

        # Determine Severity Level
        if final_score >= self.thresholds.get("critical_min", 75):
            severity = Severity.CRITICAL
        elif final_score > self.thresholds.get("medium_max", 49):
            severity = Severity.HIGH
        elif final_score > self.thresholds.get("low_max", 24):
            severity = Severity.MEDIUM
        else:
            severity = Severity.LOW

        if not reasons:
            reasons.append("Normal file activity within baseline parameters")

        return final_score, severity, reasons
