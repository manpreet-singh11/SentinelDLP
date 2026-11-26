"""
Content Inspection and Sensitive Data Discovery Engine for SentinelDLP.
Scans supported text formats for emails, credit cards, API keys, credentials, and private keys.
Masks sensitive findings to uphold privacy standards.
"""
import re
import os
import logging
from typing import Dict, List, Tuple, Any

logger = logging.getLogger("SentinelDLP.Detection.SensitiveDataDetector")

class SensitiveDataDetector:
    """Content inspection engine for DLP discovery."""

    PATTERNS = {
        "email": re.compile(r'\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Z|a-z]{2,7}\b'),
        "phone": re.compile(r'\b(?:\+?\d{1,3}[-.\s]?)?\(?\d{3}\)?[-.\s]?\d{3}[-.\s]?\d{4}\b'),
        "credit_card": re.compile(r'\b(?:\d{4}[-\s]?){3}\d{4}\b|\b\d{15,16}\b'),
        "api_key": re.compile(r'(?i)\b(?:api[_-]?key|secret[_-]?key|token|auth[_-]?bearer|access[_-]?token)\s*[:=]\s*["\']?([a-zA-Z0-9_\-\.]{16,64})["\']?'),
        "private_key": re.compile(r'-----BEGIN (?:RSA |EC |DSA |OPENSSH )?PRIVATE KEY-----'),
        "password_field": re.compile(r'(?i)\b(?:password|passwd|pwd)\s*[:=]\s*["\']?([^\s"\',;]{4,64})["\']?'),
        "employee_id": re.compile(r'\b(?:EMP|EMP-ID|ID)[_-]?[0-9]{4,8}\b')
    }

    def __init__(self, config: Dict[str, Any]):
        self.config = config.get("content_inspection", {})
        self.enabled = self.config.get("enabled", True)
        self.max_scan_size = self.config.get("max_scan_size_kb", 2048) * 1024
        self.scannable_extensions = set(self.config.get("scannable_extensions", [
            ".txt", ".csv", ".json", ".log", ".xml", ".md", ".yaml", ".yml", ".env", ".cfg", ".ini", ".conf"
        ]))

    def is_scannable(self, file_path: str) -> bool:
        """Check whether the file can be inspected safely."""
        if not self.enabled or not file_path or not os.path.exists(file_path):
            return False
        _, ext = os.path.splitext(file_path.lower())
        if ext not in self.scannable_extensions:
            return False
        try:
            return os.path.getsize(file_path) <= self.max_scan_size
        except OSError:
            return False

    @staticmethod
    def _luhn_checksum_valid(card_num_str: str) -> bool:
        """Validate credit card candidate using Luhn algorithm."""
        digits = [int(c) for c in card_num_str if c.isdigit()]
        if len(digits) < 13 or len(digits) > 19:
            return False
        checksum = 0
        reverse_digits = digits[::-1]
        for i, d in enumerate(reverse_digits):
            if i % 2 == 1:
                doubled = d * 2
                checksum += doubled - 9 if doubled > 9 else doubled
            else:
                checksum += d
        return (checksum % 10) == 0

    @staticmethod
    def mask_value(pattern_type: str, value: str) -> str:
        """Mask sensitive value for privacy protection."""
        if pattern_type == "email":
            parts = value.split("@")
            if len(parts) == 2:
                name, domain = parts
                masked_name = name[0] + "***" if name else "***"
                return f"{masked_name}@{domain}"
            return "***@***"
        elif pattern_type == "credit_card":
            clean = re.sub(r'\D', '', value)
            if len(clean) >= 4:
                return f"****-****-****-{clean[-4:]}"
            return "****-****-****-****"
        elif pattern_type in ["api_key", "private_key", "password_field"]:
            return "[REDACTED_SECRET]"
        elif pattern_type == "phone":
            return "***-***-" + value[-4:] if len(value) >= 4 else "***-***-****"
        return value[:2] + "***" if len(value) > 2 else "***"

    def scan_file(self, file_path: str) -> Dict[str, Any]:
        """
        Inspect file content for sensitive patterns.
        Returns dictionary of findings with counts and masked samples.
        """
        findings = {
            "scanned": False,
            "patterns_found": {},
            "total_matches": 0,
            "masked_samples": [],
            "has_high_risk_secrets": False
        }

        if not self.is_scannable(file_path):
            return findings

        findings["scanned"] = True
        try:
            with open(file_path, "r", encoding="utf-8", errors="ignore") as f:
                content = f.read(self.max_scan_size)

            for p_type, regex in self.PATTERNS.items():
                matches = regex.findall(content)
                if matches:
                    valid_matches = []
                    for m in matches:
                        match_str = m if isinstance(m, str) else m[0]
                        if p_type == "credit_card":
                            if self._luhn_checksum_valid(match_str):
                                valid_matches.append(match_str)
                        else:
                            valid_matches.append(match_str)

                    if valid_matches:
                        count = len(valid_matches)
                        findings["patterns_found"][p_type] = count
                        findings["total_matches"] += count
                        sample_masked = self.mask_value(p_type, valid_matches[0])
                        findings["masked_samples"].append(f"{p_type.upper()}: {sample_masked} ({count} total)")

                        if p_type in ["api_key", "private_key", "password_field", "credit_card"]:
                            findings["has_high_risk_secrets"] = True

        except Exception as e:
            logger.warning(f"Error during content inspection of {file_path}: {e}")

        return findings
