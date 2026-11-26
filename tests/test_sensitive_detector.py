"""
Unit Tests for Sensitive Data Detector.
"""
import os
import tempfile
from detection.sensitive_data_detector import SensitiveDataDetector

def test_sensitive_data_detector():
    detector = SensitiveDataDetector({
        "content_inspection": {
            "enabled": True,
            "max_scan_size_kb": 1024,
            "scannable_extensions": [".txt"]
        }
    })

    with tempfile.NamedTemporaryFile(delete=False, mode="w", suffix=".txt") as f:
        f.write("Contact alice.smith@corp.example for financial details.\n")
        f.write("API_KEY: abcdef0123456789abcdef0123456789\n")
        f.write("Phone: 555-123-4567\n")
        f_path = f.name

    try:
        findings = detector.scan_file(f_path)
        assert findings["scanned"] is True
        assert "email" in findings["patterns_found"]
        assert "api_key" in findings["patterns_found"]
        assert findings["has_high_risk_secrets"] is True
        
        # Verify masking
        masked = " ".join(findings["masked_samples"])
        assert "alice.smith@corp.example" not in masked
        assert "a***@corp.example" in masked or "@corp.example" in masked
        assert "abcdef0123456789abcdef0123456789" not in masked
    finally:
        if os.path.exists(f_path):
            os.remove(f_path)
