"""
Feature Engineering Pipeline for SentinelDLP ML Anomaly Detection.
Transforms security event records into numerical feature matrices for Isolation Forest modeling.
"""
import numpy as np
import pandas as pd
from typing import Dict, Any, List, Union

FEATURE_COLUMNS = [
    "size_bytes",
    "destination_type_code",
    "sensitivity_code",
    "hour_of_day",
    "is_after_hours",
    "files_per_minute",
    "is_mass_transfer",
    "sensitive_patterns_count"
]

DESTINATION_MAP = {
    "LOCAL": 0,
    "APPROVED": 1,
    "NETWORK_SHARE": 2,
    "CLOUD_FOLDER": 3,
    "UNKNOWN": 4,
    "USB": 5
}

SENSITIVITY_MAP = {
    "PUBLIC": 0,
    "INTERNAL": 1,
    "CONFIDENTIAL": 2,
    "RESTRICTED": 3,
    "CRITICAL": 4
}

class FeatureExtractor:
    """Extracts numerical vector representations of file security events."""

    @staticmethod
    def extract_single(event_data: Dict[str, Any]) -> np.ndarray:
        """Extract a 1D feature array for a single event dict."""
        size_bytes = float(event_data.get("size_bytes", 0))
        dest_val = str(event_data.get("destination_type", "LOCAL")).upper()
        dest_code = DESTINATION_MAP.get(dest_val, 4)

        sens_val = str(event_data.get("sensitivity", "PUBLIC")).upper()
        sens_code = SENSITIVITY_MAP.get(sens_val, 0)

        ts = float(event_data.get("timestamp", 0))
        hour = 12.0
        if ts > 0:
            import datetime
            hour = float(datetime.datetime.fromtimestamp(ts).hour)

        is_after = 1.0 if event_data.get("is_after_hours") else 0.0
        fpm = float(event_data.get("files_per_minute", 1.0))
        mass = 1.0 if event_data.get("is_mass_transfer") else 0.0

        content_patterns = event_data.get("content_patterns", {})
        if isinstance(content_patterns, dict):
            patterns_count = float(sum(content_patterns.values()))
        else:
            patterns_count = 0.0

        return np.array([
            size_bytes,
            dest_code,
            sens_code,
            hour,
            is_after,
            fpm,
            mass,
            patterns_count
        ], dtype=np.float64)

    @staticmethod
    def extract_batch(events: List[Dict[str, Any]]) -> pd.DataFrame:
        """Extract DataFrame of features for a list of event dictionaries."""
        rows = [FeatureExtractor.extract_single(e) for e in events]
        if not rows:
            return pd.DataFrame(columns=FEATURE_COLUMNS)
        return pd.DataFrame(rows, columns=FEATURE_COLUMNS)
