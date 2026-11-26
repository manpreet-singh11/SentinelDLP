"""
Isolation Forest Training Engine for SentinelDLP.
Trains an unsupervised behavioral anomaly detection model on historical baseline telemetry.
Synthesizes normative operational events when cold-starting with empty historical tables.
"""
import os
import joblib
import numpy as np
import pandas as pd
import logging
from typing import Optional, List, Dict, Any
try:
    from sklearn.ensemble import IsolationForest
    from sklearn.preprocessing import StandardScaler
    SKLEARN_AVAILABLE = True
except (ImportError, Exception) as _sk_err:
    SKLEARN_AVAILABLE = False
    IsolationForest = None
    StandardScaler = None

from .feature_engineering import FeatureExtractor, FEATURE_COLUMNS

logger = logging.getLogger("SentinelDLP.ML.Train")

def generate_synthetic_baseline(num_samples: int = 500) -> List[Dict[str, Any]]:
    """Generate realistic normal business file activity data for initial model training."""
    np.random.seed(42)
    events = []
    for _ in range(num_samples):
        # 90% normal files, business hours, local/approved destination
        is_normal = np.random.rand() < 0.95
        if is_normal:
            events.append({
                "size_bytes": int(np.random.exponential(scale=50000) + 100),
                "destination_type": np.random.choice(["LOCAL", "APPROVED"], p=[0.7, 0.3]),
                "sensitivity": np.random.choice(["PUBLIC", "INTERNAL"], p=[0.8, 0.2]),
                "timestamp": 1789190000 + np.random.randint(9 * 3600, 18 * 3600),
                "is_after_hours": False,
                "files_per_minute": float(np.random.uniform(0.5, 5.0)),
                "is_mass_transfer": False,
                "content_patterns": {}
            })
        else:
            # 5% anomalies
            events.append({
                "size_bytes": int(np.random.uniform(5000000, 50000000)),
                "destination_type": np.random.choice(["USB", "UNKNOWN"], p=[0.7, 0.3]),
                "sensitivity": np.random.choice(["RESTRICTED", "CRITICAL"], p=[0.5, 0.5]),
                "timestamp": 1789190000 + np.random.randint(1 * 3600, 5 * 3600),
                "is_after_hours": True,
                "files_per_minute": float(np.random.uniform(25.0, 100.0)),
                "is_mass_transfer": True,
                "content_patterns": {"api_key": 2, "credit_card": 5}
            })
    return events


def train_isolation_forest(
    events: Optional[List[Dict[str, Any]]] = None,
    model_output_path: str = "./models/isolation_forest.joblib",
    scaler_output_path: str = "./models/scaler.joblib",
    contamination: float = 0.05
) -> Optional[Any]:
    """
    Train Isolation Forest and Standard Scaler and persist to disk.
    """
    if not SKLEARN_AVAILABLE:
        logger.warning("scikit-learn is not available or blocked by system security policy. Skipping ML model training.")
        return None
    os.makedirs(os.path.dirname(os.path.abspath(model_output_path)), exist_ok=True)
    os.makedirs(os.path.dirname(os.path.abspath(scaler_output_path)), exist_ok=True)

    dataset = events if (events and len(events) >= 50) else generate_synthetic_baseline(500)
    logger.info(f"Training Isolation Forest model on {len(dataset)} telemetry samples (contamination={contamination}).")

    df = FeatureExtractor.extract_batch(dataset)
    X = df.values

    scaler = StandardScaler()
    X_scaled = scaler.fit_transform(X)

    model = IsolationForest(
        n_estimators=100,
        contamination=contamination,
        random_state=42,
        n_jobs=-1
    )
    model.fit(X_scaled)

    joblib.dump(model, model_output_path)
    joblib.dump(scaler, scaler_output_path)
    logger.info(f"Model saved to {model_output_path} and Scaler saved to {scaler_output_path}")

    return model
