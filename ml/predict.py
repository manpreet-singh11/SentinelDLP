"""
Inference Engine for SentinelDLP ML Anomaly Detection.
Evaluates individual security events and returns a continuous anomaly score [0.0 to 1.0].
"""
import os
import joblib
import numpy as np
import logging
from typing import Dict, Any, Optional

from .feature_engineering import FeatureExtractor

logger = logging.getLogger("SentinelDLP.ML.Predict")

class AnomalyPredictor:
    """Performs inference using trained Isolation Forest model."""

    def __init__(
        self,
        model_path: str = "./models/isolation_forest.joblib",
        scaler_path: str = "./models/scaler.joblib"
    ):
        self.model_path = model_path
        self.scaler_path = scaler_path
        self.model = None
        self.scaler = None
        self.load_model()

    def load_model(self) -> bool:
        """Load model and scaler from disk."""
        if os.path.exists(self.model_path) and os.path.exists(self.scaler_path):
            try:
                self.model = joblib.load(self.model_path)
                self.scaler = joblib.load(self.scaler_path)
                logger.info(f"Loaded Isolation Forest model from {self.model_path}")
                return True
            except Exception as e:
                logger.warning(f"Failed to load ML model from {self.model_path}: {e}")
                self.model = None
                self.scaler = None
        return False

    @property
    def is_ready(self) -> bool:
        return self.model is not None and self.scaler is not None

    def predict_anomaly_score(self, event_data: Dict[str, Any]) -> float:
        """
        Evaluate single event dictionary.
        Returns continuous normalized anomaly score between 0.0 (normal) and 1.0 (anomalous).
        """
        if not self.is_ready:
            return 0.0

        try:
            vec = FeatureExtractor.extract_single(event_data).reshape(1, -1)
            vec_scaled = self.scaler.transform(vec)

            # IsolationForest decision_function: lower is more abnormal, negative implies anomaly
            raw_score = self.model.decision_function(vec_scaled)[0]
            
            # Map raw score [-0.5, 0.5] smoothly into [0.0, 1.0] where 1.0 is extreme anomaly
            # Sigmoid or linear inversion:
            normalized_score = 1.0 / (1.0 + np.exp(raw_score * 5.0))
            return float(np.clip(normalized_score, 0.0, 1.0))
        except Exception as e:
            logger.debug(f"Error computing anomaly score: {e}")
            return 0.0
