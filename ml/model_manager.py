"""
ML Model Manager for SentinelDLP.
Coordinates model lifecycle, automatic initial training if cold-started, and safe fallback.
"""
import os
import logging
from typing import Dict, Any, Optional

from .train import train_isolation_forest
from .predict import AnomalyPredictor

logger = logging.getLogger("SentinelDLP.ML.ModelManager")

class ModelManager:
    """Manages ML model availability, training triggers, and inference queries."""

    def __init__(self, config: Dict[str, Any]):
        self.config = config.get("ml", {})
        self.enabled = self.config.get("enabled", True)
        self.model_path = os.path.abspath(self.config.get("model_path", "./models/isolation_forest.joblib"))
        self.scaler_path = os.path.abspath(self.config.get("scaler_path", "./models/scaler.joblib"))
        self.contamination = self.config.get("contamination", 0.05)

        self.predictor = AnomalyPredictor(self.model_path, self.scaler_path)

    def ensure_model_exists(self) -> bool:
        """Verify model files exist; train initial baseline model if missing."""
        if not self.enabled:
            return False

        if not self.predictor.is_ready:
            logger.info("No trained ML model found. Training initial baseline model...")
            try:
                train_isolation_forest(
                    model_output_path=self.model_path,
                    scaler_output_path=self.scaler_path,
                    contamination=self.contamination
                )
                return self.predictor.load_model()
            except Exception as e:
                logger.error(f"Failed to train baseline ML model: {e}")
                return False
        return True

    def predict_event_anomaly(self, event_data: Dict[str, Any]) -> float:
        """Return anomaly score [0.0 - 1.0] with safe fallback to 0.0."""
        if not self.enabled:
            return 0.0
        return self.predictor.predict_anomaly_score(event_data)
