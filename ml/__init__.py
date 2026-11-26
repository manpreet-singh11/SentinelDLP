"""
Machine Learning Subsystem for SentinelDLP.
Provides Isolation Forest unsupervised anomaly detection for behavioral monitoring.
"""
from .feature_engineering import FeatureExtractor, FEATURE_COLUMNS
from .train import train_isolation_forest, generate_synthetic_baseline, SKLEARN_AVAILABLE
from .predict import AnomalyPredictor
from .model_manager import ModelManager

__all__ = [
    "FeatureExtractor",
    "FEATURE_COLUMNS",
    "train_isolation_forest",
    "generate_synthetic_baseline",
    "AnomalyPredictor",
    "ModelManager"
]
