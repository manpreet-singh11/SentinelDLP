"""
Unit Tests for Machine Learning Subsystem.
"""
import os
import tempfile
import pytest
import numpy as np
from ml.feature_engineering import FeatureExtractor, FEATURE_COLUMNS
from ml.train import train_isolation_forest, generate_synthetic_baseline, SKLEARN_AVAILABLE
from ml.predict import AnomalyPredictor
from ml.model_manager import ModelManager

def test_feature_extractor():
    event = {
        "size_bytes": 1048576,
        "destination_type": "USB",
        "sensitivity": "CRITICAL",
        "timestamp": 1789190000,
        "is_after_hours": True,
        "files_per_minute": 45.0,
        "is_mass_transfer": True,
        "content_patterns": {"api_key": 2, "email": 5}
    }
    vec = FeatureExtractor.extract_single(event)
    assert isinstance(vec, np.ndarray)
    assert len(vec) == len(FEATURE_COLUMNS)
    assert vec[0] == 1048576.0  # size
    assert vec[1] == 5.0        # USB code
    assert vec[2] == 4.0        # CRITICAL code
    assert vec[4] == 1.0        # is_after_hours
    assert vec[6] == 1.0        # is_mass_transfer
    assert vec[7] == 7.0        # patterns count (2 + 5)

@pytest.mark.skipif(not SKLEARN_AVAILABLE, reason="scikit-learn is unavailable or blocked by system Application Control policy")
def test_ml_train_predict_and_manager():
    with tempfile.TemporaryDirectory() as tmpdir:
        model_path = os.path.join(tmpdir, "iso_forest.joblib")
        scaler_path = os.path.join(tmpdir, "scaler.joblib")

        # Train model
        model = train_isolation_forest(
            events=None,  # triggers synthetic baseline
            model_output_path=model_path,
            scaler_output_path=scaler_path,
            contamination=0.05
        )
        assert os.path.exists(model_path)
        assert os.path.exists(scaler_path)

        # Test Predictor
        predictor = AnomalyPredictor(model_path, scaler_path)
        assert predictor.is_ready is True

        normal_event = {
            "size_bytes": 1024,
            "destination_type": "LOCAL",
            "sensitivity": "PUBLIC",
            "timestamp": 1789190000,
            "is_after_hours": False,
            "files_per_minute": 1.0,
            "is_mass_transfer": False,
            "content_patterns": {}
        }
        score_normal = predictor.predict_anomaly_score(normal_event)
        assert 0.0 <= score_normal <= 1.0

        abnormal_event = {
            "size_bytes": 100000000,
            "destination_type": "USB",
            "sensitivity": "CRITICAL",
            "timestamp": 1789190000,
            "is_after_hours": True,
            "files_per_minute": 120.0,
            "is_mass_transfer": True,
            "content_patterns": {"api_key": 20, "private_key": 5}
        }
        score_abnormal = predictor.predict_anomaly_score(abnormal_event)
        assert 0.0 <= score_abnormal <= 1.0
        # Abnormal score should be substantially higher than normal score
        assert score_abnormal > score_normal

        # Test ModelManager
        config = {
            "ml": {
                "enabled": True,
                "model_path": model_path,
                "scaler_path": scaler_path
            }
        }
        mm = ModelManager(config)
        assert mm.ensure_model_exists() is True
        score_mm = mm.predict_event_anomaly(abnormal_event)
        assert score_mm > 0.0
