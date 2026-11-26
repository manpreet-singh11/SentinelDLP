"""
Unit Tests for File Classifier Engine.
"""
import json
from core.constants import Sensitivity
from detection.classifier import FileClassifier

def test_file_classifier_patterns():
    config = {
        "classification": {
            "directory_mappings": {
                "finance": "CONFIDENTIAL",
                "credentials": "CRITICAL",
                "public": "PUBLIC"
            },
            "filename_patterns": {
                "password": "CRITICAL",
                "salary": "CONFIDENTIAL"
            },
            "extension_mappings": {
                ".key": "CRITICAL",
                ".sql": "CONFIDENTIAL"
            }
        }
    }
    classifier = FileClassifier(config)

    # Filename match
    sens, desc = classifier.classify_file("/some/path/my_password_list.txt")
    assert sens == Sensitivity.CRITICAL
    assert "password" in desc.lower()

    # Extension match
    sens, desc = classifier.classify_file("/data/server.key")
    assert sens == Sensitivity.CRITICAL
    assert ".key" in desc

    # Directory match
    sens, desc = classifier.classify_file("/company/finance/quarterly_report.xlsx")
    assert sens == Sensitivity.CONFIDENTIAL
    assert "finance" in desc

    # Default fallback
    sens, desc = classifier.classify_file("/home/user/notes.txt")
    assert sens == Sensitivity.PUBLIC
