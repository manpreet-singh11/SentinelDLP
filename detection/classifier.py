"""
File Sensitivity Classifier for SentinelDLP.
Assigns sensitivity levels (PUBLIC, INTERNAL, CONFIDENTIAL, RESTRICTED, CRITICAL)
based on folder location, filename regexes, and file extensions.
"""
import os
import re
import logging
from typing import Dict, Any, Tuple
try:
    from SentinelDLP.core.constants import Sensitivity
except (ImportError, ModuleNotFoundError):
    from core.constants import Sensitivity

logger = logging.getLogger("SentinelDLP.Detection.Classifier")

class FileClassifier:
    """Classifies files into standardized sensitivity categories."""

    def __init__(self, config: Dict[str, Any]):
        self.config = config.get("classification", {})
        self.directory_mappings = self.config.get("directory_mappings", {})
        self.filename_patterns = self.config.get("filename_patterns", {})
        self.extension_mappings = self.config.get("extension_mappings", {})

    def classify_file(self, file_path: str) -> Tuple[Sensitivity, str]:
        """
        Classify a file based on path, filename, and extension.
        Returns (Sensitivity, explanation).
        """
        if not file_path:
            return Sensitivity.PUBLIC, "Empty path; default to PUBLIC"

        norm_path = os.path.normpath(file_path).lower()
        filename = os.path.basename(norm_path)
        _, ext = os.path.splitext(filename)

        # 1. Check filename patterns
        for pattern, level_str in self.filename_patterns.items():
            if re.search(r'\b' + re.escape(pattern.lower()) + r'\b', filename) or pattern.lower() in filename:
                try:
                    level = Sensitivity(level_str)
                    return level, f"Filename matched sensitive pattern '{pattern}' -> {level_str}"
                except ValueError:
                    pass

        # 2. Check extension mappings
        if ext in self.extension_mappings:
            level_str = self.extension_mappings[ext]
            try:
                level = Sensitivity(level_str)
                return level, f"Extension '{ext}' designated as {level_str}"
            except ValueError:
                pass

        # 3. Check directory hierarchy
        path_parts = norm_path.replace("\\", "/").split("/")
        for part in path_parts:
            if part in self.directory_mappings:
                level_str = self.directory_mappings[part]
                try:
                    level = Sensitivity(level_str)
                    return level, f"Located inside mapped directory '{part}' -> {level_str}"
                except ValueError:
                    pass

        return Sensitivity.PUBLIC, "Default classification (no sensitive patterns matched)"
