"""
Platform Adapter Factory for SentinelDLP.
Detects runtime OS and returns the corresponding platform implementation.
"""
import sys
import logging
from .base import PlatformInterface
from .linux import LinuxPlatform
from .windows import WindowsPlatform

logger = logging.getLogger("SentinelDLP.Platform.Detector")

_current_adapter = None

def get_platform_adapter() -> PlatformInterface:
    """Return singleton platform adapter for the current runtime OS."""
    global _current_adapter
    if _current_adapter is None:
        if sys.platform.startswith("win"):
            logger.info("Initializing Windows platform adapter.")
            _current_adapter = WindowsPlatform()
        else:
            logger.info(f"Initializing Linux platform adapter (platform: {sys.platform}).")
            _current_adapter = LinuxPlatform()
    return _current_adapter
