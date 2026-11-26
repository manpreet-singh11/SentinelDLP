"""
Platform compatibility abstraction layer for SentinelDLP.
Isolates OS-dependent APIs (Windows / Linux) behind uniform interfaces.
"""
from .detector import get_platform_adapter
from .base import PlatformInterface

__all__ = ["get_platform_adapter", "PlatformInterface"]
