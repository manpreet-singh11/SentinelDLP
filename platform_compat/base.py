"""
Base Abstract Platform Interface for SentinelDLP.
"""
from abc import ABC, abstractmethod
from typing import Dict, List, Any, Optional

class PlatformInterface(ABC):
    """Abstract platform interface for OS-specific queries."""

    @abstractmethod
    def get_current_user(self) -> str:
        """Return the active operating system username."""
        pass

    @abstractmethod
    def get_process_info_for_pid(self, pid: int) -> Optional[Dict[str, Any]]:
        """Return process metadata (name, exe, cmdline, username, parent)."""
        pass

    @abstractmethod
    def get_removable_drives(self) -> List[Dict[str, Any]]:
        """Return list of detected removable/USB drives."""
        pass

    @abstractmethod
    def is_removable_path(self, path: str) -> bool:
        """Check if given filesystem path is on removable media."""
        pass

    @abstractmethod
    def is_network_share_path(self, path: str) -> bool:
        """Check if given filesystem path is a network share/remote mount."""
        pass

    @abstractmethod
    def is_cloud_sync_path(self, path: str) -> bool:
        """Check if given filesystem path is inside a known cloud sync folder."""
        pass
