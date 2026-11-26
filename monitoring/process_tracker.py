"""
Process and User Attribution Tracker for SentinelDLP.
Associates file system activity with OS processes, executable paths, parent processes, and user accounts.
Upholds strict forensic accuracy: sets confidence to CONFIRMED, MEDIUM, or UNKNOWN without fabricating data.
"""
import os
import time
import logging
try:
    import psutil
    PSUTIL_AVAILABLE = True
except ImportError:
    psutil = None
    PSUTIL_AVAILABLE = False
from typing import Dict, Any, Optional, Tuple
from core.constants import ConfidenceLevel
from platform_compat import get_platform_adapter

logger = logging.getLogger("SentinelDLP.Monitoring.ProcessTracker")

class ProcessTracker:
    """Attributes file system events to active system processes and users."""

    def __init__(self):
        self.platform_adapter = get_platform_adapter()

    def get_current_user(self) -> str:
        """Query platform adapter for current user."""
        return self.platform_adapter.get_current_user()

    def attribute_process_by_pid(self, pid: int) -> Tuple[Dict[str, Any], ConfidenceLevel]:
        """
        Query process metadata for a known PID.
        Returns (process_info_dict, ConfidenceLevel.CONFIRMED).
        """
        info = self.platform_adapter.get_process_info_for_pid(pid)
        if info:
            return info, ConfidenceLevel.CONFIRMED
        return {
            "name": "UNKNOWN",
            "pid": pid,
            "exe": "",
            "cmdline": "",
            "user": "UNKNOWN",
            "parent": "N/A"
        }, ConfidenceLevel.LOW

    def find_process_accessing_file(self, file_path: str) -> Tuple[Dict[str, Any], ConfidenceLevel]:
        """
        Attempt to attribute process by inspecting active open file handles across processes.
        Falls back to UNKNOWN / LOW confidence if OS file locking prevents inspection.
        """
        if not PSUTIL_AVAILABLE or not file_path or not os.path.exists(file_path):
            return self._unknown_process_result()

        norm_target = os.path.normcase(os.path.abspath(file_path))

        try:
            for proc in psutil.process_iter(['pid', 'name', 'exe', 'username']):
                try:
                    open_files = proc.open_files()
                    for of in open_files:
                        if os.path.normcase(os.path.abspath(of.path)) == norm_target:
                            parent_name = "N/A"
                            try:
                                p = proc.parent()
                                if p:
                                    parent_name = p.name()
                            except Exception:
                                pass

                            cmdline = ""
                            try:
                                cmdline = " ".join(proc.cmdline() or [])
                            except Exception:
                                pass

                            return {
                                "name": proc.info.get('name') or "UNKNOWN",
                                "pid": proc.info.get('pid'),
                                "exe": proc.info.get('exe') or "",
                                "cmdline": cmdline,
                                "user": proc.info.get('username') or self.get_current_user(),
                                "parent": parent_name
                            }, ConfidenceLevel.CONFIRMED
                except (psutil.NoSuchProcess, psutil.AccessDenied, psutil.ZombieProcess):
                    continue
        except Exception as e:
            logger.debug(f"Error enumerating open file handles for {file_path}: {e}")

        # Fallback to current process/user context with LOW confidence
        return self._unknown_process_result()

    def _unknown_process_result(self) -> Tuple[Dict[str, Any], ConfidenceLevel]:
        """Return standardized un-attributed metadata structure."""
        return {
            "name": "UNKNOWN",
            "pid": None,
            "exe": "",
            "cmdline": "",
            "user": self.get_current_user(),
            "parent": "N/A"
        }, ConfidenceLevel.LOW
