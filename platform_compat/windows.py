"""
Windows Platform Implementation for SentinelDLP.
Uses psutil, Windows drive types, and optional pywin32 API bindings with graceful degradation.
"""
import os
import getpass
import logging
try:
    import psutil
    PSUTIL_AVAILABLE = True
except ImportError:
    psutil = None
    PSUTIL_AVAILABLE = False
from typing import Dict, List, Any, Optional
from .base import PlatformInterface

logger = logging.getLogger("SentinelDLP.Platform.Windows")

# Drive type constants according to Win32 API
DRIVE_UNKNOWN = 0
DRIVE_NO_ROOT_DIR = 1
DRIVE_REMOVABLE = 2
DRIVE_FIXED = 3
DRIVE_REMOTE = 4
DRIVE_CDROM = 5
DRIVE_RAMDISK = 6

class WindowsPlatform(PlatformInterface):
    """Windows-specific system inspection adapter."""

    def __init__(self):
        self._win32file = None
        self._win32api = None
        try:
            import win32file
            import win32api
            self._win32file = win32file
            self._win32api = win32api
            logger.info("Native Windows pywin32 APIs initialized successfully.")
        except ImportError:
            logger.debug("pywin32 not available; using psutil and Windows environment heuristics.")

    def get_current_user(self) -> str:
        try:
            return os.getenv("USERNAME") or getpass.getuser()
        except Exception:
            return "unknown_windows_user"

    def get_process_info_for_pid(self, pid: int) -> Optional[Dict[str, Any]]:
        if not PSUTIL_AVAILABLE:
            return None
        try:
            p = psutil.Process(pid)
            with p.oneshot():
                return {
                    "name": p.name(),
                    "pid": p.pid,
                    "exe": p.exe() if hasattr(p, "exe") else "",
                    "cmdline": " ".join(p.cmdline() or []),
                    "user": p.username(),
                    "parent": p.parent().name() if p.parent() else "N/A",
                    "create_time": p.create_time()
                }
        except (psutil.NoSuchProcess, psutil.AccessDenied, psutil.ZombieProcess):
            return None
        except Exception as e:
            logger.debug(f"Error querying Windows process PID {pid}: {e}")
            return None

    def get_removable_drives(self) -> List[Dict[str, Any]]:
        if not PSUTIL_AVAILABLE:
            return []
        removable = []
        try:
            partitions = psutil.disk_partitions(all=False)
            for p in partitions:
                mountpoint = p.mountpoint
                opts = p.opts.lower()
                is_removable = False
                
                # Check via win32file if present
                if self._win32file and self._win32api:
                    try:
                        dtype = self._win32file.GetDriveType(mountpoint)
                        if dtype == DRIVE_REMOVABLE:
                            is_removable = True
                    except Exception:
                        pass
                
                # Fallback heuristics
                if not is_removable and ("removable" in opts or "usb" in opts):
                    is_removable = True

                if is_removable:
                    try:
                        usage = psutil.disk_usage(mountpoint)
                        total_gb = round(usage.total / (1024**3), 2)
                        free_gb = round(usage.free / (1024**3), 2)
                    except Exception:
                        total_gb, free_gb = 0.0, 0.0

                    removable.append({
                        "device_id": p.device,
                        "device_name": f"Removable Storage ({mountpoint})",
                        "mount_point": mountpoint,
                        "fstype": p.fstype,
                        "total_gb": total_gb,
                        "free_gb": free_gb
                    })
        except Exception as e:
            logger.debug(f"Error querying Windows partitions: {e}")
        return removable

    def is_removable_path(self, path: str) -> bool:
        norm = os.path.normpath(path)
        if "simulated_usb" in norm.lower():
            return True

        if self._win32file:
            try:
                drive_letter = os.path.splitdrive(norm)[0]
                if drive_letter:
                    root = drive_letter + "\\"
                    if self._win32file.GetDriveType(root) == DRIVE_REMOVABLE:
                        return True
            except Exception:
                pass

        for drive in self.get_removable_drives():
            if norm.lower().startswith(drive["mount_point"].lower()):
                return True
        return False

    def is_network_share_path(self, path: str) -> bool:
        norm = os.path.normpath(path)
        # Check UNC path format (\\server\share)
        if norm.startswith("\\\\"):
            return True

        if self._win32file:
            try:
                drive_letter = os.path.splitdrive(norm)[0]
                if drive_letter:
                    root = drive_letter + "\\"
                    if self._win32file.GetDriveType(root) == DRIVE_REMOTE:
                        return True
            except Exception:
                pass
        return False

    def is_cloud_sync_path(self, path: str) -> bool:
        lower = path.lower()
        cloud_indicators = ["onedrive", "google drive", "dropbox", "box sync", "icloud"]
        return any(ind in lower for ind in cloud_indicators)
