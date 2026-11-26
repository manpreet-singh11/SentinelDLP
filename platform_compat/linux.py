"""
Linux Platform Implementation for SentinelDLP.
Uses /proc/mounts, sysfs, and psutil.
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

logger = logging.getLogger("SentinelDLP.Platform.Linux")

class LinuxPlatform(PlatformInterface):
    """Linux-specific system inspection adapter."""

    def get_current_user(self) -> str:
        try:
            return os.getenv("USER") or os.getenv("LOGNAME") or getpass.getuser()
        except Exception:
            return "unknown_linux_user"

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
            logger.debug(f"Error reading process info for PID {pid}: {e}")
            return None

    def get_removable_drives(self) -> List[Dict[str, Any]]:
        if not PSUTIL_AVAILABLE:
            return []
        removable = []
        try:
            partitions = psutil.disk_partitions(all=False)
            for p in partitions:
                mountpoint = p.mountpoint
                fstype = p.fstype.lower()
                opts = p.opts.lower()
                
                # Check known removable paths on Linux
                is_usb = False
                if any(mountpoint.startswith(prefix) for prefix in ["/media", "/run/media", "/mnt/usb"]):
                    is_usb = True
                elif "removable" in opts or fstype in ["vfat", "exfat", "iso9660"]:
                    # verify not boot/root
                    if mountpoint not in ["/", "/boot", "/boot/efi", "/home"]:
                        is_usb = True

                if is_usb:
                    try:
                        usage = psutil.disk_usage(mountpoint)
                        total_gb = round(usage.total / (1024**3), 2)
                        free_gb = round(usage.free / (1024**3), 2)
                    except Exception:
                        total_gb, free_gb = 0.0, 0.0

                    device_name = os.path.basename(p.device)
                    removable.append({
                        "device_id": p.device,
                        "device_name": device_name or "USB Storage",
                        "mount_point": mountpoint,
                        "fstype": p.fstype,
                        "total_gb": total_gb,
                        "free_gb": free_gb
                    })
        except Exception as e:
            logger.debug(f"Error querying disk partitions on Linux: {e}")
        return removable

    def is_removable_path(self, path: str) -> bool:
        abs_path = os.path.abspath(path)
        if "simulated_usb" in abs_path:
            return True
        for drive in self.get_removable_drives():
            mp = drive["mount_point"]
            if abs_path.startswith(mp):
                return True
        return False

    def is_network_share_path(self, path: str) -> bool:
        abs_path = os.path.abspath(path)
        if abs_path.startswith("/mnt/share") or abs_path.startswith("/mnt/nfs") or abs_path.startswith("/mnt/smb"):
            return True
        try:
            for p in psutil.disk_partitions(all=True):
                if p.fstype in ["nfs", "cifs", "smb", "smbfs"] and abs_path.startswith(p.mountpoint):
                    return True
        except Exception:
            pass
        return False

    def is_cloud_sync_path(self, path: str) -> bool:
        lower = path.lower()
        cloud_indicators = ["onedrive", "google drive", "dropbox", "nextcloud", "owncloud", "icloud", "insync"]
        return any(ind in lower for ind in cloud_indicators)
