"""
Destination Analyzer for SentinelDLP.
Identifies whether target destination is LOCAL, USB, NETWORK_SHARE, CLOUD_FOLDER, or UNKNOWN.
Checks approved and restricted lists.
"""
import os
import logging
from typing import Dict, Any, Tuple
try:
    from SentinelDLP.core.constants import DestinationType
    from SentinelDLP.platform_compat import get_platform_adapter
except (ImportError, ModuleNotFoundError):
    from core.constants import DestinationType
    from platform_compat import get_platform_adapter

logger = logging.getLogger("SentinelDLP.Detection.DestinationAnalyzer")

class DestinationAnalyzer:
    """Classifies target destinations and checks policy boundaries."""

    def __init__(self, config: Dict[str, Any]):
        self.config = config.get("monitoring", {})
        self.approved_destinations = [os.path.abspath(p) for p in self.config.get("approved_destinations", [])]
        self.restricted_destinations = [os.path.abspath(p) for p in self.config.get("restricted_destinations", [])]
        self.usb_simulation_mount = os.path.abspath(config.get("usb", {}).get("simulation_mount_path", "./simulation_data/simulated_usb"))
        self.platform_adapter = get_platform_adapter()

    def analyze_destination(self, dest_path: str) -> Tuple[DestinationType, bool, str]:
        """
        Analyze destination path.
        Returns (DestinationType, is_approved, description).
        """
        if not dest_path:
            return DestinationType.UNKNOWN, False, "No destination specified"

        abs_dest = os.path.abspath(dest_path)

        # Check USB / removable media or simulated mount
        if abs_dest.startswith(self.usb_simulation_mount) or self.platform_adapter.is_removable_path(abs_dest):
            return DestinationType.USB, False, f"Removable/USB storage destination: {abs_dest}"

        # Check Network Share
        if self.platform_adapter.is_network_share_path(abs_dest):
            is_approved = any(abs_dest.startswith(app) for app in self.approved_destinations)
            desc = f"Network share {'(Approved)' if is_approved else '(Unapproved)'}: {abs_dest}"
            return DestinationType.NETWORK_SHARE, is_approved, desc

        # Check Cloud Sync Folder
        if self.platform_adapter.is_cloud_sync_path(abs_dest):
            return DestinationType.CLOUD_FOLDER, False, f"Cloud storage synchronization folder: {abs_dest}"

        # Check Approved Destinations
        for approved in self.approved_destinations:
            if abs_dest.startswith(approved):
                return DestinationType.LOCAL, True, f"Approved local directory: {abs_dest}"

        # Check Restricted Destinations
        for restricted in self.restricted_destinations:
            if abs_dest.startswith(restricted):
                return DestinationType.USB, False, f"Restricted destination directory: {abs_dest}"

        # Local directory check
        if os.path.exists(abs_dest) or os.path.exists(os.path.dirname(abs_dest)):
            return DestinationType.LOCAL, True, f"Local directory: {abs_dest}"

        return DestinationType.UNKNOWN, False, f"Unknown/Unverified destination path: {abs_dest}"
