"""
USB / Removable Media Monitor and Session Tracker for SentinelDLP.
Safely detects removable storage insertion, mount/unmount events, tracks USB sessions,
and aggregates transfer volume and sensitivity metrics.
"""
import os
import time
import uuid
import threading
import logging
from typing import Dict, Any, List, Optional
from platform_compat import get_platform_adapter
from core.event_bus import EventBus
from core.constants import EventType, Severity, Sensitivity, DestinationType
from core.event import FileSecurityEvent

logger = logging.getLogger("SentinelDLP.Monitoring.USBMonitor")

class USBSession:
    """Represents an active or historical USB device session."""

    def __init__(self, device_id: str, device_name: str, mount_point: str, user: str):
        self.session_id = f"USB-SESSION-{uuid.uuid4().hex[:4].upper()}"
        self.device_id = device_id
        self.device_name = device_name
        self.mount_point = mount_point
        self.connected_at = time.time()
        self.disconnected_at: Optional[float] = None
        self.user = user
        self.files_transferred = 0
        self.total_bytes = 0
        self.sensitive_files = 0
        self.risk_score = 0

    def record_transfer(self, size_bytes: int, is_sensitive: bool, event_risk: int) -> None:
        """Update session metrics when a file transfer to this USB device occurs."""
        self.files_transferred += 1
        self.total_bytes += size_bytes
        if is_sensitive:
            self.sensitive_files += 1
        self.risk_score = max(self.risk_score, event_risk)

    def to_dict(self) -> Dict[str, Any]:
        return {
            "session_id": self.session_id,
            "device_id": self.device_id,
            "device_name": self.device_name,
            "mount_point": self.mount_point,
            "connected_at": self.connected_at,
            "disconnected_at": self.disconnected_at,
            "user": self.user,
            "files_transferred": self.files_transferred,
            "total_bytes": self.total_bytes,
            "sensitive_files": self.sensitive_files,
            "risk_score": self.risk_score
        }

class USBMonitor:
    """Monitors removable storage connection state and associates device sessions."""

    def __init__(self, config: Dict[str, Any], event_bus: Optional[EventBus] = None):
        self.config = config.get("usb", {})
        self.enabled = self.config.get("enabled", True)
        self.poll_interval = self.config.get("poll_interval_seconds", 2.0)
        self.simulation_mount = os.path.abspath(self.config.get("simulation_mount_path", "./simulation_data/simulated_usb"))
        self.platform_adapter = get_platform_adapter()
        self.event_bus = event_bus or EventBus()

        self._active_sessions: Dict[str, USBSession] = {}  # mount_point -> USBSession
        self._running = False
        self._thread: Optional[threading.Thread] = None
        self._lock = threading.Lock()

    def start(self) -> None:
        """Start USB polling monitor thread."""
        if not self.enabled or self._running:
            return
        self._running = True
        self._thread = threading.Thread(target=self._monitor_loop, name="USBMonitorThread", daemon=True)
        self._thread.start()
        logger.info(f"USBMonitor started with poll interval {self.poll_interval}s.")

    def stop(self) -> None:
        """Stop USB polling thread."""
        self._running = False
        if self._thread:
            self._thread.join(timeout=2.0)
        logger.info("USBMonitor stopped.")

    def get_session_for_path(self, path: str) -> Optional[USBSession]:
        """Find active USB session matching a destination path."""
        abs_p = os.path.abspath(path)
        with self._lock:
            for mp, session in self._active_sessions.items():
                if abs_p.startswith(os.path.abspath(mp)):
                    return session
            # Check simulated USB mount
            if "simulated_usb" in abs_p and self.simulation_mount in self._active_sessions:
                return self._active_sessions[self.simulation_mount]
        return None

    def get_all_active_sessions(self) -> List[Dict[str, Any]]:
        with self._lock:
            return [s.to_dict() for s in self._active_sessions.values()]

    def register_simulated_usb(self, device_name: str = "Simulated Kingston DataTraveler 3.0") -> USBSession:
        """Simulate a USB insertion event for testing."""
        os.makedirs(self.simulation_mount, exist_ok=True)
        with self._lock:
            if self.simulation_mount not in self._active_sessions:
                session = USBSession(
                    device_id="SIM-USB-001",
                    device_name=device_name,
                    mount_point=self.simulation_mount,
                    user=self.platform_adapter.get_current_user()
                )
                self._active_sessions[self.simulation_mount] = session
                logger.info(f"Registered simulated USB session: {session.session_id}")
                self._publish_usb_event(session, EventType.USB_CONNECTED)
                return session
            return self._active_sessions[self.simulation_mount]

    def unregister_simulated_usb(self) -> Optional[USBSession]:
        """Simulate a USB ejection event for testing."""
        with self._lock:
            if self.simulation_mount in self._active_sessions:
                session = self._active_sessions.pop(self.simulation_mount)
                session.disconnected_at = time.time()
                logger.info(f"Unregistered simulated USB session: {session.session_id}")
                self._publish_usb_event(session, EventType.USB_DISCONNECTED)
                return session
        return None

    def _monitor_loop(self) -> None:
        """Poll disk drives for removable media connections/disconnections."""
        while self._running:
            try:
                current_drives = self.platform_adapter.get_removable_drives()
                current_mounts = {d["mount_point"]: d for d in current_drives}

                with self._lock:
                    # Detect newly connected drives
                    for mp, drive_info in current_mounts.items():
                        if mp not in self._active_sessions:
                            session = USBSession(
                                device_id=drive_info.get("device_id", "UNKNOWN"),
                                device_name=drive_info.get("device_name", "Removable Storage"),
                                mount_point=mp,
                                user=self.platform_adapter.get_current_user()
                            )
                            self._active_sessions[mp] = session
                            logger.info(f"Removable storage detected! Started session {session.session_id} on {mp}")
                            self._publish_usb_event(session, EventType.USB_CONNECTED)

                    # Detect disconnected drives (excluding simulated mount if still active)
                    disconnected_mounts = [
                        mp for mp in self._active_sessions.keys()
                        if mp not in current_mounts and mp != self.simulation_mount
                    ]
                    for mp in disconnected_mounts:
                        session = self._active_sessions.pop(mp)
                        session.disconnected_at = time.time()
                        logger.info(f"Removable storage disconnected: {session.session_id} from {mp}")
                        self._publish_usb_event(session, EventType.USB_DISCONNECTED)

            except Exception as e:
                logger.error(f"Error in USB polling loop: {e}")

            time.sleep(self.poll_interval)

    def _publish_usb_event(self, session: USBSession, event_type: EventType) -> None:
        """Publish device connectivity event to the system event bus."""
        evt = FileSecurityEvent(
            event_type=event_type,
            source_path=session.mount_point,
            filename=session.device_name,
            user=session.user,
            destination_type=DestinationType.USB,
            sensitivity=Sensitivity.PUBLIC,
            risk_score=25 if event_type == EventType.USB_CONNECTED else 0,
            severity=Severity.LOW if event_type == EventType.USB_DISCONNECTED else Severity.MEDIUM,
            detection_reasons=[f"USB device '{session.device_name}' {event_type.value.lower()} at {session.mount_point}"],
            raw_metadata=session.to_dict()
        )
        self.event_bus.publish("usb:event", evt)
