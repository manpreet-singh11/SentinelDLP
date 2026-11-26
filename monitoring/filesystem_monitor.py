"""
File System Monitor for SentinelDLP using Watchdog.
Monitors directory trees for creation, modification, deletion, and movement events.
Normalizes events and pushes them directly to the processing queue.
"""
import os
import time
import logging
from typing import Dict, Any, List, Optional
from watchdog.observers import Observer
from watchdog.events import (
    FileSystemEventHandler,
    FileCreatedEvent,
    FileModifiedEvent,
    FileDeletedEvent,
    FileMovedEvent,
    DirCreatedEvent,
    DirModifiedEvent,
    DirDeletedEvent,
    DirMovedEvent
)
from core.constants import EventType
from core.event_bus import EventBus

logger = logging.getLogger("SentinelDLP.Monitoring.FileSystemMonitor")

class SentinelWatchdogHandler(FileSystemEventHandler):
    """Translates watchdog events into SentinelDLP raw event envelopes."""

    def __init__(self, monitor: "FileSystemMonitor"):
        super().__init__()
        self.monitor = monitor

    def on_created(self, event):
        if event.is_directory:
            return
        self.monitor.handle_raw_event(EventType.CREATED, event.src_path)

    def on_modified(self, event):
        if event.is_directory:
            return
        self.monitor.handle_raw_event(EventType.MODIFIED, event.src_path)

    def on_deleted(self, event):
        if event.is_directory:
            return
        self.monitor.handle_raw_event(EventType.DELETED, event.src_path)

    def on_moved(self, event):
        if event.is_directory:
            return
        self.monitor.handle_raw_event(EventType.MOVED, event.src_path, dest_path=event.dest_path)


class FileSystemMonitor:
    """Manages directory observer lifecycle and filters excluded files/paths."""

    # Default project & runtime directories to ignore to prevent monitoring feedback loops
    DEFAULT_EXCLUDED_DIRS = {
        "venv", "env", ".venv", "__pycache__", ".git", ".vscode",
        ".pytest_cache", "logs", "data", "evidence_vault", "reports_archive",
        "node_modules", ".idea"
    }

    # Default internal extensions to ignore
    DEFAULT_EXCLUDED_EXTS = {
        ".tmp", ".swp", ".lock", "~", ".db", ".db-wal", ".db-shm",
        ".db-journal", ".pyc", ".pyo", ".log"
    }

    def __init__(self, config: Dict[str, Any], event_bus: Optional[EventBus] = None):
        self.config = config.get("monitoring", {})
        self.enabled = self.config.get("enabled", True)
        self.recursive = self.config.get("recursive", True)
        self.watch_paths = [os.path.abspath(p) for p in self.config.get("watch_paths", [])]
        self.excluded_extensions = set(self.config.get("excluded_extensions", [".tmp", ".swp", ".lock", "~"])) | self.DEFAULT_EXCLUDED_EXTS
        self.excluded_paths = [os.path.abspath(p) for p in self.config.get("excluded_paths", [])]
        self.event_bus = event_bus or EventBus()

        self._observer: Optional[Observer] = None
        self._handler = SentinelWatchdogHandler(self)
        self._running = False

    def is_path_excluded(self, path: str) -> bool:
        """Filter out noisy or forbidden system paths, internal project dirs, and temporary extensions."""
        if not path:
            return True

        abs_p = os.path.abspath(path)

        # Extension check
        _, ext = os.path.splitext(abs_p)
        if ext.lower() in self.excluded_extensions or abs_p.endswith("~"):
            return True

        # Check for excluded directory names in path segments
        norm_path = os.path.normpath(abs_p)
        path_segments = {seg.lower() for seg in norm_path.split(os.sep)}
        if path_segments.intersection(self.DEFAULT_EXCLUDED_DIRS):
            return True

        # Excluded system directory check
        for exc in self.excluded_paths:
            if abs_p.startswith(exc):
                return True

        return False

    def handle_raw_event(self, event_type: EventType, src_path: str, dest_path: Optional[str] = None) -> None:
        """Filter and push raw event to the EventBus."""
        if self.is_path_excluded(src_path):
            return
        if dest_path and self.is_path_excluded(dest_path):
            return

        payload = {
            "event_type": event_type,
            "src_path": src_path,
            "dest_path": dest_path,
            "timestamp": time.time()
        }
        self.event_bus.publish("raw:filesystem_event", payload)

    def add_watch_path(self, path: str) -> bool:
        """Dynamically add a path to monitor."""
        abs_p = os.path.abspath(path)
        if not os.path.exists(abs_p):
            try:
                os.makedirs(abs_p, exist_ok=True)
            except OSError as e:
                logger.error(f"Cannot create watch path {abs_p}: {e}")
                return False

        if abs_p not in self.watch_paths:
            self.watch_paths.append(abs_p)
            if self._running and self._observer:
                self._observer.schedule(self._handler, abs_p, recursive=self.recursive)
                logger.info(f"Dynamically scheduled watch for: {abs_p}")
        return True

    def start(self) -> None:
        """Start the watchdog filesystem observer."""
        if not self.enabled or self._running:
            return

        self._observer = Observer()
        scheduled_count = 0

        for path in self.watch_paths:
            if not os.path.exists(path):
                try:
                    os.makedirs(path, exist_ok=True)
                except OSError as e:
                    logger.warning(f"Failed to create watch path {path}: {e}")
                    continue

            self._observer.schedule(self._handler, path, recursive=self.recursive)
            scheduled_count += 1
            logger.info(f"Watching directory: {path} (recursive={self.recursive})")

        self._observer.start()
        self._running = True
        logger.info(f"FileSystemMonitor active. Monitoring {scheduled_count} paths.")

    def stop(self) -> None:
        """Stop observer and join thread."""
        if not self._running:
            return
        self._running = False
        if self._observer:
            self._observer.stop()
            self._observer.join(timeout=2.0)
            self._observer = None
        logger.info("FileSystemMonitor stopped.")
