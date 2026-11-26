"""
Behavioral Anomaly & Velocity Analyzer for SentinelDLP.
Establishes baseline per user and detects mass transfers, high velocity bursts, and after-hours activities.
"""
import time
from datetime import datetime
from collections import defaultdict, deque
from typing import Dict, Any, Tuple
import logging

logger = logging.getLogger("SentinelDLP.Detection.BehavioralAnalyzer")

class BehavioralAnalyzer:
    """Tracks behavioral baselines and detects temporal and volumetric deviations."""

    def __init__(self, config: Dict[str, Any]):
        self.config = config.get("behavioral", {})
        self.mass_transfer_threshold = self.config.get("mass_transfer_threshold", 15)
        self.mass_transfer_window = self.config.get("mass_transfer_window_seconds", 60)
        self.large_transfer_mb = self.config.get("large_transfer_mb", 100)
        self.after_hours_start = self.config.get("after_hours_start", "22:00")
        self.after_hours_end = self.config.get("after_hours_end", "06:00")
        self.working_days = set(self.config.get("working_days", [0, 1, 2, 3, 4]))

        # Rolling history per user: deque of (timestamp, size_bytes)
        self._user_events = defaultdict(deque)
        # Statistics: user -> total files, total bytes
        self._user_stats = defaultdict(lambda: {"total_files": 0, "total_bytes": 0})

    def check_after_hours(self, ts: float) -> Tuple[bool, str]:
        """Check if given timestamp falls in non-working hours or weekend."""
        dt = datetime.fromtimestamp(ts)
        # Check weekend
        if dt.weekday() not in self.working_days:
            return True, f"Weekend activity ({dt.strftime('%A')})"

        # Check time range
        t_str = dt.strftime("%H:%M")
        start_h, start_m = map(int, self.after_hours_start.split(":"))
        end_h, end_m = map(int, self.after_hours_end.split(":"))

        current_minutes = dt.hour * 60 + dt.minute
        start_minutes = start_h * 60 + start_m
        end_minutes = end_h * 60 + end_m

        if start_minutes > end_minutes:
            # Spans midnight (e.g. 22:00 to 06:00)
            is_after = (current_minutes >= start_minutes) or (current_minutes < end_minutes)
        else:
            is_after = start_minutes <= current_minutes < end_minutes

        if is_after:
            return True, f"After-hours operation at {t_str} (Standard window: {self.after_hours_end} - {self.after_hours_start})"
        return False, "Standard business hours"

    def record_and_evaluate(self, user: str, size_bytes: int, ts: Optional[float] = None) -> Dict[str, Any]:
        """
        Record an event for user and evaluate velocity / mass transfer metrics.
        Returns dict with anomaly metrics.
        """
        now = ts or time.time()
        user_history = self._user_events[user]
        user_history.append((now, size_bytes))

        # Evict events outside rolling window
        cutoff = now - self.mass_transfer_window
        while user_history and user_history[0][0] < cutoff:
            user_history.popleft()

        window_file_count = len(user_history)
        window_bytes = sum(b for _, b in user_history)
        window_mb = round(window_bytes / (1024 * 1024), 2)

        # Update lifetime stats
        stats = self._user_stats[user]
        stats["total_files"] += 1
        stats["total_bytes"] += size_bytes

        is_mass_transfer = window_file_count >= self.mass_transfer_threshold
        is_after_hours, time_desc = self.check_after_hours(now)
        is_large_transfer = (size_bytes / (1024 * 1024)) >= self.large_transfer_mb

        files_per_minute = round((window_file_count / max(1.0, self.mass_transfer_window)) * 60, 1)

        result = {
            "window_file_count": window_file_count,
            "window_mb": window_mb,
            "files_per_minute": files_per_minute,
            "is_mass_transfer": is_mass_transfer,
            "is_large_transfer": is_large_transfer,
            "is_after_hours": is_after_hours,
            "after_hours_desc": time_desc,
            "mass_transfer_desc": f"{window_file_count} files in {self.mass_transfer_window}s (Threshold: {self.mass_transfer_threshold})" if is_mass_transfer else ""
        }
        return result
