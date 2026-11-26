"""
Event Normalization, Correlation, and Analysis Pipeline for SentinelDLP.
Subscribes to raw filesystem and device events, correlates separate operations within a sliding window,
executes the full security detection pipeline, and persists enriched security events.
"""
import os
import time
import logging
from collections import deque
from typing import Dict, Any, List, Optional, Tuple

from core.constants import (
    EventType,
    Severity,
    Sensitivity,
    DestinationType,
    IntegrityStatus,
    ConfidenceLevel,
    PolicyAction,
    AuthorizationStatus
)
from core.event import FileSecurityEvent
from core.event_bus import EventBus
from detection.classifier import FileClassifier
from detection.sensitive_data_detector import SensitiveDataDetector
from detection.destination_analyzer import DestinationAnalyzer
from detection.behavioral_analyzer import BehavioralAnalyzer
from detection.rules_engine import RulesEngine
from detection.risk_engine import RiskEngine
from integrity.hashing import calculate_file_hash
from integrity.integrity_checker import IntegrityChecker
from policy.policy_engine import PolicyEngine
from policy.authorization import AuthorizationEngine
from database.repositories import EventRepository
from .process_tracker import ProcessTracker
from .usb_monitor import USBMonitor

logger = logging.getLogger("SentinelDLP.Monitoring.EventCollector")

class EventCollector:
    """Coordinates event intake, temporal correlation, security enrichment, and persistence."""

    def __init__(
        self,
        config: Dict[str, Any],
        event_bus: EventBus,
        event_repo: EventRepository,
        process_tracker: Optional[ProcessTracker] = None,
        usb_monitor: Optional[USBMonitor] = None,
        ml_evaluator: Optional[Any] = None
    ):
        self.config = config
        self.event_bus = event_bus
        self.event_repo = event_repo
        self.process_tracker = process_tracker or ProcessTracker()
        self.usb_monitor = usb_monitor
        self.ml_evaluator = ml_evaluator

        # Detection Engines
        self.classifier = FileClassifier(config)
        self.sensitive_detector = SensitiveDataDetector(config)
        self.destination_analyzer = DestinationAnalyzer(config)
        self.behavioral_analyzer = BehavioralAnalyzer(config)
        self.rules_engine = RulesEngine(config.get("policy_path", "./config/policies.json"))
        self.policy_engine = PolicyEngine(config.get("enforcement_mode", "MONITOR_ALERT"))
        self.integrity_checker = IntegrityChecker(config.get("integrity", {}).get("primary_algorithm", "sha256"))
        self.risk_engine = RiskEngine(config)

        # Correlation Cache: deque of recent events (path, timestamp, size, hash)
        self.correlation_window = config.get("monitoring", {}).get("correlation_window_seconds", 5.0)
        self._recent_source_events = deque()
        self._max_cache_size = 500

        # Subscribe to raw filesystem events
        self.event_bus.subscribe("raw:filesystem_event", self.on_raw_event)

    def on_raw_event(self, raw_data: Dict[str, Any]) -> Optional[FileSecurityEvent]:
        """Process incoming raw event from queue."""
        try:
            return self.process_event(
                event_type=raw_data.get("event_type", EventType.CREATED),
                src_path=raw_data.get("src_path", ""),
                dest_path=raw_data.get("dest_path"),
                timestamp=raw_data.get("timestamp", time.time())
            )
        except Exception as e:
            logger.error(f"Error in event pipeline for {raw_data}: {e}", exc_info=True)
            return None

    def process_event(
        self,
        event_type: EventType,
        src_path: str,
        dest_path: Optional[str] = None,
        timestamp: Optional[float] = None
    ) -> Optional[FileSecurityEvent]:
        """Execute complete enrichment pipeline for a file system event."""
        ts = timestamp or time.time()
        abs_src = os.path.abspath(src_path) if src_path else ""
        abs_dest = os.path.abspath(dest_path) if dest_path else None

        filename = os.path.basename(abs_dest if abs_dest else abs_src)
        _, ext = os.path.splitext(filename)
        
        # Calculate file size safely
        target_path_for_size = abs_dest if (abs_dest and os.path.exists(abs_dest)) else abs_src
        size_bytes = 0
        if target_path_for_size and os.path.exists(target_path_for_size):
            try:
                size_bytes = os.path.getsize(target_path_for_size)
            except OSError:
                size_bytes = 0

        # 1. Temporal Event Correlation (detect probable COPY)
        op_event_type = event_type
        confidence = ConfidenceLevel.CONFIRMED if event_type in [EventType.MOVED, EventType.DELETED] else ConfidenceLevel.MEDIUM
        correlated_source_path = abs_src

        if event_type == EventType.CREATED and not abs_dest:
            correlated_src = self._correlate_source_transfer(filename, size_bytes, ts)
            if correlated_src and correlated_src != abs_src:
                op_event_type = EventType.COPIED
                correlated_source_path = correlated_src
                abs_dest = abs_src
                confidence = ConfidenceLevel.HIGH
                logger.info(f"Correlated COPY operation: {correlated_source_path} -> {abs_dest} (Confidence: HIGH)")

        # Cache source file for subsequent destination correlation
        if op_event_type in [EventType.CREATED, EventType.MODIFIED] and not abs_dest:
            self._cache_source_event(abs_src, ts, size_bytes)

        # 2. Destination Analysis
        target_path = abs_dest or abs_src
        dest_type, is_approved, dest_desc = self.destination_analyzer.analyze_destination(target_path)

        # 3. Process and User Attribution
        proc_info, proc_conf = self.process_tracker.find_process_accessing_file(target_path)
        user = proc_info.get("user") or self.process_tracker.get_current_user()

        # 4. File Classification (Sensitivity)
        classification_target = correlated_source_path or target_path
        sensitivity, class_reason = self.classifier.classify_file(classification_target)

        # 5. Sensitive Data Discovery (Content Inspection)
        content_findings = {"patterns_found": {}, "has_high_risk_secrets": False, "masked_samples": []}
        if os.path.exists(target_path) and os.path.isfile(target_path):
            content_findings = self.sensitive_detector.scan_file(target_path)

        # Upgrade sensitivity if high risk secrets are discovered in content
        if content_findings.get("has_high_risk_secrets") and sensitivity in [Sensitivity.PUBLIC, Sensitivity.INTERNAL]:
            sensitivity = Sensitivity.CRITICAL
            class_reason += " (Upgraded to CRITICAL: High-risk secrets found in content)"
        elif content_findings.get("patterns_found") and sensitivity == Sensitivity.PUBLIC:
            sensitivity = Sensitivity.CONFIDENTIAL
            class_reason += " (Upgraded to CONFIDENTIAL: Sensitive patterns found in content)"

        # 6. Cryptographic Integrity Hashing & Verification
        hash_before = None
        hash_after = None
        integrity_status = IntegrityStatus.NOT_VERIFIED

        if op_event_type in [EventType.COPIED, EventType.MOVED] and abs_dest:
            integrity_status, hash_before, hash_after = self.integrity_checker.verify_transfer(
                source_path=correlated_source_path,
                dest_path=abs_dest
            )
        else:
            if os.path.exists(target_path) and os.path.isfile(target_path):
                hash_after = calculate_file_hash(target_path, "sha256")
                hash_before = hash_after
                integrity_status = IntegrityStatus.MATCH

        # 7. Behavioral and Velocity Tracking
        behavioral_metrics = self.behavioral_analyzer.record_and_evaluate(user, size_bytes, ts)
        is_mass_transfer = behavioral_metrics["is_mass_transfer"]
        is_after_hours = behavioral_metrics["is_after_hours"]

        # 8. Machine Learning Anomaly Score (if available)
        ml_score = 0.0
        if self.ml_evaluator:
            try:
                ml_score = self.ml_evaluator.predict_event_anomaly({
                    "size_bytes": size_bytes,
                    "destination_type": dest_type.value,
                    "sensitivity": sensitivity.value,
                    "is_after_hours": is_after_hours,
                    "files_per_minute": behavioral_metrics["files_per_minute"],
                    "is_mass_transfer": is_mass_transfer
                })
            except Exception as e:
                logger.debug(f"ML evaluation skipped: {e}")
                ml_score = 0.0

        # 9. Declarative Policy Evaluation
        event_eval_data = {
            "sensitivity": sensitivity,
            "destination_type": dest_type,
            "integrity_status": integrity_status,
            "is_after_hours": is_after_hours,
            "is_mass_transfer": is_mass_transfer,
            "process_name": proc_info.get("name", ""),
            "content_patterns": content_findings.get("patterns_found", {}),
            "has_high_risk_secrets": content_findings.get("has_high_risk_secrets", False)
        }
        violations = self.rules_engine.evaluate(event_eval_data)
        policy_action, policy_boost, policy_reasons = self.policy_engine.resolve_action(violations)

        # 10. Transparent Risk Scoring
        risk_score, severity, risk_reasons = self.risk_engine.calculate_risk(
            sensitivity=sensitivity,
            destination_type=dest_type,
            integrity_status=integrity_status,
            is_mass_transfer=is_mass_transfer,
            is_after_hours=is_after_hours,
            process_name=proc_info.get("name", ""),
            content_patterns=content_findings.get("patterns_found", {}),
            ml_anomaly_score=ml_score,
            policy_boost=policy_boost
        )

        all_reasons = risk_reasons + policy_reasons

        # 11. Authorization Status
        auth_status = AuthorizationEngine.determine_status(policy_action, severity, violations)

        # 12. USB Session Metrics update (if applicable)
        if dest_type == DestinationType.USB and self.usb_monitor:
            session = self.usb_monitor.get_session_for_path(target_path)
            if session:
                is_sens = sensitivity in [Sensitivity.CONFIDENTIAL, Sensitivity.RESTRICTED, Sensitivity.CRITICAL]
                session.record_transfer(size_bytes, is_sens, risk_score)

        # 13. Construct Normalized Security Event
        event = FileSecurityEvent(
            timestamp=ts,
            event_type=op_event_type,
            source_path=correlated_source_path or abs_src,
            destination_path=abs_dest,
            filename=filename,
            extension=ext,
            size_bytes=size_bytes,
            user=user,
            process_name=proc_info.get("name", "UNKNOWN"),
            pid=proc_info.get("pid"),
            process_path=proc_info.get("exe"),
            hash_before=hash_before,
            hash_after=hash_after,
            hash_algorithm="sha256",
            integrity_status=integrity_status,
            destination_type=dest_type,
            sensitivity=sensitivity,
            authorization=auth_status,
            risk_score=risk_score,
            severity=severity,
            detection_reasons=all_reasons,
            confidence=confidence,
            content_patterns=content_findings.get("patterns_found", {}),
            is_mass_transfer=is_mass_transfer,
            is_after_hours=is_after_hours,
            ml_anomaly_score=ml_score,
            raw_metadata={
                "masked_samples": content_findings.get("masked_samples", []),
                "classification_reason": class_reason,
                "destination_description": dest_desc,
                "process_confidence": proc_conf.value,
                "policy_violations": violations
            }
        )

        # 14. Persist Event to Database
        self.event_repo.save(event)

        # Security Audit Log (recorded in logs/security.log)
        sec_logger = logging.getLogger("SentinelDLP.Security")
        sec_msg = (
            f"[{event.severity.value}] Event {event.id} [{event.event_type.value}] {event.filename} | "
            f"Dest: {event.destination_type.value} | Sens: {event.sensitivity.value} | "
            f"Risk: {event.risk_score}/100 | Integ: {event.integrity_status.value} | "
            f"User: {event.user}"
        )
        if event.severity in [Severity.HIGH, Severity.CRITICAL]:
            sec_logger.warning(sec_msg)
        else:
            sec_logger.info(sec_msg)

        # 15. Publish to EventBus
        self.event_bus.publish("event:processed", event)
        if severity in [Severity.HIGH, Severity.CRITICAL]:
            self.event_bus.publish("event:security_incident_candidate", event)

        return event

    def _cache_source_event(self, path: str, ts: float, size: int) -> None:
        """Cache source file event for cross-directory correlation."""
        if len(self._recent_source_events) >= self._max_cache_size:
            self._recent_source_events.popleft()
        self._recent_source_events.append({
            "path": path,
            "filename": os.path.basename(path),
            "size": size,
            "timestamp": ts
        })

    def _correlate_source_transfer(self, filename: str, size: int, ts: float) -> Optional[str]:
        """Correlate destination event with recently seen source event within the correlation window."""
        cutoff = ts - self.correlation_window
        # Clean older events
        while self._recent_source_events and self._recent_source_events[0]["timestamp"] < cutoff:
            self._recent_source_events.popleft()

        # Find best match
        for candidate in reversed(self._recent_source_events):
            if candidate["filename"] == filename:
                # Same filename and similar size (or empty file being written)
                if size == 0 or candidate["size"] == 0 or abs(candidate["size"] - size) < 1024:
                    return candidate["path"]
        return None
