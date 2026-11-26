"""
Pre/Post-Transfer Integrity Verification Engine for SentinelDLP.
Compares source and destination digests to detect in-transit corruption or deliberate tampering.
"""
import os
import logging
from typing import Optional, Tuple
try:
    from SentinelDLP.core.constants import IntegrityStatus
except (ImportError, ModuleNotFoundError):
    from core.constants import IntegrityStatus
from .hashing import calculate_file_hash

logger = logging.getLogger("SentinelDLP.Integrity.Checker")

class IntegrityChecker:
    """Performs integrity verification for file operations."""

    def __init__(self, primary_algorithm: str = "sha256"):
        self.primary_algorithm = primary_algorithm

    def verify_transfer(
        self,
        source_path: Optional[str],
        dest_path: Optional[str],
        known_source_hash: Optional[str] = None
    ) -> Tuple[IntegrityStatus, Optional[str], Optional[str]]:
        """
        Verify integrity between source and destination files.
        Returns (IntegrityStatus, source_hash, dest_hash).
        """
        src_hash = known_source_hash
        dest_hash = None

        # Check source hash
        if not src_hash:
            if source_path and os.path.exists(source_path) and os.path.isfile(source_path):
                src_hash = calculate_file_hash(source_path, self.primary_algorithm)
            else:
                return IntegrityStatus.SOURCE_UNAVAILABLE, None, None

        # Check destination hash
        if dest_path and os.path.exists(dest_path) and os.path.isfile(dest_path):
            dest_hash = calculate_file_hash(dest_path, self.primary_algorithm)
        else:
            return IntegrityStatus.DESTINATION_UNAVAILABLE, src_hash, None

        if not src_hash or not dest_hash:
            return IntegrityStatus.NOT_VERIFIED, src_hash, dest_hash

        if src_hash.lower() == dest_hash.lower():
            logger.debug(f"Integrity verified: MATCH ({self.primary_algorithm}: {src_hash[:12]}...)")
            return IntegrityStatus.MATCH, src_hash, dest_hash
        else:
            logger.warning(
                f"INTEGRITY VIOLATION / TAMPERING DETECTED! "
                f"Source: {src_hash} != Destination: {dest_hash}"
            )
            return IntegrityStatus.MISMATCH, src_hash, dest_hash

    def verify_file(self, file_path: str, expected_hash: str) -> IntegrityStatus:
        """Verify single file against expected hash."""
        if not os.path.exists(file_path):
            return IntegrityStatus.SOURCE_UNAVAILABLE
        actual_hash = calculate_file_hash(file_path, self.primary_algorithm)
        if not actual_hash:
            return IntegrityStatus.NOT_VERIFIED
        return IntegrityStatus.MATCH if actual_hash.lower() == expected_hash.lower() else IntegrityStatus.MISMATCH
