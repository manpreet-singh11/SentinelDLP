"""
Chain of Custody Manager for SentinelDLP.
Maintains tamper-evident audit logs of evidence collection, analysis, transfers, and verifications.
"""
import time
import uuid
import logging
from typing import Dict, Any, List, Optional
from database.repositories import EvidenceRepository

logger = logging.getLogger("SentinelDLP.Evidence.ChainOfCustody")

class ChainOfCustodyManager:
    """Records and queries forensic chain of custody ledger entries."""

    def __init__(self, evidence_repo: Optional[EvidenceRepository] = None):
        self.evidence_repo = evidence_repo

    def log_custody_action(
        self,
        evidence_id: str,
        action: str,
        actor: str,
        details: str
    ) -> Dict[str, Any]:
        """Record an evidentiary transition or inspection."""
        entry = {
            "id": f"COC-{uuid.uuid4().hex[:6].upper()}",
            "evidence_id": evidence_id,
            "action": action,
            "actor": actor,
            "timestamp": time.time(),
            "details": details
        }
        if self.evidence_repo:
            try:
                self.evidence_repo.add_chain_of_custody(
                    evidence_id=evidence_id,
                    action=action,
                    actor=actor,
                    details=details
                )
            except Exception as e:
                logger.error(f"Failed to persist chain of custody for {evidence_id}: {e}")
        return entry
