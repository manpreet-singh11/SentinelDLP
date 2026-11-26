"""
Forensic Evidence Collector and Vault Packaging Engine for SentinelDLP.
Assembles tamper-evident forensic packages for security incidents:
- incident.json
- events.json
- timeline.csv
- affected_files.csv
- hashes.txt
- process_info.json
- usb_info.json
- chain_of_custody.json
- manifest_sha256.txt
Adheres to strict digital forensics standards: preserves metadata & cryptographic hashes without leaking sensitive payloads.
"""
import os
import json
import csv
import time
import logging
from typing import Dict, Any, List, Optional

from database.repositories import EvidenceRepository
from .timeline import ForensicTimeline
from .evidence_hasher import EvidenceHasher
from .chain_of_custody import ChainOfCustodyManager

logger = logging.getLogger("SentinelDLP.Evidence.Collector")

class EvidenceCollector:
    """Collects, structures, hashes, and archives forensic evidence packages."""

    def __init__(self, config: Dict[str, Any], evidence_repo: Optional[EvidenceRepository] = None):
        raw_vault = config.get("system", {}).get("evidence_vault", "./evidence_vault")
        if not os.path.isabs(raw_vault):
            proj_root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
            raw_vault = os.path.join(proj_root, raw_vault)
        self.vault_base_dir = os.path.abspath(raw_vault)
        os.makedirs(self.vault_base_dir, exist_ok=True)
        self.evidence_repo = evidence_repo
        self.custody_manager = ChainOfCustodyManager(evidence_repo)

    def create_evidence_package(
        self,
        incident: Dict[str, Any],
        events: List[Dict[str, Any]],
        usb_info: Optional[Dict[str, Any]] = None,
        process_info: Optional[Dict[str, Any]] = None
    ) -> str:
        """
        Build complete forensic directory structure for an incident.
        Returns the absolute path of the created evidence package.
        """
        inc_id = incident.get("id", f"INC-{int(time.time())}")
        package_dir = os.path.join(self.vault_base_dir, inc_id)
        os.makedirs(package_dir, exist_ok=True)

        logger.info(f"Creating forensic evidence vault for {inc_id} at {package_dir}")
        incident["evidence_path"] = package_dir

        # 1. incident.json
        inc_file = os.path.join(package_dir, "incident.json")
        with open(inc_file, "w", encoding="utf-8") as f:
            json.dump(incident, f, indent=2)

        # 2. events.json
        events_file = os.path.join(package_dir, "events.json")
        with open(events_file, "w", encoding="utf-8") as f:
            json.dump(events, f, indent=2)

        # 3. timeline.csv
        timeline = ForensicTimeline()
        timeline.build_from_events(events, incident)
        timeline_file = os.path.join(package_dir, "timeline.csv")
        with open(timeline_file, "w", encoding="utf-8") as f:
            f.write(timeline.export_csv())

        # 4. affected_files.csv
        files_csv = os.path.join(package_dir, "affected_files.csv")
        with open(files_csv, "w", encoding="utf-8", newline="") as f:
            writer = csv.writer(f)
            writer.writerow(["Filename", "Extension", "Size (Bytes)", "Sensitivity", "Source Path", "Destination Path", "SHA-256 Digest", "Integrity Status"])
            for e in events:
                writer.writerow([
                    e.get("filename", ""),
                    e.get("extension", ""),
                    e.get("size_bytes", 0),
                    e.get("sensitivity", "UNKNOWN"),
                    e.get("source_path", ""),
                    e.get("destination_path", ""),
                    e.get("hash_after") or e.get("hash_before") or "N/A",
                    e.get("integrity_status", "NOT_VERIFIED")
                ])

        # 5. hashes.txt
        hashes_file = os.path.join(package_dir, "hashes.txt")
        with open(hashes_file, "w", encoding="utf-8") as f:
            f.write(f"# Forensic File Hashes for Incident: {inc_id}\n")
            f.write(f"# Timestamp: {time.strftime('%Y-%m-%d %H:%M:%S')}\n\n")
            for e in events:
                fname = e.get("filename", "unknown")
                h_before = e.get("hash_before") or "N/A"
                h_after = e.get("hash_after") or "N/A"
                f.write(f"File: {fname}\n")
                f.write(f"  Pre-Transfer SHA-256:  {h_before}\n")
                f.write(f"  Post-Transfer SHA-256: {h_after}\n")
                f.write(f"  Integrity Verdict:     {e.get('integrity_status')}\n\n")

        # 6. process_info.json
        proc_file = os.path.join(package_dir, "process_info.json")
        p_data = process_info or {}
        if not p_data and events:
            # aggregate process info from events
            procs = {}
            for e in events:
                pname = e.get("process_name")
                if pname and pname != "UNKNOWN":
                    procs[pname] = {
                        "pid": e.get("pid"),
                        "exe": e.get("process_path"),
                        "user": e.get("user")
                    }
            p_data = procs
        with open(proc_file, "w", encoding="utf-8") as f:
            json.dump(p_data, f, indent=2)

        # 7. usb_info.json
        usb_file = os.path.join(package_dir, "usb_info.json")
        with open(usb_file, "w", encoding="utf-8") as f:
            json.dump(usb_info or {}, f, indent=2)

        # 8. chain_of_custody.json
        coc_file = os.path.join(package_dir, "chain_of_custody.json")
        coc_entries = [
            {
                "timestamp": time.time(),
                "action": "EVIDENCE_COLLECTED",
                "actor": "SentinelDLP Automated Forensic Engine",
                "details": f"Acquired forensic metadata and cryptographic digests for {len(events)} files in incident {inc_id}"
            }
        ]
        with open(coc_file, "w", encoding="utf-8") as f:
            json.dump(coc_entries, f, indent=2)

        # 9. manifest_sha256.txt (Cryptographic sealing of evidence directory)
        manifest_file = EvidenceHasher.write_manifest_file(package_dir)
        manifest_hash = EvidenceHasher.hash_evidence_file(manifest_file)

        # Record in EvidenceRepository if provided
        if self.evidence_repo:
            ev_id = self.evidence_repo.save_evidence({
                "incident_id": inc_id,
                "file_name": "manifest_sha256.txt",
                "file_path": manifest_file,
                "sha256_hash": manifest_hash or "N/A",
                "description": f"Forensic Package Sealed Manifest for Incident {inc_id}",
                "collected_by": "SentinelDLP Evidence Engine"
            })
            self.custody_manager.log_custody_action(
                evidence_id=ev_id,
                action="INITIAL_SEAL",
                actor="SentinelDLP Forensic Engine",
                details=f"Evidence package sealed with SHA-256 manifest digest {manifest_hash}"
            )

        logger.info(f"Forensic vault package created successfully for {inc_id} (Manifest Digest: {manifest_hash})")
        return package_dir
