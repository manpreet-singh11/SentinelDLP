"""
Evidence Hasher for SentinelDLP.
Generates and verifies cryptographic digests for forensic artifacts and evidence manifests.
"""
import os
import hashlib
import logging
from typing import Dict, Any, Optional
from integrity.hashing import calculate_file_hash

logger = logging.getLogger("SentinelDLP.Evidence.EvidenceHasher")

class EvidenceHasher:
    """Computes cryptographic hashes for forensic evidence packages."""

    @staticmethod
    def hash_evidence_file(file_path: str) -> Optional[str]:
        """Compute SHA-256 digest of a specific forensic file."""
        return calculate_file_hash(file_path, "sha256")

    @staticmethod
    def generate_directory_manifest(directory_path: str) -> Dict[str, str]:
        """
        Hash every file inside an evidence folder and produce a path -> SHA256 mapping.
        """
        manifest = {}
        if not os.path.exists(directory_path):
            return manifest

        for root, _, files in os.walk(directory_path):
            for fname in sorted(files):
                if fname == "manifest_sha256.txt":
                    continue
                full_path = os.path.join(root, fname)
                rel_path = os.path.relpath(full_path, directory_path)
                h = calculate_file_hash(full_path, "sha256")
                if h:
                    manifest[rel_path] = h
        return manifest

    @staticmethod
    def write_manifest_file(directory_path: str) -> str:
        """Write manifest_sha256.txt containing all file digests in the directory."""
        manifest = EvidenceHasher.generate_directory_manifest(directory_path)
        manifest_path = os.path.join(directory_path, "manifest_sha256.txt")
        with open(manifest_path, "w", encoding="utf-8") as f:
            f.write("# SentinelDLP Forensic Evidence Manifest (SHA-256)\n")
            for path, digest in manifest.items():
                f.write(f"{digest}  {path}\n")
        return manifest_path
