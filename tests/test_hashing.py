"""
Unit Tests for Cryptographic Hashing and Integrity Engine.
"""
import os
import tempfile
import pytest
from integrity.hashing import calculate_file_hash, calculate_dual_hashes, calculate_bytes_hash
from integrity.integrity_checker import IntegrityChecker
from core.constants import IntegrityStatus

def test_calculate_bytes_hash():
    data = b"Hello, SentinelDLP!"
    # Known sha256 for "Hello, SentinelDLP!"
    h = calculate_bytes_hash(data, "sha256")
    assert len(h) == 64
    assert h == calculate_bytes_hash(data, "sha256")

def test_file_hashing_and_dual():
    with tempfile.NamedTemporaryFile(delete=False, mode="w", encoding="utf-8") as f:
        f.write("Forensic test file payload for integrity check.")
        tmp_path = f.name

    try:
        sha256_hash = calculate_file_hash(tmp_path, "sha256")
        assert sha256_hash is not None
        assert len(sha256_hash) == 64

        md5_hash = calculate_file_hash(tmp_path, "md5")
        assert md5_hash is not None
        assert len(md5_hash) == 32

        dual_sha, dual_md5 = calculate_dual_hashes(tmp_path)
        assert dual_sha == sha256_hash
        assert dual_md5 == md5_hash
    finally:
        if os.path.exists(tmp_path):
            os.remove(tmp_path)

def test_integrity_checker_match_and_mismatch():
    checker = IntegrityChecker(primary_algorithm="sha256")

    with tempfile.NamedTemporaryFile(delete=False, mode="w") as f1, \
         tempfile.NamedTemporaryFile(delete=False, mode="w") as f2, \
         tempfile.NamedTemporaryFile(delete=False, mode="w") as f3:
        f1.write("Original confidential document")
        f2.write("Original confidential document")
        f3.write("Tampered or modified document content")
        p1, p2, p3 = f1.name, f2.name, f3.name

    try:
        # Match case
        status, s_hash, d_hash = checker.verify_transfer(p1, p2)
        assert status == IntegrityStatus.MATCH
        assert s_hash == d_hash

        # Mismatch case (Tampering)
        status, s_hash, d_hash = checker.verify_transfer(p1, p3)
        assert status == IntegrityStatus.MISMATCH
        assert s_hash != d_hash
    finally:
        for p in [p1, p2, p3]:
            if os.path.exists(p):
                os.remove(p)
