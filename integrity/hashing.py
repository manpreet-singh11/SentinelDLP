"""
Cryptographic File Hashing Service for SentinelDLP.
Implements streaming, chunked hash computation to efficiently process large files
without saturating system RAM.
"""
import hashlib
import os
import time
import logging
from typing import Optional, Tuple

logger = logging.getLogger("SentinelDLP.Integrity.Hashing")

DEFAULT_CHUNK_SIZE = 65536  # 64 KB

def calculate_file_hash(
    file_path: str,
    algorithm: str = "sha256",
    chunk_size: int = DEFAULT_CHUNK_SIZE,
    max_retries: int = 3,
    retry_delay: float = 0.1
) -> Optional[str]:
    """
    Calculate cryptographic digest of a file in streaming chunks.
    Handles file access race conditions with brief exponential retries.
    """
    if not os.path.exists(file_path) or not os.path.isfile(file_path):
        logger.debug(f"Cannot hash non-existent or non-file path: {file_path}")
        return None

    algo = algorithm.lower()
    if algo not in hashlib.algorithms_available:
        logger.error(f"Requested hash algorithm '{algorithm}' is not supported by hashlib.")
        return None

    for attempt in range(max_retries):
        try:
            hasher = hashlib.new(algo)
            with open(file_path, "rb") as f:
                while True:
                    chunk = f.read(chunk_size)
                    if not chunk:
                        break
                    hasher.update(chunk)
            return hasher.hexdigest()
        except (PermissionError, IOError, OSError) as e:
            if attempt < max_retries - 1:
                time.sleep(retry_delay * (attempt + 1))
            else:
                logger.warning(f"Failed to calculate {algorithm} hash for {file_path} after {max_retries} attempts: {e}")
                return None
    return None

def calculate_dual_hashes(
    file_path: str,
    chunk_size: int = DEFAULT_CHUNK_SIZE
) -> Tuple[Optional[str], Optional[str]]:
    """
    Calculate both primary SHA-256 and legacy MD5 hashes in a single pass.
    """
    if not os.path.exists(file_path) or not os.path.isfile(file_path):
        return None, None

    sha256_h = hashlib.sha256()
    md5_h = hashlib.md5()

    try:
        with open(file_path, "rb") as f:
            while True:
                chunk = f.read(chunk_size)
                if not chunk:
                    break
                sha256_h.update(chunk)
                md5_h.update(chunk)
        return sha256_h.hexdigest(), md5_h.hexdigest()
    except Exception as e:
        logger.warning(f"Error computing dual hashes for {file_path}: {e}")
        return None, None

def calculate_bytes_hash(data: bytes, algorithm: str = "sha256") -> str:
    """Calculate hash of in-memory bytes."""
    hasher = hashlib.new(algorithm)
    hasher.update(data)
    return hasher.hexdigest()
