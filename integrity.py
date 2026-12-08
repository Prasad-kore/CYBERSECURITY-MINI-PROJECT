"""File integrity verification utilities using SHA-256 cryptographic hashing."""

from __future__ import annotations

import hashlib
import hmac
import re
from typing import Dict

SHA256_HEX_PATTERN = re.compile(r"^[0-9a-f]{64}$")
DEFAULT_CHUNK_SIZE = 65536


def normalize_sha256(digest: str) -> str:
    """Validate and normalize a SHA-256 hex digest string.

    Args:
        digest: Hexadecimal SHA-256 digest string.

    Returns:
        Lowercase 64-character hexadecimal SHA-256 string.

    Raises:
        ValueError: If the input is not a valid 64-character hex SHA-256 digest.
    """
    if not isinstance(digest, str):
        raise ValueError("SHA-256 digest must be a string.")
    cleaned = digest.strip().lower()
    if not SHA256_HEX_PATTERN.match(cleaned):
        raise ValueError("Invalid SHA-256 hash format. Expected 64 hexadecimal characters.")
    return cleaned


def compute_sha256_bytes(data: bytes) -> str:
    """Compute the SHA-256 hexadecimal digest of an in-memory byte buffer."""
    return hashlib.sha256(data).hexdigest()


def compute_sha256_file(file_path: str, chunk_size: int = DEFAULT_CHUNK_SIZE) -> str:
    """Compute the SHA-256 hexadecimal digest of a file using chunked reads."""
    hasher = hashlib.sha256()
    with open(file_path, "rb") as file_obj:
        while chunk := file_obj.read(chunk_size):
            hasher.update(chunk)
    return hasher.hexdigest()


def verify_hashes(expected_hash: str, actual_hash: str) -> bool:
    """Compare two SHA-256 digests in constant time to prevent timing leaks."""
    norm_expected = normalize_sha256(expected_hash)
    norm_actual = normalize_sha256(actual_hash)
    return hmac.compare_digest(norm_expected, norm_actual)


def verify_file_integrity(file_path: str, expected_hash: str) -> Dict[str, object]:
    """Compute a file's SHA-256 digest and verify it against an expected hash.

    Returns:
        Dictionary containing verification status, expected hash, and computed hash.
    """
    norm_expected = normalize_sha256(expected_hash)
    actual_hash = compute_sha256_file(file_path)
    verified = hmac.compare_digest(norm_expected, actual_hash)
    return {
        "verified": verified,
        "expected_hash": norm_expected,
        "actual_hash": actual_hash,
    }
