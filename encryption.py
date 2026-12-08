"""AES-256-GCM authenticated file encryption module for CyberShield."""

from __future__ import annotations

import json
import os
import re
import struct
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Tuple

from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from integrity import compute_sha256_file

MAGIC_HEADER = b"CYSH1"
NONCE_SIZE = 12  # 96-bit nonce recommended by NIST SP 800-38D for AES-GCM
KEY_BIT_LENGTH = 256
SAFE_NAME_FALLBACK = "confidential_file"


@dataclass(frozen=True)
class EncryptionResult:
    """Metadata produced after encrypting a file; hides secret key in repr."""

    original_filename: str
    original_size: int
    encrypted_size: int
    pre_sha256: str
    key_hex: str = field(repr=False)
    nonce_hex: str
    timestamp_utc: str


def sanitize_embedded_filename(filename: str) -> str:
    """Sanitize a filename before embedding it in encrypted metadata."""
    base = os.path.basename(filename or "").replace("\x00", "").strip()
    cleaned = re.sub(r"[^A-Za-z0-9._-]", "_", base).lstrip(".")
    return cleaned[:180] if cleaned else SAFE_NAME_FALLBACK


def generate_encryption_key() -> Tuple[bytes, str]:
    """Generate a cryptographically secure random 256-bit AES key.

    Returns:
        Tuple of (raw 32-byte key, 64-character lowercase hexadecimal string).
    """
    key_bytes = AESGCM.generate_key(bit_length=KEY_BIT_LENGTH)
    return key_bytes, key_bytes.hex()


def encrypt_file(
    input_path: str,
    output_path: str,
    original_filename: str,
    max_file_size: int = 16 * 1024 * 1024,
) -> EncryptionResult:
    """Encrypt an uploaded file using AES-256-GCM and record pre-encryption SHA-256.

    Binary format written to output_path:
        [5-byte MAGIC_HEADER ("CYSH1")]
        [12-byte random GCM nonce]
        [AES-256-GCM ciphertext + 16-byte authentication tag]

    The authenticated plaintext payload is framed as:
        [4-byte big-endian metadata length]
        [UTF-8 JSON metadata (filename, pre-encryption sha256, size, timestamp)]
        [raw file bytes]

    MAGIC_HEADER + nonce are passed as Additional Authenticated Data (AAD).
    """
    file_size = os.path.getsize(input_path)
    if file_size <= 0:
        raise ValueError("Uploaded file is empty and cannot be encrypted.")
    if file_size > max_file_size:
        raise ValueError("Uploaded file exceeds the maximum allowed size limit.")

    safe_filename = sanitize_embedded_filename(original_filename)
    pre_sha256 = compute_sha256_file(input_path)
    timestamp_utc = datetime.now(timezone.utc).isoformat()

    with open(input_path, "rb") as infile:
        plaintext = infile.read()

    metadata = {
        "filename": safe_filename,
        "sha256": pre_sha256,
        "size": len(plaintext),
        "timestamp": timestamp_utc,
    }
    metadata_bytes = json.dumps(metadata, separators=(",", ":")).encode("utf-8")
    framed_payload = struct.pack(">I", len(metadata_bytes)) + metadata_bytes + plaintext

    key_bytes, key_hex = generate_encryption_key()
    nonce = os.urandom(NONCE_SIZE)
    aad = MAGIC_HEADER + nonce

    aesgcm = AESGCM(key_bytes)
    ciphertext_and_tag = aesgcm.encrypt(nonce, framed_payload, aad)

    encrypted_blob = MAGIC_HEADER + nonce + ciphertext_and_tag
    with open(output_path, "wb") as outfile:
        outfile.write(encrypted_blob)

    return EncryptionResult(
        original_filename=safe_filename,
        original_size=len(plaintext),
        encrypted_size=len(encrypted_blob),
        pre_sha256=pre_sha256,
        key_hex=key_hex,
        nonce_hex=nonce.hex(),
        timestamp_utc=timestamp_utc,
    )
