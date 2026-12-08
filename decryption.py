"""AES-256-GCM authenticated file decryption and integrity validation module."""

from __future__ import annotations

import json
import os
import re
import struct
from dataclasses import dataclass, field
from typing import Optional

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from encryption import MAGIC_HEADER, NONCE_SIZE, sanitize_embedded_filename
from integrity import compute_sha256_bytes, normalize_sha256, verify_hashes

GCM_TAG_SIZE = 16
MIN_ENCRYPTED_SIZE = len(MAGIC_HEADER) + NONCE_SIZE + GCM_TAG_SIZE + 4
HEX_KEY_PATTERN = re.compile(r"^[0-9a-fA-F]{64}$")


class DecryptionFormatError(Exception):
    """Raised when an encrypted file has an invalid structure or header."""


class DecryptionAuthError(Exception):
    """Raised when the decryption key is wrong or ciphertext/tag was modified."""


@dataclass(frozen=True)
class DecryptionResult:
    """Result of decrypting and integrity-checking an encrypted file."""

    original_filename: str
    decrypted_bytes: bytes = field(repr=False)
    original_size: int
    pre_sha256: str
    post_sha256: str
    integrity_verified: bool
    external_hash_checked: bool
    external_hash_verified: Optional[bool]
    encrypted_at: str


def parse_hex_key(key_input: str) -> bytes:
    """Parse and validate a 64-character hexadecimal AES-256 key.

    Avoids echoing user-supplied key text in any exception messages.
    """
    if not isinstance(key_input, str):
        raise ValueError("Invalid key format. Expected a 64-character hexadecimal AES-256 key.")

    cleaned = re.sub(r"\s+", "", key_input)
    if not HEX_KEY_PATTERN.match(cleaned):
        raise ValueError(
            "Invalid decryption key format. Please enter the 64-character hexadecimal AES-256 key."
        )

    key_bytes = bytes.fromhex(cleaned)
    if len(key_bytes) != 32:
        raise ValueError("Invalid decryption key length. AES-256 requires a 32-byte key.")
    return key_bytes


def decrypt_file(
    input_path: str,
    key_input: str,
    expected_external_hash: Optional[str] = None,
    max_file_size: int = 20 * 1024 * 1024,
) -> DecryptionResult:
    """Decrypt a CyberShield .enc file, verify its GCM tag, and validate SHA-256 integrity.

    Args:
        input_path: Path to the uploaded encrypted file.
        key_input: 64-character hex AES-256 key supplied by the user.
        expected_external_hash: Optional SHA-256 hash supplied by user for double verification.
        max_file_size: Maximum permitted encrypted file size in bytes.

    Returns:
        DecryptionResult with decrypted bytes and SHA-256 integrity report.
    """
    key_bytes = parse_hex_key(key_input)

    norm_external_hash: Optional[str] = None
    if expected_external_hash and expected_external_hash.strip():
        norm_external_hash = normalize_sha256(expected_external_hash)

    file_size = os.path.getsize(input_path)
    if file_size > max_file_size:
        raise DecryptionFormatError("Encrypted file exceeds the maximum allowed size limit.")
    if file_size < MIN_ENCRYPTED_SIZE:
        raise DecryptionFormatError(
            "Invalid encrypted file: file is too small or corrupted."
        )

    with open(input_path, "rb") as infile:
        raw_data = infile.read()

    header_len = len(MAGIC_HEADER)
    if raw_data[:header_len] != MAGIC_HEADER:
        raise DecryptionFormatError(
            "Invalid encrypted file format. Please upload a valid CyberShield (.enc) file."
        )

    nonce_start = header_len
    nonce_end = nonce_start + NONCE_SIZE
    nonce = raw_data[nonce_start:nonce_end]
    ciphertext_and_tag = raw_data[nonce_end:]
    aad = MAGIC_HEADER + nonce

    aesgcm = AESGCM(key_bytes)
    try:
        framed_payload = aesgcm.decrypt(nonce, ciphertext_and_tag, aad)
    except InvalidTag as exc:
        raise DecryptionAuthError(
            "Decryption failed: The decryption key is incorrect or the encrypted file has been modified."
        ) from exc

    if len(framed_payload) < 4:
        raise DecryptionFormatError("Decrypted payload metadata is corrupted.")

    (meta_len,) = struct.unpack(">I", framed_payload[:4])
    meta_end = 4 + meta_len
    if meta_len <= 0 or meta_end > len(framed_payload):
        raise DecryptionFormatError("Decrypted metadata header length is invalid.")

    try:
        metadata = json.loads(framed_payload[4:meta_end].decode("utf-8"))
        pre_sha256 = normalize_sha256(metadata["sha256"])
        original_filename = sanitize_embedded_filename(metadata["filename"])
        encrypted_at = str(metadata.get("timestamp", ""))
    except (UnicodeDecodeError, json.JSONDecodeError, KeyError, ValueError) as exc:
        raise DecryptionFormatError("Decrypted metadata header could not be parsed.") from exc

    decrypted_bytes = framed_payload[meta_end:]
    post_sha256 = compute_sha256_bytes(decrypted_bytes)
    embedded_verified = verify_hashes(pre_sha256, post_sha256)

    external_verified: Optional[bool] = None
    if norm_external_hash is not None:
        external_verified = verify_hashes(norm_external_hash, post_sha256)

    overall_verified = embedded_verified and (external_verified if external_verified is not None else True)

    return DecryptionResult(
        original_filename=original_filename,
        decrypted_bytes=decrypted_bytes,
        original_size=len(decrypted_bytes),
        pre_sha256=pre_sha256,
        post_sha256=post_sha256,
        integrity_verified=overall_verified,
        external_hash_checked=norm_external_hash is not None,
        external_hash_verified=external_verified,
        encrypted_at=encrypted_at,
    )
