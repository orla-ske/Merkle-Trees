"""SHA-256 hashing helpers used by the Merkle tree."""

from __future__ import annotations

import hashlib
from typing import Any


def to_bytes(data: Any) -> bytes:
    """Normalize bytes, bytearrays, or any other object into raw bytes (UTF-8 for text)."""
    if isinstance(data, bytes):
        return data
    if isinstance(data, bytearray):
        return bytes(data)
    return str(data).encode("utf-8")


def hash_data(data: Any) -> str:
    """Return the 64-character lowercase SHA-256 hex digest of `data`."""
    return hashlib.sha256(to_bytes(data)).hexdigest()


def hash_pair(left_hash: str, right_hash: str) -> str:
    """Return the parent hash of two child hex digests, combined left-to-right."""
    return hashlib.sha256((left_hash + right_hash).encode("utf-8")).hexdigest()
