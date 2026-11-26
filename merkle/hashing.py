"""SHA-256 hashing helpers used by the Merkle tree.

Leaves and internal nodes are hashed with different one-byte prefixes
(RFC 6962 style), so a leaf can never be mistaken for an internal node.
Internal nodes hash the raw 32-byte child digests, not their hex text.
"""

from __future__ import annotations

import hashlib
from typing import Any

LEAF_PREFIX = b"\x00"
NODE_PREFIX = b"\x01"


def to_bytes(data: Any) -> bytes:
    """Normalize bytes, bytearrays, or any other object into raw bytes (UTF-8 for text)."""
    if isinstance(data, bytes):
        return data
    if isinstance(data, bytearray):
        return bytes(data)
    return str(data).encode("utf-8")


def hash_leaf(data: Any) -> bytes:
    """Return the 32-byte digest SHA-256(0x00 || data) for a leaf."""
    return hashlib.sha256(LEAF_PREFIX + to_bytes(data)).digest()


def hash_node(left: bytes, right: bytes) -> bytes:
    """Return the 32-byte digest SHA-256(0x01 || left || right) for an internal node."""
    return hashlib.sha256(NODE_PREFIX + left + right).digest()
