"""Merkle inclusion proofs: data structure and verification."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any, Literal

from merkle.hashing import hash_leaf, hash_node

Position = Literal["left", "right"]


@dataclass(frozen=True)
class ProofStep:
    """One step of an inclusion proof: a sibling hash (hex) and which side it sits on."""

    sibling_hash: str
    position: Position


def verify_proof(leaf_data: Any, proof: list[ProofStep], expected_root: str | None) -> bool:
    """Return True if `leaf_data` hashes up to `expected_root` (hex) along `proof`."""
    if not expected_root:
        return False

    current = hash_leaf(leaf_data)
    for step in proof:
        sibling = bytes.fromhex(step.sibling_hash)
        if step.position == "right":
            current = hash_node(current, sibling)
        elif step.position == "left":
            current = hash_node(sibling, current)
        else:
            raise ValueError(f"Invalid proof position: {step.position!r}")

    return current.hex() == expected_root
