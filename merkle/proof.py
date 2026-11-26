"""Merkle inclusion proofs: data structure and verification."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any, Literal

from merkle.hashing import hash_data, hash_pair

Position = Literal["left", "right"]


@dataclass(frozen=True)
class ProofStep:
    """One step of an inclusion proof: a sibling hash and which side it sits on."""

    sibling_hash: str
    position: Position


def verify_proof(leaf_data: Any, proof: list[ProofStep], expected_root: str | None) -> bool:
    """Return True if `leaf_data` hashes up to `expected_root` along `proof`."""
    if not expected_root:
        return False

    current_hash = hash_data(leaf_data)
    for step in proof:
        if step.position == "right":
            current_hash = hash_pair(current_hash, step.sibling_hash)
        elif step.position == "left":
            current_hash = hash_pair(step.sibling_hash, current_hash)
        else:
            raise ValueError(f"Invalid proof position: {step.position!r}")

    return current_hash == expected_root
