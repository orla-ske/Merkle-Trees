"""SHA-256 Merkle tree supporting appends, updates, and inclusion proofs."""

from __future__ import annotations

from collections.abc import Iterable
from typing import Any

from merkle.hashing import hash_data, hash_pair, to_bytes
from merkle.proof import ProofStep


def _pad_to_even(level: list[str]) -> list[str]:
    """Duplicate the last hash of an odd-length level so it can be paired."""
    return level + [level[-1]] if len(level) % 2 == 1 else level


class MerkleTree:
    """Complete SHA-256 Merkle tree.

    `levels[0]` holds the leaf hashes and `levels[-1]` holds the single root hash.
    Odd-length levels are padded by duplicating their last hash.
    """

    def __init__(self, leaves: Iterable[Any] | None = None) -> None:
        self._leaves: list[bytes] = []
        self._levels: list[list[str]] = []
        self.build(leaves or [])

    # ------------------------------------------------------------------ build

    def build(self, leaves: Iterable[Any]) -> str | None:
        """Build every level bottom-up from `leaves` and return the new root."""
        self._leaves = [to_bytes(item) for item in leaves]
        self._levels = []
        if not self._leaves:
            return None

        current_level = [hash_data(item) for item in self._leaves]
        self._levels.append(current_level)

        while len(current_level) > 1:
            padded = _pad_to_even(current_level)
            current_level = [
                hash_pair(padded[i], padded[i + 1]) for i in range(0, len(padded), 2)
            ]
            self._levels.append(current_level)

        return self.root

    # --------------------------------------------------------------- mutation

    def add_leaf(self, data: Any) -> str | None:
        """Append one leaf, rebuild the tree, and return the new root."""
        return self.add_leaves([data])

    def add_leaves(self, items: Iterable[Any]) -> str | None:
        """Append several leaves, rebuild the tree, and return the new root."""
        new_leaves = [to_bytes(item) for item in items]
        if not new_leaves:
            return self.root
        return self.build(self._leaves + new_leaves)

    def update_leaf(self, index: int, data: Any) -> str | None:
        """Replace the leaf at `index`, rebuild the whole tree, and return the new root."""
        self._check_leaf_index(index)
        self._leaves[index] = to_bytes(data)
        return self.build(self._leaves)

    def update_leaf_incremental(self, index: int, data: Any) -> str | None:
        """Replace the leaf at `index`, recompute only its ancestors, and return the new root."""
        self._check_leaf_index(index)

        self._leaves[index] = to_bytes(data)
        current_hash = hash_data(data)
        self._levels[0][index] = current_hash

        position = index
        for depth, level in enumerate(self._levels[:-1]):
            if position % 2 == 0:
                # Right sibling, or itself when it is the unpaired last node.
                sibling = level[position + 1] if position + 1 < len(level) else current_hash
                current_hash = hash_pair(current_hash, sibling)
            else:
                current_hash = hash_pair(level[position - 1], current_hash)

            position //= 2
            self._levels[depth + 1][position] = current_hash

        return self.root

    # ------------------------------------------------------------- inspection

    @property
    def root(self) -> str | None:
        """The Merkle root hash, or None if the tree is empty."""
        return self._levels[-1][0] if self._levels else None

    @property
    def height(self) -> int:
        """Number of levels in the tree (0 if empty)."""
        return len(self._levels)

    @property
    def leaf_hashes(self) -> list[str]:
        """A copy of the leaf-level hashes."""
        return list(self._levels[0]) if self._levels else []

    def level_hashes(self, level_index: int) -> list[str]:
        """Return a copy of the hashes at `level_index` (0 = leaves, height - 1 = root)."""
        if not 0 <= level_index < len(self._levels):
            raise IndexError("Level index out of range.")
        return list(self._levels[level_index])

    def index_of(self, data: Any) -> int:
        """Return the index of the first leaf equal to `data`, or -1 if absent."""
        try:
            return self._leaves.index(to_bytes(data))
        except ValueError:
            return -1

    def __len__(self) -> int:
        return len(self._leaves)

    def __contains__(self, data: Any) -> bool:
        return self.index_of(data) != -1

    # ----------------------------------------------------------------- proofs

    def generate_proof(self, index: int) -> list[ProofStep]:
        """Return the inclusion proof for the leaf at `index`, ordered leaf to root."""
        if not self._levels:
            raise ValueError("Cannot generate a proof for an empty Merkle tree.")
        self._check_leaf_index(index)

        proof: list[ProofStep] = []
        position = index
        for level in self._levels[:-1]:
            padded = _pad_to_even(level)
            if position % 2 == 0:
                proof.append(ProofStep(padded[position + 1], "right"))
            else:
                proof.append(ProofStep(padded[position - 1], "left"))
            position //= 2

        return proof

    # ---------------------------------------------------------------- display

    def __str__(self) -> str:
        """Abbreviated hashes, one line per level, from root down to leaves."""
        if not self._levels:
            return "<empty MerkleTree>"

        lines = []
        top = len(self._levels) - 1
        for depth in range(top, -1, -1):
            if depth == top:
                label = "Root"
            elif depth == 0:
                label = "Leaves"
            else:
                label = f"Level {depth}"
            lines.append(f"{label}: {[h[:12] + '...' for h in self._levels[depth]]}")
        return "\n".join(lines)

    def __repr__(self) -> str:
        return f"MerkleTree(leaves={len(self)}, root={self.root!r})"

    # ---------------------------------------------------------------- helpers

    def _check_leaf_index(self, index: int) -> None:
        if not 0 <= index < len(self._leaves):
            raise IndexError("Leaf index out of range.")
