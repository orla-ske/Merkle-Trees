"""SHA-256 Merkle tree supporting appends, updates, and inclusion proofs."""

from __future__ import annotations

import bisect
from collections.abc import Iterable
from typing import Any

from merkle.hashing import hash_leaf, hash_node, to_bytes
from merkle.proof import ProofStep


class MerkleTree:
    """SHA-256 Merkle tree.

    `levels[0]` holds the leaf hashes and `levels[-1]` holds the single root hash.
    An unpaired last node is promoted unchanged to the next level (never duplicated),
    so every distinct list of leaves produces a distinct root.

    Hashes are stored internally as raw 32-byte digests and exposed as hex strings.
    """

    def __init__(self, leaves: Iterable[Any] | None = None) -> None:
        self._leaves: list[bytes] = []
        self._levels: list[list[bytes]] = []
        self._positions: dict[bytes, list[int]] = {}  # leaf data -> sorted indices
        self.build(leaves or [])

    # ------------------------------------------------------------------ build

    def build(self, leaves: Iterable[Any]) -> str | None:
        """Build every level bottom-up from `leaves` and return the new root."""
        self._leaves = [to_bytes(item) for item in leaves]
        self._positions = {}
        for index, data in enumerate(self._leaves):
            self._positions.setdefault(data, []).append(index)

        self._levels = []
        if not self._leaves:
            return None

        current_level = [hash_leaf(data) for data in self._leaves]
        self._levels.append(current_level)
        while len(current_level) > 1:
            current_level = [
                hash_node(current_level[i], current_level[i + 1])
                if i + 1 < len(current_level)
                else current_level[i]  # promote the unpaired node
                for i in range(0, len(current_level), 2)
            ]
            self._levels.append(current_level)

        return self.root

    # --------------------------------------------------------------- mutation

    def add_leaf(self, data: Any) -> str | None:
        """Append one leaf in O(log n) and return the new root."""
        raw = to_bytes(data)
        self._positions.setdefault(raw, []).append(len(self._leaves))
        self._leaves.append(raw)

        if not self._levels:
            self._levels.append([hash_leaf(raw)])
            return self.root

        self._levels[0].append(hash_leaf(raw))

        # Only the last node of each level can change; walk it up to the root.
        depth = 0
        while len(self._levels[depth]) > 1:
            level = self._levels[depth]
            position = len(level) - 1
            if position % 2 == 1:
                parent_hash = hash_node(level[position - 1], level[position])
            else:
                parent_hash = level[position]  # unpaired: promote

            if depth + 1 == len(self._levels):
                self._levels.append([])
            parent_level = self._levels[depth + 1]
            parent_index = position // 2
            if parent_index < len(parent_level):
                parent_level[parent_index] = parent_hash
            else:
                parent_level.append(parent_hash)
            depth += 1

        return self.root

    def add_leaves(self, items: Iterable[Any]) -> str | None:
        """Append several leaves (O(log n) each) and return the new root."""
        for item in items:
            self.add_leaf(item)
        return self.root

    def update_leaf(self, index: int, data: Any) -> str | None:
        """Replace the leaf at `index`, rebuild the whole tree, and return the new root."""
        self._check_leaf_index(index)
        leaves = list(self._leaves)
        leaves[index] = to_bytes(data)
        return self.build(leaves)

    def update_leaf_incremental(self, index: int, data: Any) -> str | None:
        """Replace the leaf at `index`, recompute only its ancestors, and return the new root."""
        self._check_leaf_index(index)
        raw = to_bytes(data)
        self._move_position(index, self._leaves[index], raw)
        self._leaves[index] = raw

        current = hash_leaf(raw)
        self._levels[0][index] = current

        position = index
        for depth, level in enumerate(self._levels[:-1]):
            if position % 2 == 1:
                current = hash_node(level[position - 1], current)
            elif position + 1 < len(level):
                current = hash_node(current, level[position + 1])
            # else: unpaired node, promoted unchanged

            position //= 2
            self._levels[depth + 1][position] = current

        return self.root

    # ------------------------------------------------------------- inspection

    @property
    def root(self) -> str | None:
        """The Merkle root hash (hex), or None if the tree is empty."""
        return self._levels[-1][0].hex() if self._levels else None

    @property
    def height(self) -> int:
        """Number of levels in the tree (0 if empty)."""
        return len(self._levels)

    @property
    def leaf_hashes(self) -> list[str]:
        """The leaf-level hashes as hex strings."""
        return [h.hex() for h in self._levels[0]] if self._levels else []

    def level_hashes(self, level_index: int) -> list[str]:
        """Return the hashes (hex) at `level_index` (0 = leaves, height - 1 = root)."""
        if not 0 <= level_index < len(self._levels):
            raise IndexError("Level index out of range.")
        return [h.hex() for h in self._levels[level_index]]

    def index_of(self, data: Any) -> int:
        """Return the index of the first leaf equal to `data`, or -1 if absent. O(1)."""
        indices = self._positions.get(to_bytes(data))
        return indices[0] if indices else -1

    def indices_of(self, data: Any) -> list[int]:
        """Return every index whose leaf equals `data`, in ascending order."""
        return list(self._positions.get(to_bytes(data), []))

    def __len__(self) -> int:
        return len(self._leaves)

    def __contains__(self, data: Any) -> bool:
        return to_bytes(data) in self._positions

    # ----------------------------------------------------------------- proofs

    def generate_proof(self, index: int) -> list[ProofStep]:
        """Return the inclusion proof for the leaf at `index`, ordered leaf to root.

        Levels where the node is unpaired (promoted) contribute no step.
        """
        if not self._levels:
            raise ValueError("Cannot generate a proof for an empty Merkle tree.")
        self._check_leaf_index(index)

        proof: list[ProofStep] = []
        position = index
        for level in self._levels[:-1]:
            if position % 2 == 1:
                proof.append(ProofStep(level[position - 1].hex(), "left"))
            elif position + 1 < len(level):
                proof.append(ProofStep(level[position + 1].hex(), "right"))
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
            lines.append(f"{label}: {[h.hex()[:12] + '...' for h in self._levels[depth]]}")
        return "\n".join(lines)

    def __repr__(self) -> str:
        return f"MerkleTree(leaves={len(self)}, root={self.root!r})"

    # ---------------------------------------------------------------- helpers

    def _check_leaf_index(self, index: int) -> None:
        if not 0 <= index < len(self._leaves):
            raise IndexError("Leaf index out of range.")

    def _move_position(self, index: int, old: bytes, new: bytes) -> None:
        """Keep the data -> indices lookup in sync when leaf `index` changes."""
        old_indices = self._positions[old]
        old_indices.remove(index)
        if not old_indices:
            del self._positions[old]
        bisect.insort(self._positions.setdefault(new, []), index)
