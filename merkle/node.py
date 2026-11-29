# node view of the tree: hash, left/right children and the range of events covered
# written by anshuman krishna yadav

from __future__ import annotations

from collections.abc import Sequence
from typing import Any, Optional

from merkle.hashing import hash_leaf, hash_node


class MerkleNode:
    def __init__(self, hash_value: bytes, start: int, end: int,
                 left: Optional[MerkleNode] = None, right: Optional[MerkleNode] = None) -> None:
        self.hash = hash_value
        self.start = start  # 1-based, inclusive
        self.end = end
        self.left = left
        self.right = right

    @classmethod
    def leaf(cls, event: Any, index: int) -> MerkleNode:
        # sha256(0x00 | utf8(event))
        return cls(hash_leaf(event), index, index)

    @classmethod
    def internal(cls, left: MerkleNode, right: MerkleNode) -> MerkleNode:
        # sha256(0x01 | left hash | right hash)
        return cls(hash_node(left.hash, right.hash), left.start, right.end, left, right)

    @property
    def hex(self) -> str:
        return self.hash.hex()

    def is_leaf(self) -> bool:
        return self.left is None

    def __repr__(self) -> str:
        name = f"h{self.start}" if self.is_leaf() else f"h{self.start}..{self.end}"
        return f"MerkleNode({name}={self.hex[:12]}...)"


def build_nodes(events: Sequence[Any], first: int = 1) -> Optional[MerkleNode]:
    # split at the largest power of two below n, same shape as MerkleTree (rfc 6962)
    n = len(events)
    if n == 0:
        return None
    if n == 1:
        return MerkleNode.leaf(events[0], first)
    k = 1 << ((n - 1).bit_length() - 1)
    left = build_nodes(events[:k], first)
    right = build_nodes(events[k:], first + k)
    return MerkleNode.internal(left, right)
