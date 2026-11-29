"""LogServer managing an append-only audit log backed by a MerkleTree.

Supports both direct in-process usage and multi-client RPC deployment (Bonus).
"""

from __future__ import annotations

from collections.abc import Iterable
from pathlib import Path
from socketserver import ThreadingMixIn
import threading
from xmlrpc.server import SimpleXMLRPCServer

from merkle import MerkleTree, ProofStep


class LogServer:
    """Manages an append-only text log file and its corresponding Merkle tree."""

    def __init__(self, log_file: str | Path) -> None:
        self.log_path = Path(log_file)
        self._lock = threading.Lock()
        self.tree = MerkleTree()
        self._load_from_file()

    # ------------------------------------------------------------------ setup

    def _load_from_file(self) -> None:
        """Load existing log events (one per line) and build the Merkle tree."""
        if not self.log_path.exists():
            self.log_path.parent.mkdir(parents=True, exist_ok=True)
            self.log_path.touch()
            return

        with self.log_path.open("r", encoding="utf-8") as f:
            events = [line.rstrip("\r\n") for line in f]
        self.tree.build(events)

    # ------------------------------------------------------------- core APIs

    def get_root(self) -> str | None:
        """Return the current Merkle root hash (hex), or None if empty."""
        with self._lock:
            return self.tree.root

    def get_size(self) -> int:
        """Return the current number of events in the log."""
        with self._lock:
            return len(self.tree)

    def append(self, event: str) -> str | None:
        """Append a single event to the log file and update the tree in O(log n)."""
        clean_event = event.replace("\r", " ").replace("\n", " ")
        with self._lock:
            with self.log_path.open("a", encoding="utf-8") as f:
                f.write(clean_event + "\n")
            return self.tree.add_leaf(clean_event)

    def append_batch(self, events: Iterable[str]) -> str | None:
        """Append multiple events to the log file and update the tree."""
        clean_events = [e.replace("\r", " ").replace("\n", " ") for e in events]
        if not clean_events:
            return self.get_root()

        with self._lock:
            with self.log_path.open("a", encoding="utf-8") as f:
                for event in clean_events:
                    f.write(event + "\n")
            return self.tree.add_leaves(clean_events)

    def gen_path(self, index: int) -> list[ProofStep]:
        """Generate the audit path (inclusion proof) for 1-based event index i (1 <= i <= n).

        Example: for an 8-event tree, gen_path(4) returns [h3, h1..2, h5..8].
        """
        with self._lock:
            n = len(self.tree)
            if not 1 <= index <= n:
                raise IndexError(f"Event index must be in [1, {n}], got {index}.")
            # MerkleTree.generate_proof uses 0-based indexing internally
            return self.tree.generate_proof(index - 1)

    def gen_proof(self, old_size: int) -> list[str]:
        """Generate an RFC 6962 consistency proof from `old_size` (m) to current size (n).

        Complexity: O(log n) time and O(log n) space.
        """
        with self._lock:
            n = len(self.tree)
            if not 1 <= old_size <= n:
                raise ValueError(f"old_size must be in [1, {n}], got {old_size}.")
            if old_size == n:
                return []
            return self._subproof(old_size, 0, n, complete=True)

    # ----------------------------------------------------- consistency helpers

    def _subtree_hash(self, start: int, length: int) -> str:
        """Fetch the hash of D[start : start + length] in O(1) from tree._levels."""
        depth = (length - 1).bit_length() if length > 1 else 0
        pos = start >> depth
        return self.tree._levels[depth][pos].hex()

    def _subproof(
        self, m: int, start: int, n: int, complete: bool
    ) -> list[str]:
        """RFC 6962 Section 2.1.2 SUBPROOF(m, D[start : start + n], b)."""
        if m == n:
            if complete:
                return []
            return [self._subtree_hash(start, n)]

        # Largest power of 2 strictly less than n
        k = 1 << ((n - 1).bit_length() - 1)
        if m <= k:
            return self._subproof(m, start, k, complete) + [
                self._subtree_hash(start + k, n - k)
            ]
        return self._subproof(m - k, start + k, n - k, False) + [
            self._subtree_hash(start, k)
        ]


# ==============================================================================
# Distributed Deployment [Bonus]: Multi-threaded XML-RPC Server
# ==============================================================================


class ThreadedXMLRPCServer(ThreadingMixIn, SimpleXMLRPCServer):
    """Multi-threaded XML-RPC server to handle concurrent clients and auditor."""

    daemon_threads = True


class RPCLogService:
    """Thin serialization wrapper exposing LogServer methods over XML-RPC."""

    def __init__(self, server: LogServer) -> None:
        self._server = server

    def get_root(self) -> str:
        return self._server.get_root() or ""

    def get_size(self) -> int:
        return self._server.get_size()

    def append(self, event: str) -> str:
        return self._server.append(event) or ""

    def append_batch(self, events: list[str]) -> str:
        return self._server.append_batch(events) or ""

    def gen_path(self, index: int) -> list[dict[str, str]]:
        steps = self._server.gen_path(index)
        return [
            {"sibling_hash": step.sibling_hash, "position": step.position}
            for step in steps
        ]

    def gen_proof(self, old_size: int) -> list[str]:
        return self._server.gen_proof(old_size)


def start_rpc_server(
    log_file: str | Path = "audit.log",
    host: str = "127.0.0.1",
    port: int = 8000,
) -> None:
    """Start the LogServer as a network RPC service for the Bonus task."""
    log_server = LogServer(log_file)
    rpc_service = RPCLogService(log_server)

    with ThreadedXMLRPCServer((host, port), allow_none=True) as rpc:
        rpc.register_instance(rpc_service)
        print(f"LogServer RPC listening on http://{host}:{port} (log: {log_file})")
        print(f"Loaded {log_server.get_size()} events | root={log_server.get_root()}")
        try:
            rpc.serve_forever()
        except KeyboardInterrupt:
            print("\nLogServer shutting down.")


if __name__ == "__main__":
    start_rpc_server()
