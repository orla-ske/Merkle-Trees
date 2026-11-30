# auditor: checks membership and consistency without trusting the log server
# written by anshuman krishna yadav

from __future__ import annotations

import argparse
import time
from typing import Any
from xmlrpc.client import Fault, ServerProxy

from merkle.hashing import hash_leaf, hash_node


def _hashes(path: list[Any]) -> list[bytes]:
    # the server gives ProofStep objects (in process) or dicts (over rpc), we only keep the hashes
    out = []
    for step in path:
        h = step["sibling_hash"] if isinstance(step, dict) else getattr(step, "sibling_hash", step)
        out.append(bytes.fromhex(h))
    return out


def _sides(index: int, size: int) -> list[str]:
    # side of each sibling, worked out from the index and size only.
    # an unpaired last node is promoted, so that level has no sibling
    sides = []
    pos, width = index - 1, size
    while width > 1:
        if pos % 2 == 1:
            sides.append("left")
        elif pos + 1 < width:
            sides.append("right")
        pos //= 2
        width = (width + 1) // 2
    return sides


class Auditor:
    def __init__(self, server: Any) -> None:
        # server can be a LogServer or an xmlrpc proxy, both have the same methods
        self.server = server
        self.size = 0
        self.root = ""
        self.refresh()

    def refresh(self) -> None:
        # size and root are two calls, read again if a client appended in between
        while True:
            size = self.server.get_size()
            root = self.server.get_root() or ""
            if self.server.get_size() == size:
                self.size, self.root = size, root
                return

    def is_member(self, event: str, index: int, path: list[Any] | None = None) -> bool:
        if not 1 <= index <= self.size or not self.root:
            return False
        if path is None:
            path = self.server.gen_path(index)
            if self.server.get_size() != self.size:
                # the log grew, move to the new root only if it is consistent with ours
                if not self.check_growth():
                    return False
                return self.is_member(event, index)
        try:
            hashes = _hashes(path)
        except (ValueError, TypeError, KeyError):
            return False
        sides = _sides(index, self.size)
        if len(hashes) != len(sides):
            return False
        # start from the hash of the event and climb to the root
        current = hash_leaf(event)
        for sibling, side in zip(hashes, sides):
            current = hash_node(sibling, current) if side == "left" else hash_node(current, sibling)
        return current.hex() == self.root

    def is_consistent(self, old_size: int, old_root: str, proof: list[str]) -> bool:
        # rfc 9162 section 2.1.4.2: rebuild the old root and the new root from the proof
        new_size, new_root = self.size, self.root
        if not 1 <= old_size <= new_size:
            return False
        if old_size == new_size:
            return not proof and old_root == new_root
        try:
            nodes = [bytes.fromhex(h) for h in proof]
            if old_size & (old_size - 1) == 0:
                nodes = [bytes.fromhex(old_root)] + nodes
        except (ValueError, TypeError):
            return False
        if not nodes:
            return False

        fn, sn = old_size - 1, new_size - 1
        while fn & 1:
            fn >>= 1
            sn >>= 1
        fr = sr = nodes[0]
        for c in nodes[1:]:
            if sn == 0:
                return False
            if fn & 1 or fn == sn:
                fr = hash_node(c, fr)
                sr = hash_node(c, sr)
                while not fn & 1 and fn != 0:
                    fn >>= 1
                    sn >>= 1
            else:
                sr = hash_node(sr, c)
            fn >>= 1
            sn >>= 1
        return sn == 0 and fr.hex() == old_root and sr.hex() == new_root

    def check_growth(self) -> bool:
        # take the newest root from the server and only accept it if it extends the one we trust
        old_size, old_root = self.size, self.root
        try:
            while True:
                self.refresh()
                if old_size == 0:
                    return True
                if self.size < old_size:
                    # the log shrank: events were removed, never consistent
                    proof = None
                    break
                proof = self.server.gen_proof(old_size)
                if self.server.get_size() == self.size:
                    break
        except (ValueError, Fault):
            # the server could not give a proof for our size, treat it as a failed check
            proof = None
        except BaseException:
            # server unreachable or interrupted: keep the old trusted values, let the caller decide
            self.size, self.root = old_size, old_root
            raise
        if proof is not None and self.is_consistent(old_size, old_root, proof):
            return True
        self.size, self.root = old_size, old_root
        return False


def main() -> None:
    parser = argparse.ArgumentParser(prog="python3 -m auditor", description="auditor process, talks to the log server over xml-rpc")
    parser.add_argument("--url", default="http://127.0.0.1:8000")
    parser.add_argument("--interval", type=float, default=2.0)
    parser.add_argument("--rounds", type=int, default=0, help="0 means run until ctrl+c")
    parser.add_argument("--member", nargs=2, metavar=("INDEX", "EVENT"), help="check one event and exit")
    args = parser.parse_args()

    auditor = Auditor(ServerProxy(args.url, allow_none=True))
    print(f"[auditor] trusted size={auditor.size} root={auditor.root[:16]}...")

    if args.member:
        index, event = int(args.member[0]), args.member[1]
        ok = auditor.is_member(event, index)
        print(f"[auditor] is_member({index}, {event!r}) = {ok}")
        return

    done = 0
    try:
        while args.rounds == 0 or done < args.rounds:
            time.sleep(args.interval)
            old, old_root = auditor.size, auditor.root
            done += 1
            try:
                ok = auditor.check_growth()
            except OSError:
                auditor.size, auditor.root = old, old_root
                print("[auditor] server not reachable, trying again")
                continue
            status = "consistent" if ok else "NOT consistent, keeping old root"
            print(f"[auditor] {old} -> {auditor.size if ok else old}: {status}  root={auditor.root[:16]}...")
    except KeyboardInterrupt:
        pass


if __name__ == "__main__":
    main()
