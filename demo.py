# runs the 5 testing scenarios of the lab, one after the other
# written by anshuman krishna yadav

from __future__ import annotations

import hashlib
import sys
import tempfile
from pathlib import Path

from auditor import Auditor
from merkle import MerkleTree, ProofStep, build_nodes
from server.server import LogServer

WORKDIR = Path(tempfile.mkdtemp(prefix="merkle-demo-"))


def events(n: int) -> list[str]:
    return [f"e{i}" for i in range(1, n + 1)]


def make_server(name: str, evs: list[str]) -> LogServer:
    path = WORKDIR / f"{name}.log"
    path.write_text("".join(e + "\n" for e in evs), encoding="utf-8")
    return LogServer(path)


def labels(evs: list[str]) -> dict[str, str]:
    # hex hash -> name like h3 or h5..8, taken from the node view
    out = {}
    stack = [build_nodes(evs)]
    while stack:
        node = stack.pop()
        out[node.hex] = f"h{node.start}" if node.is_leaf() else f"h{node.start}..{node.end}"
        if not node.is_leaf():
            stack += [node.left, node.right]
    return out


def title(text: str) -> None:
    print()
    print("=" * 64)
    print(text)
    print("=" * 64)


def scenario_1() -> None:
    title("scenario 1: tree construction")
    server = make_server("eight", events(8))
    print("log file:", ", ".join(events(8)))
    print(server.tree)
    print("root hash h1..8 =", server.get_root())
    root = build_nodes(events(8))
    print("node view:", root, "left:", root.left, "right:", root.right)

    print("\nhand check with hashlib, 2 events:")
    h1 = hashlib.sha256(b"\x00" + b"e1").digest()
    h2 = hashlib.sha256(b"\x00" + b"e2").digest()
    by_hand = hashlib.sha256(b"\x01" + h1 + h2).hexdigest()
    print("  sha256(0x01 | h1 | h2) =", by_hand)
    print("  MerkleTree([e1, e2])   =", MerkleTree(events(2)).root)
    print("  match:", by_hand == MerkleTree(events(2)).root)

    print("hand check with hashlib, 4 events:")
    h = [hashlib.sha256(b"\x00" + e.encode()).digest() for e in events(4)]
    h12 = hashlib.sha256(b"\x01" + h[0] + h[1]).digest()
    h34 = hashlib.sha256(b"\x01" + h[2] + h[3]).digest()
    by_hand = hashlib.sha256(b"\x01" + h12 + h34).hexdigest()
    print("  sha256(0x01 | h1..2 | h3..4) =", by_hand)
    print("  MerkleTree([e1..e4])         =", MerkleTree(events(4)).root)
    print("  match:", by_hand == MerkleTree(events(4)).root)


def scenario_2() -> None:
    title("scenario 2: audit path and valid membership (n = 8)")
    evs = events(8)
    server = make_server("eight", evs)
    names = labels(evs)
    path = server.gen_path(4)
    print("genPath(4) =", [names[step.sibling_hash] for step in path])
    for step in path:
        print(f"  {names[step.sibling_hash]:<7} {step.position:<5} {step.sibling_hash}")
    auditor = Auditor(server)
    print(f"auditor: size={auditor.size} root={auditor.root[:16]}...")
    for i in (1, 4, 8):
        print(f"  isMember(e{i}, {i}) = {auditor.is_member(f'e{i}', i)}")


def scenario_3() -> None:
    title("scenario 3: non power of two sizes (n = 5, 6, 7)")
    for n in (5, 6, 7):
        evs = events(n)
        server = make_server(f"size{n}", evs)
        auditor = Auditor(server)
        results = [auditor.is_member(e, i) for i, e in enumerate(evs, 1)]
        names = labels(evs)
        print(f"n={n} root={auditor.root[:16]}...")
        print(f"  isMember for e1..e{n}: {results}")
        print(f"  genPath({n}) = {[names[s.sibling_hash] for s in server.gen_path(n)]}")


def scenario_4() -> None:
    title("scenario 4: append and consistency (m = 6 -> n = 8)")
    server = make_server("grow", events(6))
    auditor = Auditor(server)
    old_size, old_root = auditor.size, auditor.root
    print(f"old log: size={old_size} root={old_root[:16]}...")
    server.append("e7")
    print("append('e7')         -> size", server.get_size())
    server.append_batch(["e8"])
    print("append_batch(['e8']) -> size", server.get_size())

    auditor.refresh()
    print(f"new log: size={auditor.size} root={auditor.root[:16]}...")
    names = labels(events(8))
    proof = server.gen_proof(old_size)
    print("genProof(6) =", [names[h] for h in proof])
    print("isConsistent(6, old root, proof) =", auditor.is_consistent(old_size, old_root, proof))

    server.append_batch(["e9", "e10", "e11"])
    print("append_batch(['e9', 'e10', 'e11']) -> size", server.get_size())
    print("check_growth() 8 -> 11 =", auditor.check_growth())


def scenario_5() -> None:
    title("scenario 5: tamper detection")
    server = make_server("tamper", events(8))
    auditor = Auditor(server)
    trusted_root = auditor.root
    print(f"trusted root: {trusted_root[:16]}...")

    print("\n(a) a wrong event with a real path")
    print("  isMember('e5-fake', 5) =", auditor.is_member("e5-fake", 5))

    print("(b) a real event with a modified audit path")
    path = server.gen_path(5)
    bad = list(path)
    bad[0] = ProofStep("00" * 32, bad[0].position)
    print("  isMember('e5', 5, real path)     =", auditor.is_member("e5", 5, path))
    print("  isMember('e5', 5, modified path) =", auditor.is_member("e5", 5, bad))

    print("(c) line 3 of the log file changed on disk, server restarted")
    log = WORKDIR / "tamper.log"
    lines = log.read_text(encoding="utf-8").splitlines()
    lines[2] = "e3-modified"
    log.write_text("\n".join(lines) + "\n", encoding="utf-8")
    print("  log file now:", ", ".join(lines))
    restarted = LogServer(log)
    print(f"  server root now: {restarted.get_root()[:16]}...")
    print("  server root == trusted root:", restarted.get_root() == trusted_root)
    auditor.server = restarted
    print("  isMember('e3-modified', 3) against trusted root =", auditor.is_member("e3-modified", 3))

    print("(d) consistency proof checked against a wrong old root")
    grow = make_server("tamper2", events(8))
    proof = grow.gen_proof(6)
    fake_old = MerkleTree(["e1", "e2", "e3-modified", "e4", "e5", "e6"]).root
    print("  isConsistent(6, root of tampered old log, proof) =", Auditor(grow).is_consistent(6, fake_old, proof))


SCENARIOS = {"1": scenario_1, "2": scenario_2, "3": scenario_3, "4": scenario_4, "5": scenario_5}


if __name__ == "__main__":
    for key in sys.argv[1:] or SCENARIOS:
        SCENARIOS[key]()
