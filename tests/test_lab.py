# tests for the 5 testing scenarios of the lab and the rpc bonus
# written by anshuman krishna yadav

from __future__ import annotations

import hashlib
import tempfile
import threading
import unittest
from pathlib import Path
from xmlrpc.client import ServerProxy

from auditor import Auditor
from merkle import MerkleTree, ProofStep, build_nodes
from server.server import LogServer, RPCLogService, ThreadedXMLRPCServer


def events(n: int) -> list[str]:
    return [f"e{i}" for i in range(1, n + 1)]


class LabTests(unittest.TestCase):
    def setUp(self) -> None:
        self.dir = Path(tempfile.mkdtemp())

    def server(self, evs: list[str], name: str = "log") -> LogServer:
        path = self.dir / f"{name}.txt"
        path.write_text("".join(e + "\n" for e in evs), encoding="utf-8")
        return LogServer(path)

    # scenario 1
    def test_root_by_hand(self) -> None:
        h = [hashlib.sha256(b"\x00" + e.encode()).digest() for e in events(4)]
        two = hashlib.sha256(b"\x01" + h[0] + h[1]).hexdigest()
        four = hashlib.sha256(b"\x01" + hashlib.sha256(b"\x01" + h[0] + h[1]).digest()
                              + hashlib.sha256(b"\x01" + h[2] + h[3]).digest()).hexdigest()
        self.assertEqual(MerkleTree(events(2)).root, two)
        self.assertEqual(self.server(events(4)).get_root(), four)

    def test_node_view(self) -> None:
        for n in range(1, 40):
            self.assertEqual(build_nodes(events(n)).hex, MerkleTree(events(n)).root)
        root = build_nodes(events(8))
        self.assertEqual((root.right.start, root.right.end), (5, 8))
        self.assertEqual(root.right.hex, MerkleTree(events(8)).level_hashes(2)[1])

    def test_gen_path_example(self) -> None:
        root = build_nodes(events(8))
        expected = [root.left.right.left.hex, root.left.left.hex, root.right.hex]  # h3, h1..2, h5..8
        self.assertEqual([s.sibling_hash for s in self.server(events(8)).gen_path(4)], expected)

    # scenarios 2 and 3
    def test_membership(self) -> None:
        for n in (1, 2, 5, 6, 7, 8, 13):
            auditor = Auditor(self.server(events(n), f"n{n}"))
            for i, e in enumerate(events(n), 1):
                self.assertTrue(auditor.is_member(e, i))
                self.assertFalse(auditor.is_member(e + "x", i))
            self.assertFalse(auditor.is_member("e1", n + 1))

    # scenario 4
    def test_append_and_consistency(self) -> None:
        server = self.server(events(6))
        auditor = Auditor(server)
        old_size, old_root = auditor.size, auditor.root
        server.append("e7")
        server.append_batch(["e8"])
        auditor.refresh()
        self.assertEqual(auditor.size, 8)
        self.assertEqual(auditor.root, MerkleTree(events(8)).root)
        self.assertTrue(auditor.is_consistent(old_size, old_root, server.gen_proof(old_size)))

    def test_consistency_all_sizes(self) -> None:
        for n in range(1, 34):
            server = self.server(events(n), f"c{n}")
            auditor = Auditor(server)
            for m in range(1, n + 1):
                old_root = MerkleTree(events(m)).root
                self.assertTrue(auditor.is_consistent(m, old_root, server.gen_proof(m)), (m, n))

    # scenario 5
    def test_tampered_path(self) -> None:
        server = self.server(events(8))
        auditor = Auditor(server)
        path = server.gen_path(5)
        path[1] = ProofStep("ff" * 32, path[1].position)
        self.assertFalse(auditor.is_member("e5", 5, path))

    def test_tampered_log_file(self) -> None:
        server = self.server(events(8))
        auditor = Auditor(server)
        log = server.log_path
        lines = log.read_text(encoding="utf-8").splitlines()
        lines[2] = "e3-modified"
        log.write_text("\n".join(lines) + "\n", encoding="utf-8")
        auditor.server = LogServer(log)
        self.assertFalse(auditor.is_member("e3-modified", 3))
        self.assertNotEqual(auditor.server.get_root(), auditor.root)

    def test_tampered_old_root(self) -> None:
        server = self.server(events(8))
        fake = MerkleTree(["e1", "e2", "e3-modified", "e4", "e5", "e6"]).root
        self.assertFalse(Auditor(server).is_consistent(6, fake, server.gen_proof(6)))

    # bonus: two clients and the auditor over xml-rpc
    def test_rpc_clients_and_auditor(self) -> None:
        rpc = ThreadedXMLRPCServer(("127.0.0.1", 0), allow_none=True, logRequests=False)
        rpc.register_instance(RPCLogService(LogServer(self.dir / "rpc.txt")))
        threading.Thread(target=rpc.serve_forever, daemon=True).start()
        url = f"http://127.0.0.1:{rpc.server_address[1]}"
        try:
            ServerProxy(url).append("first")
            auditor = Auditor(ServerProxy(url, allow_none=True))

            def client(name: str) -> None:
                proxy = ServerProxy(url)
                for i in range(20):
                    proxy.append(f"{name} {i}")

            workers = [threading.Thread(target=client, args=(n,)) for n in ("alice", "bob")]
            for w in workers:
                w.start()
            while any(w.is_alive() for w in workers):
                self.assertTrue(auditor.check_growth())
            for w in workers:
                w.join()
            self.assertTrue(auditor.check_growth())
            self.assertEqual(auditor.size, 41)
            self.assertTrue(auditor.is_member("first", 1))
        finally:
            rpc.shutdown()
            rpc.server_close()


if __name__ == "__main__":
    unittest.main()
