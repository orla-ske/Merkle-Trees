# client for the rpc log server: appends events and asks for proofs
# written by anshuman krishna yadav

from __future__ import annotations

import argparse
import time
from xmlrpc.client import ServerProxy


def main() -> None:
    parser = argparse.ArgumentParser(description="log client, talks to the log server over xml-rpc")
    parser.add_argument("--url", default="http://127.0.0.1:8000")
    parser.add_argument("--name", default="client")
    sub = parser.add_subparsers(dest="cmd", required=True)
    sub.add_parser("root")
    sub.add_parser("size")
    sub.add_parser("append").add_argument("event")
    sub.add_parser("batch").add_argument("events", nargs="+")
    sub.add_parser("path").add_argument("index", type=int)
    sub.add_parser("proof").add_argument("old_size", type=int)
    loop = sub.add_parser("loop", help="append numbered events one by one")
    loop.add_argument("--count", type=int, default=10)
    loop.add_argument("--delay", type=float, default=1.0)
    args = parser.parse_args()

    server = ServerProxy(args.url, allow_none=True)
    tag = f"[{args.name}]"

    if args.cmd == "root":
        print(tag, "root =", server.get_root())
    elif args.cmd == "size":
        print(tag, "size =", server.get_size())
    elif args.cmd == "append":
        print(tag, "appended, root =", server.append(args.event))
    elif args.cmd == "batch":
        print(tag, f"appended {len(args.events)} events, root =", server.append_batch(args.events))
    elif args.cmd == "path":
        for step in server.gen_path(args.index):
            print(tag, step["position"], step["sibling_hash"])
    elif args.cmd == "proof":
        for h in server.gen_proof(args.old_size):
            print(tag, h)
    elif args.cmd == "loop":
        for i in range(1, args.count + 1):
            root = server.append(f"{args.name} event {i}")
            print(tag, f"append '{args.name} event {i}' -> size={server.get_size()} root={root[:16]}...")
            time.sleep(args.delay)


if __name__ == "__main__":
    main()
