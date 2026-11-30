## merkle trees for distributed audit logs

ii.3502 distributed architecture and programming, tp4. a log server keeps an append-only text log (one event per line) in a sha-256 merkle tree, and an auditor checks membership and consistency without trusting the server. python 3.9+, standard library only.

## who did what

| member | what they did |
|-|-|
| orlando KODJO | merkle tree package: `merkle/hashing.py`, `merkle/proof.py`, `merkle/tree.py`, `merkle/__init__.py`, `main.py`, first version of the guide, demo video |
| jingkang CHEN | log server in `server/server.py`: build from file, `get_root`, `append`, `append_batch`, `gen_path`, `gen_proof`, and the threaded xml-rpc server for the bonus |
| anshuman krishna YADAV | node view `merkle/node.py`, auditor `auditor/`, rpc client `client.py`, scenario demo `demo.py`, tests `tests/`, readme, guide cleanup, report |

## layout

```
merkle/            tree, hashing, proofs, node view
server/server.py   log server + xml-rpc server
auditor/           auditor class + auditor process
client.py          rpc client
demo.py            the 5 testing scenarios from the lab
main.py            small demo of the tree on its own
tests/test_lab.py  unit tests
merkle_tree_guide.md  longer guide with worked examples
```

names from the lab sheet and where they are:

| lab sheet | code |
|-|-|
| `MerkleTree` | `merkle/tree.py` (level lists) and `merkle/node.py` (`MerkleNode` with hash, left, right, start, end) |
| getRoot | `LogServer.get_root()` |
| genPath(i) | `LogServer.gen_path(i)`, 1-based |
| genProof(m) | `LogServer.gen_proof(m)` |
| isMember | `Auditor.is_member(event, i)` |
| isConsistent | `Auditor.is_consistent(m, old_root, proof)` |

## how to run

nothing to install. run everything from the project root.

### the 5 lab scenarios

```bash
python3 demo.py          # all scenarios
python3 demo.py 4 5      # only some of them
```

1. tree construction for e1..e8, root hash, and a hand check with hashlib for 2 and 4 events
2. `genPath(4)` and `isMember` for the first, a middle and the last event
3. same thing for logs of 5, 6 and 7 events
4. append one event, append a batch, then check `genProof(6)` from 6 to 8
5. tamper: wrong event, changed audit path, changed line in the log file, wrong old root. all of them return `False`

the log files are written to a temp folder, so the repo stays clean.

### tests

```bash
python3 -m unittest -v
```

12 tests: the scenarios above, consistency for every m <= n up to 33, a truncated log (in process and over rpc), and two clients plus the auditor over rpc.

### tree only

```bash
python3 main.py
```

## demo

a short run you can follow by hand. part of the output of `python3 demo.py 2 4`:

```
genPath(4) = ['h3', 'h1..2', 'h5..8']
auditor: size=8 root=7dc0f08884fa7f18...
  isMember(e1, 1) = True
  isMember(e4, 4) = True
  isMember(e8, 8) = True
...
old log: size=6 root=0ec8a9f5275054d6...
append('e7')         -> size 7
append_batch(['e8']) -> size 8
genProof(6) = ['h5..6', 'h7..8', 'h1..4']
isConsistent(6, old root, proof) = True
```

the same from a python shell:

```python
from server.server import LogServer
from auditor import Auditor

server = LogServer("my.log")          # creates the file if it does not exist
server.append_batch(["e1", "e2", "e3", "e4", "e5", "e6"])
auditor = Auditor(server)             # keeps size and root as trusted values
old_size, old_root = auditor.size, auditor.root

server.append("e7")
server.append_batch(["e8"])
auditor.refresh()

auditor.is_member("e4", 4)                                       # True
auditor.is_member("e4-fake", 4)                                  # False
auditor.is_consistent(old_size, old_root, server.gen_proof(6))   # True
```

## distributed deployment (bonus)

xml-rpc over http. the server holds the log and the tree, clients append and ask for proofs, the auditor is its own process and only keeps the size and the root it trusts.

open 4 terminals in the project root.

```bash
# terminal 1: log server on 127.0.0.1:8000, log saved in ./audit.log
python3 -m server.server

# terminal 2 and 3: two clients appending at the same time
python3 client.py --name alice loop --count 20 --delay 1
python3 client.py --name bob loop --count 20 --delay 1

# terminal 4: auditor, checks every 2s that the new root extends the old one
python3 -m auditor
```

other client commands:

```bash
python3 client.py batch e1 e2 e3
python3 client.py root
python3 client.py size
python3 client.py path 2
python3 client.py proof 3
python3 -m auditor --member 2 e2     # one membership check, then exit
```

to show tamper detection: leave the auditor running, stop the server with ctrl+c, change one line in `audit.log`, start the server again. the auditor prints `NOT consistent, keeping old root`.

## notes

- `gen_proof(6)` on 8 events returns `[h5..6, h7..8, h1..4]`. the lab sheet writes `[h7..8, h5..6, h1..4]`. same hashes, ours follow rfc 6962 order, which is what `is_consistent` expects.
- the auditor works out left or right for each audit path step from the index and the log size, it does not use the side sent by the server.
- `merkle_tree_guide.md` explains the tree in more detail with worked examples. check it if something here is unclear or a command does not behave as expected.
