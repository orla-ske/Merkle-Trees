## merkle tree guide

longer notes on how the tree, the log server and the auditor work, with worked examples using real hashes from this code. for how to run things, see `readme.md`.

## what a merkle tree is

a binary tree of hashes:

- each leaf is the hash of one log event
- each internal node is the hash of its two children
- the root is one hash that covers every event

```
                h1..4 = H(h1..2, h3..4)
               /                       \
     h1..2 = H(h1, h2)          h3..4 = H(h3, h4)
       /        \                 /        \
   h1=H(e1)   h2=H(e2)        h3=H(e3)   h4=H(e4)
```

change one bit of one event and the root changes. so two parties that agree on the root agree on the whole log.

to prove one event is in the log you only need the sibling hashes on its way up to the root, so about log2(n) hashes instead of the whole log.

## where it is used

| system | use |
|-|-|
| bitcoin, ethereum | block header holds the merkle root of all transactions, light clients verify a payment with a short proof |
| certificate transparency (rfc 6962) | append-only public log of tls certificates, auditors check inclusion and that history was not rewritten |
| git | commits and trees are content-addressed hashes |
| cassandra, dynamodb | replicas compare roots and only go down into subtrees that differ |

## hashing

```python
LEAF_PREFIX = b"\x00"
NODE_PREFIX = b"\x01"

hash_leaf(event)       = sha256(0x00 | utf8(event))
hash_node(left, right) = sha256(0x01 | left | right)
```

- `|` is byte concatenation
- `left` and `right` are the raw 32-byte digests, not hex text
- order matters, `hash_node(a, b) != hash_node(b, a)`, so a proof has to say which side each sibling is on
- `to_bytes` turns any input into bytes: `bytes` as is, `bytearray` copied, anything else `str(x).encode("utf-8")`

the two prefixes keep leaves and internal nodes apart (see the security section).

## how the tree is stored

### level lists (`merkle/tree.py`)

```python
self._leaves    : list[bytes]             # raw events
self._levels    : list[list[bytes]]       # _levels[0] = leaf hashes ... _levels[-1] = [root]
self._positions : dict[bytes, list[int]]  # event -> indices, for fast lookup
```

| relation | formula |
|-|-|
| parent of node i | i // 2 on the level above |
| sibling of node i | i + 1 if i is even, i - 1 if i is odd |
| children of node p | 2p and 2p + 1 on the level below |

when a level has an odd number of nodes, the last one has no partner. it is promoted unchanged to the next level, never duplicated.

### node view (`merkle/node.py`)

the lab asks for nodes that store their hash, left and right children, and the range of events they cover. `MerkleNode` does that:

```python
from merkle import build_nodes

root = build_nodes(["e1", "e2", "e3", "e4", "e5", "e6", "e7", "e8"])
root                      # MerkleNode(h1..8=7dc0f08884fa...)
root.right                # MerkleNode(h5..8=dda44e8c742b...)
root.right.start, root.right.end   # (5, 8)
root.left.left.left       # MerkleNode(h1=d38b823b0704...)
```

`MerkleNode.leaf(event, i)` and `MerkleNode.internal(left, right)` are the two constructors from the lab sheet. `build_nodes` splits at the largest power of two below n, which gives the same shape (and the same root) as promoting the unpaired node in the level lists. the tests check this for every size from 1 to 39.

## worked example: 8 events (figure 1 of the lab)

`python3 demo.py 1`, log `e1 .. e8`:

```
                          h1..8 = 7dc0f08884fa
                    /                           \
          h1..4 = 7abfaa969284             h5..8 = dda44e8c742b
          /              \                  /              \
  h1..2 = 1ae210a5   h3..4 = c94526ea   h5..6 = 522d9d79   h7..8 = 5eda4828
    /      \           /      \           /      \           /      \
 d38b823b e76eb1b9  d5bdb58a 8e1f887c  ae486abe a63dce61  316e3949 0c967161
   e1       e2        e3       e4        e5       e6        e7       e8
```

hand check for 2 events, also printed by the demo:

```python
import hashlib
h1 = hashlib.sha256(b"\x00" + b"e1").digest()
h2 = hashlib.sha256(b"\x00" + b"e2").digest()
hashlib.sha256(b"\x01" + h1 + h2).hexdigest()   # 1ae210a506da... = h1..2
```

## worked example: 6 events with promotion

this is the tree `main.py` builds (`event-1` .. `event-6`), hashes cut short:

```
level 3 (root)            4cf155
                       /          \
level 2           bea3b6           270fe0     <- promoted from level 1
                 /      \             |
level 1     6cb734    124ff4       270fe0     = H(e5, e6)
            /    \     /    \      /    \
level 0  a9e889 4fb70d 5f3e69 ae3239 cd60f6 855a91
```

level 1 has 3 nodes, so `270fe0` has no partner and shows up again on level 2. `print(tree)` gives:

```
Root: ['4cf1550349e5...']
Level 2: ['bea3b67f27e1...', '270fe07f49b2...']
Level 1: ['6cb734bb736b...', '124ff4af12aa...', '270fe07f49b2...']
Leaves: ['a9e8895f52fa...', '4fb70daa0a6d...', '5f3e698cf937...', 'ae323974ae1f...', 'cd60f6c2f106...', '855a91c6bbe9...']
```

## audit paths

### what the server sends

`LogServer.gen_path(i)` (1-based) returns the sibling hashes from the leaf up to the root. each step is a `ProofStep(sibling_hash, position)`. over rpc it becomes a dict with the same two keys.

walking up from the leaf:

- index odd: sibling is on the left
- index even and a right neighbour exists: sibling is on the right
- node is unpaired (promoted): no step for this level

### example: genPath(4) on 8 events (figure 2)

```
genPath(4) = ['h3', 'h1..2', 'h5..8']
  h3      left  d5bdb58a19173a6a...
  h1..2   left  1ae210a506da2f02...
  h5..8   right dda44e8c742b4d19...
```

the auditor checks it like this:

| step | computation | result |
|-|-|-|
| start | hash_leaf("e4") | 8e1f887c = h4 |
| 1 | hash_node(h3, h4) | c94526ea = h3..4 |
| 2 | hash_node(h1..2, h3..4) | 7abfaa96 = h1..4 |
| 3 | hash_node(h1..4, h5..8) | 7dc0f088 = h1..8, same as trusted root |

### example: event-5 in the 6 event tree

```
proof = [
  ProofStep('855a91c6...', 'right'),   # leaf hash of event-6
  ProofStep('bea3b67f...', 'left'),    # hash of events 1-4
]
```

| step | computation | result |
|-|-|-|
| start | hash_leaf("event-5") | cd60f6 |
| 1 (right) | hash_node(cd60f6, 855a91) | 270fe0 |
| none | level 1 node is unpaired, promoted | 270fe0 |
| 2 (left) | hash_node(bea3b6, 270fe0) | 4cf155 = root |

events 1 to 4 need 3 steps, events 5 and 6 only need 2 because of the promotion. a proof has at most height - 1, about ceil(log2 n), steps.

### how the auditor checks it (`Auditor.is_member`)

1. the auditor already holds a trusted size n and root (read at start, or after a checked growth)
2. it asks the server for `gen_path(i)`
3. it works out the side of each step from i and n by itself, the side sent by the server is ignored. if the number of hashes does not match, it fails
4. it starts from `hash_leaf(event)` and hashes up, then compares with the trusted root

`merkle.verify_proof(leaf, proof, root)` from orlando's code does the same check but trusts the `position` field in each step.

## consistency proofs

### example: genProof(6) on 8 events (figure 3)

the auditor trusts the old log of 6 events, root `h1..6 = 0ec8a9f52750`. the server now has 8 events.

```
genProof(6) = ['h5..6', 'h7..8', 'h1..4']
```

- old root: `hash_node(h1..4, h5..6)` = 0ec8a9f52750 = h1..6
- new root: `hash_node(h1..4, hash_node(h5..6, h7..8))` = 7dc0f08884fa = h1..8

both match, so the 8 event log starts with the exact same 6 events.

the lab sheet writes the list as `[h7..8, h5..6, h1..4]`. same hashes, the server returns them in rfc 6962 order.

### how the server builds it (`LogServer.gen_proof`)

rfc 6962 section 2.1.2, `SUBPROOF(m, D[0:n], true)`: split at k, the largest power of two below n. if m <= k, go left and add the hash of the right part. otherwise go right and add the hash of the left part. stop when m equals the subtree size. each subtree hash is read straight from the level lists.

### how the auditor checks it (`Auditor.is_consistent`)

rfc 9162 section 2.1.4.2. the auditor walks the proof with two running hashes, one for the old root and one for the new root, and at the end both must equal the trusted values. if m is a power of two, the old root itself is the first node.

`Auditor.check_growth()` puts it together: read the new size and root, ask for `gen_proof(old_size)`, verify, and only then trust the new root. if the check fails it keeps the old one.

## cost

n = number of events.

| operation | where | time |
|-|-|-|
| build from file | `LogServer(...)`, `MerkleTree.build` | O(n), about 2n hashes |
| append one event | `append`, `add_leaf` | O(log n), only the right edge changes |
| append k events | `append_batch`, `add_leaves` | O(k log n) |
| root | `get_root` | O(1) |
| audit path | `gen_path` | O(log n) time and size |
| consistency proof | `gen_proof` | O(log n) time and size |
| membership check | `is_member` | O(log n) hashes |
| consistency check | `is_consistent` | O(log n) hashes |
| lookup by value | `index_of`, `x in tree` | O(1) average |

## design choices in the tree

| choice | other option | why |
|-|-|-|
| level lists | node objects only | parent and sibling are just `i // 2` and `i +- 1`, easy to print. the node view is there too for the lab |
| keep the raw events | only hashes | allows rebuilds and lookup by value |
| promote the unpaired node | duplicate it (bitcoin) | duplication lets two different lists share a root, promotion also makes O(log n) append possible |
| 0x00 / 0x01 prefixes | plain sha256 | stops leaf and node confusion, same as rfc 6962 |
| raw digests inside, hex outside | hex everywhere | hashes 65 bytes instead of 129, hex is easier to read and send |
| `verify_proof` is a free function | method on the tree | checking a proof should not need the tree |
| two update methods | only the fast one | the full rebuild is used to check the incremental one |
| empty tree root is `None` | hash of empty string | makes "no data" explicit |

## security

### duplicated last node (cve-2012-2459)

if an odd level duplicates its last node:

```
[A, B, C]     -> level 1: H(A,B), H(C,C)
[A, B, C, C]  -> level 1: H(A,B), H(C,C)     same root
```

with promotion `[A, B, C]` gives `H(H(A,B), C)` and `[A, B, C, C]` gives `H(H(A,B), H(C,C))`, so the roots differ.

### leaf and node confusion

without prefixes an attacker can submit a leaf whose data is exactly `left | right`. it hashes to the same value as the internal node, so a fake proof would pass. with `0x00` for leaves and `0x01` for nodes the two can never come from the same bytes.

### what the root does not cover

- the root has to come from a trusted place. the auditor trusts the first root it reads and after that only accepts new roots that pass a consistency check
- `verify_proof` alone does not bind the index. the auditor does, because it derives the sides from the index and the size
- after a change to an old event every old proof fails against the new root, which is the point

## interactive checks

from the project root, `python3`:

```python
from merkle import MerkleTree, verify_proof, hash_leaf

tree = MerkleTree([f"event-{i}" for i in range(1, 7)])
print(tree)
proof = tree.generate_proof(tree.index_of("event-5"))
verify_proof("event-5", proof, tree.root)     # True
verify_proof("event-5!", proof, tree.root)    # False

big = MerkleTree(range(1_000_000))
len(big.generate_proof(123_456))              # 20 hashes for a million events

# duplicated last node does not collide
MerkleTree(["A", "B", "C"]).root == MerkleTree(["A", "B", "C", "C"]).root   # False

# leaf / node confusion does not work
left, right = hash_leaf("A"), hash_leaf("B")
MerkleTree([left + right]).root == MerkleTree(["A", "B"]).root              # False

# fast append and update give the same root as a full rebuild
a = MerkleTree()
for x in range(100):
    a.add_leaf(x)
a.root == MerkleTree(range(100)).root         # True
```

## if something does not work

- `ModuleNotFoundError: No module named 'merkle'`: run from the project root, and start the server with `python3 -m server.server`, not `python3 server/server.py`
- `ConnectionRefusedError` from the client or auditor: the server is not running, or it is on another port (`--url http://host:port`)
- `OSError: [Errno 48] Address already in use`: an old server is still running on port 8000, stop it first
- the auditor says `NOT consistent` right after a restart: `audit.log` was changed, or it is a different log. delete `audit.log` to start fresh
- `IndexError` from `gen_path`: the index is 1-based, from 1 to the log size
- the server keeps `audit.log` in the folder you start it from

## glossary

| term | meaning |
|-|-|
| leaf | bottom node, hash of one event |
| internal node | hash of its two children |
| root | the top hash, covers every event |
| audit path | sibling hashes from a leaf to the root |
| consistency proof | hashes that show a bigger log starts with the old one |
| promotion | moving an unpaired node up unchanged |
| domain separation | different prefixes for different kinds of input |
| digest | output of a hash, 32 bytes for sha-256, 64 hex characters |
