# SHA-256 Merkle Tree — Design Guide & Demo Script

This document explains the Merkle tree in this project from first principles: what it
is, how it is built, every design decision made in the code, the security problems
it avoids, and a step-by-step script for presenting a live demo.

---

## Table of contents

1. [What is a Merkle tree?](#1-what-is-a-merkle-tree)
2. [Why it matters in distributed systems](#2-why-it-matters-in-distributed-systems)
3. [Project layout](#3-project-layout)
4. [How the tree is built](#4-how-the-tree-is-built)
5. [Inclusion proofs](#5-inclusion-proofs)
6. [Operations and their cost](#6-operations-and-their-cost)
7. [Design decisions](#7-design-decisions)
8. [Security: problems avoided](#8-security-problems-avoided)
9. [API reference](#9-api-reference)
10. [Demo script (for presenting)](#10-demo-script-for-presenting)
11. [Likely questions & answers](#11-likely-questions--answers)
12. [Glossary](#12-glossary)

---

## 1. What is a Merkle tree?

A **Merkle tree** (hash tree) is a binary tree where:

- every **leaf** holds the hash of a piece of data (an event, a transaction, a file block);
- every **internal node** holds the hash of its two children combined;
- the single hash at the top, the **root**, is a fingerprint of *all* the data.

```
                 Root = H(N01 , N23)
                /                  \
        N01 = H(L0, L1)        N23 = H(L2, L3)
         /        \              /        \
   L0=H(A)    L1=H(B)      L2=H(C)    L3=H(D)
      |          |            |          |
      A          B            C          D        ← the actual data
```

**Key property:** change *any* bit of *any* leaf and the root changes. So two parties
that agree on a 32-byte root agree on the entire dataset — without exchanging it.

The second key property is **inclusion proofs**: to prove that `C` is in the tree,
you only need `C`, the sibling hashes on its path (`L3`, then `N01`), and the root.
That is `log₂(n)` hashes instead of all `n` items.

---

## 2. Why it matters in distributed systems

| System | What the Merkle tree is used for |
|---|---|
| **Bitcoin / Ethereum** | The block header stores a Merkle root of all transactions. Light clients (SPV) verify a payment with a short proof instead of downloading the block. |
| **Certificate Transparency** (RFC 6962) | Append-only public log of TLS certificates. Auditors check that a certificate is in the log and that the log was never rewritten. |
| **Git** | Commits and trees are content-addressed hashes; a commit hash pins the whole repository state. |
| **Cassandra / DynamoDB** | Anti-entropy: replicas compare Merkle roots, then descend only into subtrees whose hashes differ to find out-of-sync data. |
| **IPFS / BitTorrent** | Verify each downloaded chunk independently against a trusted root. |

The common theme: **untrusted parties + a small trusted value (the root) = verifiable data.**

---

## 3. Project layout

```
Lab4/
├── merkle/
│   ├── __init__.py   # public exports
│   ├── hashing.py    # to_bytes, hash_leaf, hash_node (+ domain-separation prefixes)
│   ├── proof.py      # ProofStep dataclass, verify_proof()
│   └── tree.py       # MerkleTree class
├── main.py           # runnable demo
└── MERKLE_TREE_GUIDE.md
```

Each module has one job:

- **`hashing.py`** — *how* things are hashed. Nothing else knows about SHA-256 details.
- **`proof.py`** — *how* a proof is represented and checked. Needs no tree at all.
- **`tree.py`** — *the data structure*: storing levels, appending, updating, producing proofs.

Run the demo with:

```bash
python3 main.py
```

---

## 4. How the tree is built

### 4.1 Normalising input — `to_bytes`

Hash functions operate on bytes, so every input is converted first:

| Input type | Conversion |
|---|---|
| `bytes` | used as-is |
| `bytearray` | `bytes(value)` |
| anything else (`str`, `int`, …) | `str(value).encode("utf-8")` |

So `"event-1"`, `b"event-1"` and `bytearray(b"event-1")` are the same leaf.

### 4.2 Hashing with domain separation

```python
LEAF_PREFIX = b"\x00"
NODE_PREFIX = b"\x01"

hash_leaf(data)         = SHA256(0x00 || data)
hash_node(left, right)  = SHA256(0x01 || left || right)
```

- `||` means byte concatenation.
- `left` and `right` are the **raw 32-byte digests** of the children (not hex text).
- The different prefixes guarantee a leaf hash can never equal an internal node hash
  (see [§8.2](#82-second-preimage-attack-leaf-vs-node-confusion)).
- **Order matters**: `hash_node(a, b) != hash_node(b, a)`. That is why proofs record
  whether each sibling is on the left or right.

### 4.3 Storage: a list of levels

The tree is not stored as node objects with pointers. It is stored as a list of lists:

```python
self._leaves    : list[bytes]          # raw leaf data
self._levels    : list[list[bytes]]    # _levels[0] = leaf hashes ... _levels[-1] = [root]
self._positions : dict[bytes, list[int]]  # leaf data -> sorted indices (fast lookup)
```

Navigation is pure index arithmetic:

| Relationship | Formula |
|---|---|
| parent of node `i` | `i // 2` on the level above |
| sibling of node `i` | `i + 1` if `i` is even, `i - 1` if `i` is odd |
| children of parent `p` | `2p` and `2p + 1` on the level below |

### 4.4 Odd-sized levels: promotion

When a level has an odd number of nodes, the last one has no partner. This
implementation **promotes it unchanged** to the next level:

```python
parent = hash_node(level[i], level[i+1])  if i + 1 < len(level)
         else level[i]                     # unpaired → promoted as-is
```

### 4.5 Worked example: 6 events

This is the exact tree the demo builds (`event-1` … `event-6`), hashes abbreviated:

```
Level 3 (Root)            4cf155…
                       /          \
Level 2           bea3b6…          270fe0…   ← promoted from Level 1
                 /      \              |
Level 1     6cb734…   124ff4…      270fe0…   = H(e5, e6)
            /    \     /    \       /    \
Level 0  a9e889 4fb70d 5f3e69 ae3239 cd60f6 855a91
         event-1 event-2 event-3 event-4 event-5 event-6
```

Level 1 has 3 nodes, so `270fe0…` has no partner and appears again, unchanged, on
Level 2. Running `print(tree)` shows exactly this:

```
Root: ['4cf1550349e5...']
Level 2: ['bea3b67f27e1...', '270fe07f49b2...']
Level 1: ['6cb734bb736b...', '124ff4af12aa...', '270fe07f49b2...']
Leaves: ['a9e8895f52fa...', '4fb70daa0a6d...', '5f3e698cf937...', 'ae323974ae1f...', 'cd60f6c2f106...', '855a91c6bbe9...']
```

---

## 5. Inclusion proofs

### 5.1 What a proof is

A proof is the list of sibling hashes from a leaf up to the root, each tagged with
the side it sits on:

```python
@dataclass(frozen=True)
class ProofStep:
    sibling_hash: str               # hex
    position: Literal["left", "right"]
```

### 5.2 Generating a proof — `tree.generate_proof(index)`

Walk from the leaf to the root. At each level:

- node index odd → sibling is on the **left** (`index - 1`);
- node index even and a right neighbour exists → sibling is on the **right** (`index + 1`);
- node is unpaired (promoted) → **no step** for this level.

Then `index //= 2` and move up.

### 5.3 Verifying a proof — `verify_proof(leaf_data, proof, root)`

```python
current = hash_leaf(leaf_data)
for step in proof:
    if step.position == "right": current = hash_node(current, sibling)
    else:                        current = hash_node(sibling, current)
return current.hex() == root
```

### 5.4 Worked example: proving `event-5` (index 4)

```
proof = [
  ProofStep('855a91c6…', 'right'),   # event-6's leaf hash
  ProofStep('bea3b67f…', 'left'),    # hash of the whole left half (events 1–4)
]
```

Verification by hand:

| Step | Computation | Result |
|---|---|---|
| start | `hash_leaf("event-5")` | `cd60f6…` |
| 1 (right) | `hash_node(cd60f6…, 855a91…)` | `270fe0…` |
| — | Level 1 node is unpaired → promoted, no step | `270fe0…` |
| 2 (left) | `hash_node(bea3b6…, 270fe0…)` | `4cf155…` = **root ✔** |

Only **2 hashes** were needed instead of all 6 events. Leaves 1–4 need 3 steps;
leaves 5–6 need 2 because of the promotion. In general a proof has at most
`height − 1 ≈ ⌈log₂ n⌉` steps.

### 5.5 Why `verify_proof` is a standalone function

The verifier needs **only** the leaf data, the proof, and a trusted root — never the
tree. That is the whole point: a light client or auditor can check inclusion without
holding the dataset. Making it a free function (not a method) makes that explicit.

---

## 6. Operations and their cost

`n` = number of leaves.

| Operation | Method | Time | Notes |
|---|---|---|---|
| Build from scratch | `MerkleTree(items)` / `build(items)` | O(n) | Every node hashed once (≈ 2n hashes). |
| Append one leaf | `add_leaf(x)` | **O(log n)** | Only the right edge of the tree changes. |
| Append many | `add_leaves(xs)` | O(k log n) | Calls `add_leaf` per item. |
| Update (reference) | `update_leaf(i, x)` | O(n) | Full rebuild — simple, obviously correct. |
| Update (fast) | `update_leaf_incremental(i, x)` | **O(log n)** | Recomputes only the path to the root. |
| Root | `tree.root` | O(1) | |
| Lookup | `index_of(x)`, `x in tree` | **O(1)** average | Dictionary lookup. |
| All positions | `indices_of(x)` | O(k) | k = number of duplicates. |
| Proof | `generate_proof(i)` | O(log n) | |
| Verify | `verify_proof(...)` | O(log n) | |

### 6.1 How O(log n) append works

With the promotion rule, adding a leaf at the end can only change the **last node of
each level**. So `add_leaf`:

1. appends the new leaf hash to level 0;
2. at each level, recomputes the last node's parent — `hash_node(prev, last)` if the
   last index is odd, otherwise promote `last`;
3. writes it into the parent level (replacing the old last node or appending a new one);
4. creates a new top level whenever the old top grows to 2 nodes.

About `log₂ n` hashes per append instead of `2n` for a rebuild.

### 6.2 How O(log n) update works

`update_leaf_incremental` replaces the leaf hash, then walks up exactly like proof
generation: combine with the left or right sibling (or promote if unpaired), write the
new value into the parent slot, repeat. It always produces the same root as the full
rebuild in `update_leaf` — the slow version is kept on purpose as a reference to
check the fast one against.

---

## 7. Design decisions

| # | Decision | Alternative | Why this choice |
|---|---|---|---|
| 1 | **List of levels** for storage | Node objects with left/right pointers | Compact, cache-friendly, and parent/sibling are just `i // 2` and `i ± 1`. Easy to print and debug. |
| 2 | **Keep raw leaf data** (`_leaves`) | Store only hashes | Enables full rebuilds, lookups by value, and `x in tree`. |
| 3 | **Promote** unpaired nodes | Duplicate the last node (Bitcoin) | Duplication lets two different lists share a root (§8.1). Promotion also makes O(log n) appends possible. |
| 4 | **Domain-separated hashing** (`0x00` / `0x01`) | Plain `SHA256(data)` everywhere | Prevents leaf/node confusion attacks (§8.2). Same approach as RFC 6962. |
| 5 | **Raw 32-byte digests internally**, hex externally | Hex strings everywhere | Hashing 65 bytes instead of 129, half the memory; hex is still used at the API boundary because it is readable and JSON-friendly. |
| 6 | **SHA-256** | SHA-1, MD5, BLAKE3 | Standard, collision-resistant, in Python's `hashlib`, used by Bitcoin and CT. |
| 7 | **`ProofStep` frozen dataclass** | `dict` like `{"position": …, "hash": …}` | Immutable, typed, typos raise errors instead of silently returning `None`. |
| 8 | **`verify_proof` is a free function** | Method on the tree | Verification must not require the tree (§5.5). |
| 9 | **Dictionary index** `data → sorted [indices]` | Linear scan of `_leaves` | O(1) lookup; sorted list keeps "first match" cheap and supports duplicates via `indices_of`. Kept in sync on every update. |
| 10 | **Two update methods** | Only the fast one | The full rebuild is a trustworthy reference for checking the incremental logic. |
| 11 | **Pythonic API** — properties, `len()`, `in`, `print()` | `get_root()`, `get_leaf_count()`… | Reads like built-in collections; less to memorise. |
| 12 | **Return copies / hex**, keep internals `_private` | Expose internal lists | Callers cannot corrupt the tree by mutating returned values. |
| 13 | **Empty tree → `root is None`** | Hash of empty string | Makes "no data" explicit; `verify_proof` returns `False` for a `None` root. |

---

## 8. Security: problems avoided

### 8.1 Duplicate-last-node collision (CVE-2012-2459)

If an odd level duplicates its last node, then:

```
[A, B, C]     → level 1: H(A,B), H(C,C)
[A, B, C, C]  → level 1: H(A,B), H(C,C)     ← identical!
```

Two **different** lists give the **same root**. In Bitcoin this let an attacker make a
valid block look invalid by appending a duplicated transaction (CVE-2012-2459).

**Our fix:** promotion. `[A,B,C]` gives `H(H(A,B), L_C)`, while `[A,B,C,C]` gives
`H(H(A,B), H(L_C,L_C))` — different roots.

### 8.2 Second-preimage attack (leaf vs node confusion)

Without prefixes, an internal node is `SHA256(left || right)` and a leaf is
`SHA256(data)`. An attacker can submit a *leaf* whose data is exactly `left || right`
— it hashes to the same value as the internal node, so a "proof" for fake data
verifies against the real root.

**Our fix:** leaves hash `0x00 || data`, nodes hash `0x01 || left || right`. A leaf
hash and a node hash can never be computed from the same bytes.

### 8.3 What the root does *not* protect against

- **It does not prove a leaf's index** by itself — a proof says "this data is in the
  tree", not "at position 4". Systems that need the position also sign/verify the
  index and tree size (as Certificate Transparency does).
- **It does not authenticate who built the tree.** The root must come from a trusted
  source (a signed block header, a signed log head, …).
- **Old proofs break after an update.** That is intended: the demo shows an old proof
  failing against the new root.

---

## 9. API reference

```python
from merkle import MerkleTree, ProofStep, verify_proof, hash_leaf, hash_node, to_bytes
```

### `MerkleTree`

| Member | Returns | Description |
|---|---|---|
| `MerkleTree(leaves=None)` | — | Build a tree from any iterable of items. |
| `build(leaves)` | `str \| None` | Rebuild from scratch; returns root. |
| `add_leaf(data)` | `str \| None` | Append one leaf in O(log n); returns root. |
| `add_leaves(items)` | `str \| None` | Append several leaves; returns root. |
| `update_leaf(i, data)` | `str \| None` | Replace leaf `i` with a full rebuild. |
| `update_leaf_incremental(i, data)` | `str \| None` | Replace leaf `i`, O(log n). |
| `root` | `str \| None` | Root hash (hex), `None` if empty. |
| `height` | `int` | Number of levels (0 if empty). |
| `leaf_hashes` | `list[str]` | Leaf hashes (hex). |
| `level_hashes(k)` | `list[str]` | Hashes at level `k` (0 = leaves). Raises `IndexError`. |
| `index_of(data)` | `int` | First index of `data`, or `-1`. |
| `indices_of(data)` | `list[int]` | All indices of `data`. |
| `generate_proof(i)` | `list[ProofStep]` | Inclusion proof, leaf → root. |
| `len(tree)` | `int` | Number of leaves. |
| `data in tree` | `bool` | Membership test. |
| `print(tree)` / `repr(tree)` | — | Level-by-level view / one-line summary. |

Errors: `IndexError` for an out-of-range leaf or level; `ValueError` when asking for a
proof from an empty tree or when a proof step has an invalid position.

### Functions

| Function | Description |
|---|---|
| `verify_proof(leaf_data, proof, expected_root) -> bool` | Check inclusion against a hex root. |
| `hash_leaf(data) -> bytes` | `SHA256(0x00 ‖ data)` |
| `hash_node(left, right) -> bytes` | `SHA256(0x01 ‖ left ‖ right)` |
| `to_bytes(data) -> bytes` | Input normalisation. |

---

## 10. Demo script (for presenting)

Estimated time: **8–10 minutes**. Run everything from the `Lab4/` folder.

### Part 1 — The scripted demo (2 min)

```bash
python3 main.py
```

Expected output:

```
Root: ['bac99e6bfdc5...']
Level 1: ['6cb734bb736b...', '5f3e698cf937...']
Leaves: ['a9e8895f52fa...', '4fb70daa0a6d...', '5f3e698cf937...']
Root: 4cf1550349e5e301213ec722e8142f024e14dc740d4d299b0c71e72b53a5a1e5
Contains event-5: True
Valid proof: True
Invalid proof: False
New root after incremental update: e2759b18b51537cb21eb3f5520eec152b623a64a774a0583c474ce4e869a11d6
Old proof still valid: False
```

**Talking points, line by line:**

1. *The tree print* — 3 events. Point out that `5f3e69…` appears on **both** the leaf
   level and Level 1: event-3 has no partner, so it is **promoted**, not duplicated.
2. *Root* — after appending events 4, 5 and 6, this 64-character value fingerprints all
   six events.
3. *Contains event-5: True* — O(1) dictionary lookup.
4. *Valid proof: True* — event-5 proven with only 2 hashes (walk through §5.4).
5. *Invalid proof: False* — same proof, tampered data → root mismatch.
6. *New root after update* — changing one leaf changes the root; only `log n` hashes
   recomputed.
7. *Old proof still valid: False* — the old proof no longer matches. Tampering is
   detected.

### Part 2 — Interactive walkthrough (4 min)

Start a Python shell in `Lab4/` with `python3` and paste:

```python
from merkle import MerkleTree, verify_proof, hash_leaf

# Build and inspect
tree = MerkleTree([f"event-{i}" for i in range(1, 7)])
print(tree)          # shows promotion on Level 1 → Level 2
tree.height          # 4
len(tree)            # 6

# Prove event-5
i = tree.index_of("event-5")      # 4
proof = tree.generate_proof(i)
proof                              # 2 steps: right, then left
verify_proof("event-5", proof, tree.root)     # True
verify_proof("event-5!", proof, tree.root)    # False

# Proof size grows logarithmically
big = MerkleTree(range(1_000_000))
len(big.generate_proof(123_456))   # 20 hashes for a million items
```

**Talking point:** a million items, and the proof is 20 hashes (~640 bytes).

### Part 3 — Security demos (2 min)

```python
# 8.1  Duplicate-last-node collision is prevented
MerkleTree(["A", "B", "C"]).root == MerkleTree(["A", "B", "C", "C"]).root   # False

# 8.2  Leaf/node confusion is prevented
left, right = hash_leaf("A"), hash_leaf("B")
MerkleTree([left + right]).root == MerkleTree(["A", "B"]).root              # False
```

**Talking point:** both lines would print `True` in a naive implementation (the first
was a real Bitcoin bug).

### Part 4 — Fast append and update agree with a full rebuild (1 min)

```python
a = MerkleTree()
for x in range(100):
    a.add_leaf(x)                    # O(log n) each
a.root == MerkleTree(range(100)).root   # True

b, c = MerkleTree(range(100)), MerkleTree(range(100))
b.update_leaf_incremental(42, "x")  # O(log n)
c.update_leaf(42, "x")              # full rebuild
b.root == c.root                    # True
```

### Closing summary (30 s)

> "A Merkle tree turns a whole dataset into one 32-byte value. Anyone with that value
> can verify any single item with a log-sized proof, and any change anywhere changes
> the root. Our implementation adds domain-separated hashing and node promotion to
> avoid two well-known attacks, and supports O(log n) appends, updates and proofs."

---

## 11. Likely questions & answers

**Q: Why not just hash the whole list once?**
A single hash detects changes, but to prove one item is included you would need to
send *every* item. A Merkle tree needs only `log n` hashes.

**Q: Why is the proof for event-5 shorter than for event-1?**
event-5's subtree is promoted at one level, so there is no sibling there and no step.

**Q: What happens with duplicate data?**
Duplicates are allowed. `index_of` returns the first position, `indices_of` returns
all of them, and each duplicate has its own valid proof.

**Q: Why keep the slow `update_leaf`?**
It is obviously correct, so it is the reference that `update_leaf_incremental` is
checked against.

**Q: Is this the same as Bitcoin's tree?**
Same idea, two differences: Bitcoin duplicates the last node (vulnerable, §8.1) and
uses double-SHA-256 without domain separation. Ours follows the safer RFC 6962 approach
for both.

**Q: Is it the same as Certificate Transparency's tree?**
Same hashing (`0x00`/`0x01` prefixes). CT splits the leaves at the largest power of
two smaller than `n` instead of promoting, which gives a slightly different shape —
so the roots are not interchangeable — but both are unambiguous.

**Q: Can I remove a leaf?**
Not supported. Merkle trees are usually used as append-only logs; removing data
would rewrite history. You could rebuild with `build()` on a filtered list.

**Q: How do two replicas find which data differs?**
Compare roots. If they differ, compare the two children, then recurse only into the
mismatching side — `O(k log n)` comparisons to find `k` differences
(this is how Cassandra and DynamoDB do anti-entropy repair).

**Q: Is SHA-256 secure enough?**
Yes. No practical collision or second-preimage attack is known; it is used by Bitcoin,
TLS certificates and Certificate Transparency.

---

## 12. Glossary

| Term | Meaning |
|---|---|
| **Leaf** | Bottom node; the hash of one data item. |
| **Internal node** | Hash of its two children. |
| **Root** | The single top hash; fingerprint of all the data. |
| **Height** | Number of levels, leaves included. |
| **Sibling** | The other child of the same parent. |
| **Inclusion proof** | Sibling hashes from a leaf to the root, proving the leaf is in the tree. |
| **Promotion** | Moving an unpaired node up to the next level unchanged. |
| **Domain separation** | Different prefixes for different kinds of hash input so they can never collide. |
| **Second-preimage attack** | Finding *different* input that produces a given hash. |
| **Digest** | The output of a hash function (32 bytes for SHA-256, shown as 64 hex chars). |
