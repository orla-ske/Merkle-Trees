"""Demo of the SHA-256 Merkle tree."""

from merkle import MerkleTree, verify_proof


def main() -> None:
    tree = MerkleTree(["event-1", "event-2", "event-3"])
    print(tree)

    tree.add_leaf("event-4")
    tree.add_leaves(["event-5", "event-6"])

    root = tree.root
    target = "event-5"
    index = tree.index_of(target)
    proof = tree.generate_proof(index)

    print("Root:", root)
    print("Contains event-5:", target in tree)
    print("Valid proof:", verify_proof(target, proof, root))
    print("Invalid proof:", verify_proof("tampered", proof, root))

    tree.update_leaf_incremental(index, "event-5-updated")
    print("New root after incremental update:", tree.root)
    print("Old proof still valid:", verify_proof(target, proof, tree.root))


if __name__ == "__main__":
    main()
