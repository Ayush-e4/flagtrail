import hashlib

from hypothesis import given, settings
from hypothesis import strategies as st

from flagtrail.ledger.merkle import (
    EMPTY_ROOT,
    MerkleTree,
    leaf_hash,
    node_hash,
    verify_consistency,
    verify_inclusion,
)

# RFC 6962 / Certificate Transparency reference test vectors.
CT_LEAVES = [
    b"", b"\x00", b"\x10", b"\x20\x21", b"\x30\x31", b"\x40\x41\x42\x43",
    b"\x50\x51\x52\x53\x54\x55\x56\x57",
    b"\x60\x61\x62\x63\x64\x65\x66\x67\x68\x69\x6a\x6b\x6c\x6d\x6e\x6f",
]
CT_ROOTS = [
    "6e340b9cffb37a989ca544e6bb780a2c78901d3fb33738768511a30617afa01d",
    "fac54203e7cc696cf0dfcb42c92a1d9dbaf70ad9e621f4bd8d98662f00e3c125",
    "aeb6bcfe274b70a14fb067a5e5578264db0fa9b51af5e0ba159158f329e06e77",
    "d37ee418976dd95753c1c73862b9398fa2a2cf9b4ff0fdfe8b30cd95209614b7",
    "4e3bbb1f7b478dcfe71fb631631519a3bca12c9aefca1612bfce4c13a86264d4",
    "76e67dadbcdf1e10e1b74ddc608abd2f98dfb16fbce75277b5232a127f2087ef",
    "ddb89be403809e325750d3d263cd78929c2942b7942a34b77e122c9594a74c8c",
    "5dc9da79a70659a9ad559cb701ded9a2ab9d823aad2f4960cfe370eff4604328",
]


def reference_root(leaves: list[bytes]) -> bytes:
    """Direct transcription of RFC 9162 MTH, used as an oracle."""
    if not leaves:
        return hashlib.sha256(b"").digest()
    if len(leaves) == 1:
        return leaf_hash(leaves[0])
    k = 1 << ((len(leaves) - 1).bit_length() - 1)
    return node_hash(reference_root(leaves[:k]), reference_root(leaves[k:]))


def build(n: int) -> MerkleTree:
    t = MerkleTree()
    for i in range(n):
        t.append(i.to_bytes(4, "big"))
    return t


def test_empty_root():
    assert MerkleTree().root() == EMPTY_ROOT


def test_certificate_transparency_vectors():
    t = MerkleTree()
    for i, leaf in enumerate(CT_LEAVES):
        t.append(leaf)
        assert t.root().hex() == CT_ROOTS[i]
    for size in range(1, 9):
        assert t.root(size).hex() == CT_ROOTS[size - 1]


@given(st.lists(st.binary(max_size=8), max_size=70))
def test_root_matches_reference(leaves):
    t = MerkleTree()
    for leaf in leaves:
        t.append(leaf)
    assert t.root() == reference_root(leaves)


def test_all_inclusion_proofs_small_trees():
    t = build(40)
    for size in range(1, 41):
        root = t.root(size)
        for i in range(size):
            proof = t.inclusion_proof(i, size)
            assert verify_inclusion(t.leaf(i), i, size, proof, root)
            assert not verify_inclusion(t.leaf(i), i, size, proof, b"\x00" * 32)
            if i + 1 < size:
                assert not verify_inclusion(t.leaf(i), i + 1, size, proof, root)


def test_all_consistency_proofs_small_trees():
    t = build(40)
    for new in range(0, 41):
        for old in range(0, new + 1):
            proof = t.consistency_proof(old, new)
            assert verify_consistency(old, new, t.root(old), t.root(new), proof)
            if 0 < old < new:
                assert not verify_consistency(old, new, t.root(old), b"\x01" * 32, proof)
                assert not verify_consistency(old, new, b"\x01" * 32, t.root(new), proof)


@settings(max_examples=300)
@given(st.integers(2, 2000).flatmap(lambda n: st.tuples(st.just(n), st.integers(1, n - 1))),
       st.data())
def test_tampered_proof_element_is_rejected(sizes, data):
    new, old = sizes
    t = build(new)
    proof = t.consistency_proof(old, new)
    if not proof:
        return
    j = data.draw(st.integers(0, len(proof) - 1))
    forged = list(proof)
    forged[j] = bytes(b ^ 0xFF for b in forged[j])
    assert not verify_consistency(old, new, t.root(old), t.root(new), forged)


def test_rewritten_history_breaks_consistency():
    honest = build(20)
    rewritten = MerkleTree()
    for i in range(20):
        rewritten.append(b"evil" if i == 7 else i.to_bytes(4, "big"))
    proof = rewritten.consistency_proof(10, 20)
    assert not verify_consistency(10, 20, honest.root(10), rewritten.root(20), proof)


def test_large_tree_is_fast():
    t = build(50_000)
    assert len(t.inclusion_proof(12_345)) <= 16
    assert verify_inclusion(t.leaf(12_345), 12_345, t.size, t.inclusion_proof(12_345), t.root())


def test_consistency_from_empty_needs_empty_root():
    from flagtrail.ledger.merkle import EMPTY_ROOT

    assert not verify_consistency(0, 0, b"\x07" * 32, b"\x07" * 32, [])
    assert verify_consistency(0, 0, EMPTY_ROOT, EMPTY_ROOT, [])
