import json

import pytest
from hypothesis import given
from hypothesis import strategies as st

from flagtrail.ledger.canonical import canonicalize
from flagtrail.ledger.note import Checkpoint, Signer, Verifier, open_note, sign_note, verify_note


# -- RFC 8785 ---------------------------------------------------------------

def test_rfc8785_key_order_and_whitespace():
    assert canonicalize({"b": 1, "a": [True, None, "x"]}) == b'{"a":[true,null,"x"],"b":1}'


def test_rfc8785_utf16_key_sorting():
    # RFC 8785 section 3.2.3 example: sorted by UTF-16 code units.
    obj = {"€": "Euro Sign", "\r": "Carriage Return", "דּ": "Hebrew Letter Dalet With Dagesh",
           "1": "One", "\U0001f600": "Emoji: Grinning Face", "\u0080": "Control", "ö": "Latin Small Letter O With Diaeresis"}
    keys = list(json.loads(canonicalize(obj)))
    assert keys == ["\r", "1", "\u0080", "ö", "€", "\U0001f600", "דּ"]


@pytest.mark.parametrize("value,expected", [
    (0.0, "0"), (-0.0, "0"), (1.0, "1"), (100.0, "100"), (1.5, "1.5"), (-2.25, "-2.25"),
    (1e21, "1e+21"), (1e20, "100000000000000000000"), (1e-6, "0.000001"), (1e-7, "1e-7"),
    (123456789012345680000.0, "123456789012345680000"), (4.5e-10, "4.5e-10"),
    (0.1 + 0.2, "0.30000000000000004"), (5e-324, "5e-324"), (1.7976931348623157e308, "1.7976931348623157e+308"),
])
def test_rfc8785_numbers(value, expected):
    assert canonicalize(value).decode() == expected


def test_rfc8785_string_escapes():
    assert canonicalize("€$\u000f\nA'B\"\\\\\"/") == b'"\xe2\x82\xac$\\u000f\\nA\'B\\"\\\\\\\\\\"/"'


def test_rejects_non_json():
    for bad in (float("nan"), float("inf"), {1: "x"}, object(), 2**53 + 1):
        with pytest.raises((TypeError, ValueError)):
            canonicalize(bad)


json_values = st.recursive(
    st.none() | st.booleans() | st.integers(-(2**53) + 1, 2**53 - 1)
    | st.floats(allow_nan=False, allow_infinity=False) | st.text(),
    lambda inner: st.lists(inner, max_size=4) | st.dictionaries(st.text(), inner, max_size=4),
    max_leaves=20,
)


@given(json_values)
def test_canonical_roundtrip_is_stable(value):
    once = canonicalize(value)
    assert canonicalize(json.loads(once)) == once


# -- C2SP signed notes --------------------------------------------------------

# Test vector from Go's golang.org/x/mod/sumdb/note documentation.
NEUMANN_VKEY = "PeterNeumann+c74f20a3+ARpc2QcUPDhMQegwxbzhKqiBfsVkmqq/LDE4izWy10TW"
NEUMANN_SKEY = "PRIVATE+KEY+PeterNeumann+c74f20a3+AYEKFALVFGyNhPJEMzD1QIDr+Y7hfZx09iUvxdXHKDFz"
NEUMANN_NOTE = (
    "If you think cryptography is the answer to your problem,\n"
    "then you don't know what your problem is.\n"
    "\n"
    "— PeterNeumann x08go/ZJkuBS9UG/SffcvIAQxVBtiFupLLr8pAcElZInNIuGUgYN1FFYC2pZSNXgKvqfqdngotpRZb6KE6RyyBwJnAM=\n"
)


def test_go_sumdb_note_vector_verifies():
    v = Verifier.parse(NEUMANN_VKEY)
    text, good = verify_note(NEUMANN_NOTE, v)
    assert good == [v]
    assert text.startswith("If you think")
    s = Signer.parse(NEUMANN_SKEY)
    assert s.verifier().encode() == NEUMANN_VKEY
    assert s.encode() == NEUMANN_SKEY
    # Ed25519 is deterministic, so we reproduce Go's exact signature.
    assert sign_note(text, s) == NEUMANN_NOTE


def test_note_tampering_and_wrong_key():
    s, other = Signer.generate("alice"), Signer.generate("alice")
    note = sign_note("hello\nworld\n", s)
    assert verify_note(note, s.verifier())[1]
    assert not verify_note(note, other.verifier())[1]
    assert not verify_note(note.replace("world", "w0rld"), s.verifier())[1]


def test_multiple_signatures_and_key_roundtrip():
    a, b = Signer.generate("log"), Signer.generate("witness")
    note = sign_note("x\n", a, b)
    assert len(open_note(note)[1]) == 2
    assert verify_note(note, Verifier.parse(b.verifier().encode()))[1]
    assert Signer.parse(a.encode()).verifier() == a.verifier()


def test_checkpoint_roundtrip():
    s = Signer.generate("flagtrail")
    cp = Checkpoint("example.com/log", 42, bytes(range(32)))
    signed = cp.sign(s)
    assert signed.splitlines()[:3] == ["example.com/log", "42", "AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8="]
    assert Checkpoint.verify(signed, s.verifier()) == cp
    with pytest.raises(ValueError):
        Checkpoint.verify(signed, Signer.generate("flagtrail").verifier())


@pytest.mark.parametrize("name", ["", "has space", "a+b"])
def test_bad_key_names(name):
    with pytest.raises(ValueError):
        Signer.generate(name)
