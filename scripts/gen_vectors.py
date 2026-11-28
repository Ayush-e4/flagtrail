"""Generate cross-language test vectors into tests/vectors/ (deterministic)."""

import json
import tempfile
from pathlib import Path

from flagtrail.ledger import Ledger, Signer, consistency_bundle, inclusion_bundle
from flagtrail.ledger.canonical import canonicalize

OUT = Path(__file__).resolve().parent.parent / "tests" / "vectors"


def _save(name: str, vectors: object) -> None:
    """LF line endings and UTF-8 on every OS, so the files are the same bytes everywhere."""
    text = json.dumps(vectors, indent=2, ensure_ascii=False) + "\n"
    (OUT / f"{name}.json").write_text(text, encoding="utf-8", newline="")


def deterministic_signer() -> Signer:
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
    from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

    from flagtrail.ledger.note import key_id

    priv = Ed25519PrivateKey.from_private_bytes(bytes(range(32)))
    pub = priv.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)
    return Signer("flagtrail-vectors", key_id("flagtrail-vectors", pub), priv)


def main() -> None:
    OUT.mkdir(parents=True, exist_ok=True)
    signer = deterministic_signer()
    with tempfile.TemporaryDirectory() as tmp:
        ledger = Ledger.open(Path(tmp) / "v.db", origin="vectors.flagtrail.dev/v1", signer=signer,
                             format_version=1)
        for i in range(7):
            ledger.append("flag.updated", {"flag": f"f{i}", "enabled": i % 2 == 0, "n": i * 1.5},
                          at=f"2026-11-26T00:00:0{i}.000000Z")
            ledger.checkpoint()
        checkpoints = [n for _, n in ledger.store.checkpoints()]
        vectors = {
            "verifier": signer.verifier().encode(),
            "signer": signer.encode(),
            "origin": ledger.origin,
            "entries": [r.body.decode() for r in ledger.store.rows()],
            "roots": [ledger.root(s).hex() for s in range(ledger.size + 1)],
            "checkpoints": checkpoints,
            "inclusion": [inclusion_bundle(ledger, i) for i in range(ledger.size)],
            "consistency": [consistency_bundle(ledger, checkpoints[i]) for i in range(len(checkpoints))],
        }
        ledger.close()
    _save("ledger", vectors)
    canon = [{"input": v, "canonical": canonicalize(v).decode()} for v in [
        {"b": 1, "a": [True, None, "x"]}, 1e21, 1e-7, 0.1 + 0.2, -0.0, 100.0, "€\n\"\\",
        {"€": 1, "\r": 2, "1": 3, "\U0001f600": 4, "\u0080": 5, "ö": 6, "דּ": 7},
    ]]
    _save("canonical", canon)
    from gen_vectors_v2 import disclosure_vectors
    with tempfile.TemporaryDirectory() as tmp:
        v2 = disclosure_vectors(signer, Path(tmp))
    _save("disclosure", v2)
    from gen_vectors_exp import experiment_vectors
    with tempfile.TemporaryDirectory() as tmp:
        exp = experiment_vectors(signer, Path(tmp))
    _save("experiment", exp)
    from gen_vectors_receipt import receipt_vectors
    with tempfile.TemporaryDirectory() as tmp:
        rec = receipt_vectors(signer, Path(tmp))
    _save("receipt", rec)
    from gen_vectors_pm import postmortem_vectors
    with tempfile.TemporaryDirectory() as tmp:
        pm = postmortem_vectors(signer, Path(tmp))
    _save("postmortem", pm)
    from gen_vectors_explain import explanation_vectors
    with tempfile.TemporaryDirectory() as tmp:
        ex = explanation_vectors(signer, Path(tmp))
    _save("explanation", ex)
    from gen_vectors_blast import blast_vectors
    with tempfile.TemporaryDirectory() as tmp:
        br = blast_vectors(signer, Path(tmp))
    _save("blast", br)
    from gen_vectors_compliance import compliance_vectors
    with tempfile.TemporaryDirectory() as tmp:
        co = compliance_vectors(signer, Path(tmp))
    _save("compliance", co)
    print(f"wrote vectors to {OUT}")


if __name__ == "__main__":
    main()
