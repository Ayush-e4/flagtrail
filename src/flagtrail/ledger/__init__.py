"""flagtrail.ledger: a tamper-evident, append-only log.

RFC 9162 Merkle tree, C2SP signed checkpoints (Ed25519), RFC 8785 canonical
JSON, and anchors that keep copies of every checkpoint out of reach of
whoever controls the database.
"""

from . import disclose
from .anchors import (
    Anchor,
    AnchorRecord,
    AnchorUnavailable,
    DirectoryAnchor,
    GitAnchor,
    WebhookAnchor,
)
from .audit import Finding, Report, audit
from .canonical import canonicalize
from .entry import Entry
from .log import Ledger, TamperDetected
from .merkle import MerkleTree, verify_consistency, verify_inclusion
from .note import Checkpoint, Signer, Verifier
from .proofs import (
    ProofError,
    consistency_bundle,
    inclusion_bundle,
    verify_consistency_bundle,
    verify_inclusion_bundle,
)
from .store import SQLiteStore
from .witness_file import WitnessFile

__all__ = [
    "Anchor", "AnchorRecord", "AnchorUnavailable", "Checkpoint", "DirectoryAnchor", "Entry",
    "Finding", "GitAnchor", "Ledger", "MerkleTree", "ProofError", "Report", "SQLiteStore", "Signer",
    "TamperDetected", "Verifier", "WebhookAnchor", "WitnessFile", "audit", "canonicalize",
    "consistency_bundle", "disclose", "inclusion_bundle", "verify_consistency",
    "verify_consistency_bundle", "verify_inclusion", "verify_inclusion_bundle",
]
