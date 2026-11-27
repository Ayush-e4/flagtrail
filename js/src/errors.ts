/** Error types. Every error this package throws on bad input is a FlagtrailError. */

export type ErrorCode =
  | "MALFORMED_KEY"
  | "MALFORMED_NOTE"
  | "MALFORMED_CHECKPOINT"
  | "UNTRUSTED_CHECKPOINT"
  | "NOT_CANONICALIZABLE"
  | "MALFORMED_BUNDLE"
  | "UNSUPPORTED_FORMAT"
  | "NON_CANONICAL_ENTRY"
  | "INDEX_MISMATCH"
  | "ORIGIN_MISMATCH"
  | "INCLUSION_FAILED"
  | "CONSISTENCY_FAILED"
  | "DISCLOSURE_REJECTED"
  | "ATTESTATION_REJECTED"
  | "EXPERIMENT_REJECTED"
  | "RECEIPT_REJECTED"
  | "POSTMORTEM_REJECTED"
  | "BLAST_REJECTED"
  | "COMPLIANCE_REJECTED";

export class FlagtrailError extends Error {
  readonly code: ErrorCode;

  constructor(code: ErrorCode, message: string, options?: { cause?: unknown }) {
    super(message, options);
    this.code = code;
    this.name = new.target.name;
  }
}

/** A verifier key, signed note or checkpoint is malformed or untrusted. */
export class NoteError extends FlagtrailError {}

/** A value cannot be encoded as RFC 8785 canonical JSON. */
export class CanonicalizationError extends FlagtrailError {
  constructor(message: string) {
    super("NOT_CANONICALIZABLE", message);
  }
}

/** A proof bundle is malformed or does not verify. */
export class ProofError extends FlagtrailError {}
