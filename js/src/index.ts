/**
 * flagtrail: verify tamper-evident audit-log proofs for self-hosted Flagsmith.
 *
 * Works in Node.js (>= 18) and in browsers; no network access, no Node built-ins.
 * The wire format is specified in docs/SPEC.md of the flagtrail repository.
 */

export { canonicalize, canonicalizeBytes, type JsonValue } from "./canonical.js";
export {
  EMPTY_ROOT,
  HASH_SIZE,
  leafHash,
  nodeHash,
  rootFromLeaves,
  verifyConsistency,
  verifyInclusion,
} from "./merkle.js";
export {
  ALG_ED25519,
  encodeVerifierKey,
  keyId,
  openNote,
  parseVerifierKey,
  toVerifierKeys,
  verifyNote,
  type NoteSignature,
  type OpenedNote,
  type VerifiedNote,
  type VerifierInput,
  type VerifierKey,
} from "./note.js";
export {
  encodeCheckpoint,
  parseCheckpoint,
  verifyCheckpoint,
  type Checkpoint,
  type VerifiedCheckpoint,
} from "./checkpoint.js";
export {
  CONSISTENCY_FORMAT,
  INCLUSION_FORMAT,
  verifyBundle,
  verifyConsistencyBundle,
  verifyInclusionBundle,
  type ConsistencyBundle,
  type ConsistencyResult,
  type InclusionBundle,
  type InclusionResult,
  type VerifyOptions,
} from "./bundles.js";
export { openView, disclosureDigest, SALT_BYTES, type Redaction } from "./disclose.js";
export {
  ATTESTATION_FORMAT,
  MAX_ATTESTED_ENTRIES,
  trailTime,
  verifyAttestation,
  type AttestationExpectation,
  type AttestationResult,
  type TimelinePoint,
} from "./attest.js";
export {
  BLAST_FORMAT,
  MAX_BLAST_IDENTITIES,
  microseconds,
  verifyBlast,
  type BlastCount,
  type BlastExpectation,
  type BlastOutcome,
  type BlastPeriod,
  type BlastResult,
} from "./blast.js";
export {
  COMPLIANCE_FORMAT,
  MAX_COMPLIANCE_PARTS,
  MAX_GAP_US,
  verifyCompliance,
  type Attribution,
  type ComplianceChange,
  type ComplianceControl,
  type ComplianceException,
  type ComplianceExpectation,
  type ComplianceGap,
  type ComplianceResult,
  type ComplianceSummary,
} from "./compliance.js";
export { describeCompliance } from "./compliance-cli.js";
export {
  EXPERIMENT_FORMAT,
  verifyExperiment,
  type ExperimentEvent,
  type ExperimentExpectation,
  type ExperimentResult,
  type Served,
} from "./experiment.js";
export { EXPLANATION, type ExplainedChange, type Explanation } from "./postmortem-explain.js";
export {
  POSTMORTEM_FORMAT,
  SETTLE_SECONDS,
  verifyPostmortem,
  type PostmortemAlert,
  type PostmortemChange,
  type PostmortemExpectation,
  type PostmortemReport,
  type PostmortemResult,
  type PostmortemSummary,
} from "./postmortem.js";
export {
  RECEIPT_FORMAT,
  verifyReceipt,
  type ReceiptExpectation,
  type ReceiptIdentity,
  type ReceiptResult,
  type ServedPoint,
} from "./receipt.js";
export { evaluate as evaluateFlag, hashedPercentage, type Context as EvaluationContext, type FlagResult } from "./engine.js";
export { vrfVerify } from "./vrf.js";
export { witnessCheckpoint, type WitnessCode, type WitnessInput, type WitnessResult } from "./witness.js";
export { decodeBase64, decodeHex, encodeBase64, encodeHex } from "./encoding.js";
export { CanonicalizationError, FlagtrailError, NoteError, ProofError, type ErrorCode } from "./errors.js";
