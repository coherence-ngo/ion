import type {
  Core01ReconstructionRequest,
  Core01ReconstructionResult,
  Custody02Draft,
  Custody02ReconstructionResult,
  Custody02SigningReview,
  DevNamespace02Draft,
  DevNamespace02ReconstructionResult,
  DevNamespace02SigningReview,
  DevNamespace03Draft,
  DevNamespace03ReconstructionResult,
  DevNamespace03SigningReview,
  EventVerificationResult,
  EventVerifyRequest,
  IonSdk,
  IonWasmBinding,
  Moderation02Draft,
  Moderation02ReconstructionResult,
  Moderation02SigningReview,
  ProfileReferenceInspectionRequest,
  ProfileReferenceInspectionResult,
  ProfileReconstructionRequest,
  ProfileReconstructionResult,
  ProfileSignRequest,
  ProfileSignedEvent,
  SubjectReference,
  TypedReference,
} from "./types.ts";

export type {
  Core01EventResult,
  Core01ReconstructionRequest,
  Core01ReconstructionResult,
  Core01SubjectStatus,
  Custody02AuditOutcome,
  Custody02AuditProjection,
  Custody02Body,
  Custody02DeliveryClass,
  Custody02Draft,
  Custody02EventResult,
  Custody02FundingKind,
  Custody02Kind,
  Custody02ObjectKind,
  Custody02ProviderBindingInput,
  Custody02Reason,
  Custody02ReceiptProjection,
  Custody02ReconstructionResult,
  Custody02ReleaseReason,
  Custody02RepairProjection,
  Custody02RequestProjection,
  Custody02SigningReview,
  DevNamespace02Action,
  DevNamespace02Body,
  DevNamespace02Draft,
  DevNamespace02EventResult,
  DevNamespace02Kind,
  DevNamespace02Reason,
  DevNamespace02ReconstructionResult,
  DevNamespace02SigningReview,
  DevNamespace03Action,
  DevNamespace03Body,
  DevNamespace03ConstitutionProjection,
  DevNamespace03ControllerProjection,
  DevNamespace03Draft,
  DevNamespace03EventResult,
  DevNamespace03ExerciseProjection,
  DevNamespace03GrantProjection,
  DevNamespace03Kind,
  DevNamespace03Reason,
  DevNamespace03ReconstructionResult,
  DevNamespace03SigningReview,
  Moderation02Action,
  Moderation02AppealProjection,
  Moderation02AttestationProjection,
  Moderation02AuthorityScope,
  Moderation02Body,
  Moderation02Category,
  Moderation02Comparator,
  Moderation02Condition,
  Moderation02DecisionProjection,
  Moderation02Draft,
  Moderation02EventResult,
  Moderation02Kind,
  Moderation02MissingProcedure,
  Moderation02PolicyProjection,
  Moderation02Reason,
  Moderation02ReconstructionResult,
  Moderation02ReviewProjection,
  Moderation02Rule,
  Moderation02Score,
  Moderation02SigningReview,
  ProfileObjectReference,
  ProfileObjectReferenceKind,
  ProfileOpaqueDigestReference,
  ProfileOpaqueDigestRelation,
  ProfileProviderReference,
  ProfileReferenceInspectionProfile,
  ProfileReferenceInspectionRequest,
  ProfileReferenceInspectionResult,
  ProfileSemanticEventReference,
  ProfileSemanticEventRelation,
  DigestHex,
  EvidenceViewIdentifier,
  EventInput,
  EventVerificationResult,
  EventVerifyRequest,
  IonSdk,
  OperationLimitations,
  PrimaryVerdict,
  Disposition,
  ProfileReconstructionRequest,
  ProfileReconstructionResult,
  ProfileSignRequest,
  ProfileSignedEvent,
  SupportedProfile,
  SubjectReference,
  VerificationReason,
  VerificationReasonCode,
} from "./types.ts";

/** Core's semantic aggregate-input limit for one Gate 1 request. */
export const GATE1_MAXIMUM_AGGREGATE_INPUT_BYTES = 16_777_216;
/**
 * SDK host ceiling. One byte beyond Core's limit is admitted so Core can emit
 * the protocol `SYNTAX.BOUND_EXCEEDED` result; larger input is rejected before
 * any WASM allocation or copy.
 */
export const ION_SDK_MAXIMUM_EVENT_INPUT_BYTES = 16_777_217;
export const CORE01_MAXIMUM_INPUT_OBJECTS = 1_024;
export const PROFILE_MAXIMUM_INPUT_OBJECTS = 256;
export const PROFILE_MAXIMUM_AGGREGATE_INPUT_BYTES = 2_097_152;
export const CUSTODY_02_MAXIMUM_PROVIDER_BINDINGS = 32;
export const CUSTODY_02_MAXIMUM_PROVIDER_EVIDENCE_BYTES = 65_536;
export const CUSTODY_02_INDEPENDENCE_LIMITATION =
  "Distinct provider identities and disclosures do not cryptographically prove distinct organisations.";
export const DEV_NAMESPACE_02_REQUIRED_LABEL =
  "Development or founder-controlled namespace. Not Ion Democratic Community Profile conformant.";
export const DEV_NAMESPACE_03_REQUIRED_LABEL = DEV_NAMESPACE_02_REQUIRED_LABEL;

const SUPPORTED_PROFILES = new Set([
  "ion.dev-namespace@0.2",
  "ion.dev-namespace@0.3",
  "ion.moderation@0.2",
  "ion.custody@0.2",
]);
const REFERENCE_INSPECTION_PROFILES = new Set([
  "ion.core@0.0",
  "ion.core@0.1",
  "ion.moderation@0.2",
  "ion.custody@0.2",
]);
const REFERENCE_OBJECT_KINDS = new Set(["event", "blob", "dependency_typed"]);
const REFERENCE_SEMANTIC_RELATIONS = new Set([
  "accepted_device_head", "appealed_decision", "attestation", "audited_receipt",
  "availability_request", "avatar_manifest", "classified_target", "decision_target",
  "delegation", "expected_current", "expected_previous_profile", "failed_audit",
  "image_manifest", "policy", "previous_release", "released_receipt", "replacement",
  "replacement_receipt", "requested_event_object", "reviewed_appeal", "reviewed_decision",
  "surviving_receipt",
]);
const REFERENCE_OBJECT_RELATIONS = new Set(["custodied_object", "image_blob"]);
const REFERENCE_PROVIDER_RELATIONS = new Set([
  "audited_custodian", "auditor_provider", "receipt_provider", "release_provider",
  "repair_coordinator",
]);
const REFERENCE_OPAQUE_RELATIONS = new Set([
  "appeal_statement", "challenge_nonce", "classification_evidence", "delegation_scope",
  "funding_reference", "identity_nonce", "inference_settings", "record_key", "record_nonce",
  "release_artifact", "request_nonce", "rotation_nonce", "source_tree", "sponsor_or_contract",
]);
const REFERENCE_INSPECTION_KINDS: Readonly<Record<string, ReadonlySet<string>>> = {
  "ion.core@0.0": new Set(["identity.genesis", "key.delegate"]),
  "ion.core@0.1": new Set([
    "profile.update", "content.text.publish", "content.image.manifest", "content.supersede",
    "content.retract", "key.revoke", "key.rotate", "software.release",
  ]),
  "ion.moderation@0.2": new Set([
    "classification.attest", "policy.publish", "policy.decision", "appeal.submit",
    "review.decision",
  ]),
  "ion.custody@0.2": new Set([
    "availability.request", "custody.receipt", "custody.audit", "custody.release",
    "custody.repair",
  ]),
};
const DEV_NAMESPACE_02_ACTIONS = new Set(["participate", "publish", "moderate", "sponsor"]);
const DEV_NAMESPACE_03_ACTION_ORDER = ["participate", "publish", "moderate", "sponsor"] as const;
const DEV_NAMESPACE_03_ACTIONS = new Set(DEV_NAMESPACE_03_ACTION_ORDER);
const DEV_NAMESPACE_03_KINDS = new Set([
  "namespace.genesis", "namespace.amend", "namespace.controller-succeed",
  "capability.grant", "capability.revoke", "capability.exercise",
]);
const DEV_NAMESPACE_03_REASONS = new Set([
  "applied", "duplicate_bytes", "invalid_event", "core_authority_missing",
  "core_authority_revoked", "signer_predecessor_missing", "signer_chain_conflict",
  "foreign_namespace", "dedicated_key_reused", "controller_mismatch",
  "controller_state_missing", "controller_state_stale", "controller_state_conflict",
  "controller_acceptance_invalid", "constitution_missing", "constitution_conflict",
  "capability_missing", "capability_mismatch", "attenuation_action_expanded",
  "attenuation_scope_expanded", "attenuation_depth_expanded", "attenuation_expiry_expanded",
  "expiry_unverified", "capability_revoked",
]);
const DEV_NAMESPACE_02_KINDS = new Set([
  "namespace.genesis",
  "namespace.amend",
  "capability.grant",
  "capability.revoke",
  "capability.exercise",
]);
const DEV_NAMESPACE_02_REASONS = new Set([
  "applied",
  "duplicate_bytes",
  "invalid_event",
  "core_authority_missing",
  "core_authority_revoked",
  "signer_predecessor_missing",
  "signer_chain_conflict",
  "foreign_namespace",
  "controller_mismatch",
  "constitution_conflict",
  "capability_missing",
  "capability_mismatch",
  "capability_revoked",
]);
const MODERATION_02_KINDS = new Set([
  "classification.attest",
  "policy.publish",
  "policy.decision",
  "appeal.submit",
  "review.decision",
]);
const MODERATION_02_CATEGORIES = new Set([
  "graphic_injury",
  "personal_address",
  "targeted_threat",
  "documentary_context",
]);
const MODERATION_02_CATEGORY_ORDER = [
  "graphic_injury",
  "personal_address",
  "targeted_threat",
  "documentary_context",
] as const;
const MODERATION_02_COMPARATORS = new Set(["at_least", "less_than"]);
const MODERATION_02_ACTIONS = new Set(["accept", "label", "quarantine", "escalate", "refuse"]);
const MODERATION_02_AUTHORITY_SCOPES = new Set([
  "none",
  "signer_attribution",
  "issuer_policy_declaration",
  "deterministic_issuer_decision",
]);
const MODERATION_02_MISSING_PROCEDURES = new Set([
  "appeal_eligibility",
  "reviewer_eligibility",
]);
const MODERATION_02_REASONS = new Set([
  "applied",
  "duplicate_bytes",
  "invalid_event",
  "core_authority_missing",
  "core_authority_revoked",
  "core_authority_expiring_unsupported",
  "signer_predecessor_missing",
  "signer_chain_conflict",
  "dependency_missing",
  "dependency_conflict",
  "policy_issuer_mismatch",
  "evaluation_mismatch",
  "appeal_eligibility_unestablished",
  "reviewer_eligibility_unestablished",
]);
const CUSTODY_02_KINDS = new Set([
  "availability.request",
  "custody.receipt",
  "custody.audit",
  "custody.release",
  "custody.repair",
]);
const CUSTODY_02_OBJECT_KINDS = new Set(["event", "blob"]);
const CUSTODY_02_DELIVERY_CLASSES = new Set(["preserve_only", "direct_reference"]);
const CUSTODY_02_FUNDING_KINDS = new Set(["provider", "user", "sponsor", "donated", "quota"]);
const CUSTODY_02_AUDIT_OUTCOMES = new Set(["passed", "failed"]);
const CUSTODY_02_RELEASE_REASONS = new Set(["requested", "term_ended", "provider_policy"]);
const CUSTODY_02_MAXIMUM_OBJECT_BYTES = 10_485_760;
const CUSTODY_02_MAXIMUM_RETENTION_MS = 315_360_000_000;
const CUSTODY_02_MAXIMUM_REPLICAS = 8;
const CUSTODY_02_REASONS = new Set([
  "applied",
  "duplicate_bytes",
  "invalid_event",
  "core_authority_missing",
  "core_authority_revoked",
  "provider_binding_missing",
  "provider_binding_mismatch",
  "signer_predecessor_missing",
  "signer_chain_conflict",
  "dependency_missing",
  "request_mismatch",
  "receipt_mismatch",
  "audit_mismatch",
  "release_mismatch",
  "repair_mismatch",
]);

export type IonSdkErrorCode =
  | "INVALID_BINDING"
  | "INVALID_REQUEST"
  | "INVALID_OPERATION"
  | "INVALID_REQUEST_LABEL"
  | "INVALID_INPUT_LABEL"
  | "INVALID_EVENT_BYTES"
  | "EVENT_BYTES_BOUND_EXCEEDED"
  | "INPUT_COUNT_BOUND_EXCEEDED"
  | "AGGREGATE_BYTES_BOUND_EXCEEDED"
  | "INVALID_EVIDENCE_VIEW_ID"
  | "WASM_EXECUTION_FAILED"
  | "INVALID_WASM_RESULT";

export class IonSdkError extends Error {
  readonly code: IonSdkErrorCode;

  constructor(code: IonSdkErrorCode, message: string, options?: ErrorOptions) {
    super(message, options);
    this.name = "IonSdkError";
    this.code = code;
  }
}

const RESULT_KEYS = [
  "schema_version",
  "taxonomy_version",
  "verification_operation",
  "subject",
  "protocol_version",
  "computed_identifiers",
  "primary_verdict",
  "primary_reason_code",
  "reasons",
  "syntax",
  "cryptography",
  "semantics",
  "observation",
  "authority",
  "state",
  "disposition",
  "evidence",
  "operation_limitations",
] as const;

const REASON_CODES = new Set([
  "ION.VERIFY.SYNTAX.BOUND_EXCEEDED",
  "ION.VERIFY.SYNTAX.DECODE_FAILED",
  "ION.VERIFY.SYNTAX.DUPLICATE_FIELD",
  "ION.VERIFY.SYNTAX.REQUIRED_FIELD_MISSING",
  "ION.VERIFY.SYNTAX.FIELD_TYPE_INVALID",
  "ION.VERIFY.SYNTAX.TRAILING_DATA",
  "ION.VERIFY.SYNTAX.NONCANONICAL_ENCODING",
  "ION.VERIFY.CRYPTO.SIGNATURE_INVALID",
  "ION.VERIFY.CRYPTO.SIGNATURE_INPUT_INVALID",
  "ION.VERIFY.CRYPTO.IDENTIFIER_MISMATCH",
  "ION.VERIFY.CRYPTO.DIGEST_MISMATCH",
  "ION.VERIFY.CRYPTO.ALGORITHM_UNSUPPORTED",
  "ION.VERIFY.CRYPTO.ALGORITHM_FORBIDDEN",
  "ION.VERIFY.SEMANTICS.SCHEMA_INVALID",
  "ION.VERIFY.SEMANTICS.PROTOCOL_VERSION_UNSUPPORTED",
  "ION.VERIFY.SEMANTICS.EVENT_KIND_UNSUPPORTED",
  "ION.VERIFY.SEMANTICS.CRITICAL_EXTENSION_UNSUPPORTED",
  "ION.VERIFY.SEMANTICS.OPTIONAL_EXTENSION_PRESERVED",
  "ION.VERIFY.SEMANTICS.PROFILE_UNSUPPORTED",
  "ION.VERIFY.SEMANTICS.UNKNOWN_AUTHORITY_FORBIDDEN",
  "ION.VERIFY.SEMANTICS.SIGNER_SEQUENCE_INVALID",
  "ION.VERIFY.SEMANTICS.SIGNER_PREVIOUS_INVALID",
  "ION.VERIFY.SEMANTICS.DELEGATION_INVALID",
  "ION.VERIFY.OBSERVATION.REQUIRED_EVIDENCE_MISSING",
  "ION.VERIFY.OBSERVATION.EVIDENCE_INVALID",
  "ION.VERIFY.OBSERVATION.EFFECTIVE_TIME_UNRESOLVED",
  "ION.VERIFY.EVIDENCE.REFERENCE_MISSING",
  "ION.VERIFY.EVIDENCE.REFERENCE_UNVERIFIED",
  "ION.VERIFY.AUTHORITY.PROOF_MISSING",
  "ION.VERIFY.AUTHORITY.NOT_REQUESTED",
  "ION.VERIFY.AUTHORITY.CLAIM_NON_AUTHORITATIVE",
  "ION.VERIFY.AUTHORITY.ACTION_NOT_GRANTED",
  "ION.VERIFY.AUTHORITY.SCOPE_MISMATCH",
  "ION.VERIFY.AUTHORITY.EXPIRED",
  "ION.VERIFY.AUTHORITY.REVOKED",
  "ION.VERIFY.AUTHORITY.WITHIN_SCOPE",
  "ION.VERIFY.STATE.COMPETING_HEADS",
  "ION.VERIFY.STATE.INCOMPLETE",
]);

const PRIMARY_VERDICTS = new Set([
  "malformed",
  "noncanonical",
  "unsupported_protocol_version",
  "unsupported_algorithm",
  "invalid_signature",
  "identifier_mismatch",
  "unsupported_event_kind",
  "semantic_invalid",
  "unsupported_critical_extension",
  "unsupported_profile",
  "conflicting",
  "unobserved",
  "unverified",
  "valid_non_authoritative",
  "valid_authoritative_within_scope",
]);

const DISPOSITIONS = new Set([
  "reject",
  "reject_unsupported",
  "preserve_without_semantic_claim",
  "preserve_conflict",
  "preserve_pending_evidence",
  "accept_without_authority",
  "accept_authority_within_scope",
]);

const CRYPTOGRAPHY_STATES = new Set([
  "not_evaluated",
  "invalid",
  "unsupported",
  "valid",
]);
const SYNTAX_STATES = new Set([
  "not_evaluated",
  "dispatchable",
  "malformed",
  "noncanonical",
  "canonical",
]);
const SEMANTICS_STATES = new Set([
  "not_evaluated",
  "invalid",
  "unsupported",
  "valid",
]);
const OBSERVATION_STATES = new Set([
  "not_required",
  "not_evaluated",
  "unobserved",
  "observed",
]);
const AUTHORITY_STATES = new Set([
  "not_requested",
  "not_evaluated",
  "unverified",
  "non_authoritative",
  "authoritative_within_scope",
]);
const RECONSTRUCTED_STATES = new Set([
  "not_evaluated",
  "incomplete",
  "reconstructed",
  "conflicting",
]);
const TYPED_REFERENCE_TYPES = new Set([
  "event_id",
  "identity_id",
  "key_id",
  "key_fingerprint",
  "blob_digest",
]);
const CORE01_SUBJECT_STATUSES = new Set([
  "settled",
  "conflicting",
  "unverified",
  "unsupported",
  "retracted",
  "absent",
]);

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

function hasExactKeys(value: Record<string, unknown>, expected: readonly string[]): boolean {
  const actual = Object.keys(value);
  return actual.length === expected.length && expected.every((key) => actual.includes(key));
}

function invalidResult(message: string, cause?: unknown): never {
  throw new IonSdkError(
    "INVALID_WASM_RESULT",
    `Ion WASM returned an invalid result: ${message}`,
    cause === undefined ? undefined : { cause },
  );
}

function assertRepresentableJsonNumbers(json: string): void {
  const maximum = 9_007_199_254_740_991n;
  let inString = false;
  let escaped = false;

  for (let index = 0; index < json.length; index += 1) {
    const character = json[index];
    if (inString) {
      if (escaped) {
        escaped = false;
      } else if (character === "\\") {
        escaped = true;
      } else if (character === '"') {
        inString = false;
      }
      continue;
    }
    if (character === '"') {
      inString = true;
      continue;
    }
    if (character !== "-" && (character < "0" || character > "9")) continue;

    const start = index;
    let cursor = index;
    if (json[cursor] === "-") cursor += 1;
    if (json[cursor] === "0") {
      cursor += 1;
    } else {
      if (json[cursor] < "1" || json[cursor] > "9") continue;
      while (json[cursor] >= "0" && json[cursor] <= "9") cursor += 1;
    }
    if (json[cursor] === "." || json[cursor] === "e" || json[cursor] === "E") {
      invalidResult("JSON contains a non-integer numeric token");
    }

    const token = json.slice(start, cursor);
    let integer: bigint;
    try {
      integer = BigInt(token);
    } catch (error) {
      invalidResult("JSON contains an invalid numeric token", error);
    }
    if (integer < -maximum || integer > maximum) {
      invalidResult("JSON contains an integer outside the interoperable safe range");
    }
    index = cursor - 1;
  }
}

function assertRecord(value: unknown, path: string): asserts value is Record<string, unknown> {
  if (!isRecord(value)) invalidResult(`${path} must be an object`);
}

function assertExactKeys(
  value: Record<string, unknown>,
  expected: readonly string[],
  path: string,
): void {
  if (!hasExactKeys(value, expected)) invalidResult(`${path} has an unexpected shape`);
}

function assertString(value: unknown, path: string): asserts value is string {
  if (typeof value !== "string") invalidResult(`${path} must be a string`);
}

function assertBoolean(value: unknown, path: string): asserts value is boolean {
  if (typeof value !== "boolean") invalidResult(`${path} must be a boolean`);
}

function assertEnum(value: unknown, values: ReadonlySet<string>, path: string): void {
  if (typeof value !== "string" || !values.has(value)) {
    invalidResult(`${path} is outside the current Gate 1 vocabulary`);
  }
}

function assertSafeInteger(value: unknown, path: string, minimum?: number): void {
  if (!Number.isSafeInteger(value) || (minimum !== undefined && Number(value) < minimum)) {
    invalidResult(`${path} must be an interoperable JSON safe integer`);
  }
}

function assertHex32(value: unknown, path: string): asserts value is string {
  if (typeof value !== "string" || !/^[0-9a-f]{64}$/u.test(value)) {
    invalidResult(`${path} must be 64 lowercase hexadecimal characters`);
  }
}

function assertNullableHex32(value: unknown, path: string): void {
  if (value !== null) assertHex32(value, path);
}

function assertArray(
  value: unknown,
  path: string,
  validateItem: (item: unknown, itemPath: string) => void,
): asserts value is unknown[] {
  if (!Array.isArray(value)) invalidResult(`${path} must be an array`);
  value.forEach((item, index) => validateItem(item, `${path}/${index}`));
}

function assertStringArray(value: unknown, path: string): void {
  assertArray(value, path, assertString);
}

function assertHex32Array(value: unknown, path: string): void {
  assertArray(value, path, assertHex32);
}

function assertVersionedIdentifier(value: unknown, path: string): void {
  assertRecord(value, path);
  assertExactKeys(value, ["id", "major", "minor"], path);
  assertString(value.id, `${path}/id`);
  assertSafeInteger(value.major, `${path}/major`, 0);
  assertSafeInteger(value.minor, `${path}/minor`, 0);
  if (Number(value.major) > 65_535 || Number(value.minor) > 65_535) {
    invalidResult(`${path} version components must fit unsigned 16-bit integers`);
  }
}

function assertVersionedIdentifierArray(value: unknown, path: string): void {
  assertArray(value, path, assertVersionedIdentifier);
}

function assertSubject(
  value: unknown,
  path: string,
  request: EventVerifyRequest,
): asserts value is SubjectReference {
  assertRecord(value, path);
  if (hasExactKeys(value, ["type", "hex"])) {
    assertEnum(value.type, TYPED_REFERENCE_TYPES, `${path}/type`);
    assertHex32(value.hex, `${path}/hex`);
    return;
  }
  if (hasExactKeys(value, ["fixture_input_label"])) {
    assertString(value.fixture_input_label, `${path}/fixture_input_label`);
    if (value.fixture_input_label !== request.input.label) {
      invalidResult(`${path} does not preserve the supplied input label`);
    }
    return;
  }
  if (hasExactKeys(value, ["verification_request_label"])) {
    assertString(value.verification_request_label, `${path}/verification_request_label`);
    if (value.verification_request_label !== request.requestLabel) {
      invalidResult(`${path} does not preserve the supplied request label`);
    }
    return;
  }
  invalidResult(`${path} is not a closed subject reference`);
}

function assertNullableSubject(value: unknown, path: string, request: EventVerifyRequest): void {
  if (value !== null) assertSubject(value, path, request);
}

function assertTypedReference(value: unknown, path: string): asserts value is TypedReference {
  assertRecord(value, path);
  assertExactKeys(value, ["type", "hex"], path);
  assertEnum(value.type, TYPED_REFERENCE_TYPES, `${path}/type`);
  assertHex32(value.hex, `${path}/hex`);
}

function assertTypedReferenceArray(value: unknown, path: string): void {
  assertArray(value, path, assertTypedReference);
}

function assertReason(value: unknown, path: string, request: EventVerifyRequest): void {
  assertRecord(value, path);
  assertExactKeys(value, ["code", "subject", "path"], path);
  assertEnum(value.code, REASON_CODES, `${path}/code`);
  assertNullableSubject(value.subject, `${path}/subject`, request);
  if (value.path !== null) assertString(value.path, `${path}/path`);
}

function assertDeclaredVersions(value: unknown, path: string): void {
  assertRecord(value, path);
  assertExactKeys(value, ["wire", "profiles"], path);
  if (value.wire !== null) {
    assertRecord(value.wire, `${path}/wire`);
    assertExactKeys(value.wire, ["major", "minor"], `${path}/wire`);
    assertSafeInteger(value.wire.major, `${path}/wire/major`, 0);
    assertSafeInteger(value.wire.minor, `${path}/wire/minor`, 0);
    if (Number(value.wire.major) > 65_535 || Number(value.wire.minor) > 65_535) {
      invalidResult(`${path}/wire version components must fit unsigned 16-bit integers`);
    }
  }
  assertVersionedIdentifierArray(value.profiles, `${path}/profiles`);
}

function assertComputedIdentifiers(value: unknown, path: string): void {
  assertRecord(value, path);
  assertExactKeys(
    value,
    ["event_id", "identity_id", "key_id", "key_fingerprint", "blob_digest"],
    path,
  );
  for (const key of ["event_id", "identity_id", "key_id", "key_fingerprint", "blob_digest"]) {
    assertNullableHex32(value[key], `${path}/${key}`);
  }
}

function assertCryptography(value: unknown, path: string, request: EventVerifyRequest): void {
  assertRecord(value, path);
  assertExactKeys(value, ["state", "identifier", "digest", "algorithm", "signature"], path);
  assertEnum(value.state, CRYPTOGRAPHY_STATES, `${path}/state`);

  assertRecord(value.identifier, `${path}/identifier`);
  assertExactKeys(value.identifier, ["state", "claimed", "computed"], `${path}/identifier`);
  assertEnum(value.identifier.state, CRYPTOGRAPHY_STATES, `${path}/identifier/state`);
  if (value.identifier.claimed !== null) {
    assertTypedReference(value.identifier.claimed, `${path}/identifier/claimed`);
    if (value.identifier.claimed.type !== "event_id") {
      invalidResult(`${path}/identifier/claimed must be an EventId reference`);
    }
  }
  assertNullableSubject(value.identifier.computed, `${path}/identifier/computed`, request);

  assertRecord(value.digest, `${path}/digest`);
  assertExactKeys(value.digest, ["state", "claimed", "computed"], `${path}/digest`);
  assertEnum(value.digest.state, CRYPTOGRAPHY_STATES, `${path}/digest/state`);
  assertNullableHex32(value.digest.claimed, `${path}/digest/claimed`);
  assertNullableHex32(value.digest.computed, `${path}/digest/computed`);

  assertRecord(value.algorithm, `${path}/algorithm`);
  assertExactKeys(value.algorithm, ["state", "cose_algorithm"], `${path}/algorithm`);
  assertEnum(value.algorithm.state, CRYPTOGRAPHY_STATES, `${path}/algorithm/state`);
  if (value.algorithm.cose_algorithm !== null) {
    assertSafeInteger(value.algorithm.cose_algorithm, `${path}/algorithm/cose_algorithm`);
  }

  assertRecord(value.signature, `${path}/signature`);
  assertExactKeys(value.signature, ["state"], `${path}/signature`);
  assertEnum(value.signature.state, CRYPTOGRAPHY_STATES, `${path}/signature/state`);
}

function assertSemantics(value: unknown, path: string): void {
  assertRecord(value, path);
  assertExactKeys(
    value,
    [
      "state",
      "profile",
      "unsupported_profiles",
      "preserved_optional_extensions",
      "rejected_critical_extensions",
    ],
    path,
  );
  assertEnum(value.state, SEMANTICS_STATES, `${path}/state`);
  if (value.profile !== null) assertVersionedIdentifier(value.profile, `${path}/profile`);
  assertVersionedIdentifierArray(value.unsupported_profiles, `${path}/unsupported_profiles`);
  assertVersionedIdentifierArray(
    value.preserved_optional_extensions,
    `${path}/preserved_optional_extensions`,
  );
  assertVersionedIdentifierArray(
    value.rejected_critical_extensions,
    `${path}/rejected_critical_extensions`,
  );
}

function assertObservation(value: unknown, path: string, request: EventVerifyRequest): void {
  assertRecord(value, path);
  assertExactKeys(
    value,
    ["state", "policy_reference", "accepted_evidence_ids", "rejected_evidence_ids"],
    path,
  );
  assertEnum(value.state, OBSERVATION_STATES, `${path}/state`);
  assertNullableSubject(value.policy_reference, `${path}/policy_reference`, request);
  assertTypedReferenceArray(value.accepted_evidence_ids, `${path}/accepted_evidence_ids`);
  assertTypedReferenceArray(value.rejected_evidence_ids, `${path}/rejected_evidence_ids`);
}

function assertAuthority(value: unknown, path: string, request: EventVerifyRequest): void {
  assertRecord(value, path);
  assertExactKeys(value, ["state", "scope"], path);
  assertEnum(value.state, AUTHORITY_STATES, `${path}/state`);
  if (value.scope === null) return;
  assertRecord(value.scope, `${path}/scope`);
  assertExactKeys(
    value.scope,
    ["action", "resource", "constraints", "profile", "effective_time_basis", "expires_at_ms"],
    `${path}/scope`,
  );
  assertString(value.scope.action, `${path}/scope/action`);
  assertNullableSubject(value.scope.resource, `${path}/scope/resource`, request);
  assertStringArray(value.scope.constraints, `${path}/scope/constraints`);
  if (value.scope.profile !== null) {
    assertVersionedIdentifier(value.scope.profile, `${path}/scope/profile`);
  }
  assertNullableSubject(value.scope.effective_time_basis, `${path}/scope/effective_time_basis`, request);
  if (value.scope.expires_at_ms !== null) {
    assertSafeInteger(value.scope.expires_at_ms, `${path}/scope/expires_at_ms`, 0);
  }
}

function assertRootSigningKey(value: unknown, path: string): void {
  assertRecord(value, path);
  assertExactKeys(
    value,
    ["key_id", "key_fingerprint", "canonical_descriptor_hex", "genesis_event_id", "head_event_ids"],
    path,
  );
  assertHex32(value.key_id, `${path}/key_id`);
  assertHex32(value.key_fingerprint, `${path}/key_fingerprint`);
  if (typeof value.canonical_descriptor_hex !== "string" || !/^[0-9a-f]{84}$/u.test(value.canonical_descriptor_hex)) {
    invalidResult(`${path}/canonical_descriptor_hex must be 84 lowercase hexadecimal characters`);
  }
  assertHex32(value.genesis_event_id, `${path}/genesis_event_id`);
  assertHex32Array(value.head_event_ids, `${path}/head_event_ids`);
}

function assertDelegatedSigningKey(value: unknown, path: string): void {
  assertRecord(value, path);
  assertExactKeys(
    value,
    [
      "key_id",
      "key_fingerprint",
      "canonical_descriptor_hex",
      "permitted_event_kinds",
      "scope",
      "expires_at_ms",
      "parent_root_key_id",
      "delegation_event_id",
      "device_event_authority",
    ],
    path,
  );
  assertHex32(value.key_id, `${path}/key_id`);
  assertHex32(value.key_fingerprint, `${path}/key_fingerprint`);
  if (typeof value.canonical_descriptor_hex !== "string" || !/^[0-9a-f]{84}$/u.test(value.canonical_descriptor_hex)) {
    invalidResult(`${path}/canonical_descriptor_hex must be 84 lowercase hexadecimal characters`);
  }
  assertStringArray(value.permitted_event_kinds, `${path}/permitted_event_kinds`);
  assertNullableHex32(value.scope, `${path}/scope`);
  if (value.expires_at_ms !== null) {
    assertSafeInteger(value.expires_at_ms, `${path}/expires_at_ms`, 0);
  }
  assertHex32(value.parent_root_key_id, `${path}/parent_root_key_id`);
  assertHex32(value.delegation_event_id, `${path}/delegation_event_id`);
  if (value.device_event_authority !== "not_evaluated") {
    invalidResult(`${path}/device_event_authority must remain not_evaluated in Gate 1`);
  }
}

function assertStateProjection(value: unknown, path: string, request: EventVerifyRequest): void {
  assertRecord(value, path);
  assertExactKeys(
    value,
    [
      "accepted_event_ids",
      "rejected_subjects",
      "preserved_unsupported_subjects",
      "identity_id",
      "genesis_event_id",
      "root_signing_keys",
      "delegated_signing_keys",
      "revoked_signing_key_ids",
      "known_signer_heads",
      "competing_heads",
      "unresolved_dependencies",
      "device_event_authority",
    ],
    path,
  );
  assertHex32Array(value.accepted_event_ids, `${path}/accepted_event_ids`);
  assertArray(value.rejected_subjects, `${path}/rejected_subjects`, (item, itemPath) => {
    assertRecord(item, itemPath);
    assertExactKeys(item, ["subject", "primary_verdict"], itemPath);
    assertSubject(item.subject, `${itemPath}/subject`, request);
    assertEnum(item.primary_verdict, PRIMARY_VERDICTS, `${itemPath}/primary_verdict`);
  });
  assertArray(
    value.preserved_unsupported_subjects,
    `${path}/preserved_unsupported_subjects`,
    (item, itemPath) => {
      assertRecord(item, itemPath);
      assertExactKeys(item, ["subject", "profiles", "extensions"], itemPath);
      assertSubject(item.subject, `${itemPath}/subject`, request);
      assertVersionedIdentifierArray(item.profiles, `${itemPath}/profiles`);
      assertVersionedIdentifierArray(item.extensions, `${itemPath}/extensions`);
    },
  );
  assertNullableHex32(value.identity_id, `${path}/identity_id`);
  assertNullableHex32(value.genesis_event_id, `${path}/genesis_event_id`);
  assertArray(value.root_signing_keys, `${path}/root_signing_keys`, assertRootSigningKey);
  assertArray(
    value.delegated_signing_keys,
    `${path}/delegated_signing_keys`,
    assertDelegatedSigningKey,
  );
  assertHex32Array(value.revoked_signing_key_ids, `${path}/revoked_signing_key_ids`);
  for (const key of ["known_signer_heads", "competing_heads"]) {
    assertArray(value[key], `${path}/${key}`, (item, itemPath) => {
      assertRecord(item, itemPath);
      assertExactKeys(item, ["key_id", "head_event_ids"], itemPath);
      assertHex32(item.key_id, `${itemPath}/key_id`);
      assertHex32Array(item.head_event_ids, `${itemPath}/head_event_ids`);
    });
  }
  assertTypedReferenceArray(value.unresolved_dependencies, `${path}/unresolved_dependencies`);
  if (value.device_event_authority !== "not_evaluated") {
    invalidResult(`${path}/device_event_authority must remain not_evaluated in Gate 1`);
  }
}

function assertState(value: unknown, path: string, request: EventVerifyRequest): void {
  assertRecord(value, path);
  assertExactKeys(value, ["state", "projection"], path);
  assertEnum(value.state, RECONSTRUCTED_STATES, `${path}/state`);
  assertStateProjection(value.projection, `${path}/projection`, request);
}

function assertEvidence(value: unknown, path: string, request: EventVerifyRequest): void {
  assertRecord(value, path);
  assertExactKeys(
    value,
    [
      "evidence_view_id",
      "supplied_reference_ids",
      "missing_reference_ids",
      "unverified_reference_ids",
      "complete_for_requested_operation",
    ],
    path,
  );
  assertRecord(value.evidence_view_id, `${path}/evidence_view_id`);
  assertExactKeys(value.evidence_view_id, ["type", "hex"], `${path}/evidence_view_id`);
  if (value.evidence_view_id.type !== "evidence_view_id") {
    invalidResult(`${path}/evidence_view_id/type must be evidence_view_id`);
  }
  assertHex32(value.evidence_view_id.hex, `${path}/evidence_view_id/hex`);
  if (value.evidence_view_id.hex !== request.evidenceViewId.hex) {
    invalidResult(`${path}/evidence_view_id does not preserve the declared view`);
  }
  assertTypedReferenceArray(value.supplied_reference_ids, `${path}/supplied_reference_ids`);
  assertTypedReferenceArray(value.missing_reference_ids, `${path}/missing_reference_ids`);
  assertTypedReferenceArray(value.unverified_reference_ids, `${path}/unverified_reference_ids`);
  assertBoolean(value.complete_for_requested_operation, `${path}/complete_for_requested_operation`);
}

function decodeResult(json: unknown, request: EventVerifyRequest): EventVerificationResult {
  if (typeof json !== "string") invalidResult("binding return value must be JSON text");
  if (json.length > 4_194_304) invalidResult("JSON text exceeds the SDK response bound");
  assertRepresentableJsonNumbers(json);

  let value: unknown;
  try {
    value = JSON.parse(json);
  } catch (error) {
    invalidResult("binding return value is not valid JSON", error);
  }

  assertRecord(value, "/");
  assertExactKeys(value, RESULT_KEYS, "/");
  if (value.schema_version !== "0.0.1-dev" || value.taxonomy_version !== "0.0.1-dev") {
    invalidResult("schema and taxonomy versions must be 0.0.1-dev");
  }
  if (value.verification_operation !== "event.verify") {
    invalidResult("verification_operation must be event.verify");
  }
  assertSubject(value.subject, "/subject", request);
  assertDeclaredVersions(value.protocol_version, "/protocol_version");
  assertComputedIdentifiers(value.computed_identifiers, "/computed_identifiers");
  assertEnum(value.primary_verdict, PRIMARY_VERDICTS, "/primary_verdict");
  assertEnum(value.primary_reason_code, REASON_CODES, "/primary_reason_code");
  assertArray(value.reasons, "/reasons", (item, itemPath) => assertReason(item, itemPath, request));
  if (value.reasons.length === 0 || !value.reasons.some((reason) => {
    return isRecord(reason) && reason.code === value.primary_reason_code;
  })) {
    invalidResult("reasons must contain primary_reason_code");
  }

  assertRecord(value.syntax, "/syntax");
  assertExactKeys(value.syntax, ["state"], "/syntax");
  assertEnum(value.syntax.state, SYNTAX_STATES, "/syntax/state");
  assertCryptography(value.cryptography, "/cryptography", request);
  assertSemantics(value.semantics, "/semantics");
  assertObservation(value.observation, "/observation", request);
  assertAuthority(value.authority, "/authority", request);
  assertState(value.state, "/state", request);
  assertEnum(value.disposition, DISPOSITIONS, "/disposition");
  assertEvidence(value.evidence, "/evidence", request);

  if (
    !Array.isArray(value.operation_limitations)
    || value.operation_limitations.length !== 2
    || value.operation_limitations[0] !== "completeness_not_globally_provable"
    || value.operation_limitations[1] !== "device_event_authority_outside_gate1_minimum"
  ) {
    invalidResult("operation_limitations must be the exact current Gate 1 limitations");
  }
  return value as unknown as EventVerificationResult;
}

function validateLabel(value: unknown, code: IonSdkErrorCode, noun: string): asserts value is string {
  if (
    typeof value !== "string"
    || value.length < 1
    || value.length > 128
    || !/^[A-Za-z0-9][A-Za-z0-9._/-]*$/u.test(value)
  ) {
    throw new IonSdkError(
      code,
      `${noun} must be 1-128 ASCII letters, digits, '.', '_', '/', or '-', and start with a letter or digit`,
    );
  }
}

function validateRequest(value: unknown): asserts value is EventVerifyRequest {
  if (!isRecord(value) || !hasExactKeys(value, ["operation", "requestLabel", "input", "evidenceViewId"])) {
    throw new IonSdkError("INVALID_REQUEST", "event.verify request must have exactly operation, requestLabel, input, and evidenceViewId");
  }
  if (value.operation !== "event.verify") {
    throw new IonSdkError("INVALID_OPERATION", "operation must be event.verify");
  }
  validateLabel(value.requestLabel, "INVALID_REQUEST_LABEL", "requestLabel");

  if (!isRecord(value.input) || !hasExactKeys(value.input, ["label", "bytes"])) {
    throw new IonSdkError("INVALID_REQUEST", "input must have exactly label and bytes");
  }
  validateLabel(value.input.label, "INVALID_INPUT_LABEL", "input.label");
  if (!(value.input.bytes instanceof Uint8Array)) {
    throw new IonSdkError("INVALID_EVENT_BYTES", "input.bytes must be a Uint8Array");
  }
  if (value.input.bytes.byteLength > ION_SDK_MAXIMUM_EVENT_INPUT_BYTES) {
    throw new IonSdkError(
      "EVENT_BYTES_BOUND_EXCEEDED",
      `input.bytes exceeds the ${ION_SDK_MAXIMUM_EVENT_INPUT_BYTES}-byte SDK host ceiling`,
    );
  }

  if (
    typeof SharedArrayBuffer !== "undefined"
    && value.input.bytes.buffer instanceof SharedArrayBuffer
  ) {
    throw new IonSdkError(
      "INVALID_EVENT_BYTES",
      "input.bytes must not be backed by SharedArrayBuffer",
    );
  }

  if (
    !isRecord(value.evidenceViewId)
    || !hasExactKeys(value.evidenceViewId, ["type", "hex"])
    || value.evidenceViewId.type !== "evidence_view_id"
    || typeof value.evidenceViewId.hex !== "string"
    || !/^[0-9a-f]{64}$/u.test(value.evidenceViewId.hex)
  ) {
    throw new IonSdkError(
      "INVALID_EVIDENCE_VIEW_ID",
      "evidenceViewId must be exactly { type: 'evidence_view_id', hex: <64 lowercase hex> }",
    );
  }
}

/**
 * Verifies one event with an already-instantiated Ion WASM boundary.
 *
 * This function performs no file, network, clock, or provider access.
 */
export function verifyEvent(
  wasm: IonWasmBinding,
  request: EventVerifyRequest,
): EventVerificationResult {
  if (!isRecord(wasm) || typeof wasm.verifyEventInViewJson !== "function") {
    throw new IonSdkError(
      "INVALID_BINDING",
      "wasm must expose the current verifyEventInViewJson function",
    );
  }
  validateRequest(request);
  let eventBytes: Uint8Array;
  try {
    eventBytes = new Uint8Array(request.input.bytes);
  } catch (error) {
    throw new IonSdkError(
      "INVALID_EVENT_BYTES",
      "input.bytes could not be copied into an immutable verification snapshot",
      { cause: error },
    );
  }

  let json: unknown;
  try {
    json = wasm.verifyEventInViewJson.call(
      wasm,
      request.requestLabel,
      request.input.label,
      eventBytes,
      request.evidenceViewId.hex,
    );
  } catch (error) {
    throw new IonSdkError(
      "WASM_EXECUTION_FAILED",
      "Ion WASM rejected a validated request or failed during verification",
      { cause: error },
    );
  }
  return decodeResult(json, request);
}

function validateProfileReferenceInspectionRequest(
  value: unknown,
): asserts value is ProfileReferenceInspectionRequest {
  if (!isRecord(value) || !hasExactKeys(value, ["operation", "input"])) {
    throw new IonSdkError(
      "INVALID_REQUEST",
      "profile.inspect-references request must have exactly operation and input",
    );
  }
  if (value.operation !== "profile.inspect-references") {
    throw new IonSdkError("INVALID_OPERATION", "operation must be profile.inspect-references");
  }
  validateInputSet([value.input], "input", 1, 65_536);
  if ((value.input as { readonly bytes: Uint8Array }).bytes.byteLength === 0) {
    throw new IonSdkError("INVALID_EVENT_BYTES", "input.bytes must contain one complete event");
  }
}

function assertSortedUniqueHex(value: unknown, path: string): asserts value is string[] {
  assertHex32Array(value, path);
  const items = value as string[];
  if (items.some((item, index) => index > 0 && items[index - 1]! >= item)) {
    invalidResult(`${path} must be sorted and unique by decoded identifier bytes`);
  }
}

function assertSortedUniqueReferenceRecords(
  items: readonly Record<string, unknown>[],
  path: string,
  key: (item: Record<string, unknown>) => string,
): void {
  let previous: string | null = null;
  for (const item of items) {
    const current = key(item);
    if (previous !== null && previous >= current) {
      invalidResult(`${path} must be sorted and unique by relation then decoded identifiers`);
    }
    previous = current;
  }
}

function assertRelationCardinality(
  items: readonly Record<string, unknown>[],
  path: string,
  bounds: Readonly<Record<string, readonly [number, number]>>,
): void {
  const counts = new Map<string, number>();
  for (const item of items) {
    const relation = item.relation as string;
    if (!(relation in bounds)) invalidResult(`${path} relation ${relation} is invalid for this kind`);
    counts.set(relation, (counts.get(relation) ?? 0) + 1);
  }
  for (const [relation, [minimum, maximum]] of Object.entries(bounds)) {
    const count = counts.get(relation) ?? 0;
    if (count < minimum || count > maximum) {
      invalidResult(`${path} relation ${relation} has invalid cardinality`);
    }
  }
}

function decodeProfileReferenceInspectionResult(
  value: unknown,
  request: ProfileReferenceInspectionRequest,
): ProfileReferenceInspectionResult {
  if (typeof value !== "string") invalidResult("profile.inspect-references result must be JSON text");
  if (value.length > 1_048_576) invalidResult("profile.inspect-references result exceeds the SDK bound");
  assertRepresentableJsonNumbers(value);
  let parsed: unknown;
  try {
    parsed = JSON.parse(value);
  } catch (error) {
    invalidResult("profile.inspect-references result is not JSON", error);
  }
  if (JSON.stringify(parsed) !== value) {
    invalidResult("profile.inspect-references result is not deterministic compact JSON");
  }
  assertRecord(parsed, "/");
  assertExactKeys(parsed, [
    "schema", "input_label", "event_id", "wire_version", "profile", "kind",
    "issuer_identity_id", "signing_key_id", "signer_sequence",
    "signer_predecessor_event_id", "capability_proof_event_ids", "semantic_event_refs",
    "object_refs", "provider_refs", "opaque_digest_refs", "authority",
  ], "/");
  if (parsed.schema !== "profile.inspect-references@1") invalidResult("/schema is unsupported");
  if (parsed.input_label !== request.input.label) invalidResult("/input_label does not preserve input.label");
  assertHex32(parsed.event_id, "/event_id");
  if (parsed.wire_version !== "0.0") invalidResult("/wire_version must be 0.0");
  assertEnum(parsed.profile, REFERENCE_INSPECTION_PROFILES, "/profile");
  assertString(parsed.kind, "/kind");
  const profile = parsed.profile as string;
  if (!REFERENCE_INSPECTION_KINDS[profile]?.has(parsed.kind)) {
    invalidResult("/kind is outside the closed inspected profile");
  }
  assertNullableHex32(parsed.issuer_identity_id, "/issuer_identity_id");
  assertNullableHex32(parsed.signing_key_id, "/signing_key_id");
  if ((parsed.issuer_identity_id === null) !== (parsed.signing_key_id === null)
    || (parsed.issuer_identity_id === null)
      !== (profile === "ion.core@0.0" && parsed.kind === "identity.genesis")) {
    invalidResult("bootstrap issuer/key nullability is inconsistent");
  }
  assertSafeInteger(parsed.signer_sequence, "/signer_sequence", 0);
  assertNullableHex32(parsed.signer_predecessor_event_id, "/signer_predecessor_event_id");
  if ((Number(parsed.signer_sequence) === 0) !== (parsed.signer_predecessor_event_id === null)) {
    invalidResult("signer sequence and predecessor are inconsistent");
  }
  assertSortedUniqueHex(parsed.capability_proof_event_ids, "/capability_proof_event_ids");

  assertArray(parsed.semantic_event_refs, "/semantic_event_refs", (item, path) => {
    assertRecord(item, path);
    assertExactKeys(item, ["relation", "event_id"], path);
    assertEnum(item.relation, REFERENCE_SEMANTIC_RELATIONS, `${path}/relation`);
    assertHex32(item.event_id, `${path}/event_id`);
  });
  const semanticItems = parsed.semantic_event_refs as Record<string, unknown>[];
  assertSortedUniqueReferenceRecords(
    semanticItems,
    "/semantic_event_refs",
    (item) => `${item.relation as string}\0${item.event_id as string}`,
  );

  assertArray(parsed.object_refs, "/object_refs", (item, path) => {
    assertRecord(item, path);
    assertExactKeys(item, ["relation", "object_kind", "object_id", "byte_length"], path);
    assertEnum(item.relation, REFERENCE_OBJECT_RELATIONS, `${path}/relation`);
    assertEnum(item.object_kind, REFERENCE_OBJECT_KINDS, `${path}/object_kind`);
    assertHex32(item.object_id, `${path}/object_id`);
    assertSafeInteger(item.byte_length, `${path}/byte_length`, 1);
    if (Number(item.byte_length) > 10_485_760) invalidResult(`${path}/byte_length exceeds 10 MiB`);
  });
  const objectItems = parsed.object_refs as Record<string, unknown>[];
  assertSortedUniqueReferenceRecords(
    objectItems,
    "/object_refs",
    (item) => `${item.relation as string}\0${item.object_id as string}\0${item.object_kind as string}`,
  );

  assertArray(parsed.provider_refs, "/provider_refs", (item, path) => {
    assertRecord(item, path);
    assertExactKeys(item, ["relation", "provider_id", "manifest_id"], path);
    assertEnum(item.relation, REFERENCE_PROVIDER_RELATIONS, `${path}/relation`);
    assertHex32(item.provider_id, `${path}/provider_id`);
    assertNullableHex32(item.manifest_id, `${path}/manifest_id`);
  });
  const providerItems = parsed.provider_refs as Record<string, unknown>[];
  assertSortedUniqueReferenceRecords(
    providerItems,
    "/provider_refs",
    (item) => `${item.relation as string}\0${item.provider_id as string}\0${item.manifest_id ?? ""}`,
  );

  assertArray(parsed.opaque_digest_refs, "/opaque_digest_refs", (item, path) => {
    assertRecord(item, path);
    assertExactKeys(item, ["relation", "digest"], path);
    assertEnum(item.relation, REFERENCE_OPAQUE_RELATIONS, `${path}/relation`);
    assertHex32(item.digest, `${path}/digest`);
  });
  const opaqueItems = parsed.opaque_digest_refs as Record<string, unknown>[];
  assertSortedUniqueReferenceRecords(
    opaqueItems,
    "/opaque_digest_refs",
    (item) => `${item.relation as string}\0${item.digest as string}`,
  );
  if (parsed.authority !== "not_evaluated") invalidResult("/authority must be not_evaluated");

  const semanticBounds: Record<string, readonly [number, number]> = {};
  const objectBounds: Record<string, readonly [number, number]> = {};
  const providerBounds: Record<string, readonly [number, number]> = {};
  const opaqueBounds: Record<string, readonly [number, number]> = {};
  const bounded = (
    target: Record<string, readonly [number, number]>,
    relation: string,
    minimum: number,
    maximum = minimum,
  ): void => { target[relation] = [minimum, maximum]; };
  let expectedProofs = 0;
  switch (`${profile}/${parsed.kind}`) {
    case "ion.core@0.0/identity.genesis": bounded(opaqueBounds, "identity_nonce", 1); break;
    case "ion.core@0.0/key.delegate": bounded(opaqueBounds, "delegation_scope", 0, 1); break;
    case "ion.core@0.1/profile.update":
      bounded(semanticBounds, "avatar_manifest", 0, 1);
      bounded(semanticBounds, "expected_previous_profile", 0, 1);
      expectedProofs = 1;
      break;
    case "ion.core@0.1/content.text.publish":
      bounded(semanticBounds, "image_manifest", 0, 8);
      bounded(opaqueBounds, "record_nonce", 1);
      expectedProofs = 1;
      break;
    case "ion.core@0.1/content.image.manifest":
      bounded(objectBounds, "image_blob", 1);
      expectedProofs = 1;
      break;
    case "ion.core@0.1/content.supersede":
      bounded(semanticBounds, "expected_current", 1); bounded(semanticBounds, "replacement", 1);
      bounded(opaqueBounds, "record_key", 1); expectedProofs = 1;
      break;
    case "ion.core@0.1/content.retract":
      bounded(semanticBounds, "expected_current", 1); bounded(opaqueBounds, "record_key", 1);
      expectedProofs = 1;
      break;
    case "ion.core@0.1/key.revoke":
      bounded(semanticBounds, "accepted_device_head", 0, 1); bounded(semanticBounds, "delegation", 1);
      break;
    case "ion.core@0.1/key.rotate": bounded(opaqueBounds, "rotation_nonce", 1); break;
    case "ion.core@0.1/software.release":
      bounded(semanticBounds, "previous_release", 0, 1);
      bounded(opaqueBounds, "release_artifact", 1, 32); bounded(opaqueBounds, "source_tree", 1);
      break;
    case "ion.moderation@0.2/classification.attest":
      bounded(semanticBounds, "classified_target", 1);
      bounded(opaqueBounds, "classification_evidence", 0, 8);
      bounded(opaqueBounds, "inference_settings", 1); expectedProofs = 1;
      break;
    case "ion.moderation@0.2/policy.publish": expectedProofs = 1; break;
    case "ion.moderation@0.2/policy.decision":
      bounded(semanticBounds, "attestation", 1); bounded(semanticBounds, "decision_target", 1);
      bounded(semanticBounds, "policy", 1); expectedProofs = 1;
      break;
    case "ion.moderation@0.2/appeal.submit":
      bounded(semanticBounds, "appealed_decision", 1); bounded(opaqueBounds, "appeal_statement", 1);
      expectedProofs = 1;
      break;
    case "ion.moderation@0.2/review.decision":
      bounded(semanticBounds, "reviewed_appeal", 0, 1); bounded(semanticBounds, "reviewed_decision", 1);
      expectedProofs = 1;
      break;
    case "ion.custody@0.2/availability.request":
      bounded(semanticBounds, "requested_event_object", 0, 1);
      bounded(objectBounds, "custodied_object", 1); bounded(opaqueBounds, "request_nonce", 1);
      bounded(opaqueBounds, "sponsor_or_contract", 0, 1); expectedProofs = 1;
      break;
    case "ion.custody@0.2/custody.receipt":
      bounded(semanticBounds, "availability_request", 1); bounded(objectBounds, "custodied_object", 1);
      bounded(providerBounds, "receipt_provider", 1); bounded(opaqueBounds, "funding_reference", 0, 1);
      break;
    case "ion.custody@0.2/custody.audit":
      bounded(semanticBounds, "audited_receipt", 1); bounded(objectBounds, "custodied_object", 1);
      bounded(providerBounds, "audited_custodian", 1); bounded(providerBounds, "auditor_provider", 1);
      bounded(opaqueBounds, "challenge_nonce", 1);
      break;
    case "ion.custody@0.2/custody.release":
      bounded(semanticBounds, "released_receipt", 1); bounded(providerBounds, "release_provider", 1);
      break;
    case "ion.custody@0.2/custody.repair":
      bounded(semanticBounds, "failed_audit", 1); bounded(semanticBounds, "replacement_receipt", 1);
      bounded(semanticBounds, "surviving_receipt", 1); bounded(objectBounds, "custodied_object", 1);
      bounded(providerBounds, "repair_coordinator", 1);
      break;
    default: invalidResult("profile/kind registry dispatch failed");
  }
  if ((parsed.capability_proof_event_ids as unknown[]).length !== expectedProofs) {
    invalidResult("/capability_proof_event_ids cardinality is invalid for this kind");
  }
  assertRelationCardinality(semanticItems, "/semantic_event_refs", semanticBounds);
  assertRelationCardinality(objectItems, "/object_refs", objectBounds);
  assertRelationCardinality(providerItems, "/provider_refs", providerBounds);
  assertRelationCardinality(opaqueItems, "/opaque_digest_refs", opaqueBounds);

  for (const item of objectItems) {
    if (item.relation === "image_blob"
      && item.object_kind !== "blob") invalidResult("image_blob must be a blob object");
    if ((parsed.kind === "custody.audit" || parsed.kind === "custody.repair")
      && item.object_kind !== "dependency_typed") invalidResult("inherited custody object type must remain dependency_typed");
    if ((parsed.kind === "availability.request" || parsed.kind === "custody.receipt")
      && item.object_kind === "dependency_typed") invalidResult("direct custody object type must not be inherited");
  }
  if (parsed.kind === "availability.request") {
    const objectKind = objectItems[0]?.object_kind;
    const targetCount = semanticItems.filter((item) => item.relation === "requested_event_object").length;
    if ((objectKind === "event") !== (targetCount === 1)) {
      invalidResult("requested event object must have one matching semantic EventId relation");
    }
  }
  for (const item of providerItems) {
    if ((item.relation === "audited_custodian") !== (item.manifest_id === null)) {
      invalidResult("only audited_custodian may be an unpaired ProviderId");
    }
  }
  return parsed as unknown as ProfileReferenceInspectionResult;
}

/** Inspects one exact event without evaluating its signature or authority. */
export function inspectProfileReferences(
  wasm: IonWasmBinding,
  request: ProfileReferenceInspectionRequest,
): ProfileReferenceInspectionResult {
  if (!isRecord(wasm) || typeof wasm.inspectProfileReferencesJson !== "function") {
    throw new IonSdkError(
      "INVALID_BINDING",
      "wasm must expose the current inspectProfileReferencesJson function",
    );
  }
  validateProfileReferenceInspectionRequest(request);
  const eventBytes = new Uint8Array(request.input.bytes);
  let json: unknown;
  try {
    json = wasm.inspectProfileReferencesJson.call(wasm, request.input.label, eventBytes);
  } catch (error) {
    throw new IonSdkError(
      "WASM_EXECUTION_FAILED",
      "Ion WASM rejected the exact event during profile reference inspection",
      { cause: error },
    );
  }
  return decodeProfileReferenceInspectionResult(json, request);
}

function validateInputSet(
  inputs: unknown,
  path: string,
  maximumObjects: number,
  maximumBytes: number,
): asserts inputs is readonly { readonly label: string; readonly bytes: Uint8Array }[] {
  if (!Array.isArray(inputs)) {
    throw new IonSdkError("INVALID_REQUEST", `${path} must be an array`);
  }
  if (inputs.length > maximumObjects) {
    throw new IonSdkError(
      "INPUT_COUNT_BOUND_EXCEEDED",
      `${path} exceeds the ${maximumObjects}-object bound`,
    );
  }
  const labels = new Set<string>();
  let aggregate = 0;
  for (const [index, input] of inputs.entries()) {
    if (!isRecord(input) || !hasExactKeys(input, ["label", "bytes"])) {
      throw new IonSdkError(
        "INVALID_REQUEST",
        `${path}/${index} must have exactly label and bytes`,
      );
    }
    validateLabel(input.label, "INVALID_INPUT_LABEL", `${path}/${index}.label`);
    if (labels.has(input.label)) {
      throw new IonSdkError("INVALID_INPUT_LABEL", `${path}/${index}.label must be unique`);
    }
    labels.add(input.label);
    if (!(input.bytes instanceof Uint8Array)) {
      throw new IonSdkError(
        "INVALID_EVENT_BYTES",
        `${path}/${index}.bytes must be a Uint8Array`,
      );
    }
    if (typeof SharedArrayBuffer !== "undefined" && input.bytes.buffer instanceof SharedArrayBuffer) {
      throw new IonSdkError(
        "INVALID_EVENT_BYTES",
        `${path}/${index}.bytes must not be backed by SharedArrayBuffer`,
      );
    }
    aggregate += input.bytes.byteLength;
    if (!Number.isSafeInteger(aggregate) || aggregate > maximumBytes) {
      throw new IonSdkError(
        "AGGREGATE_BYTES_BOUND_EXCEEDED",
        `${path} exceeds the ${maximumBytes}-byte aggregate bound`,
      );
    }
  }
}

function validateCore01Request(value: unknown): asserts value is Core01ReconstructionRequest {
  if (!isRecord(value) || !hasExactKeys(value, ["operation", "inputs"])) {
    throw new IonSdkError(
      "INVALID_REQUEST",
      "core01.reconstruct request must have exactly operation and inputs",
    );
  }
  if (value.operation !== "core01.reconstruct") {
    throw new IonSdkError("INVALID_OPERATION", "operation must be core01.reconstruct");
  }
  validateInputSet(
    value.inputs,
    "inputs",
    CORE01_MAXIMUM_INPUT_OBJECTS,
    GATE1_MAXIMUM_AGGREGATE_INPUT_BYTES,
  );
}

function invalidRequest(message: string): never {
  throw new IonSdkError("INVALID_REQUEST", message);
}

function utf8ByteLength(value: string): number {
  let length = 0;
  for (const character of value) {
    const codePoint = character.codePointAt(0) ?? 0;
    length += codePoint <= 0x7f ? 1 : codePoint <= 0x7ff ? 2 : codePoint <= 0xffff ? 3 : 4;
  }
  return length;
}

function validateRequestHex32(value: unknown, path: string): asserts value is string {
  if (typeof value !== "string" || !/^[0-9a-f]{64}$/u.test(value)) {
    invalidRequest(`${path} must be 64 lowercase hexadecimal characters`);
  }
}

function validateRequestNullableHex32(value: unknown, path: string): void {
  if (value !== null) validateRequestHex32(value, path);
}

function validateRequestSafeInteger(value: unknown, path: string): void {
  if (!Number.isSafeInteger(value) || Number(value) < 0) {
    invalidRequest(`${path} must be a non-negative interoperable safe integer`);
  }
}

function validateRequestAttribution(value: unknown, path: string): void {
  if (typeof value !== "string") invalidRequest(`${path} must be a string`);
  const byteLength = utf8ByteLength(value);
  if (
    byteLength < 1
    || byteLength > 128
    || [...value].some((character) => {
      const codePoint = character.codePointAt(0) ?? 0;
      return codePoint < 0x20 && codePoint !== 0x09 && codePoint !== 0x0a && codePoint !== 0x0d;
    })
  ) {
    invalidRequest(`${path} must be 1-128 UTF-8 bytes without forbidden control characters`);
  }
}

function validateRequestScopePath(value: unknown, path: string): void {
  if (!Array.isArray(value) || value.length < 1 || value.length > 8) {
    invalidRequest(`${path} must contain 1 to 8 scope segments`);
  }
  for (const [index, segment] of value.entries()) {
    if (
      typeof segment !== "string"
      || !/^[a-z0-9._-]+$/u.test(segment)
      || segment.length > 64
    ) {
      invalidRequest(`${path}/${index} must be 1-64 lowercase ASCII scope characters`);
    }
  }
}

function validateDevNamespace02Draft(value: unknown): asserts value is DevNamespace02Draft {
  if (
    !isRecord(value)
    || !hasExactKeys(value, [
      "issuer_identity",
      "signing_key_ref",
      "signer_sequence",
      "signer_previous",
      "namespace_id",
      "authored_at_ms",
      "capability_proofs",
      "body",
    ])
  ) {
    invalidRequest("draft has an unexpected shape");
  }
  validateRequestHex32(value.issuer_identity, "draft.issuer_identity");
  validateRequestHex32(value.signing_key_ref, "draft.signing_key_ref");
  validateRequestSafeInteger(value.signer_sequence, "draft.signer_sequence");
  validateRequestNullableHex32(value.signer_previous, "draft.signer_previous");
  validateRequestNullableHex32(value.namespace_id, "draft.namespace_id");
  validateRequestSafeInteger(value.authored_at_ms, "draft.authored_at_ms");
  if ((value.signer_sequence === 0) !== (value.signer_previous === null)) {
    invalidRequest("draft signer_sequence and signer_previous are inconsistent");
  }
  if (!Array.isArray(value.capability_proofs) || value.capability_proofs.length > 2) {
    invalidRequest("draft.capability_proofs must contain at most two proofs");
  }
  value.capability_proofs.forEach((proof, index) => {
    validateRequestHex32(proof, `draft.capability_proofs/${index}`);
  });
  for (let index = 1; index < value.capability_proofs.length; index += 1) {
    if (String(value.capability_proofs[index - 1]) >= String(value.capability_proofs[index])) {
      invalidRequest("draft.capability_proofs must be sorted and unique");
    }
  }
  if (!isRecord(value.body) || typeof value.body.kind !== "string") {
    invalidRequest("draft.body must be a closed profile body");
  }
  const body = value.body;
  switch (body.kind) {
    case "namespace.genesis":
      if (
        !hasExactKeys(body, [
          "kind",
          "nonce",
          "constitution_digest",
          "controller_key_ref",
          "controller_attribution",
          "mandatory_label",
        ])
      ) invalidRequest("draft.body has an unexpected namespace.genesis shape");
      validateRequestHex32(body.nonce, "draft.body.nonce");
      validateRequestHex32(body.constitution_digest, "draft.body.constitution_digest");
      validateRequestHex32(body.controller_key_ref, "draft.body.controller_key_ref");
      validateRequestAttribution(body.controller_attribution, "draft.body.controller_attribution");
      if (body.mandatory_label !== DEV_NAMESPACE_02_REQUIRED_LABEL) {
        invalidRequest("draft.body.mandatory_label must preserve the exact founder-control warning");
      }
      if (value.namespace_id !== null || value.capability_proofs.length !== 1) {
        invalidRequest("namespace.genesis requires null namespace_id and one Core proof");
      }
      break;
    case "namespace.amend":
      if (!hasExactKeys(body, ["kind", "expected_previous", "constitution_digest"])) {
        invalidRequest("draft.body has an unexpected namespace.amend shape");
      }
      validateRequestHex32(body.expected_previous, "draft.body.expected_previous");
      validateRequestHex32(body.constitution_digest, "draft.body.constitution_digest");
      break;
    case "capability.grant":
      if (
        !hasExactKeys(body, [
          "kind",
          "grant_nonce",
          "grantee_identity",
          "grantee_key_ref",
          "action",
          "scope_path",
          "controller_attribution",
          "constitution_event_id",
        ])
      ) invalidRequest("draft.body has an unexpected capability.grant shape");
      validateRequestHex32(body.grant_nonce, "draft.body.grant_nonce");
      validateRequestHex32(body.grantee_identity, "draft.body.grantee_identity");
      validateRequestHex32(body.grantee_key_ref, "draft.body.grantee_key_ref");
      if (typeof body.action !== "string" || !DEV_NAMESPACE_02_ACTIONS.has(body.action)) {
        invalidRequest("draft.body.action is outside the closed action vocabulary");
      }
      validateRequestScopePath(body.scope_path, "draft.body.scope_path");
      validateRequestAttribution(body.controller_attribution, "draft.body.controller_attribution");
      validateRequestHex32(body.constitution_event_id, "draft.body.constitution_event_id");
      break;
    case "capability.revoke":
      if (!hasExactKeys(body, ["kind", "grant_event_id"])) {
        invalidRequest("draft.body has an unexpected capability.revoke shape");
      }
      validateRequestHex32(body.grant_event_id, "draft.body.grant_event_id");
      break;
    case "capability.exercise":
      if (!hasExactKeys(body, ["kind", "grant_event_id", "action", "scope_path", "subject"])) {
        invalidRequest("draft.body has an unexpected capability.exercise shape");
      }
      validateRequestHex32(body.grant_event_id, "draft.body.grant_event_id");
      if (typeof body.action !== "string" || !DEV_NAMESPACE_02_ACTIONS.has(body.action)) {
        invalidRequest("draft.body.action is outside the closed action vocabulary");
      }
      validateRequestScopePath(body.scope_path, "draft.body.scope_path");
      validateRequestHex32(body.subject, "draft.body.subject");
      if (
        value.namespace_id === null
        ||
        value.capability_proofs.length !== 2
        || !value.capability_proofs.includes(body.grant_event_id)
      ) {
        invalidRequest(
          "capability.exercise requires namespace_id and two proofs including grant_event_id",
        );
      }
      break;
    default:
      invalidRequest("draft.body.kind is outside the supported profile registry");
  }
  if (
    body.kind !== "namespace.genesis"
    && (value.namespace_id === null || value.capability_proofs.length !== 1)
    && body.kind !== "capability.exercise"
  ) {
    invalidRequest(`${body.kind} requires namespace_id and one Core proof`);
  }
}

function validateDevNamespace03Actions(value: unknown, path: string): void {
  if (!Array.isArray(value) || value.length < 1 || value.length > 4) {
    invalidRequest(`${path} must contain 1 to 4 actions`);
  }
  let previous = -1;
  value.forEach((action, index) => {
    if (typeof action !== "string" || !DEV_NAMESPACE_03_ACTIONS.has(
      action as typeof DEV_NAMESPACE_03_ACTION_ORDER[number],
    )) {
      invalidRequest(`${path}/${index} is outside the closed action vocabulary`);
    }
    const order = DEV_NAMESPACE_03_ACTION_ORDER.indexOf(
      action as typeof DEV_NAMESPACE_03_ACTION_ORDER[number],
    );
    if (order <= previous) invalidRequest(`${path} must be sorted and unique`);
    previous = order;
  });
}

function validateDevNamespace03Draft(value: unknown): asserts value is DevNamespace03Draft {
  if (!isRecord(value) || !hasExactKeys(value, [
    "issuer_identity", "signing_key_ref", "signer_sequence", "signer_previous", "namespace_id",
    "authored_at_ms", "capability_proofs", "body",
  ])) invalidRequest("draft has an unexpected ion.dev-namespace@0.3 shape");
  validateRequestHex32(value.issuer_identity, "draft.issuer_identity");
  validateRequestHex32(value.signing_key_ref, "draft.signing_key_ref");
  validateRequestSafeInteger(value.signer_sequence, "draft.signer_sequence");
  validateRequestNullableHex32(value.signer_previous, "draft.signer_previous");
  validateRequestNullableHex32(value.namespace_id, "draft.namespace_id");
  validateRequestSafeInteger(value.authored_at_ms, "draft.authored_at_ms");
  if ((value.signer_sequence === 0) !== (value.signer_previous === null)) {
    invalidRequest("draft signer_sequence and signer_previous are inconsistent");
  }
  if (!Array.isArray(value.capability_proofs) || value.capability_proofs.length > 5) {
    invalidRequest("draft.capability_proofs exceeds the five-proof profile bound");
  }
  const capabilityProofs = value.capability_proofs as unknown[];
  capabilityProofs.forEach((proof, index) => {
    validateRequestHex32(proof, `draft.capability_proofs/${index}`);
    if (index > 0 && String(capabilityProofs[index - 1]) >= String(proof)) {
      invalidRequest("draft.capability_proofs must be sorted and unique");
    }
  });
  if (!isRecord(value.body) || typeof value.body.kind !== "string") {
    invalidRequest("draft.body must be a closed profile body");
  }
  const body = value.body;
  let requiredProofCount = 0;
  let profileReferences: unknown[] = [];
  switch (body.kind) {
    case "namespace.genesis":
      if (!hasExactKeys(body, [
        "kind", "nonce", "constitution_digest", "initial_controller_identity",
        "initial_controller_key_ref", "controller_attribution", "mandatory_label",
      ])) invalidRequest("draft.body has an unexpected namespace.genesis v0.3 shape");
      for (const key of [
        "nonce", "constitution_digest", "initial_controller_identity", "initial_controller_key_ref",
      ]) validateRequestHex32(body[key], `draft.body.${key}`);
      validateRequestAttribution(body.controller_attribution, "draft.body.controller_attribution");
      if (body.initial_controller_identity !== value.issuer_identity) {
        invalidRequest("namespace.genesis initial controller must equal the issuer identity");
      }
      if (body.mandatory_label !== DEV_NAMESPACE_03_REQUIRED_LABEL) {
        invalidRequest("draft.body.mandatory_label must preserve the exact founder-control warning");
      }
      if (value.namespace_id !== null) invalidRequest("namespace.genesis requires null namespace_id");
      requiredProofCount = 1;
      break;
    case "namespace.amend":
      if (!hasExactKeys(body, [
        "kind", "expected_previous", "constitution_digest", "controller_state_event_id",
      ])) invalidRequest("draft.body has an unexpected namespace.amend v0.3 shape");
      for (const key of ["expected_previous", "constitution_digest", "controller_state_event_id"]) {
        validateRequestHex32(body[key], `draft.body.${key}`);
      }
      profileReferences = [body.expected_previous, body.controller_state_event_id];
      requiredProofCount = 3;
      break;
    case "namespace.controller-succeed":
      if (!hasExactKeys(body, [
        "kind", "expected_controller_state_event_id", "constitution_event_id",
        "successor_controller_identity", "successor_controller_key_ref", "succession_nonce",
        "successor_attribution", "successor_acceptance",
      ])) invalidRequest("draft.body has an unexpected namespace.controller-succeed shape");
      for (const key of [
        "expected_controller_state_event_id", "constitution_event_id",
        "successor_controller_identity", "successor_controller_key_ref", "succession_nonce",
      ]) validateRequestHex32(body[key], `draft.body.${key}`);
      validateRequestAttribution(body.successor_attribution, "draft.body.successor_attribution");
      if (typeof body.successor_acceptance !== "string"
        || !/^[0-9a-f]{128}$/u.test(body.successor_acceptance)) {
        invalidRequest("draft.body.successor_acceptance must be an exact lowercase signature");
      }
      profileReferences = [
        body.expected_controller_state_event_id, body.constitution_event_id,
      ];
      requiredProofCount = 4;
      break;
    case "capability.grant": {
      const rootKeys = [
        "kind", "grant_nonce", "grantee_identity", "grantee_delegation_key_ref",
        "grantee_exercise_key_ref", "actions", "scope_path", "remaining_depth",
        "expires_at_ms", "constitution_event_id", "controller_state_event_id",
        "controller_attribution",
      ];
      const childKeys = [
        "kind", "grant_nonce", "parent_grant_event_id", "grantee_identity",
        "grantee_delegation_key_ref", "grantee_exercise_key_ref", "actions", "scope_path",
        "remaining_depth", "expires_at_ms",
      ];
      const root = hasExactKeys(body, rootKeys);
      if (!root && !hasExactKeys(body, childKeys)) {
        invalidRequest("draft.body has an unexpected capability.grant v0.3 shape");
      }
      for (const key of [
        "grant_nonce", "grantee_identity", "grantee_delegation_key_ref",
        "grantee_exercise_key_ref",
      ]) validateRequestHex32(body[key], `draft.body.${key}`);
      if (body.grantee_delegation_key_ref === body.grantee_exercise_key_ref) {
        invalidRequest("capability.grant requires distinct delegation and exercise keys");
      }
      validateDevNamespace03Actions(body.actions, "draft.body.actions");
      validateRequestScopePath(body.scope_path, "draft.body.scope_path");
      if (!Number.isInteger(body.remaining_depth)
        || Number(body.remaining_depth) < 0 || Number(body.remaining_depth) > 4) {
        invalidRequest("draft.body.remaining_depth must be an integer from 0 through 4");
      }
      if (body.expires_at_ms !== null) {
        validateRequestSafeInteger(body.expires_at_ms, "draft.body.expires_at_ms");
      }
      if (root) {
        validateRequestHex32(body.constitution_event_id, "draft.body.constitution_event_id");
        validateRequestHex32(body.controller_state_event_id, "draft.body.controller_state_event_id");
        validateRequestAttribution(body.controller_attribution, "draft.body.controller_attribution");
        profileReferences = [body.constitution_event_id, body.controller_state_event_id];
        requiredProofCount = 5;
      } else {
        validateRequestHex32(body.parent_grant_event_id, "draft.body.parent_grant_event_id");
        profileReferences = [body.parent_grant_event_id];
        requiredProofCount = 4;
      }
      break;
    }
    case "capability.revoke":
      if (!hasExactKeys(body, ["kind", "grant_event_id", "controller_state_event_id"])) {
        invalidRequest("draft.body has an unexpected capability.revoke v0.3 shape");
      }
      validateRequestHex32(body.grant_event_id, "draft.body.grant_event_id");
      validateRequestHex32(body.controller_state_event_id, "draft.body.controller_state_event_id");
      profileReferences = [body.grant_event_id, body.controller_state_event_id];
      requiredProofCount = 3;
      break;
    case "capability.exercise":
      if (!hasExactKeys(body, ["kind", "grant_event_id", "action", "scope_path", "subject"])) {
        invalidRequest("draft.body has an unexpected capability.exercise v0.3 shape");
      }
      validateRequestHex32(body.grant_event_id, "draft.body.grant_event_id");
      if (typeof body.action !== "string" || !DEV_NAMESPACE_03_ACTIONS.has(
        body.action as typeof DEV_NAMESPACE_03_ACTION_ORDER[number],
      )) {
        invalidRequest("draft.body.action is outside the closed action vocabulary");
      }
      validateRequestScopePath(body.scope_path, "draft.body.scope_path");
      validateRequestHex32(body.subject, "draft.body.subject");
      profileReferences = [body.grant_event_id];
      requiredProofCount = 2;
      break;
    default:
      invalidRequest("draft.body.kind is outside the supported profile registry");
  }
  if (body.kind !== "namespace.genesis" && value.namespace_id === null) {
    invalidRequest(`${body.kind} requires a non-null namespace_id`);
  }
  if (capabilityProofs.length !== requiredProofCount
    || profileReferences.some((reference) => !capabilityProofs.includes(reference))) {
    invalidRequest(`${body.kind} does not carry its exact Core and profile proof shape`);
  }
}

function validateRequestAscii(value: unknown, path: string, maximum: number): void {
  if (
    typeof value !== "string"
    || value.length < 1
    || value.length > maximum
    || !/^[\x20-\x7e]+$/u.test(value)
  ) {
    invalidRequest(`${path} must be 1-${maximum} printable ASCII characters`);
  }
}

function validateRequestBasisPoints(value: unknown, path: string): void {
  if (!Number.isInteger(value) || Number(value) < 0 || Number(value) > 10_000) {
    invalidRequest(`${path} must be an integer from 0 through 10000`);
  }
}

function validateRequestModerationAction(value: unknown, path: string): void {
  if (typeof value !== "string" || !MODERATION_02_ACTIONS.has(value)) {
    invalidRequest(`${path} is outside the closed moderation action vocabulary`);
  }
}

function validateRequestReasonCodes(value: unknown, path: string): void {
  if (!Array.isArray(value) || value.length < 1 || value.length > 8) {
    invalidRequest(`${path} must contain 1 to 8 reason codes`);
  }
  value.forEach((reason, index) => validateRequestAscii(reason, `${path}/${index}`, 64));
  for (let index = 1; index < value.length; index += 1) {
    if (String(value[index - 1]) >= String(value[index])) {
      invalidRequest(`${path} must be sorted and unique`);
    }
  }
}

function validateRequestModerationScores(value: unknown, path: string): void {
  if (!Array.isArray(value) || value.length < 1 || value.length > 4) {
    invalidRequest(`${path} must contain 1 to 4 category scores`);
  }
  let previousOrder = -1;
  value.forEach((score, index) => {
    if (!isRecord(score) || !hasExactKeys(score, ["category", "basis_points"])) {
      invalidRequest(`${path}/${index} has an unexpected score shape`);
    }
    if (typeof score.category !== "string" || !MODERATION_02_CATEGORIES.has(score.category)) {
      invalidRequest(`${path}/${index}/category is outside the closed category vocabulary`);
    }
    const order = MODERATION_02_CATEGORY_ORDER.indexOf(
      score.category as typeof MODERATION_02_CATEGORY_ORDER[number],
    );
    if (order <= previousOrder) invalidRequest(`${path} must be sorted and unique by category`);
    previousOrder = order;
    validateRequestBasisPoints(score.basis_points, `${path}/${index}/basis_points`);
  });
}

function validateRequestModerationRules(value: unknown, path: string): void {
  if (!Array.isArray(value) || value.length < 1 || value.length > 16) {
    invalidRequest(`${path} must contain 1 to 16 ordered rules`);
  }
  value.forEach((rule, ruleIndex) => {
    if (
      !isRecord(rule)
      || !hasExactKeys(rule, ["conditions", "action", "reason_code"])
      || !Array.isArray(rule.conditions)
      || rule.conditions.length < 1
      || rule.conditions.length > 8
    ) {
      invalidRequest(`${path}/${ruleIndex} has an unexpected rule shape`);
    }
    let previousOrder = -1;
    rule.conditions.forEach((condition, conditionIndex) => {
      if (
        !isRecord(condition)
        || !hasExactKeys(condition, ["category", "comparator", "threshold_basis_points"])
      ) {
        invalidRequest(`${path}/${ruleIndex}/conditions/${conditionIndex} has an unexpected shape`);
      }
      if (
        typeof condition.category !== "string"
        || !MODERATION_02_CATEGORIES.has(condition.category)
      ) {
        invalidRequest(`${path}/${ruleIndex}/conditions/${conditionIndex}/category is invalid`);
      }
      const order = MODERATION_02_CATEGORY_ORDER.indexOf(
        condition.category as typeof MODERATION_02_CATEGORY_ORDER[number],
      );
      if (order <= previousOrder) {
        invalidRequest(`${path}/${ruleIndex}/conditions must be sorted and unique by category`);
      }
      previousOrder = order;
      if (
        typeof condition.comparator !== "string"
        || !MODERATION_02_COMPARATORS.has(condition.comparator)
      ) {
        invalidRequest(`${path}/${ruleIndex}/conditions/${conditionIndex}/comparator is invalid`);
      }
      validateRequestBasisPoints(
        condition.threshold_basis_points,
        `${path}/${ruleIndex}/conditions/${conditionIndex}/threshold_basis_points`,
      );
    });
    validateRequestModerationAction(rule.action, `${path}/${ruleIndex}/action`);
    validateRequestAscii(rule.reason_code, `${path}/${ruleIndex}/reason_code`, 64);
  });
}

function validateRequestSortedDigests(value: unknown, path: string, maximum: number): void {
  if (!Array.isArray(value) || value.length > maximum) {
    invalidRequest(`${path} must contain at most ${maximum} digests`);
  }
  value.forEach((digest, index) => validateRequestHex32(digest, `${path}/${index}`));
  for (let index = 1; index < value.length; index += 1) {
    if (String(value[index - 1]) >= String(value[index])) {
      invalidRequest(`${path} must be sorted and unique`);
    }
  }
}

function validateModeration02Draft(value: unknown): asserts value is Moderation02Draft {
  if (
    !isRecord(value)
    || !hasExactKeys(value, [
      "issuer_identity",
      "signing_key_ref",
      "signer_sequence",
      "signer_previous",
      "authored_at_ms",
      "core_delegation_proof",
      "body",
    ])
  ) {
    invalidRequest("draft has an unexpected ion.moderation@0.2 shape");
  }
  validateRequestHex32(value.issuer_identity, "draft.issuer_identity");
  validateRequestHex32(value.signing_key_ref, "draft.signing_key_ref");
  validateRequestSafeInteger(value.signer_sequence, "draft.signer_sequence");
  validateRequestNullableHex32(value.signer_previous, "draft.signer_previous");
  validateRequestSafeInteger(value.authored_at_ms, "draft.authored_at_ms");
  validateRequestHex32(value.core_delegation_proof, "draft.core_delegation_proof");
  if ((value.signer_sequence === 0) !== (value.signer_previous === null)) {
    invalidRequest("draft signer_sequence and signer_previous are inconsistent");
  }
  if (!isRecord(value.body) || typeof value.body.kind !== "string") {
    invalidRequest("draft.body must be a closed moderation body");
  }
  const body = value.body;
  switch (body.kind) {
    case "classification.attest":
      if (!hasExactKeys(body, [
        "kind",
        "target_event",
        "classifier_identifier",
        "model_version",
        "scores",
        "uncertainty_basis_points",
        "evidence_references",
        "inference_settings_digest",
        "created_time",
      ])) invalidRequest("draft.body has an unexpected classification.attest shape");
      validateRequestHex32(body.target_event, "draft.body.target_event");
      validateRequestAscii(body.classifier_identifier, "draft.body.classifier_identifier", 96);
      validateRequestAscii(body.model_version, "draft.body.model_version", 64);
      validateRequestModerationScores(body.scores, "draft.body.scores");
      validateRequestBasisPoints(
        body.uncertainty_basis_points,
        "draft.body.uncertainty_basis_points",
      );
      validateRequestSortedDigests(body.evidence_references, "draft.body.evidence_references", 8);
      validateRequestHex32(
        body.inference_settings_digest,
        "draft.body.inference_settings_digest",
      );
      validateRequestSafeInteger(body.created_time, "draft.body.created_time");
      break;
    case "policy.publish":
      if (!hasExactKeys(body, [
        "kind",
        "policy_identifier",
        "policy_version",
        "context",
        "rules",
        "default_action",
        "appeal_route",
        "activated_time",
      ])) invalidRequest("draft.body has an unexpected policy.publish shape");
      validateRequestAscii(body.policy_identifier, "draft.body.policy_identifier", 96);
      if (!Number.isInteger(body.policy_version) || Number(body.policy_version) < 1
        || Number(body.policy_version) > 65_535) {
        invalidRequest("draft.body.policy_version must be an integer from 1 through 65535");
      }
      validateRequestAscii(body.context, "draft.body.context", 64);
      validateRequestModerationRules(body.rules, "draft.body.rules");
      validateRequestModerationAction(body.default_action, "draft.body.default_action");
      validateRequestAscii(body.appeal_route, "draft.body.appeal_route", 160);
      validateRequestSafeInteger(body.activated_time, "draft.body.activated_time");
      break;
    case "policy.decision":
      if (!hasExactKeys(body, [
        "kind",
        "target_event",
        "policy_event_id",
        "attestation_event_id",
        "context",
        "action",
        "reason_codes",
        "automatic",
        "created_time",
      ])) invalidRequest("draft.body has an unexpected policy.decision shape");
      validateRequestHex32(body.target_event, "draft.body.target_event");
      validateRequestHex32(body.policy_event_id, "draft.body.policy_event_id");
      validateRequestHex32(body.attestation_event_id, "draft.body.attestation_event_id");
      validateRequestAscii(body.context, "draft.body.context", 64);
      validateRequestModerationAction(body.action, "draft.body.action");
      validateRequestReasonCodes(body.reason_codes, "draft.body.reason_codes");
      if (body.automatic !== true) invalidRequest("draft.body.automatic must be true");
      validateRequestSafeInteger(body.created_time, "draft.body.created_time");
      break;
    case "appeal.submit":
      if (!hasExactKeys(body, [
        "kind",
        "decision_event_id",
        "statement_digest",
        "requested_action",
        "created_time",
      ])) invalidRequest("draft.body has an unexpected appeal.submit shape");
      validateRequestHex32(body.decision_event_id, "draft.body.decision_event_id");
      validateRequestHex32(body.statement_digest, "draft.body.statement_digest");
      validateRequestModerationAction(body.requested_action, "draft.body.requested_action");
      validateRequestSafeInteger(body.created_time, "draft.body.created_time");
      break;
    case "review.decision":
      if (!hasExactKeys(body, [
        "kind",
        "decision_event_id",
        "appeal_event_id",
        "outcome",
        "reason_codes",
        "reviewer_identifier",
        "created_time",
      ])) invalidRequest("draft.body has an unexpected review.decision shape");
      validateRequestHex32(body.decision_event_id, "draft.body.decision_event_id");
      validateRequestNullableHex32(body.appeal_event_id, "draft.body.appeal_event_id");
      validateRequestModerationAction(body.outcome, "draft.body.outcome");
      validateRequestReasonCodes(body.reason_codes, "draft.body.reason_codes");
      validateRequestAscii(body.reviewer_identifier, "draft.body.reviewer_identifier", 96);
      validateRequestSafeInteger(body.created_time, "draft.body.created_time");
      break;
    default:
      invalidRequest("draft.body.kind is outside the supported profile registry");
  }
}

function validateRequestEnum(value: unknown, allowed: ReadonlySet<string>, path: string): void {
  if (typeof value !== "string" || !allowed.has(value)) {
    invalidRequest(`${path} is outside the closed profile vocabulary`);
  }
}

function validateRequestIntegerRange(
  value: unknown,
  path: string,
  minimum: number,
  maximum: number,
): void {
  if (!Number.isSafeInteger(value) || Number(value) < minimum || Number(value) > maximum) {
    invalidRequest(`${path} must be a safe integer from ${minimum} through ${maximum}`);
  }
}

function validateCustody02Draft(value: unknown): asserts value is Custody02Draft {
  if (!isRecord(value) || !hasExactKeys(value, [
    "issuer_identity",
    "signing_key_ref",
    "signer_sequence",
    "signer_previous",
    "authored_at_ms",
    "capability_proofs",
    "body",
  ])) invalidRequest("draft has an unexpected ion.custody@0.2 shape");
  validateRequestHex32(value.issuer_identity, "draft.issuer_identity");
  validateRequestHex32(value.signing_key_ref, "draft.signing_key_ref");
  validateRequestSafeInteger(value.signer_sequence, "draft.signer_sequence");
  validateRequestNullableHex32(value.signer_previous, "draft.signer_previous");
  validateRequestSafeInteger(value.authored_at_ms, "draft.authored_at_ms");
  validateRequestSortedDigests(value.capability_proofs, "draft.capability_proofs", 1);
  if ((value.signer_sequence === 0) !== (value.signer_previous === null)) {
    invalidRequest("draft signer_sequence and signer_previous are inconsistent");
  }
  if (!isRecord(value.body) || typeof value.body.kind !== "string") {
    invalidRequest("draft.body must be a closed custody body");
  }
  const body = value.body;
  const digests = (keys: readonly string[]): void => {
    keys.forEach((key) => validateRequestHex32(body[key], `draft.body.${key}`));
  };
  switch (body.kind) {
    case "availability.request":
      if (!hasExactKeys(body, [
        "kind", "request_nonce", "object_kind", "object_id", "byte_length",
        "retention_duration_ms", "replica_target", "operator_diversity_target",
        "delivery_class", "maximum_resource_units", "funding_kind", "sponsor_or_contract",
      ])) invalidRequest("draft.body has an unexpected availability.request shape");
      digests(["request_nonce", "object_id"]);
      validateRequestEnum(body.object_kind, CUSTODY_02_OBJECT_KINDS, "draft.body.object_kind");
      validateRequestIntegerRange(body.byte_length, "draft.body.byte_length", 1, 10_485_760);
      validateRequestIntegerRange(
        body.retention_duration_ms,
        "draft.body.retention_duration_ms",
        1,
        315_360_000_000,
      );
      validateRequestIntegerRange(body.replica_target, "draft.body.replica_target", 1, 8);
      validateRequestIntegerRange(
        body.operator_diversity_target,
        "draft.body.operator_diversity_target",
        1,
        Number(body.replica_target),
      );
      validateRequestEnum(
        body.delivery_class,
        CUSTODY_02_DELIVERY_CLASSES,
        "draft.body.delivery_class",
      );
      validateRequestSafeInteger(body.maximum_resource_units, "draft.body.maximum_resource_units");
      validateRequestEnum(body.funding_kind, CUSTODY_02_FUNDING_KINDS, "draft.body.funding_kind");
      validateRequestNullableHex32(body.sponsor_or_contract, "draft.body.sponsor_or_contract");
      if ((body.funding_kind === "sponsor") !== (body.sponsor_or_contract !== null)) {
        invalidRequest("draft.body sponsor funding must bind exactly one sponsor_or_contract");
      }
      if (!Array.isArray(value.capability_proofs) || value.capability_proofs.length !== 1) {
        invalidRequest("availability.request requires exactly one raw Core delegation proof");
      }
      break;
    case "custody.receipt":
      if (!hasExactKeys(body, [
        "kind", "request_event_id", "provider_id", "manifest_id", "object_kind", "object_id",
        "byte_length", "retention_start_ms", "retention_end_ms", "service_class",
        "operator_disclosure", "upstream_disclosures", "funding_reference", "limitation",
      ])) invalidRequest("draft.body has an unexpected custody.receipt shape");
      digests(["request_event_id", "provider_id", "manifest_id", "object_id"]);
      validateRequestEnum(body.object_kind, CUSTODY_02_OBJECT_KINDS, "draft.body.object_kind");
      validateRequestIntegerRange(body.byte_length, "draft.body.byte_length", 1, 10_485_760);
      validateRequestSafeInteger(body.retention_start_ms, "draft.body.retention_start_ms");
      validateRequestSafeInteger(body.retention_end_ms, "draft.body.retention_end_ms");
      if (Number(body.retention_start_ms) >= Number(body.retention_end_ms)) {
        invalidRequest("draft.body retention interval must be increasing");
      }
      validateRequestAscii(body.service_class, "draft.body.service_class", 64);
      validateRequestAscii(body.operator_disclosure, "draft.body.operator_disclosure", 256);
      if (!Array.isArray(body.upstream_disclosures) || body.upstream_disclosures.length > 16) {
        invalidRequest("draft.body.upstream_disclosures must contain at most 16 values");
      }
      const upstreamDisclosures = body.upstream_disclosures;
      upstreamDisclosures.forEach((item, index) => {
        validateRequestAscii(item, `draft.body.upstream_disclosures/${index}`, 256);
        if (index > 0 && String(upstreamDisclosures[index - 1]) >= String(item)) {
          invalidRequest("draft.body.upstream_disclosures must be sorted and unique");
        }
      });
      validateRequestNullableHex32(body.funding_reference, "draft.body.funding_reference");
      if (body.limitation !== CUSTODY_02_INDEPENDENCE_LIMITATION) {
        invalidRequest("draft.body.limitation must preserve the exact independence warning");
      }
      break;
    case "custody.audit":
      if (!hasExactKeys(body, [
        "kind", "receipt_event_id", "custodian_provider_id", "auditor_provider_id",
        "auditor_manifest_id", "object_id", "byte_length", "challenge_nonce", "outcome",
        "observed_object_id", "observed_byte_length", "observed_at_ms",
      ])) invalidRequest("draft.body has an unexpected custody.audit shape");
      digests([
        "receipt_event_id", "custodian_provider_id", "auditor_provider_id",
        "auditor_manifest_id", "object_id", "challenge_nonce",
      ]);
      validateRequestIntegerRange(body.byte_length, "draft.body.byte_length", 1, 10_485_760);
      validateRequestEnum(body.outcome, CUSTODY_02_AUDIT_OUTCOMES, "draft.body.outcome");
      validateRequestNullableHex32(body.observed_object_id, "draft.body.observed_object_id");
      validateRequestSafeInteger(body.observed_byte_length, "draft.body.observed_byte_length");
      validateRequestSafeInteger(body.observed_at_ms, "draft.body.observed_at_ms");
      if (body.outcome === "passed") {
        if (body.observed_object_id === null || body.observed_byte_length !== body.byte_length) {
          invalidRequest("a passed custody.audit must report the observed object and exact length");
        }
      } else if (body.observed_object_id !== null || body.observed_byte_length !== 0) {
        invalidRequest("a failed custody.audit must report no observed object and zero length");
      }
      break;
    case "custody.release":
      if (!hasExactKeys(body, [
        "kind", "receipt_event_id", "provider_id", "manifest_id", "released_at_ms", "reason",
      ])) invalidRequest("draft.body has an unexpected custody.release shape");
      digests(["receipt_event_id", "provider_id", "manifest_id"]);
      validateRequestSafeInteger(body.released_at_ms, "draft.body.released_at_ms");
      validateRequestEnum(body.reason, CUSTODY_02_RELEASE_REASONS, "draft.body.reason");
      break;
    case "custody.repair":
      if (!hasExactKeys(body, [
        "kind", "failed_audit_event_id", "surviving_receipt_event_id",
        "replacement_receipt_event_id", "coordinator_provider_id", "coordinator_manifest_id",
        "object_id", "byte_length", "repaired_at_ms", "limitation",
      ])) invalidRequest("draft.body has an unexpected custody.repair shape");
      digests([
        "failed_audit_event_id", "surviving_receipt_event_id", "replacement_receipt_event_id",
        "coordinator_provider_id", "coordinator_manifest_id", "object_id",
      ]);
      validateRequestIntegerRange(body.byte_length, "draft.body.byte_length", 1, 10_485_760);
      validateRequestSafeInteger(body.repaired_at_ms, "draft.body.repaired_at_ms");
      if (body.limitation !== CUSTODY_02_INDEPENDENCE_LIMITATION) {
        invalidRequest("draft.body.limitation must preserve the exact independence warning");
      }
      break;
    default:
      invalidRequest("draft.body.kind is outside the supported profile registry");
  }
  if (body.kind !== "availability.request" && (
    !Array.isArray(value.capability_proofs)
    || value.capability_proofs.length !== 0
    || value.signer_sequence === 0
    || value.signer_previous === null
  )) invalidRequest("provider custody events require an established signer chain and no Core proofs");
}

function validateProfileSignRequest(value: unknown): asserts value is ProfileSignRequest {
  if (
    !isRecord(value)
    || !hasExactKeys(value, ["operation", "profile", "draft", "signingSeed"])
  ) {
    invalidRequest("profile.sign request has an unexpected shape");
  }
  if (value.operation !== "profile.sign") {
    throw new IonSdkError("INVALID_OPERATION", "operation must be profile.sign");
  }
  if (typeof value.profile !== "string" || !SUPPORTED_PROFILES.has(value.profile)) {
    throw new IonSdkError("INVALID_OPERATION", "profile is not in the supported profile registry");
  }
  if (value.profile === "ion.dev-namespace@0.2") {
    validateDevNamespace02Draft(value.draft);
  } else if (value.profile === "ion.dev-namespace@0.3") {
    validateDevNamespace03Draft(value.draft);
  } else if (value.profile === "ion.moderation@0.2") {
    validateModeration02Draft(value.draft);
  } else {
    validateCustody02Draft(value.draft);
  }
  if (
    !(value.signingSeed instanceof Uint8Array)
    || value.signingSeed.byteLength !== 32
    || (typeof SharedArrayBuffer !== "undefined"
      && value.signingSeed.buffer instanceof SharedArrayBuffer)
  ) {
    invalidRequest("signingSeed must be an unshared 32-byte Uint8Array");
  }
}

function decodeCore01Result(value: unknown): Core01ReconstructionResult {
  if (typeof value !== "string") invalidResult("core01.reconstruct result must be a JSON string");
  assertRepresentableJsonNumbers(value);
  let parsed: unknown;
  try {
    parsed = JSON.parse(value);
  } catch (error) {
    invalidResult("core01.reconstruct result is not JSON", error);
  }
  assertRecord(parsed, "/");
  assertExactKeys(
    parsed,
    ["profile", "status", "evidence_event_ids", "identities", "event_results", "operation_limitations"],
    "/",
  );
  if (parsed.profile !== "ion.core@0.1") invalidResult("profile must be ion.core@0.1");
  assertEnum(parsed.status, CORE01_SUBJECT_STATUSES, "/status");
  assertHex32Array(parsed.evidence_event_ids, "/evidence_event_ids");
  assertArray(parsed.identities, "/identities", (identity, path) => assertRecord(identity, path));
  assertArray(parsed.event_results, "/event_results", (result, path) => {
    assertRecord(result, path);
    assertExactKeys(
      result,
      [
        "input_label",
        "event_id",
        "authored_at_ms",
        "identity_id",
        "signing_key_ref",
        "signer_sequence",
        "signer_previous",
        "kind",
        "status",
        "authoritative",
        "disposition",
        "details",
        "missing_dependencies",
      ],
      path,
    );
    assertString(result.input_label, `${path}/input_label`);
    assertNullableHex32(result.event_id, `${path}/event_id`);
    if (result.authored_at_ms !== null) {
      assertSafeInteger(result.authored_at_ms, `${path}/authored_at_ms`, 0);
    }
    assertNullableHex32(result.identity_id, `${path}/identity_id`);
    assertNullableHex32(result.signing_key_ref, `${path}/signing_key_ref`);
    if (result.signer_sequence !== null) {
      assertSafeInteger(result.signer_sequence, `${path}/signer_sequence`, 0);
    }
    assertNullableHex32(result.signer_previous, `${path}/signer_previous`);
    if (result.kind !== null) assertString(result.kind, `${path}/kind`);
    assertEnum(result.status, CORE01_SUBJECT_STATUSES, `${path}/status`);
    assertBoolean(result.authoritative, `${path}/authoritative`);
    assertEnum(result.disposition, DISPOSITIONS, `${path}/disposition`);
    assertStringArray(result.details, `${path}/details`);
    assertHex32Array(result.missing_dependencies, `${path}/missing_dependencies`);
  });
  assertStringArray(parsed.operation_limitations, "/operation_limitations");
  return parsed as unknown as Core01ReconstructionResult;
}

function validateProfileRequest(value: unknown): asserts value is ProfileReconstructionRequest {
  if (!isRecord(value)) {
    throw new IonSdkError(
      "INVALID_REQUEST",
      "profile.reconstruct request must be a closed object",
    );
  }
  if (value.operation !== "profile.reconstruct") {
    throw new IonSdkError("INVALID_OPERATION", "operation must be profile.reconstruct");
  }
  if (typeof value.profile !== "string" || !SUPPORTED_PROFILES.has(value.profile)) {
    throw new IonSdkError("INVALID_OPERATION", "profile is not in the supported profile registry");
  }
  const expectedKeys = value.profile === "ion.custody@0.2"
    ? ["operation", "profile", "coreInputs", "inputs", "providerBindings"]
    : ["operation", "profile", "coreInputs", "inputs"];
  if (!hasExactKeys(value, expectedKeys)) {
    throw new IonSdkError(
      "INVALID_REQUEST",
      "profile.reconstruct request has an unexpected profile-specific shape",
    );
  }
  validateInputSet(
    value.coreInputs,
    "coreInputs",
    CORE01_MAXIMUM_INPUT_OBJECTS,
    GATE1_MAXIMUM_AGGREGATE_INPUT_BYTES,
  );
  validateInputSet(
    value.inputs,
    "inputs",
    PROFILE_MAXIMUM_INPUT_OBJECTS,
    PROFILE_MAXIMUM_AGGREGATE_INPUT_BYTES,
  );
  if (value.profile === "ion.custody@0.2") {
    if (
      !Array.isArray(value.providerBindings)
      || value.providerBindings.length > CUSTODY_02_MAXIMUM_PROVIDER_BINDINGS
    ) {
      throw new IonSdkError(
        "INPUT_COUNT_BOUND_EXCEEDED",
        `providerBindings exceeds the ${CUSTODY_02_MAXIMUM_PROVIDER_BINDINGS}-binding bound`,
      );
    }
    const labels = new Set<string>();
    for (const [index, binding] of value.providerBindings.entries()) {
      if (!isRecord(binding) || !hasExactKeys(binding, [
        "label",
        "publicKey",
        "signedManifestPayload",
        "manifestSignature",
        "identityGenesisBytes",
      ])) invalidRequest(`providerBindings/${index} has an unexpected exact-evidence shape`);
      validateLabel(binding.label, "INVALID_INPUT_LABEL", `providerBindings/${index}.label`);
      if (labels.has(binding.label)) {
        throw new IonSdkError(
          "INVALID_INPUT_LABEL",
          `providerBindings/${index}.label must be unique`,
        );
      }
      labels.add(binding.label);
      for (const [member, exactLength] of [["publicKey", 32], ["manifestSignature", 64]] as const) {
        const bytes = binding[member];
        if (
          !(bytes instanceof Uint8Array)
          || bytes.byteLength !== exactLength
          || (typeof SharedArrayBuffer !== "undefined" && bytes.buffer instanceof SharedArrayBuffer)
        ) invalidRequest(`providerBindings/${index}.${member} must be an unshared ${exactLength}-byte Uint8Array`);
      }
      for (const member of ["signedManifestPayload", "identityGenesisBytes"] as const) {
        const bytes = binding[member];
        if (
          !(bytes instanceof Uint8Array)
          || bytes.byteLength < 1
          || bytes.byteLength > CUSTODY_02_MAXIMUM_PROVIDER_EVIDENCE_BYTES
          || (typeof SharedArrayBuffer !== "undefined" && bytes.buffer instanceof SharedArrayBuffer)
        ) invalidRequest(
          `providerBindings/${index}.${member} must be an unshared non-empty bounded Uint8Array`,
        );
      }
    }
  }
}

function assertNullableString(value: unknown, path: string): void {
  if (value !== null) assertString(value, path);
}

function assertAttribution(value: unknown, path: string): void {
  assertString(value, path);
  const byteLength = utf8ByteLength(value);
  if (
    byteLength < 1
    || byteLength > 128
    || [...value].some((character) => {
      const codePoint = character.codePointAt(0) ?? 0;
      return codePoint < 0x20 && codePoint !== 0x09 && codePoint !== 0x0a && codePoint !== 0x0d;
    })
  ) {
    invalidResult(`${path} is outside the profile attribution bound`);
  }
}

function assertSortedUniqueBy(
  values: readonly unknown[],
  path: string,
  key: (value: Record<string, unknown>) => unknown,
): void {
  for (let index = 1; index < values.length; index += 1) {
    const previous = values[index - 1];
    const current = values[index];
    assertRecord(previous, `${path}/${index - 1}`);
    assertRecord(current, `${path}/${index}`);
    const previousKey = key(previous);
    const currentKey = key(current);
    if (
      typeof previousKey !== "string"
      || typeof currentKey !== "string"
      || previousKey >= currentKey
    ) {
      invalidResult(`${path} must be sorted and unique by EventId`);
    }
  }
}

function assertDevNamespace02EventResult(value: unknown, path: string): void {
  assertRecord(value, path);
  assertExactKeys(
    value,
    [
      "input_label",
      "event_id",
      "identity_id",
      "signing_key_ref",
      "signer_sequence",
      "signer_previous",
      "namespace_id",
      "kind",
      "status",
      "authoritative",
      "disposition",
      "reason",
      "missing_dependencies",
    ],
    path,
  );
  assertString(value.input_label, `${path}/input_label`);
  for (const key of [
    "event_id",
    "identity_id",
    "signing_key_ref",
    "signer_previous",
    "namespace_id",
  ]) {
    assertNullableHex32(value[key], `${path}/${key}`);
  }
  if (value.signer_sequence !== null) {
    assertSafeInteger(value.signer_sequence, `${path}/signer_sequence`, 0);
  }
  assertNullableString(value.kind, `${path}/kind`);
  assertEnum(value.status, CORE01_SUBJECT_STATUSES, `${path}/status`);
  assertBoolean(value.authoritative, `${path}/authoritative`);
  assertEnum(value.disposition, DISPOSITIONS, `${path}/disposition`);
  assertEnum(value.reason, DEV_NAMESPACE_02_REASONS, `${path}/reason`);
  assertHex32Array(value.missing_dependencies, `${path}/missing_dependencies`);
  if (
    value.authoritative
      ? value.status !== "settled"
        || value.disposition !== "accept_authority_within_scope"
        || value.reason !== "applied"
      : value.disposition === "accept_authority_within_scope"
  ) {
    invalidResult(`${path} has an inconsistent authority disposition`);
  }
}

function assertScopePath(value: unknown, path: string): void {
  assertStringArray(value, path);
  if (!Array.isArray(value) || value.length < 1 || value.length > 8) {
    invalidResult(`${path} must contain 1 to 8 segments`);
  }
  for (const [index, segment] of value.entries()) {
    if (
      typeof segment !== "string"
      || !/^[a-z0-9._-]+$/u.test(segment)
      || segment.length > 64
    ) {
      invalidResult(`${path}/${index} is not a valid scope segment`);
    }
  }
}

function decodeDevNamespace02Result(
  value: unknown,
  request: ProfileReconstructionRequest,
): DevNamespace02ReconstructionResult {
  if (typeof value !== "string") invalidResult("profile.reconstruct result must be a JSON string");
  if (value.length > 4_194_304) invalidResult("profile.reconstruct result exceeds the SDK bound");
  assertRepresentableJsonNumbers(value);
  let parsed: unknown;
  try {
    parsed = JSON.parse(value);
  } catch (error) {
    invalidResult("profile.reconstruct result is not JSON", error);
  }
  assertRecord(parsed, "/");
  assertExactKeys(
    parsed,
    [
      "profile",
      "status",
      "namespace_id",
      "founder_identity",
      "controller_key_ref",
      "controller_attribution",
      "mandatory_label",
      "constitution",
      "grants",
      "exercises",
      "event_results",
      "operation_limitations",
    ],
    "/",
  );
  if (parsed.profile !== "ion.dev-namespace@0.2") {
    invalidResult("profile must be ion.dev-namespace@0.2");
  }
  assertEnum(parsed.status, CORE01_SUBJECT_STATUSES, "/status");
  assertNullableHex32(parsed.namespace_id, "/namespace_id");
  assertNullableHex32(parsed.founder_identity, "/founder_identity");
  assertNullableHex32(parsed.controller_key_ref, "/controller_key_ref");
  if (parsed.controller_attribution !== null) {
    assertAttribution(parsed.controller_attribution, "/controller_attribution");
  }
  if (parsed.mandatory_label !== DEV_NAMESPACE_02_REQUIRED_LABEL) {
    invalidResult("/mandatory_label must preserve the exact founder-control warning");
  }

  assertRecord(parsed.constitution, "/constitution");
  assertExactKeys(
    parsed.constitution,
    ["status", "current_event_id", "constitution_digest", "contributing_event_ids"],
    "/constitution",
  );
  assertEnum(parsed.constitution.status, CORE01_SUBJECT_STATUSES, "/constitution/status");
  assertNullableHex32(parsed.constitution.current_event_id, "/constitution/current_event_id");
  assertNullableHex32(parsed.constitution.constitution_digest, "/constitution/constitution_digest");
  assertHex32Array(parsed.constitution.contributing_event_ids, "/constitution/contributing_event_ids");

  if (!Array.isArray(parsed.grants) || parsed.grants.length > PROFILE_MAXIMUM_INPUT_OBJECTS) {
    invalidResult("/grants exceeds the profile result bound");
  }
  assertArray(parsed.grants, "/grants", (grant, path) => {
    assertRecord(grant, path);
    assertExactKeys(
      grant,
      [
        "grant_event_id",
        "constitution_event_id",
        "grantee_identity",
        "grantee_key_ref",
        "action",
        "scope_path",
        "controller_attribution",
        "authority_lineage",
        "status",
        "revocation_event_ids",
      ],
      path,
    );
    for (const key of [
      "grant_event_id",
      "constitution_event_id",
      "grantee_identity",
      "grantee_key_ref",
    ]) {
      assertHex32(grant[key], `${path}/${key}`);
    }
    assertEnum(grant.action, DEV_NAMESPACE_02_ACTIONS, `${path}/action`);
    assertScopePath(grant.scope_path, `${path}/scope_path`);
    assertAttribution(grant.controller_attribution, `${path}/controller_attribution`);
    assertHex32Array(grant.authority_lineage, `${path}/authority_lineage`);
    if (
      !Array.isArray(grant.authority_lineage)
      || grant.authority_lineage.length !== 3
      || grant.authority_lineage[1] !== grant.constitution_event_id
      || grant.authority_lineage[2] !== grant.grant_event_id
    ) {
      invalidResult(`${path}/authority_lineage does not bind constitution and grant events`);
    }
    assertEnum(grant.status, CORE01_SUBJECT_STATUSES, `${path}/status`);
    assertHex32Array(grant.revocation_event_ids, `${path}/revocation_event_ids`);
    if (
      !Array.isArray(grant.revocation_event_ids)
      || (grant.revocation_event_ids.length === 0
        ? grant.status !== "settled"
        : grant.status !== "retracted")
    ) {
      invalidResult(`${path} status does not match its revocation evidence`);
    }
  });
  assertSortedUniqueBy(parsed.grants, "/grants", (grant) => grant.grant_event_id);

  if (!Array.isArray(parsed.exercises) || parsed.exercises.length > PROFILE_MAXIMUM_INPUT_OBJECTS) {
    invalidResult("/exercises exceeds the profile result bound");
  }
  assertArray(parsed.exercises, "/exercises", (exercise, path) => {
    assertRecord(exercise, path);
    assertExactKeys(
      exercise,
      [
        "event_id",
        "grant_event_id",
        "actor_identity",
        "actor_key_ref",
        "action",
        "scope_path",
        "subject",
        "authority_lineage",
        "status",
        "authoritative",
      ],
      path,
    );
    for (const key of [
      "event_id",
      "grant_event_id",
      "actor_identity",
      "actor_key_ref",
      "subject",
    ]) {
      assertHex32(exercise[key], `${path}/${key}`);
    }
    assertEnum(exercise.action, DEV_NAMESPACE_02_ACTIONS, `${path}/action`);
    assertScopePath(exercise.scope_path, `${path}/scope_path`);
    assertHex32Array(exercise.authority_lineage, `${path}/authority_lineage`);
    if (
      !Array.isArray(exercise.authority_lineage)
      || exercise.authority_lineage.length !== 4
      || exercise.authority_lineage[2] !== exercise.grant_event_id
      || exercise.authority_lineage[3] !== exercise.event_id
    ) {
      invalidResult(`${path}/authority_lineage does not bind grant and exercise events`);
    }
    assertEnum(exercise.status, CORE01_SUBJECT_STATUSES, `${path}/status`);
    assertBoolean(exercise.authoritative, `${path}/authoritative`);
    if (exercise.authoritative && exercise.status !== "settled") {
      invalidResult(`${path} authoritative exercise must be settled`);
    }
  });
  assertSortedUniqueBy(parsed.exercises, "/exercises", (exercise) => exercise.event_id);
  for (const [index, exercise] of parsed.exercises.entries()) {
    assertRecord(exercise, `/exercises/${index}`);
    const grant = parsed.grants.find((candidate) => {
      return isRecord(candidate) && candidate.grant_event_id === exercise.grant_event_id;
    });
    if (grant === undefined) {
      invalidResult(`/exercises/${index} references a grant absent from the projection`);
    }
    assertRecord(grant, `/grants`);
    if (
      !Array.isArray(grant.authority_lineage)
      || !Array.isArray(exercise.authority_lineage)
      || exercise.authority_lineage.slice(0, 3).join(":")
        !== grant.authority_lineage.join(":")
    ) {
      invalidResult(`/exercises/${index}/authority_lineage does not extend its grant lineage`);
    }
  }
  if (
    !Array.isArray(parsed.event_results)
    || parsed.event_results.length !== request.inputs.length
  ) {
    invalidResult("/event_results must correspond one-for-one with profile inputs");
  }
  assertArray(parsed.event_results, "/event_results", assertDevNamespace02EventResult);
  parsed.event_results.forEach((eventResult, index) => {
    assertRecord(eventResult, `/event_results/${index}`);
    if (eventResult.input_label !== request.inputs[index].label) {
      invalidResult(`/event_results/${index}/input_label does not preserve its input label`);
    }
  });
  for (const [index, grant] of parsed.grants.entries()) {
    assertRecord(grant, `/grants/${index}`);
    const eventResult = parsed.event_results.find((candidate) => {
      return isRecord(candidate) && candidate.event_id === grant.grant_event_id;
    });
    if (
      eventResult === undefined
      || !isRecord(eventResult)
      || eventResult.authoritative !== true
      || eventResult.disposition !== "accept_authority_within_scope"
    ) {
      invalidResult(`/grants/${index} is not backed by an authoritative event result`);
    }
    if (
      !Array.isArray(parsed.constitution.contributing_event_ids)
      || !parsed.constitution.contributing_event_ids.includes(grant.constitution_event_id)
      || !Array.isArray(grant.authority_lineage)
      || grant.authority_lineage[0] !== parsed.constitution.contributing_event_ids[0]
    ) {
      invalidResult(`/grants/${index} does not bind the settled constitution lineage`);
    }
  }
  for (const [index, exercise] of parsed.exercises.entries()) {
    assertRecord(exercise, `/exercises/${index}`);
    const eventResult = parsed.event_results.find((candidate) => {
      return isRecord(candidate) && candidate.event_id === exercise.event_id;
    });
    if (
      eventResult === undefined
      || !isRecord(eventResult)
      || eventResult.authoritative !== exercise.authoritative
    ) {
      invalidResult(`/exercises/${index} authority does not match its event result`);
    }
  }
  assertStringArray(parsed.operation_limitations, "/operation_limitations");
  return parsed as unknown as DevNamespace02ReconstructionResult;
}

function assertDevNamespace03Actions(value: unknown, path: string): void {
  if (!Array.isArray(value) || value.length < 1 || value.length > 4) {
    invalidResult(`${path} must contain 1 to 4 actions`);
  }
  let previous = -1;
  value.forEach((action, index) => {
    assertEnum(action, DEV_NAMESPACE_03_ACTIONS, `${path}/${index}`);
    const order = DEV_NAMESPACE_03_ACTION_ORDER.indexOf(
      action as typeof DEV_NAMESPACE_03_ACTION_ORDER[number],
    );
    if (order <= previous) invalidResult(`${path} must be sorted and unique`);
    previous = order;
  });
}

function assertDevNamespace03EventResult(value: unknown, path: string): void {
  assertRecord(value, path);
  assertExactKeys(value, [
    "input_label", "event_id", "identity_id", "signing_key_ref", "signer_sequence",
    "signer_previous", "namespace_id", "kind", "status", "authoritative", "disposition",
    "reason", "missing_dependencies",
  ], path);
  assertString(value.input_label, `${path}/input_label`);
  for (const key of [
    "event_id", "identity_id", "signing_key_ref", "signer_previous", "namespace_id",
  ]) assertNullableHex32(value[key], `${path}/${key}`);
  if (value.signer_sequence !== null) {
    assertSafeInteger(value.signer_sequence, `${path}/signer_sequence`, 0);
    if ((value.signer_sequence === 0) !== (value.signer_previous === null)) {
      invalidResult(`${path} has an inconsistent signer predecessor`);
    }
  }
  assertNullableString(value.kind, `${path}/kind`);
  if (value.kind !== null) assertEnum(value.kind, DEV_NAMESPACE_03_KINDS, `${path}/kind`);
  assertEnum(value.status, CORE01_SUBJECT_STATUSES, `${path}/status`);
  assertBoolean(value.authoritative, `${path}/authoritative`);
  assertEnum(value.disposition, DISPOSITIONS, `${path}/disposition`);
  assertEnum(value.reason, DEV_NAMESPACE_03_REASONS, `${path}/reason`);
  assertHex32Array(value.missing_dependencies, `${path}/missing_dependencies`);
  if (!Array.isArray(value.missing_dependencies)
    || value.missing_dependencies.length > 5
    || new Set(value.missing_dependencies).size !== value.missing_dependencies.length) {
    invalidResult(`${path}/missing_dependencies exceeds the closed proof shape`);
  }
  if (value.authoritative) {
    if (value.status !== "settled"
      || value.disposition !== "accept_authority_within_scope"
      || value.reason !== "applied"
      || value.event_id === null
      || value.identity_id === null
      || value.signing_key_ref === null
      || value.kind === null
      || value.missing_dependencies.length !== 0) {
      invalidResult(`${path} has an inconsistent authority disposition`);
    }
  } else if (value.disposition === "accept_authority_within_scope") {
    invalidResult(`${path} grants authority while authoritative is false`);
  }
  if (value.status === "conflicting" && value.disposition !== "preserve_conflict") {
    invalidResult(`${path} does not preserve its conflict`);
  }
  if (value.disposition === "reject"
    && value.reason !== "invalid_event" && value.reason !== "foreign_namespace") {
    invalidResult(`${path} has an unsupported rejection reason`);
  }
  if (String(value.reason).startsWith("attenuation_")
    && (value.status !== "unverified" || value.disposition !== "accept_without_authority")) {
    invalidResult(`${path} turns an attenuation expansion into authority`);
  }
}

function scopeWithin(parent: readonly unknown[], child: readonly unknown[]): boolean {
  return parent.length <= child.length && parent.every((segment, index) => segment === child[index]);
}

function decodeDevNamespace03Result(
  value: unknown,
  request: ProfileReconstructionRequest,
): DevNamespace03ReconstructionResult {
  if (typeof value !== "string") invalidResult("profile.reconstruct result must be a JSON string");
  if (value.length > 4_194_304) invalidResult("profile.reconstruct result exceeds the SDK bound");
  assertRepresentableJsonNumbers(value);
  let parsed: unknown;
  try {
    parsed = JSON.parse(value);
  } catch (error) {
    invalidResult("profile.reconstruct result is not JSON", error);
  }
  assertRecord(parsed, "/");
  assertExactKeys(parsed, [
    "profile", "status", "namespace_id", "founder_identity", "mandatory_label",
    "constitution", "controllers", "grants", "exercises", "event_results",
    "operation_limitations",
  ], "/");
  if (parsed.profile !== "ion.dev-namespace@0.3") {
    invalidResult("profile must be ion.dev-namespace@0.3");
  }
  assertEnum(parsed.status, CORE01_SUBJECT_STATUSES, "/status");
  assertNullableHex32(parsed.namespace_id, "/namespace_id");
  assertNullableHex32(parsed.founder_identity, "/founder_identity");
  if (parsed.mandatory_label !== DEV_NAMESPACE_03_REQUIRED_LABEL) {
    invalidResult("/mandatory_label must preserve the exact founder-control warning");
  }

  assertRecord(parsed.constitution, "/constitution");
  assertExactKeys(
    parsed.constitution,
    ["status", "current_event_id", "constitution_digest", "contributing_event_ids"],
    "/constitution",
  );
  assertEnum(parsed.constitution.status, CORE01_SUBJECT_STATUSES, "/constitution/status");
  assertNullableHex32(parsed.constitution.current_event_id, "/constitution/current_event_id");
  assertNullableHex32(parsed.constitution.constitution_digest, "/constitution/constitution_digest");
  assertHex32Array(parsed.constitution.contributing_event_ids, "/constitution/contributing_event_ids");
  if (!Array.isArray(parsed.constitution.contributing_event_ids)
    || parsed.constitution.contributing_event_ids.length > PROFILE_MAXIMUM_INPUT_OBJECTS
    || new Set(parsed.constitution.contributing_event_ids).size
      !== parsed.constitution.contributing_event_ids.length) {
    invalidResult("/constitution/contributing_event_ids must be bounded and unique");
  }
  if (parsed.constitution.status === "absent") {
    if (parsed.constitution.current_event_id !== null
      || parsed.constitution.constitution_digest !== null
      || parsed.constitution.contributing_event_ids.length !== 0) {
      invalidResult("/constitution absent status carries a projection");
    }
  } else if (parsed.constitution.status === "settled") {
    const contributing = parsed.constitution.contributing_event_ids;
    if (parsed.constitution.current_event_id === null
      || parsed.constitution.constitution_digest === null
      || contributing.length === 0
      || contributing[contributing.length - 1] !== parsed.constitution.current_event_id) {
      invalidResult("/constitution settled status lacks its exact current chain head");
    }
  }

  if (!Array.isArray(parsed.event_results)
    || parsed.event_results.length !== request.inputs.length) {
    invalidResult("/event_results must correspond one-for-one with profile inputs");
  }
  assertArray(parsed.event_results, "/event_results", assertDevNamespace03EventResult);
  parsed.event_results.forEach((eventResult, index) => {
    assertRecord(eventResult, `/event_results/${index}`);
    if (eventResult.input_label !== request.inputs[index].label) {
      invalidResult(`/event_results/${index}/input_label does not preserve its input label`);
    }
  });
  const resultsById = new Map<string, Record<string, unknown>[]>();
  for (const eventResult of parsed.event_results) {
    assertRecord(eventResult, "/event_results");
    if (typeof eventResult.event_id !== "string") continue;
    const bucket = resultsById.get(eventResult.event_id) ?? [];
    bucket.push(eventResult);
    resultsById.set(eventResult.event_id, bucket);
  }
  const resultForProjection = (eventId: string, kind: string, path: string) => {
    const candidates = resultsById.get(eventId) ?? [];
    const result = candidates.find((candidate) => candidate.kind === kind);
    if (result === undefined) invalidResult(`${path} lacks its exact event result`);
    return result;
  };

  if (!Array.isArray(parsed.controllers)
    || parsed.controllers.length > PROFILE_MAXIMUM_INPUT_OBJECTS) {
    invalidResult("/controllers exceeds the profile result bound");
  }
  const controllerIds = new Set<string>();
  assertArray(parsed.controllers, "/controllers", (controller, path) => {
    assertRecord(controller, path);
    assertExactKeys(controller, [
      "state_event_id", "previous_state_event_id", "controller_identity", "controller_key_ref",
      "attribution", "current",
    ], path);
    for (const key of ["state_event_id", "controller_identity", "controller_key_ref"]) {
      assertHex32(controller[key], `${path}/${key}`);
    }
    assertNullableHex32(controller.previous_state_event_id, `${path}/previous_state_event_id`);
    assertAttribution(controller.attribution, `${path}/attribution`);
    assertBoolean(controller.current, `${path}/current`);
    if (controllerIds.has(controller.state_event_id as string)) {
      invalidResult("/controllers contains a repeated state EventId");
    }
    controllerIds.add(controller.state_event_id as string);
  });
  const controllers = parsed.controllers as unknown[];
  controllers.forEach((controller, index) => {
    assertRecord(controller, `/controllers/${index}`);
    const previous = index === 0 ? null : controllers[index - 1];
    if (controller.previous_state_event_id
      !== (isRecord(previous) ? previous.state_event_id : null)
      || controller.current !== (index === controllers.length - 1)) {
      invalidResult(`/controllers/${index} breaks the exact succession chain`);
    }
    const event = resultForProjection(
      controller.state_event_id as string,
      index === 0 ? "namespace.genesis" : "namespace.controller-succeed",
      `/controllers/${index}/state_event_id`,
    );
    if (event.authoritative !== true) {
      invalidResult(`/controllers/${index} is not backed by authority`);
    }
  });

  if (!Array.isArray(parsed.grants) || parsed.grants.length > PROFILE_MAXIMUM_INPUT_OBJECTS) {
    invalidResult("/grants exceeds the profile result bound");
  }
  assertArray(parsed.grants, "/grants", (grant, path) => {
    assertRecord(grant, path);
    assertExactKeys(grant, [
      "grant_event_id", "parent_grant_event_id", "grantee_identity",
      "grantee_delegation_key_ref", "grantee_exercise_key_ref", "actions", "scope_path",
      "remaining_depth", "expires_at_ms", "authority_lineage", "status", "authoritative",
      "revocation_event_ids",
    ], path);
    for (const key of [
      "grant_event_id", "grantee_identity", "grantee_delegation_key_ref",
      "grantee_exercise_key_ref",
    ]) assertHex32(grant[key], `${path}/${key}`);
    assertNullableHex32(grant.parent_grant_event_id, `${path}/parent_grant_event_id`);
    if (grant.grantee_delegation_key_ref === grant.grantee_exercise_key_ref) {
      invalidResult(`${path} reuses one key for delegation and exercise`);
    }
    assertDevNamespace03Actions(grant.actions, `${path}/actions`);
    assertScopePath(grant.scope_path, `${path}/scope_path`);
    assertSafeInteger(grant.remaining_depth, `${path}/remaining_depth`, 0);
    if (Number(grant.remaining_depth) > 4) invalidResult(`${path}/remaining_depth exceeds 4`);
    if (grant.expires_at_ms !== null) {
      assertSafeInteger(grant.expires_at_ms, `${path}/expires_at_ms`, 0);
    }
    assertHex32Array(grant.authority_lineage, `${path}/authority_lineage`);
    if (!Array.isArray(grant.authority_lineage)
      || grant.authority_lineage.length < 2 || grant.authority_lineage.length > 8
      || grant.authority_lineage[grant.authority_lineage.length - 1] !== grant.grant_event_id
      || new Set(grant.authority_lineage).size !== grant.authority_lineage.length) {
      invalidResult(`${path}/authority_lineage is not a bounded exact chain`);
    }
    assertEnum(grant.status, CORE01_SUBJECT_STATUSES, `${path}/status`);
    assertBoolean(grant.authoritative, `${path}/authoritative`);
    assertHex32Array(grant.revocation_event_ids, `${path}/revocation_event_ids`);
    if (!Array.isArray(grant.revocation_event_ids)
      || new Set(grant.revocation_event_ids).size !== grant.revocation_event_ids.length) {
      invalidResult(`${path}/revocation_event_ids must be unique`);
    }
    if (grant.revocation_event_ids.some(
      (item, index, items) => index > 0 && String(items[index - 1]) >= String(item),
    )) invalidResult(`${path}/revocation_event_ids must be sorted`);
    if (grant.authoritative && (grant.status !== "settled"
      || grant.expires_at_ms !== null || grant.revocation_event_ids.length !== 0)) {
      invalidResult(`${path} overstates current grant authority`);
    }
    if ((grant.status === "retracted") !== (grant.revocation_event_ids.length > 0)) {
      invalidResult(`${path} status contradicts its revocation evidence`);
    }
    const event = resultForProjection(grant.grant_event_id as string, "capability.grant", path);
    if (event.authoritative !== grant.authoritative || event.status !== grant.status) {
      invalidResult(`${path} authority differs from its event result`);
    }
  });
  assertSortedUniqueBy(parsed.grants, "/grants", (grant) => grant.grant_event_id);
  const grantsById = new Map<string, Record<string, unknown>>();
  parsed.grants.forEach((grant, index) => {
    assertRecord(grant, `/grants/${index}`);
    grantsById.set(grant.grant_event_id as string, grant);
  });
  parsed.grants.forEach((grant, index) => {
    assertRecord(grant, `/grants/${index}`);
    if (grant.parent_grant_event_id === null) return;
    const parent = grantsById.get(grant.parent_grant_event_id as string);
    if (parent === undefined) {
      invalidResult(`/grants/${index} lacks its parent grant`);
      return;
    }
    if (!Array.isArray(parent.actions) || !Array.isArray(grant.actions)
      || !Array.isArray(parent.scope_path) || !Array.isArray(grant.scope_path)
      || !Array.isArray(parent.authority_lineage) || !Array.isArray(grant.authority_lineage)) {
      invalidResult(`/grants/${index} has malformed parent authority`);
      return;
    }
    const parentActions = parent.actions as unknown[];
    const grantActions = grant.actions as unknown[];
    const parentScope = parent.scope_path as unknown[];
    const grantScope = grant.scope_path as unknown[];
    const parentLineage = parent.authority_lineage as unknown[];
    const grantLineage = grant.authority_lineage as unknown[];
    if (grantActions.some((action) => !parentActions.includes(action))
      || !scopeWithin(parentScope, grantScope)
      || Number(parent.remaining_depth) < 1
      || Number(grant.remaining_depth) > Number(parent.remaining_depth) - 1
      || (parent.expires_at_ms !== null
        && (grant.expires_at_ms === null
          || Number(grant.expires_at_ms) > Number(parent.expires_at_ms)))
      || grantLineage.length !== parentLineage.length + 1
      || grantLineage.slice(0, -1).some(
        (item, lineageIndex) => item !== parentLineage[lineageIndex],
      )) {
      invalidResult(`/grants/${index} expands or breaks its parent authority`);
    }
  });

  if (!Array.isArray(parsed.exercises)
    || parsed.exercises.length > PROFILE_MAXIMUM_INPUT_OBJECTS) {
    invalidResult("/exercises exceeds the profile result bound");
  }
  assertArray(parsed.exercises, "/exercises", (exercise, path) => {
    assertRecord(exercise, path);
    assertExactKeys(exercise, [
      "event_id", "grant_event_id", "actor_identity", "actor_key_ref", "action", "scope_path",
      "subject", "authority_lineage", "status", "authoritative",
    ], path);
    for (const key of [
      "event_id", "grant_event_id", "actor_identity", "actor_key_ref", "subject",
    ]) assertHex32(exercise[key], `${path}/${key}`);
    assertEnum(exercise.action, DEV_NAMESPACE_03_ACTIONS, `${path}/action`);
    assertScopePath(exercise.scope_path, `${path}/scope_path`);
    assertHex32Array(exercise.authority_lineage, `${path}/authority_lineage`);
    assertEnum(exercise.status, CORE01_SUBJECT_STATUSES, `${path}/status`);
    assertBoolean(exercise.authoritative, `${path}/authoritative`);
    const grant = grantsById.get(exercise.grant_event_id as string);
    if (grant === undefined) {
      invalidResult(`${path} lacks its grant`);
      return;
    }
    if (!Array.isArray(grant.authority_lineage) || !Array.isArray(exercise.authority_lineage)) {
      invalidResult(`${path} has malformed authority lineage`);
      return;
    }
    const grantLineage = grant.authority_lineage as unknown[];
    const exerciseLineage = exercise.authority_lineage as unknown[];
    if (exerciseLineage.length !== grantLineage.length + 1
      || exerciseLineage[exerciseLineage.length - 1] !== exercise.event_id
      || exerciseLineage.slice(0, -1).some(
        (item, index) => item !== grantLineage[index],
      )) invalidResult(`${path}/authority_lineage does not extend its grant`);
    const event = resultForProjection(exercise.event_id as string, "capability.exercise", path);
    if (event.authoritative !== exercise.authoritative || event.status !== exercise.status) {
      invalidResult(`${path} authority differs from its event result`);
    }
    if (exercise.authoritative && (
      grant.authoritative !== true
      || !Array.isArray(grant.actions) || !grant.actions.includes(exercise.action)
      || !Array.isArray(grant.scope_path) || !Array.isArray(exercise.scope_path)
      || !scopeWithin(grant.scope_path, exercise.scope_path)
    )) invalidResult(`${path} expands the grant while claiming authority`);
  });
  assertSortedUniqueBy(parsed.exercises, "/exercises", (exercise) => exercise.event_id);

  if (parsed.namespace_id === null) {
    if (parsed.founder_identity !== null || parsed.controllers.length !== 0
      || parsed.grants.length !== 0 || parsed.exercises.length !== 0
      || parsed.status === "settled"
      || parsed.event_results.some(
        (eventResult) => isRecord(eventResult) && eventResult.authoritative === true,
      )) {
      invalidResult("/namespace_id is absent while namespace authority is projected");
    }
  } else {
    const firstController = controllers[0];
    if (parsed.founder_identity === null || controllers.length === 0
      || !isRecord(firstController)
      || firstController.controller_identity !== parsed.founder_identity
      || parsed.constitution.current_event_id === null
      || parsed.status === "unverified") {
      invalidResult("/namespace_id lacks its founder, controller, or constitution state");
    }
  }
  const limitations = [
    "proposed_unratified_profile",
    "complete_evidence_not_globally_provable",
    "profile_dedicated_nonexpiring_core_device_keys_required",
    "non_null_expiry_preserved_without_authority",
    "no_offline_descendant_checkpoint",
    "no_threshold_or_total_controller_loss_recovery",
    "no_civic_or_collective_authority",
  ];
  if (!Array.isArray(parsed.operation_limitations)
    || parsed.operation_limitations.length !== limitations.length
    || parsed.operation_limitations.some((item, index) => item !== limitations[index])) {
    invalidResult("/operation_limitations must preserve the exact v0.3 boundary");
  }
  return parsed as unknown as DevNamespace03ReconstructionResult;
}

function assertAscii(value: unknown, path: string, maximum: number): void {
  if (
    typeof value !== "string"
    || value.length < 1
    || value.length > maximum
    || !/^[\x20-\x7e]+$/u.test(value)
  ) {
    invalidResult(`${path} must be 1-${maximum} printable ASCII characters`);
  }
}

function assertBasisPoints(value: unknown, path: string): void {
  assertSafeInteger(value, path, 0);
  if (Number(value) > 10_000) invalidResult(`${path} exceeds 10000 basis points`);
}

function assertModerationScores(value: unknown, path: string): void {
  if (!Array.isArray(value) || value.length < 1 || value.length > 4) {
    invalidResult(`${path} must contain 1 to 4 scores`);
  }
  let previousOrder = -1;
  value.forEach((score, index) => {
    assertRecord(score, `${path}/${index}`);
    assertExactKeys(score, ["category", "basis_points"], `${path}/${index}`);
    assertEnum(score.category, MODERATION_02_CATEGORIES, `${path}/${index}/category`);
    const order = MODERATION_02_CATEGORY_ORDER.indexOf(
      score.category as typeof MODERATION_02_CATEGORY_ORDER[number],
    );
    if (order <= previousOrder) invalidResult(`${path} is not sorted and unique by category`);
    previousOrder = order;
    assertBasisPoints(score.basis_points, `${path}/${index}/basis_points`);
  });
}

function assertModerationReasonCodes(value: unknown, path: string): void {
  if (!Array.isArray(value) || value.length < 1 || value.length > 8) {
    invalidResult(`${path} must contain 1 to 8 reason codes`);
  }
  value.forEach((reason, index) => assertAscii(reason, `${path}/${index}`, 64));
  for (let index = 1; index < value.length; index += 1) {
    if (String(value[index - 1]) >= String(value[index])) {
      invalidResult(`${path} must be sorted and unique`);
    }
  }
}

function assertModerationRules(value: unknown, path: string): void {
  if (!Array.isArray(value) || value.length < 1 || value.length > 16) {
    invalidResult(`${path} must contain 1 to 16 rules`);
  }
  value.forEach((rule, ruleIndex) => {
    assertRecord(rule, `${path}/${ruleIndex}`);
    assertExactKeys(
      rule,
      ["conditions", "action", "reason_code"],
      `${path}/${ruleIndex}`,
    );
    if (!Array.isArray(rule.conditions) || rule.conditions.length < 1
      || rule.conditions.length > 8) {
      invalidResult(`${path}/${ruleIndex}/conditions must contain 1 to 8 conditions`);
    }
    let previousOrder = -1;
    rule.conditions.forEach((condition, conditionIndex) => {
      const conditionPath = `${path}/${ruleIndex}/conditions/${conditionIndex}`;
      assertRecord(condition, conditionPath);
      assertExactKeys(
        condition,
        ["category", "comparator", "threshold_basis_points"],
        conditionPath,
      );
      assertEnum(condition.category, MODERATION_02_CATEGORIES, `${conditionPath}/category`);
      const order = MODERATION_02_CATEGORY_ORDER.indexOf(
        condition.category as typeof MODERATION_02_CATEGORY_ORDER[number],
      );
      if (order <= previousOrder) {
        invalidResult(`${path}/${ruleIndex}/conditions is not sorted and unique by category`);
      }
      previousOrder = order;
      assertEnum(condition.comparator, MODERATION_02_COMPARATORS, `${conditionPath}/comparator`);
      assertBasisPoints(
        condition.threshold_basis_points,
        `${conditionPath}/threshold_basis_points`,
      );
    });
    assertEnum(rule.action, MODERATION_02_ACTIONS, `${path}/${ruleIndex}/action`);
    assertAscii(rule.reason_code, `${path}/${ruleIndex}/reason_code`, 64);
  });
}

function assertModeration02EventResult(value: unknown, path: string): void {
  assertRecord(value, path);
  assertExactKeys(
    value,
    [
      "input_label",
      "event_id",
      "identity_id",
      "signing_key_ref",
      "signer_sequence",
      "signer_previous",
      "kind",
      "status",
      "authorized_signer",
      "profile_authoritative",
      "authority_scope",
      "disposition",
      "reason",
      "missing_dependencies",
      "missing_procedures",
    ],
    path,
  );
  assertString(value.input_label, `${path}/input_label`);
  for (const key of ["event_id", "identity_id", "signing_key_ref", "signer_previous"]) {
    assertNullableHex32(value[key], `${path}/${key}`);
  }
  if (value.signer_sequence !== null) {
    assertSafeInteger(value.signer_sequence, `${path}/signer_sequence`, 0);
  }
  assertNullableString(value.kind, `${path}/kind`);
  if (value.kind !== null) assertEnum(value.kind, MODERATION_02_KINDS, `${path}/kind`);
  assertEnum(value.status, CORE01_SUBJECT_STATUSES, `${path}/status`);
  assertBoolean(value.authorized_signer, `${path}/authorized_signer`);
  assertBoolean(value.profile_authoritative, `${path}/profile_authoritative`);
  assertEnum(value.authority_scope, MODERATION_02_AUTHORITY_SCOPES, `${path}/authority_scope`);
  assertEnum(value.disposition, DISPOSITIONS, `${path}/disposition`);
  assertEnum(value.reason, MODERATION_02_REASONS, `${path}/reason`);
  assertHex32Array(value.missing_dependencies, `${path}/missing_dependencies`);
  assertStringArray(value.missing_procedures, `${path}/missing_procedures`);
  if (!Array.isArray(value.missing_procedures)) return;
  value.missing_procedures.forEach((procedure, index) => {
    assertEnum(procedure, MODERATION_02_MISSING_PROCEDURES, `${path}/missing_procedures/${index}`);
  });
  if (value.profile_authoritative && (
    value.authorized_signer !== true
    || value.disposition !== "accept_authority_within_scope"
    || value.reason !== "applied"
    || !["issuer_policy_declaration", "deterministic_issuer_decision"].includes(
      String(value.authority_scope),
    )
  )) {
    invalidResult(`${path} has inconsistent profile authority`);
  }
  if (value.authority_scope === "signer_attribution" && (
    value.authorized_signer !== true
    || value.profile_authoritative !== false
    || value.disposition !== "accept_authority_within_scope"
    || value.reason !== "applied"
  )) {
    invalidResult(`${path} has inconsistent signer-attribution authority`);
  }
  if (
    value.reason === "appeal_eligibility_unestablished"
    && (value.disposition !== "preserve_pending_evidence"
      || value.profile_authoritative !== false
      || value.missing_procedures.length !== 1
      || value.missing_procedures[0] !== "appeal_eligibility")
  ) {
    invalidResult(`${path} does not preserve missing appeal eligibility`);
  }
  if (
    value.reason === "reviewer_eligibility_unestablished"
    && (value.disposition !== "preserve_pending_evidence"
      || value.profile_authoritative !== false
      || value.missing_procedures.length !== 1
      || value.missing_procedures[0] !== "reviewer_eligibility")
  ) {
    invalidResult(`${path} does not preserve missing reviewer eligibility`);
  }
}

function decodeModeration02Result(
  value: unknown,
  request: ProfileReconstructionRequest,
): Moderation02ReconstructionResult {
  if (typeof value !== "string") invalidResult("profile.reconstruct result must be a JSON string");
  if (value.length > 4_194_304) invalidResult("profile.reconstruct result exceeds the SDK bound");
  assertRepresentableJsonNumbers(value);
  let parsed: unknown;
  try {
    parsed = JSON.parse(value);
  } catch (error) {
    invalidResult("profile.reconstruct result is not JSON", error);
  }
  assertRecord(parsed, "/");
  assertExactKeys(
    parsed,
    [
      "profile",
      "status",
      "attestations",
      "policies",
      "decisions",
      "appeals",
      "reviews",
      "event_results",
      "operation_limitations",
    ],
    "/",
  );
  if (parsed.profile !== "ion.moderation@0.2") {
    invalidResult("profile must be ion.moderation@0.2");
  }
  assertEnum(parsed.status, CORE01_SUBJECT_STATUSES, "/status");
  for (const key of ["attestations", "policies", "decisions", "appeals", "reviews"]) {
    if (!Array.isArray(parsed[key]) || parsed[key].length > PROFILE_MAXIMUM_INPUT_OBJECTS) {
      invalidResult(`/${key} exceeds the profile result bound`);
    }
  }

  assertArray(parsed.attestations, "/attestations", (attestation, path) => {
    assertRecord(attestation, path);
    assertExactKeys(attestation, [
      "event_id",
      "target_event",
      "classifier_identity",
      "classifier_key_ref",
      "classifier_identifier",
      "model_version",
      "scores",
      "uncertainty_basis_points",
      "evidence_references",
      "inference_settings_digest",
      "truth_status",
      "provider_adopted",
    ], path);
    for (const key of [
      "event_id",
      "target_event",
      "classifier_identity",
      "classifier_key_ref",
      "inference_settings_digest",
    ]) assertHex32(attestation[key], `${path}/${key}`);
    assertAscii(attestation.classifier_identifier, `${path}/classifier_identifier`, 96);
    assertAscii(attestation.model_version, `${path}/model_version`, 64);
    assertModerationScores(attestation.scores, `${path}/scores`);
    assertBasisPoints(attestation.uncertainty_basis_points, `${path}/uncertainty_basis_points`);
    assertHex32Array(attestation.evidence_references, `${path}/evidence_references`);
    if (attestation.truth_status !== "unestablished" || attestation.provider_adopted !== false) {
      invalidResult(`${path} must expose unestablished truth and no provider adoption`);
    }
  });
  assertSortedUniqueBy(parsed.attestations, "/attestations", (item) => item.event_id);

  assertArray(parsed.policies, "/policies", (policy, path) => {
    assertRecord(policy, path);
    assertExactKeys(policy, [
      "event_id",
      "issuer_identity",
      "issuer_key_ref",
      "policy_identifier",
      "policy_version",
      "context",
      "rules",
      "default_action",
      "appeal_route",
      "provider_adopted",
    ], path);
    for (const key of ["event_id", "issuer_identity", "issuer_key_ref"]) {
      assertHex32(policy[key], `${path}/${key}`);
    }
    assertAscii(policy.policy_identifier, `${path}/policy_identifier`, 96);
    assertSafeInteger(policy.policy_version, `${path}/policy_version`, 1);
    if (Number(policy.policy_version) > 65_535) invalidResult(`${path}/policy_version exceeds 65535`);
    assertAscii(policy.context, `${path}/context`, 64);
    assertModerationRules(policy.rules, `${path}/rules`);
    assertEnum(policy.default_action, MODERATION_02_ACTIONS, `${path}/default_action`);
    assertAscii(policy.appeal_route, `${path}/appeal_route`, 160);
    if (policy.provider_adopted !== false) invalidResult(`${path}/provider_adopted must be false`);
  });
  assertSortedUniqueBy(parsed.policies, "/policies", (item) => item.event_id);

  assertArray(parsed.decisions, "/decisions", (decision, path) => {
    assertRecord(decision, path);
    assertExactKeys(decision, [
      "event_id",
      "target_event",
      "policy_event_id",
      "attestation_event_id",
      "issuer_identity",
      "issuer_key_ref",
      "action",
      "reason_codes",
      "exact_evaluation",
      "provider_adopted",
    ], path);
    for (const key of [
      "event_id",
      "target_event",
      "policy_event_id",
      "attestation_event_id",
      "issuer_identity",
      "issuer_key_ref",
    ]) assertHex32(decision[key], `${path}/${key}`);
    assertEnum(decision.action, MODERATION_02_ACTIONS, `${path}/action`);
    assertModerationReasonCodes(decision.reason_codes, `${path}/reason_codes`);
    if (decision.exact_evaluation !== true || decision.provider_adopted !== false) {
      invalidResult(`${path} must expose exact evaluation and no provider adoption`);
    }
  });
  assertSortedUniqueBy(parsed.decisions, "/decisions", (item) => item.event_id);

  assertArray(parsed.appeals, "/appeals", (appeal, path) => {
    assertRecord(appeal, path);
    assertExactKeys(appeal, [
      "event_id",
      "decision_event_id",
      "appellant_identity",
      "statement_digest",
      "requested_action",
      "eligibility_established",
      "provider_adopted",
      "mutates_prior_events",
    ], path);
    for (const key of ["event_id", "decision_event_id", "appellant_identity", "statement_digest"]) {
      assertHex32(appeal[key], `${path}/${key}`);
    }
    assertEnum(appeal.requested_action, MODERATION_02_ACTIONS, `${path}/requested_action`);
    if (appeal.eligibility_established !== false
      || appeal.provider_adopted !== false
      || appeal.mutates_prior_events !== false) {
      invalidResult(`${path} invents eligibility, adoption, or mutation`);
    }
  });
  assertSortedUniqueBy(parsed.appeals, "/appeals", (item) => item.event_id);

  assertArray(parsed.reviews, "/reviews", (review, path) => {
    assertRecord(review, path);
    assertExactKeys(review, [
      "event_id",
      "decision_event_id",
      "appeal_event_id",
      "reviewer_identity",
      "outcome",
      "reason_codes",
      "reviewer_identifier",
      "eligibility_established",
      "provider_adopted",
      "mutates_prior_events",
    ], path);
    for (const key of ["event_id", "decision_event_id", "reviewer_identity"]) {
      assertHex32(review[key], `${path}/${key}`);
    }
    assertNullableHex32(review.appeal_event_id, `${path}/appeal_event_id`);
    assertEnum(review.outcome, MODERATION_02_ACTIONS, `${path}/outcome`);
    assertModerationReasonCodes(review.reason_codes, `${path}/reason_codes`);
    assertAscii(review.reviewer_identifier, `${path}/reviewer_identifier`, 96);
    if (review.eligibility_established !== false
      || review.provider_adopted !== false
      || review.mutates_prior_events !== false) {
      invalidResult(`${path} invents eligibility, adoption, or mutation`);
    }
  });
  assertSortedUniqueBy(parsed.reviews, "/reviews", (item) => item.event_id);

  if (!Array.isArray(parsed.event_results) || parsed.event_results.length !== request.inputs.length) {
    invalidResult("/event_results must correspond one-for-one with profile inputs");
  }
  assertArray(parsed.event_results, "/event_results", assertModeration02EventResult);
  parsed.event_results.forEach((eventResult, index) => {
    assertRecord(eventResult, `/event_results/${index}`);
    if (eventResult.input_label !== request.inputs[index].label) {
      invalidResult(`/event_results/${index}/input_label does not preserve its input label`);
    }
  });
  for (const projection of [
    ...parsed.attestations,
    ...parsed.policies,
    ...parsed.decisions,
    ...parsed.appeals,
    ...parsed.reviews,
  ]) {
    assertRecord(projection, "/projection");
    if (!parsed.event_results.some((result) => {
      return isRecord(result) && result.event_id === projection.event_id;
    })) invalidResult("a semantic projection lacks its input-aligned event result");
  }
  assertStringArray(parsed.operation_limitations, "/operation_limitations");
  return parsed as unknown as Moderation02ReconstructionResult;
}

function assertCustody02EventResult(value: unknown, path: string): void {
  assertRecord(value, path);
  assertExactKeys(value, [
    "input_label", "event_id", "identity_id", "signing_key_ref", "signer_sequence",
    "signer_previous", "kind", "status", "authoritative", "disposition", "reason",
    "missing_dependencies",
  ], path);
  assertString(value.input_label, `${path}/input_label`);
  for (const key of ["event_id", "identity_id", "signing_key_ref", "signer_previous"]) {
    assertNullableHex32(value[key], `${path}/${key}`);
  }
  if (value.signer_sequence !== null) {
    assertSafeInteger(value.signer_sequence, `${path}/signer_sequence`, 0);
  }
  assertNullableString(value.kind, `${path}/kind`);
  if (value.kind !== null) assertEnum(value.kind, CUSTODY_02_KINDS, `${path}/kind`);
  assertEnum(value.status, CORE01_SUBJECT_STATUSES, `${path}/status`);
  assertBoolean(value.authoritative, `${path}/authoritative`);
  assertEnum(value.disposition, DISPOSITIONS, `${path}/disposition`);
  assertEnum(value.reason, CUSTODY_02_REASONS, `${path}/reason`);
  assertHex32Array(value.missing_dependencies, `${path}/missing_dependencies`);
  if (!Array.isArray(value.missing_dependencies)
    || value.missing_dependencies.length > 3
    || new Set(value.missing_dependencies).size !== value.missing_dependencies.length
    || value.missing_dependencies.some((item, index, items) => index > 0 && items[index - 1] >= item)) {
    invalidResult(`${path}/missing_dependencies must be bounded, sorted, and unique`);
  }
  const parsedMembers = [
    value.event_id,
    value.identity_id,
    value.signing_key_ref,
    value.signer_sequence,
    value.kind,
  ];
  const presentMembers = parsedMembers.filter((member) => member !== null).length;
  if (presentMembers !== 0 && presentMembers !== parsedMembers.length) {
    invalidResult(`${path} has a partial parsed-event identity`);
  }
  if (value.signer_sequence === null) {
    if (value.signer_previous !== null) {
      invalidResult(`${path} has a predecessor without a signer sequence`);
    }
  } else if ((value.signer_sequence === 0) !== (value.signer_previous === null)) {
    invalidResult(`${path} has inconsistent signer sequence/predecessor coupling`);
  }
  if (
    value.authoritative
      ? value.status !== "settled"
        || value.disposition !== "accept_authority_within_scope"
        || value.reason !== "applied"
        || presentMembers !== parsedMembers.length
        || value.missing_dependencies.length !== 0
      : value.disposition === "accept_authority_within_scope"
  ) invalidResult(`${path} has an inconsistent authority disposition`);
}

function decodeCustody02Result(
  value: unknown,
  request: ProfileReconstructionRequest,
): Custody02ReconstructionResult {
  if (typeof value !== "string") invalidResult("profile.reconstruct result must be a JSON string");
  if (value.length > 4_194_304) invalidResult("profile.reconstruct result exceeds the SDK bound");
  assertRepresentableJsonNumbers(value);
  let parsed: unknown;
  try {
    parsed = JSON.parse(value);
  } catch (error) {
    invalidResult("profile.reconstruct result is not JSON", error);
  }
  assertRecord(parsed, "/");
  assertExactKeys(parsed, [
    "profile", "status", "requests", "receipts", "audits", "repairs", "event_results",
    "operation_limitations",
  ], "/");
  if (parsed.profile !== "ion.custody@0.2") invalidResult("profile must be ion.custody@0.2");
  assertEnum(parsed.status, CORE01_SUBJECT_STATUSES, "/status");
  for (const key of ["requests", "receipts", "audits", "repairs"]) {
    if (!Array.isArray(parsed[key]) || parsed[key].length > PROFILE_MAXIMUM_INPUT_OBJECTS) {
      invalidResult(`/${key} exceeds the profile result bound`);
    }
  }
  assertArray(parsed.requests, "/requests", (item, path) => {
    assertRecord(item, path);
    assertExactKeys(item, [
      "event_id", "requester_identity", "object_kind", "object_id", "byte_length",
      "retention_duration_ms", "replica_target", "operator_diversity_target", "delivery_class",
      "maximum_resource_units", "funding_kind", "sponsor_or_contract",
    ], path);
    for (const key of ["event_id", "requester_identity", "object_id"]) {
      assertHex32(item[key], `${path}/${key}`);
    }
    assertEnum(item.object_kind, CUSTODY_02_OBJECT_KINDS, `${path}/object_kind`);
    assertEnum(item.delivery_class, CUSTODY_02_DELIVERY_CLASSES, `${path}/delivery_class`);
    assertEnum(item.funding_kind, CUSTODY_02_FUNDING_KINDS, `${path}/funding_kind`);
    if (item.sponsor_or_contract !== null) {
      assertHex32(item.sponsor_or_contract, `${path}/sponsor_or_contract`);
    }
    assertSafeInteger(item.byte_length, `${path}/byte_length`, 1);
    if (Number(item.byte_length) > CUSTODY_02_MAXIMUM_OBJECT_BYTES) {
      invalidResult(`${path}/byte_length exceeds the custody object bound`);
    }
    assertSafeInteger(item.retention_duration_ms, `${path}/retention_duration_ms`, 1);
    if (Number(item.retention_duration_ms) > CUSTODY_02_MAXIMUM_RETENTION_MS) {
      invalidResult(`${path}/retention_duration_ms exceeds the custody term bound`);
    }
    assertSafeInteger(item.replica_target, `${path}/replica_target`, 1);
    assertSafeInteger(item.operator_diversity_target, `${path}/operator_diversity_target`, 1);
    assertSafeInteger(item.maximum_resource_units, `${path}/maximum_resource_units`, 0);
    if (Number(item.replica_target) > CUSTODY_02_MAXIMUM_REPLICAS
      || Number(item.operator_diversity_target) > CUSTODY_02_MAXIMUM_REPLICAS
      || Number(item.operator_diversity_target) > Number(item.replica_target)) {
      invalidResult(`${path} has impossible provider diversity`);
    }
    if ((item.funding_kind === "sponsor") !== (item.sponsor_or_contract !== null)) {
      invalidResult(`${path} has inconsistent sponsor funding evidence`);
    }
  });
  assertSortedUniqueBy(parsed.requests, "/requests", (item) => item.event_id);

  assertArray(parsed.receipts, "/receipts", (item, path) => {
    assertRecord(item, path);
    assertExactKeys(item, [
      "event_id", "request_event_id", "provider_id", "manifest_id", "service_identity_id",
      "object_id", "byte_length", "retention_start_ms", "retention_end_ms",
      "operator_disclosure", "upstream_disclosures", "released_by",
    ], path);
    for (const key of [
      "event_id", "request_event_id", "provider_id", "manifest_id", "service_identity_id",
      "object_id",
    ]) assertHex32(item[key], `${path}/${key}`);
    assertSafeInteger(item.byte_length, `${path}/byte_length`, 1);
    if (Number(item.byte_length) > CUSTODY_02_MAXIMUM_OBJECT_BYTES) {
      invalidResult(`${path}/byte_length exceeds the custody object bound`);
    }
    assertSafeInteger(item.retention_start_ms, `${path}/retention_start_ms`, 0);
    assertSafeInteger(item.retention_end_ms, `${path}/retention_end_ms`, 1);
    if (Number(item.retention_start_ms) >= Number(item.retention_end_ms)) {
      invalidResult(`${path} has a non-increasing retention interval`);
    }
    assertAscii(item.operator_disclosure, `${path}/operator_disclosure`, 256);
    assertStringArray(item.upstream_disclosures, `${path}/upstream_disclosures`);
    if (!Array.isArray(item.upstream_disclosures) || item.upstream_disclosures.length > 16) {
      invalidResult(`${path}/upstream_disclosures exceeds the bound`);
    }
    item.upstream_disclosures.forEach((disclosure, index) => {
      assertAscii(disclosure, `${path}/upstream_disclosures/${index}`, 256);
    });
    if (item.upstream_disclosures.some(
      (disclosure, index, disclosures) => index > 0 && disclosures[index - 1] >= disclosure,
    )) invalidResult(`${path}/upstream_disclosures must be sorted and unique`);
    assertHex32Array(item.released_by, `${path}/released_by`);
    if (!Array.isArray(item.released_by)
      || item.released_by.length > PROFILE_MAXIMUM_INPUT_OBJECTS
      || new Set(item.released_by).size !== item.released_by.length) {
      invalidResult(`${path}/released_by must be bounded and unique`);
    }
  });
  assertSortedUniqueBy(parsed.receipts, "/receipts", (item) => item.event_id);

  assertArray(parsed.audits, "/audits", (item, path) => {
    assertRecord(item, path);
    assertExactKeys(item, [
      "event_id", "receipt_event_id", "custodian_provider_id", "auditor_provider_id",
      "auditor_manifest_id", "outcome", "auditor_distinct_from_custodian", "observed_at_ms",
    ], path);
    for (const key of [
      "event_id", "receipt_event_id", "custodian_provider_id", "auditor_provider_id",
      "auditor_manifest_id",
    ]) assertHex32(item[key], `${path}/${key}`);
    assertEnum(item.outcome, CUSTODY_02_AUDIT_OUTCOMES, `${path}/outcome`);
    assertBoolean(item.auditor_distinct_from_custodian, `${path}/auditor_distinct_from_custodian`);
    if (item.auditor_distinct_from_custodian
      !== (item.auditor_provider_id !== item.custodian_provider_id)) {
      invalidResult(`${path} misstates provider identity distinctness`);
    }
    assertSafeInteger(item.observed_at_ms, `${path}/observed_at_ms`, 0);
  });
  assertSortedUniqueBy(parsed.audits, "/audits", (item) => item.event_id);

  assertArray(parsed.repairs, "/repairs", (item, path) => {
    assertRecord(item, path);
    assertExactKeys(item, [
      "event_id", "failed_audit_event_id", "surviving_receipt_event_id",
      "replacement_receipt_event_id", "object_id", "byte_length", "provider_ids",
      "authority_lineage",
    ], path);
    for (const key of [
      "event_id", "failed_audit_event_id", "surviving_receipt_event_id",
      "replacement_receipt_event_id", "object_id",
    ]) assertHex32(item[key], `${path}/${key}`);
    assertSafeInteger(item.byte_length, `${path}/byte_length`, 1);
    if (Number(item.byte_length) > CUSTODY_02_MAXIMUM_OBJECT_BYTES) {
      invalidResult(`${path}/byte_length exceeds the custody object bound`);
    }
    assertHex32Array(item.provider_ids, `${path}/provider_ids`);
    assertHex32Array(item.authority_lineage, `${path}/authority_lineage`);
    if (!Array.isArray(item.provider_ids) || item.provider_ids.length !== 3
      || new Set(item.provider_ids).size !== 3) {
      invalidResult(`${path}/provider_ids must contain three distinct provider identities`);
    }
    if (!Array.isArray(item.authority_lineage) || item.authority_lineage.length !== 5
      || item.authority_lineage[1] !== item.failed_audit_event_id
      || item.authority_lineage[2] !== item.surviving_receipt_event_id
      || item.authority_lineage[3] !== item.replacement_receipt_event_id
      || item.authority_lineage[4] !== item.event_id) {
      invalidResult(`${path}/authority_lineage does not bind exact audit, receipts, and repair`);
    }
  });
  assertSortedUniqueBy(parsed.repairs, "/repairs", (item) => item.event_id);

  if (!Array.isArray(parsed.event_results) || parsed.event_results.length !== request.inputs.length) {
    invalidResult("/event_results must correspond one-for-one with profile inputs");
  }
  assertArray(parsed.event_results, "/event_results", assertCustody02EventResult);
  parsed.event_results.forEach((eventResult, index) => {
    assertRecord(eventResult, `/event_results/${index}`);
    if (eventResult.input_label !== request.inputs[index].label) {
      invalidResult(`/event_results/${index}/input_label does not preserve its input label`);
    }
  });
  const authoritativeByEventId = new Map<string, Record<string, unknown>>();
  parsed.event_results.forEach((eventResult, index) => {
    assertRecord(eventResult, `/event_results/${index}`);
    if (eventResult.authoritative !== true) return;
    assertHex32(eventResult.event_id, `/event_results/${index}/event_id`);
    if (authoritativeByEventId.has(eventResult.event_id)) {
      invalidResult("/event_results contains duplicate authoritative EventIds");
    }
    authoritativeByEventId.set(eventResult.event_id, eventResult);
  });
  const projectionMap = (
    values: readonly unknown[],
    path: string,
  ): Map<string, Record<string, unknown>> => {
    const output = new Map<string, Record<string, unknown>>();
    values.forEach((projection, index) => {
      assertRecord(projection, `${path}/${index}`);
      assertHex32(projection.event_id, `${path}/${index}/event_id`);
      output.set(projection.event_id, projection);
    });
    return output;
  };
  const requestsById = projectionMap(parsed.requests, "/requests");
  const receiptsById = projectionMap(parsed.receipts, "/receipts");
  const auditsById = projectionMap(parsed.audits, "/audits");
  const repairsById = projectionMap(parsed.repairs, "/repairs");
  const authorityFor = (
    eventId: unknown,
    kind: string,
    path: string,
  ): Record<string, unknown> => {
    assertHex32(eventId, path);
    const result = authoritativeByEventId.get(eventId);
    if (result?.kind !== kind) {
      invalidResult(`${path} lacks an authoritative ${kind} result`);
    }
    return result;
  };

  for (const [eventId, projection] of requestsById) {
    const result = authorityFor(eventId, "availability.request", `/requests/${eventId}/event_id`);
    if (result.identity_id !== projection.requester_identity) {
      invalidResult(`/requests/${eventId} differs from its authoritative requester identity`);
    }
  }

  const releasedIds = new Set<string>();
  for (const [eventId, receipt] of receiptsById) {
    const result = authorityFor(eventId, "custody.receipt", `/receipts/${eventId}/event_id`);
    if (result.identity_id !== receipt.service_identity_id) {
      invalidResult(`/receipts/${eventId} differs from its authoritative service identity`);
    }
    assertHex32(receipt.request_event_id, `/receipts/${eventId}/request_event_id`);
    const custodyRequest = requestsById.get(receipt.request_event_id);
    if (custodyRequest === undefined
      || receipt.object_id !== custodyRequest.object_id
      || receipt.byte_length !== custodyRequest.byte_length
      || Number(receipt.retention_end_ms) - Number(receipt.retention_start_ms)
        !== Number(custodyRequest.retention_duration_ms)) {
      invalidResult(`/receipts/${eventId} does not bind its exact authoritative request`);
    }
    if (!Array.isArray(receipt.released_by)) {
      invalidResult(`/receipts/${eventId}/released_by must be an array`);
    }
    for (const releaseId of receipt.released_by) {
      const release = authorityFor(releaseId, "custody.release", `/receipts/${eventId}/released_by`);
      if (release.identity_id !== receipt.service_identity_id || releasedIds.has(releaseId)) {
        invalidResult(`/receipts/${eventId}/released_by has inconsistent release authority`);
      }
      releasedIds.add(releaseId);
    }
  }

  for (const [eventId, audit] of auditsById) {
    authorityFor(eventId, "custody.audit", `/audits/${eventId}/event_id`);
    assertHex32(audit.receipt_event_id, `/audits/${eventId}/receipt_event_id`);
    const receipt = receiptsById.get(audit.receipt_event_id);
    if (receipt === undefined || audit.custodian_provider_id !== receipt.provider_id) {
      invalidResult(`/audits/${eventId} does not bind its exact custodian receipt`);
    }
  }

  for (const [eventId, repair] of repairsById) {
    authorityFor(eventId, "custody.repair", `/repairs/${eventId}/event_id`);
    assertHex32(repair.failed_audit_event_id, `/repairs/${eventId}/failed_audit_event_id`);
    assertHex32(
      repair.surviving_receipt_event_id,
      `/repairs/${eventId}/surviving_receipt_event_id`,
    );
    assertHex32(
      repair.replacement_receipt_event_id,
      `/repairs/${eventId}/replacement_receipt_event_id`,
    );
    const failedAudit = auditsById.get(repair.failed_audit_event_id);
    const survivingReceipt = receiptsById.get(repair.surviving_receipt_event_id);
    const replacementReceipt = receiptsById.get(repair.replacement_receipt_event_id);
    if (failedAudit === undefined || failedAudit.outcome !== "failed") {
      invalidResult(`/repairs/${eventId} lacks its exact failed audit`);
    }
    assertHex32(failedAudit.receipt_event_id, `/repairs/${eventId}/failed_receipt_event_id`);
    const failedReceipt = receiptsById.get(failedAudit.receipt_event_id);
    if (failedReceipt === undefined || survivingReceipt === undefined || replacementReceipt === undefined) {
      invalidResult(`/repairs/${eventId} lacks its authoritative receipt topology`);
    }
    const receiptIds = [
      failedAudit.receipt_event_id,
      repair.surviving_receipt_event_id,
      repair.replacement_receipt_event_id,
    ];
    const requestIds = [
      failedReceipt.request_event_id,
      survivingReceipt.request_event_id,
      replacementReceipt.request_event_id,
    ];
    const objectIds = [failedReceipt.object_id, survivingReceipt.object_id, replacementReceipt.object_id];
    const byteLengths = [
      failedReceipt.byte_length,
      survivingReceipt.byte_length,
      replacementReceipt.byte_length,
    ];
    assertHex32(failedReceipt.provider_id, `/repairs/${eventId}/failed_provider_id`);
    assertHex32(survivingReceipt.provider_id, `/repairs/${eventId}/surviving_provider_id`);
    assertHex32(replacementReceipt.provider_id, `/repairs/${eventId}/replacement_provider_id`);
    const expectedProviderIds = [
      failedReceipt.provider_id,
      survivingReceipt.provider_id,
      replacementReceipt.provider_id,
    ].sort();
    if (new Set(receiptIds).size !== 3
      || new Set(requestIds).size !== 1
      || objectIds.some((objectId) => objectId !== repair.object_id)
      || byteLengths.some((byteLength) => byteLength !== repair.byte_length)
      || !Array.isArray(repair.provider_ids)
      || repair.provider_ids.some((providerId, index) => providerId !== expectedProviderIds[index])
      || !Array.isArray(repair.authority_lineage)
      || repair.authority_lineage[0] !== failedAudit.receipt_event_id) {
      invalidResult(`/repairs/${eventId} contradicts its exact failed/surviving/replacement lineage`);
    }
  }

  for (const [eventId, result] of authoritativeByEventId) {
    const projected = result.kind === "availability.request"
      ? requestsById.has(eventId)
      : result.kind === "custody.receipt"
      ? receiptsById.has(eventId)
      : result.kind === "custody.audit"
      ? auditsById.has(eventId)
      : result.kind === "custody.repair"
      ? repairsById.has(eventId)
      : result.kind === "custody.release"
      ? releasedIds.has(eventId)
      : false;
    if (!projected) invalidResult(`authoritative ${String(result.kind)} lacks its semantic projection`);
  }
  const expectedStatus = parsed.event_results.some((result) => isRecord(result)
    && result.status === "conflicting")
    ? "conflicting"
    : parsed.event_results.some((result) => isRecord(result) && result.authoritative === true)
    ? "settled"
    : "unverified";
  if (parsed.status !== expectedStatus) invalidResult("/status contradicts the event results");
  const limitations = [
    "proposed_unratified_profile",
    "signed_claims_do_not_prove_elapsed_or_future_retention",
    "provider_identity_is_service_control_not_legal_organisation",
    "organisational_independence_not_cryptographically_proven",
    "provider_manifest_schema_requires_separate_gate9_verification",
    "complete_object_sha256_audit_only",
    "no_scheduled_audit_term_enforcement_funding_or_provider_root_rotation",
    "exact_events_manifests_and_blobs_required_for_exit",
  ];
  if (!Array.isArray(parsed.operation_limitations)
    || parsed.operation_limitations.length !== limitations.length
    || parsed.operation_limitations.some((item, index) => item !== limitations[index])) {
    invalidResult("/operation_limitations must preserve the exact custody boundary");
  }
  return parsed as unknown as Custody02ReconstructionResult;
}

function assertHexBytes(value: unknown, path: string, maximumBytes: number): asserts value is string {
  if (
    typeof value !== "string"
    || value.length < 2
    || value.length > maximumBytes * 2
    || value.length % 2 !== 0
    || !/^[0-9a-f]+$/u.test(value)
  ) {
    invalidResult(`${path} must be bounded, non-empty lowercase hexadecimal bytes`);
  }
}

function decodeHexBytes(value: string): Uint8Array {
  const bytes = new Uint8Array(value.length / 2);
  for (let index = 0; index < bytes.length; index += 1) {
    bytes[index] = Number.parseInt(value.slice(index * 2, index * 2 + 2), 16);
  }
  return bytes;
}

function decodeSignedProfileResult(value: unknown, request: ProfileSignRequest): ProfileSignedEvent {
  if (typeof value !== "string") invalidResult("profile.sign result must be a JSON string");
  if (value.length > 524_288) invalidResult("profile.sign result exceeds the SDK bound");
  assertRepresentableJsonNumbers(value);
  let parsed: unknown;
  try {
    parsed = JSON.parse(value);
  } catch (error) {
    invalidResult("profile.sign result is not JSON", error);
  }
  assertRecord(parsed, "/");
  assertExactKeys(parsed, ["profile", "event_id", "bytes_hex", "review"], "/");
  if (parsed.profile !== request.profile) invalidResult("/profile does not preserve the request");
  assertHex32(parsed.event_id, "/event_id");
  assertHexBytes(parsed.bytes_hex, "/bytes_hex", 65_536);
  assertRecord(parsed.review, "/review");
  if (parsed.review.impact !== 0 && parsed.review.impact !== 1) {
    invalidResult("/review/impact must be 0 or 1");
  }
  if (parsed.review.profile !== request.profile) {
    invalidResult("/review/profile does not preserve the request");
  }
  if (parsed.review.kind !== request.draft.body.kind) {
    invalidResult("/review/kind does not preserve the reviewed draft");
  }
  assertHex32(parsed.review.issuer_identity, "/review/issuer_identity");
  assertHex32(parsed.review.signing_key_ref, "/review/signing_key_ref");
  if (
    parsed.review.issuer_identity !== request.draft.issuer_identity
    || parsed.review.signing_key_ref !== request.draft.signing_key_ref
  ) {
    invalidResult("/review signer does not preserve the reviewed draft");
  }
  assertHexBytes(parsed.review.payload_hex, "/review/payload_hex", 65_536);
  assertHexBytes(
    parsed.review.signature_structure_hex,
    "/review/signature_structure_hex",
    65_600,
  );
  assertHex32(parsed.review.summary_id, "/review/summary_id");
  if (
    request.profile === "ion.dev-namespace@0.2"
    || request.profile === "ion.dev-namespace@0.3"
  ) {
    assertExactKeys(
      parsed.review,
      [
        "impact",
        "profile",
        "kind",
        "issuer_identity",
        "signing_key_ref",
        "namespace_id",
        "capability_proofs",
        "body_hex",
        "payload_hex",
        "signature_structure_hex",
        "summary_id",
      ],
      "/review",
    );
    assertEnum(
      parsed.review.kind,
      request.profile === "ion.dev-namespace@0.2"
        ? DEV_NAMESPACE_02_KINDS
        : DEV_NAMESPACE_03_KINDS,
      "/review/kind",
    );
    assertNullableHex32(parsed.review.namespace_id, "/review/namespace_id");
    if (parsed.review.namespace_id !== request.draft.namespace_id) {
      invalidResult("/review/namespace_id does not preserve the reviewed draft");
    }
    assertHex32Array(parsed.review.capability_proofs, "/review/capability_proofs");
    if (
      !Array.isArray(parsed.review.capability_proofs)
      || parsed.review.capability_proofs.length !== request.draft.capability_proofs.length
      || parsed.review.capability_proofs.some(
        (proof, index) => proof !== request.draft.capability_proofs[index],
      )
    ) {
      invalidResult("/review/capability_proofs does not preserve the reviewed draft");
    }
    assertHexBytes(parsed.review.body_hex, "/review/body_hex", 8_192);
    const expectedImpact = request.draft.body.kind === "capability.exercise" ? 0 : 1;
    if (parsed.review.impact !== expectedImpact) {
      invalidResult("/review/impact does not match the reviewed event kind");
    }
    if (request.profile === "ion.dev-namespace@0.2") {
      return {
        profile: "ion.dev-namespace@0.2",
        event_id: parsed.event_id,
        bytes: decodeHexBytes(parsed.bytes_hex),
        review: parsed.review as unknown as DevNamespace02SigningReview,
      };
    }
    return {
      profile: "ion.dev-namespace@0.3",
      event_id: parsed.event_id,
      bytes: decodeHexBytes(parsed.bytes_hex),
      review: parsed.review as unknown as DevNamespace03SigningReview,
    };
  }
  if (request.profile === "ion.custody@0.2") {
    assertExactKeys(
      parsed.review,
      [
        "impact",
        "profile",
        "kind",
        "issuer_identity",
        "signing_key_ref",
        "body_hex",
        "payload_hex",
        "signature_structure_hex",
        "summary_id",
      ],
      "/review",
    );
    assertEnum(parsed.review.kind, CUSTODY_02_KINDS, "/review/kind");
    assertHexBytes(parsed.review.body_hex, "/review/body_hex", 16_384);
    const expectedImpact = request.draft.body.kind === "availability.request" ? 0 : 1;
    if (parsed.review.impact !== expectedImpact) {
      invalidResult("/review/impact does not match the reviewed custody event kind");
    }
    return {
      profile: "ion.custody@0.2",
      event_id: parsed.event_id,
      bytes: decodeHexBytes(parsed.bytes_hex),
      review: parsed.review as unknown as Custody02SigningReview,
    };
  }
  assertExactKeys(
    parsed.review,
    [
      "impact",
      "profile",
      "kind",
      "issuer_identity",
      "signing_key_ref",
      "core_delegation_proof",
      "body_hex",
      "payload_hex",
      "signature_structure_hex",
      "summary_id",
    ],
    "/review",
  );
  assertEnum(parsed.review.kind, MODERATION_02_KINDS, "/review/kind");
  assertHex32(parsed.review.core_delegation_proof, "/review/core_delegation_proof");
  if (parsed.review.core_delegation_proof !== request.draft.core_delegation_proof) {
    invalidResult("/review/core_delegation_proof does not preserve the reviewed draft");
  }
  assertHexBytes(parsed.review.body_hex, "/review/body_hex", 16_384);
  const expectedImpact = ["policy.publish", "policy.decision", "review.decision"].includes(
    request.draft.body.kind,
  ) ? 1 : 0;
  if (parsed.review.impact !== expectedImpact) {
    invalidResult("/review/impact does not match the reviewed event kind");
  }
  return {
    profile: "ion.moderation@0.2",
    event_id: parsed.event_id,
    bytes: decodeHexBytes(parsed.bytes_hex),
    review: parsed.review as unknown as Moderation02SigningReview,
  };
}

/** Signs one closed-registry profile draft and returns exact bytes plus review material. */
export function signProfile(
  wasm: IonWasmBinding,
  request: ProfileSignRequest,
): ProfileSignedEvent {
  if (!isRecord(wasm) || typeof wasm.signProfileJson !== "function") {
    throw new IonSdkError("INVALID_BINDING", "wasm must expose the current signProfileJson function");
  }
  validateProfileSignRequest(request);
  const seed = new Uint8Array(request.signingSeed);
  let json: unknown;
  try {
    json = wasm.signProfileJson.call(wasm, request.profile, JSON.stringify(request.draft), seed);
  } catch (error) {
    throw new IonSdkError(
      "WASM_EXECUTION_FAILED",
      "Ion WASM rejected a validated profile signing request or failed during execution",
      { cause: error },
    );
  } finally {
    seed.fill(0);
  }
  return decodeSignedProfileResult(json, request);
}

/** Reconstructs a bounded exact-byte `ion.core@0.1` evidence set through WASM. */
export function reconstructCore01(
  wasm: IonWasmBinding,
  request: Core01ReconstructionRequest,
): Core01ReconstructionResult {
  if (!isRecord(wasm) || typeof wasm.reconstructCore01Json !== "function") {
    throw new IonSdkError(
      "INVALID_BINDING",
      "wasm must expose the current reconstructCore01Json function",
    );
  }
  validateCore01Request(request);
  const labels = request.inputs.map((input) => input.label);
  const framed = frameInputs(request.inputs);
  let json: unknown;
  try {
    json = wasm.reconstructCore01Json.call(
      wasm,
      JSON.stringify(labels),
      JSON.stringify(framed.lengths),
      framed.bytes,
    );
  } catch (error) {
    throw new IonSdkError(
      "WASM_EXECUTION_FAILED",
      "Ion WASM rejected a validated Gate 2 reconstruction or failed during execution",
      { cause: error },
    );
  }
  return decodeCore01Result(json);
}

function frameInputs(inputs: readonly { readonly bytes: Uint8Array }[]): {
  readonly lengths: readonly number[];
  readonly bytes: Uint8Array;
} {
  const lengths = inputs.map((input) => input.bytes.byteLength);
  const aggregate = lengths.reduce((sum, length) => sum + length, 0);
  const bytes = new Uint8Array(aggregate);
  let cursor = 0;
  for (const input of inputs) {
    bytes.set(new Uint8Array(input.bytes), cursor);
    cursor += input.bytes.byteLength;
  }
  return { lengths, bytes };
}

function frameCustodyProviderBindings(
  request: ProfileReconstructionRequest,
): {
  readonly labels: readonly string[];
  readonly manifestLengths: readonly number[];
  readonly publicKeys: Uint8Array;
  readonly manifestPayloads: Uint8Array;
  readonly manifestSignatures: Uint8Array;
  readonly genesisLengths: readonly number[];
  readonly identityGenesisBytes: Uint8Array;
} {
  const bindings = request.profile === "ion.custody@0.2" ? request.providerBindings : [];
  const labels = bindings.map((binding) => binding.label);
  const manifestLengths = bindings.map((binding) => binding.signedManifestPayload.byteLength);
  const genesisLengths = bindings.map((binding) => binding.identityGenesisBytes.byteLength);
  const publicKeys = new Uint8Array(bindings.length * 32);
  const manifestSignatures = new Uint8Array(bindings.length * 64);
  const manifestPayloads = new Uint8Array(
    manifestLengths.reduce((sum, length) => sum + length, 0),
  );
  const identityGenesisBytes = new Uint8Array(
    genesisLengths.reduce((sum, length) => sum + length, 0),
  );
  let manifestCursor = 0;
  let genesisCursor = 0;
  bindings.forEach((binding, index) => {
    publicKeys.set(new Uint8Array(binding.publicKey), index * 32);
    manifestSignatures.set(new Uint8Array(binding.manifestSignature), index * 64);
    manifestPayloads.set(new Uint8Array(binding.signedManifestPayload), manifestCursor);
    identityGenesisBytes.set(new Uint8Array(binding.identityGenesisBytes), genesisCursor);
    manifestCursor += binding.signedManifestPayload.byteLength;
    genesisCursor += binding.identityGenesisBytes.byteLength;
  });
  return {
    labels,
    manifestLengths,
    publicKeys,
    manifestPayloads,
    manifestSignatures,
    genesisLengths,
    identityGenesisBytes,
  };
}

/** Reconstructs one closed-registry profile from exact profile and Core evidence. */
export function reconstructProfile(
  wasm: IonWasmBinding,
  request: ProfileReconstructionRequest,
): ProfileReconstructionResult {
  if (!isRecord(wasm) || typeof wasm.reconstructProfileJson !== "function") {
    throw new IonSdkError(
      "INVALID_BINDING",
      "wasm must expose the current reconstructProfileJson function",
    );
  }
  validateProfileRequest(request);
  const core = frameInputs(request.coreInputs);
  const profile = frameInputs(request.inputs);
  const providers = frameCustodyProviderBindings(request);
  let json: unknown;
  try {
    json = wasm.reconstructProfileJson.call(
      wasm,
      request.profile,
      JSON.stringify(request.coreInputs.map((input) => input.label)),
      JSON.stringify(core.lengths),
      core.bytes,
      JSON.stringify(request.inputs.map((input) => input.label)),
      JSON.stringify(profile.lengths),
      profile.bytes,
      JSON.stringify(providers.labels),
      JSON.stringify(providers.manifestLengths),
      providers.publicKeys,
      providers.manifestPayloads,
      providers.manifestSignatures,
      JSON.stringify(providers.genesisLengths),
      providers.identityGenesisBytes,
    );
  } catch (error) {
    throw new IonSdkError(
      "WASM_EXECUTION_FAILED",
      "Ion WASM rejected a validated profile reconstruction or failed during execution",
      { cause: error },
    );
  }
  switch (request.profile) {
    case "ion.dev-namespace@0.2":
      return decodeDevNamespace02Result(json, request);
    case "ion.dev-namespace@0.3":
      return decodeDevNamespace03Result(json, request);
    case "ion.moderation@0.2":
      return decodeModeration02Result(json, request);
    case "ion.custody@0.2":
      return decodeCustody02Result(json, request);
  }
  throw new IonSdkError("INVALID_OPERATION", "profile is not in the supported profile registry");
}

/** Creates the small namespaced SDK surface: `sdk.event.verify(request)`. */
export function createIonSdk(wasm: IonWasmBinding): IonSdk {
  if (!isRecord(wasm) || typeof wasm.verifyEventInViewJson !== "function") {
    throw new IonSdkError(
      "INVALID_BINDING",
      "wasm must expose the current verifyEventInViewJson function",
    );
  }
  const event = Object.freeze({
    verify(request: EventVerifyRequest): EventVerificationResult {
      return verifyEvent(wasm, request);
    },
  });
  const core01 = Object.freeze({
    reconstruct(request: Core01ReconstructionRequest): Core01ReconstructionResult {
      return reconstructCore01(wasm, request);
    },
  });
  const profile = Object.freeze({
    inspectReferences(
      request: ProfileReferenceInspectionRequest,
    ): ProfileReferenceInspectionResult {
      return inspectProfileReferences(wasm, request);
    },
    sign(request: ProfileSignRequest): ProfileSignedEvent {
      return signProfile(wasm, request);
    },
    reconstruct(request: ProfileReconstructionRequest): ProfileReconstructionResult {
      return reconstructProfile(wasm, request);
    },
  });
  return Object.freeze({ event, core01, profile });
}
