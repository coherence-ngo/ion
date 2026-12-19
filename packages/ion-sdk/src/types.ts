/** Lowercase, 32-octet hexadecimal text after runtime validation. */
export type DigestHex = string;

export interface EvidenceViewIdentifier {
  readonly type: "evidence_view_id";
  readonly hex: DigestHex;
}

export interface EventInput {
  /** Diagnostic-only label. It never selects a key or establishes authority. */
  readonly label: string;
  /** Exact hostile event octets. The SDK copies these before entering WASM. */
  readonly bytes: Uint8Array;
}

/** The complete request accepted by the current single-input Gate 1 SDK slice. */
export interface EventVerifyRequest {
  readonly operation: "event.verify";
  readonly requestLabel: string;
  readonly input: EventInput;
  readonly evidenceViewId: EvidenceViewIdentifier;
}

export interface ProfileReferenceInspectionRequest {
  readonly operation: "profile.inspect-references";
  readonly input: EventInput;
}

export type ProfileReferenceInspectionProfile =
  | "ion.core@0.0"
  | "ion.core@0.1"
  | "ion.moderation@0.2"
  | "ion.custody@0.2";

export type ProfileSemanticEventRelation =
  | "accepted_device_head"
  | "appealed_decision"
  | "attestation"
  | "audited_receipt"
  | "availability_request"
  | "avatar_manifest"
  | "classified_target"
  | "decision_target"
  | "delegation"
  | "expected_current"
  | "expected_previous_profile"
  | "failed_audit"
  | "image_manifest"
  | "policy"
  | "previous_release"
  | "released_receipt"
  | "replacement"
  | "replacement_receipt"
  | "requested_event_object"
  | "reviewed_appeal"
  | "reviewed_decision"
  | "surviving_receipt";

export type ProfileOpaqueDigestRelation =
  | "appeal_statement"
  | "challenge_nonce"
  | "classification_evidence"
  | "delegation_scope"
  | "funding_reference"
  | "identity_nonce"
  | "inference_settings"
  | "record_key"
  | "record_nonce"
  | "release_artifact"
  | "request_nonce"
  | "rotation_nonce"
  | "source_tree"
  | "sponsor_or_contract";

export interface ProfileSemanticEventReference {
  readonly relation: ProfileSemanticEventRelation;
  readonly event_id: DigestHex;
}

export type ProfileObjectReferenceKind = "event" | "blob" | "dependency_typed";

export interface ProfileObjectReference {
  readonly relation: "custodied_object" | "image_blob";
  readonly object_kind: ProfileObjectReferenceKind;
  readonly object_id: DigestHex;
  readonly byte_length: number | null;
}

export interface ProfileProviderReference {
  readonly relation:
    | "audited_custodian"
    | "auditor_provider"
    | "receipt_provider"
    | "release_provider"
    | "repair_coordinator";
  readonly provider_id: DigestHex;
  readonly manifest_id: DigestHex | null;
}

export interface ProfileOpaqueDigestReference {
  readonly relation: ProfileOpaqueDigestRelation;
  readonly digest: DigestHex;
}

export interface ProfileReferenceInspectionResult {
  readonly schema: "profile.inspect-references@1";
  readonly input_label: string;
  readonly event_id: DigestHex;
  readonly wire_version: "0.0";
  readonly profile: ProfileReferenceInspectionProfile;
  readonly kind: string;
  readonly issuer_identity_id: DigestHex | null;
  readonly signing_key_id: DigestHex | null;
  readonly signer_sequence: number;
  readonly signer_predecessor_event_id: DigestHex | null;
  readonly capability_proof_event_ids: readonly DigestHex[];
  readonly semantic_event_refs: readonly ProfileSemanticEventReference[];
  readonly object_refs: readonly ProfileObjectReference[];
  readonly provider_refs: readonly ProfileProviderReference[];
  readonly opaque_digest_refs: readonly ProfileOpaqueDigestReference[];
  readonly authority: "not_evaluated";
}

export interface Core01ReconstructionRequest {
  readonly operation: "core01.reconstruct";
  readonly inputs: readonly EventInput[];
}

export type SupportedProfile =
  | "ion.dev-namespace@0.2"
  | "ion.dev-namespace@0.3"
  | "ion.moderation@0.2"
  | "ion.custody@0.2";

export type DevNamespace02Action = "participate" | "publish" | "moderate" | "sponsor";

export type DevNamespace02Kind =
  | "namespace.genesis"
  | "namespace.amend"
  | "capability.grant"
  | "capability.revoke"
  | "capability.exercise";

export type DevNamespace02Body =
  | {
      readonly kind: "namespace.genesis";
      readonly nonce: DigestHex;
      readonly constitution_digest: DigestHex;
      readonly controller_key_ref: DigestHex;
      readonly controller_attribution: string;
      readonly mandatory_label: string;
    }
  | {
      readonly kind: "namespace.amend";
      readonly expected_previous: DigestHex;
      readonly constitution_digest: DigestHex;
    }
  | {
      readonly kind: "capability.grant";
      readonly grant_nonce: DigestHex;
      readonly grantee_identity: DigestHex;
      readonly grantee_key_ref: DigestHex;
      readonly action: DevNamespace02Action;
      readonly scope_path: readonly string[];
      readonly controller_attribution: string;
      readonly constitution_event_id: DigestHex;
    }
  | {
      readonly kind: "capability.revoke";
      readonly grant_event_id: DigestHex;
    }
  | {
      readonly kind: "capability.exercise";
      readonly grant_event_id: DigestHex;
      readonly action: DevNamespace02Action;
      readonly scope_path: readonly string[];
      readonly subject: DigestHex;
    };

export interface DevNamespace02Draft {
  readonly issuer_identity: DigestHex;
  readonly signing_key_ref: DigestHex;
  readonly signer_sequence: number;
  readonly signer_previous: DigestHex | null;
  readonly namespace_id: DigestHex | null;
  readonly authored_at_ms: number;
  readonly capability_proofs: readonly DigestHex[];
  readonly body: DevNamespace02Body;
}

export type DevNamespace03Action = DevNamespace02Action;

export type DevNamespace03Kind =
  | "namespace.genesis"
  | "namespace.amend"
  | "namespace.controller-succeed"
  | "capability.grant"
  | "capability.revoke"
  | "capability.exercise";

export type DevNamespace03Body =
  | {
      readonly kind: "namespace.genesis";
      readonly nonce: DigestHex;
      readonly constitution_digest: DigestHex;
      readonly initial_controller_identity: DigestHex;
      readonly initial_controller_key_ref: DigestHex;
      readonly controller_attribution: string;
      readonly mandatory_label: string;
    }
  | {
      readonly kind: "namespace.amend";
      readonly expected_previous: DigestHex;
      readonly constitution_digest: DigestHex;
      readonly controller_state_event_id: DigestHex;
    }
  | {
      readonly kind: "namespace.controller-succeed";
      readonly expected_controller_state_event_id: DigestHex;
      readonly constitution_event_id: DigestHex;
      readonly successor_controller_identity: DigestHex;
      readonly successor_controller_key_ref: DigestHex;
      readonly succession_nonce: DigestHex;
      /** Exact lowercase hexadecimal Ed25519 signature (64 octets). */
      readonly successor_acceptance: string;
      readonly successor_attribution: string;
    }
  | {
      readonly kind: "capability.grant";
      readonly grant_nonce: DigestHex;
      readonly grantee_identity: DigestHex;
      readonly grantee_delegation_key_ref: DigestHex;
      readonly grantee_exercise_key_ref: DigestHex;
      readonly actions: readonly DevNamespace03Action[];
      readonly scope_path: readonly string[];
      readonly remaining_depth: number;
      readonly expires_at_ms: number | null;
      readonly constitution_event_id: DigestHex;
      readonly controller_state_event_id: DigestHex;
      readonly controller_attribution: string;
    }
  | {
      readonly kind: "capability.grant";
      readonly grant_nonce: DigestHex;
      readonly parent_grant_event_id: DigestHex;
      readonly grantee_identity: DigestHex;
      readonly grantee_delegation_key_ref: DigestHex;
      readonly grantee_exercise_key_ref: DigestHex;
      readonly actions: readonly DevNamespace03Action[];
      readonly scope_path: readonly string[];
      readonly remaining_depth: number;
      readonly expires_at_ms: number | null;
    }
  | {
      readonly kind: "capability.revoke";
      readonly grant_event_id: DigestHex;
      readonly controller_state_event_id: DigestHex;
    }
  | {
      readonly kind: "capability.exercise";
      readonly grant_event_id: DigestHex;
      readonly action: DevNamespace03Action;
      readonly scope_path: readonly string[];
      readonly subject: DigestHex;
    };

export interface DevNamespace03Draft {
  readonly issuer_identity: DigestHex;
  readonly signing_key_ref: DigestHex;
  readonly signer_sequence: number;
  readonly signer_previous: DigestHex | null;
  readonly namespace_id: DigestHex | null;
  readonly authored_at_ms: number;
  readonly capability_proofs: readonly DigestHex[];
  readonly body: DevNamespace03Body;
}

export type Moderation02Category =
  | "graphic_injury"
  | "personal_address"
  | "targeted_threat"
  | "documentary_context";

export type Moderation02Comparator = "at_least" | "less_than";
export type Moderation02Action = "accept" | "label" | "quarantine" | "escalate" | "refuse";
export type Moderation02Kind =
  | "classification.attest"
  | "policy.publish"
  | "policy.decision"
  | "appeal.submit"
  | "review.decision";

export interface Moderation02Score {
  readonly category: Moderation02Category;
  readonly basis_points: number;
}

export interface Moderation02Condition {
  readonly category: Moderation02Category;
  readonly comparator: Moderation02Comparator;
  readonly threshold_basis_points: number;
}

export interface Moderation02Rule {
  readonly conditions: readonly Moderation02Condition[];
  readonly action: Moderation02Action;
  readonly reason_code: string;
}

export type Moderation02Body =
  | {
      readonly kind: "classification.attest";
      readonly target_event: DigestHex;
      readonly classifier_identifier: string;
      readonly model_version: string;
      readonly scores: readonly Moderation02Score[];
      readonly uncertainty_basis_points: number;
      readonly evidence_references: readonly DigestHex[];
      readonly inference_settings_digest: DigestHex;
      readonly created_time: number;
    }
  | {
      readonly kind: "policy.publish";
      readonly policy_identifier: string;
      readonly policy_version: number;
      readonly context: string;
      readonly rules: readonly Moderation02Rule[];
      readonly default_action: Moderation02Action;
      readonly appeal_route: string;
      readonly activated_time: number;
    }
  | {
      readonly kind: "policy.decision";
      readonly target_event: DigestHex;
      readonly policy_event_id: DigestHex;
      readonly attestation_event_id: DigestHex;
      readonly context: string;
      readonly action: Moderation02Action;
      readonly reason_codes: readonly string[];
      readonly automatic: true;
      readonly created_time: number;
    }
  | {
      readonly kind: "appeal.submit";
      readonly decision_event_id: DigestHex;
      readonly statement_digest: DigestHex;
      readonly requested_action: Moderation02Action;
      readonly created_time: number;
    }
  | {
      readonly kind: "review.decision";
      readonly decision_event_id: DigestHex;
      readonly appeal_event_id: DigestHex | null;
      readonly outcome: Moderation02Action;
      readonly reason_codes: readonly string[];
      readonly reviewer_identifier: string;
      readonly created_time: number;
    };

export interface Moderation02Draft {
  readonly issuer_identity: DigestHex;
  readonly signing_key_ref: DigestHex;
  readonly signer_sequence: number;
  readonly signer_previous: DigestHex | null;
  readonly authored_at_ms: number;
  readonly core_delegation_proof: DigestHex;
  readonly body: Moderation02Body;
}

export type Custody02ObjectKind = "event" | "blob";
export type Custody02DeliveryClass = "preserve_only" | "direct_reference";
export type Custody02FundingKind = "provider" | "user" | "sponsor" | "donated" | "quota";
export type Custody02AuditOutcome = "passed" | "failed";
export type Custody02ReleaseReason = "requested" | "term_ended" | "provider_policy";
export type Custody02Kind =
  | "availability.request"
  | "custody.receipt"
  | "custody.audit"
  | "custody.release"
  | "custody.repair";

export type Custody02Body =
  | {
      readonly kind: "availability.request";
      readonly request_nonce: DigestHex;
      readonly object_kind: Custody02ObjectKind;
      readonly object_id: DigestHex;
      readonly byte_length: number;
      readonly retention_duration_ms: number;
      readonly replica_target: number;
      readonly operator_diversity_target: number;
      readonly delivery_class: Custody02DeliveryClass;
      readonly maximum_resource_units: number;
      readonly funding_kind: Custody02FundingKind;
      readonly sponsor_or_contract: DigestHex | null;
    }
  | {
      readonly kind: "custody.receipt";
      readonly request_event_id: DigestHex;
      readonly provider_id: DigestHex;
      readonly manifest_id: DigestHex;
      readonly object_kind: Custody02ObjectKind;
      readonly object_id: DigestHex;
      readonly byte_length: number;
      readonly retention_start_ms: number;
      readonly retention_end_ms: number;
      readonly service_class: string;
      readonly operator_disclosure: string;
      readonly upstream_disclosures: readonly string[];
      readonly funding_reference: DigestHex | null;
      readonly limitation: string;
    }
  | {
      readonly kind: "custody.audit";
      readonly receipt_event_id: DigestHex;
      readonly custodian_provider_id: DigestHex;
      readonly auditor_provider_id: DigestHex;
      readonly auditor_manifest_id: DigestHex;
      readonly object_id: DigestHex;
      readonly byte_length: number;
      readonly challenge_nonce: DigestHex;
      readonly outcome: Custody02AuditOutcome;
      readonly observed_object_id: DigestHex | null;
      readonly observed_byte_length: number;
      readonly observed_at_ms: number;
    }
  | {
      readonly kind: "custody.release";
      readonly receipt_event_id: DigestHex;
      readonly provider_id: DigestHex;
      readonly manifest_id: DigestHex;
      readonly released_at_ms: number;
      readonly reason: Custody02ReleaseReason;
    }
  | {
      readonly kind: "custody.repair";
      readonly failed_audit_event_id: DigestHex;
      readonly surviving_receipt_event_id: DigestHex;
      readonly replacement_receipt_event_id: DigestHex;
      readonly coordinator_provider_id: DigestHex;
      readonly coordinator_manifest_id: DigestHex;
      readonly object_id: DigestHex;
      readonly byte_length: number;
      readonly repaired_at_ms: number;
      readonly limitation: string;
    };

export interface Custody02Draft {
  readonly issuer_identity: DigestHex;
  readonly signing_key_ref: DigestHex;
  readonly signer_sequence: number;
  readonly signer_previous: DigestHex | null;
  readonly authored_at_ms: number;
  readonly capability_proofs: readonly DigestHex[];
  readonly body: Custody02Body;
}

/** Exact signed provider evidence. No member is a trusted authority projection. */
export interface Custody02ProviderBindingInput {
  readonly label: string;
  readonly publicKey: Uint8Array;
  readonly signedManifestPayload: Uint8Array;
  readonly manifestSignature: Uint8Array;
  readonly identityGenesisBytes: Uint8Array;
}

type ProfileSignBase = {
  readonly operation: "profile.sign";
  /** Exact 32-byte Ed25519 seed. The SDK copies and clears its temporary copy. */
  readonly signingSeed: Uint8Array;
};

export type ProfileSignRequest = ProfileSignBase & (
  | {
      readonly profile: "ion.dev-namespace@0.2";
      readonly draft: DevNamespace02Draft;
    }
  | {
      readonly profile: "ion.dev-namespace@0.3";
      readonly draft: DevNamespace03Draft;
    }
  | {
      readonly profile: "ion.moderation@0.2";
      readonly draft: Moderation02Draft;
    }
  | {
      readonly profile: "ion.custody@0.2";
      readonly draft: Custody02Draft;
    }
);

export interface DevNamespace02SigningReview {
  readonly impact: 0 | 1;
  readonly profile: "ion.dev-namespace@0.2";
  readonly kind: DevNamespace02Kind;
  readonly issuer_identity: DigestHex;
  readonly signing_key_ref: DigestHex;
  readonly namespace_id: DigestHex | null;
  readonly capability_proofs: readonly DigestHex[];
  readonly body_hex: string;
  readonly payload_hex: string;
  readonly signature_structure_hex: string;
  readonly summary_id: DigestHex;
}

export interface DevNamespace03SigningReview {
  readonly impact: 0 | 1;
  readonly profile: "ion.dev-namespace@0.3";
  readonly kind: DevNamespace03Kind;
  readonly issuer_identity: DigestHex;
  readonly signing_key_ref: DigestHex;
  readonly namespace_id: DigestHex | null;
  readonly capability_proofs: readonly DigestHex[];
  readonly body_hex: string;
  readonly payload_hex: string;
  readonly signature_structure_hex: string;
  readonly summary_id: DigestHex;
}

export interface Moderation02SigningReview {
  readonly impact: 0 | 1;
  readonly profile: "ion.moderation@0.2";
  readonly kind: Moderation02Kind;
  readonly issuer_identity: DigestHex;
  readonly signing_key_ref: DigestHex;
  readonly core_delegation_proof: DigestHex;
  readonly body_hex: string;
  readonly payload_hex: string;
  readonly signature_structure_hex: string;
  readonly summary_id: DigestHex;
}

export interface Custody02SigningReview {
  readonly impact: 0 | 1;
  readonly profile: "ion.custody@0.2";
  readonly kind: Custody02Kind;
  readonly issuer_identity: DigestHex;
  readonly signing_key_ref: DigestHex;
  readonly body_hex: string;
  readonly payload_hex: string;
  readonly signature_structure_hex: string;
  readonly summary_id: DigestHex;
}

export type ProfileSignedEvent =
  | {
      readonly profile: "ion.dev-namespace@0.2";
      readonly event_id: DigestHex;
      readonly bytes: Uint8Array;
      readonly review: DevNamespace02SigningReview;
    }
  | {
      readonly profile: "ion.dev-namespace@0.3";
      readonly event_id: DigestHex;
      readonly bytes: Uint8Array;
      readonly review: DevNamespace03SigningReview;
    }
  | {
      readonly profile: "ion.moderation@0.2";
      readonly event_id: DigestHex;
      readonly bytes: Uint8Array;
      readonly review: Moderation02SigningReview;
    }
  | {
      readonly profile: "ion.custody@0.2";
      readonly event_id: DigestHex;
      readonly bytes: Uint8Array;
      readonly review: Custody02SigningReview;
    };

type ProfileReconstructionBase = {
  readonly operation: "profile.reconstruct";
  /** Exact Core genesis/delegation/lifecycle evidence used to derive authority. */
  readonly coreInputs: readonly EventInput[];
  /** Exact event bytes for the selected profile. */
  readonly inputs: readonly EventInput[];
};

export type ProfileReconstructionRequest = ProfileReconstructionBase & (
  | {
      readonly profile:
        | "ion.dev-namespace@0.2"
        | "ion.dev-namespace@0.3"
        | "ion.moderation@0.2";
    }
  | {
      readonly profile: "ion.custody@0.2";
      /** Exact public key, signed manifest, signature, and service identity genesis evidence. */
      readonly providerBindings: readonly Custody02ProviderBindingInput[];
    }
);

export type Core01SubjectStatus =
  | "settled"
  | "conflicting"
  | "unverified"
  | "unsupported"
  | "retracted"
  | "absent";

export interface Core01EventResult {
  readonly input_label: string;
  readonly event_id: DigestHex | null;
  readonly authored_at_ms: number | null;
  readonly identity_id: DigestHex | null;
  readonly signing_key_ref: DigestHex | null;
  readonly signer_sequence: number | null;
  readonly signer_previous: DigestHex | null;
  readonly kind: string | null;
  readonly status: Core01SubjectStatus;
  readonly authoritative: boolean;
  readonly disposition: Disposition;
  readonly details: readonly string[];
  readonly missing_dependencies: readonly DigestHex[];
}

/** Validated Gate 2 admission surface; identity projections remain opaque. */
export interface Core01ReconstructionResult {
  readonly profile: "ion.core@0.1";
  readonly status: Core01SubjectStatus;
  readonly evidence_event_ids: readonly DigestHex[];
  readonly identities: readonly Readonly<Record<string, unknown>>[];
  readonly event_results: readonly Core01EventResult[];
  readonly operation_limitations: readonly string[];
}

export type DevNamespace02Reason =
  | "applied"
  | "duplicate_bytes"
  | "invalid_event"
  | "core_authority_missing"
  | "core_authority_revoked"
  | "signer_predecessor_missing"
  | "signer_chain_conflict"
  | "foreign_namespace"
  | "controller_mismatch"
  | "constitution_conflict"
  | "capability_missing"
  | "capability_mismatch"
  | "capability_revoked";

export interface DevNamespace02EventResult {
  readonly input_label: string;
  readonly event_id: DigestHex | null;
  readonly identity_id: DigestHex | null;
  readonly signing_key_ref: DigestHex | null;
  readonly signer_sequence: number | null;
  readonly signer_previous: DigestHex | null;
  readonly namespace_id: DigestHex | null;
  readonly kind: string | null;
  readonly status: Core01SubjectStatus;
  readonly authoritative: boolean;
  readonly disposition: Disposition;
  readonly reason: DevNamespace02Reason;
  readonly missing_dependencies: readonly DigestHex[];
}

export interface DevNamespace02ConstitutionProjection {
  readonly status: Core01SubjectStatus;
  readonly current_event_id: DigestHex | null;
  readonly constitution_digest: DigestHex | null;
  readonly contributing_event_ids: readonly DigestHex[];
}

export interface DevNamespace02GrantProjection {
  readonly grant_event_id: DigestHex;
  readonly constitution_event_id: DigestHex;
  readonly grantee_identity: DigestHex;
  readonly grantee_key_ref: DigestHex;
  readonly action: DevNamespace02Action;
  readonly scope_path: readonly string[];
  readonly controller_attribution: string;
  readonly authority_lineage: readonly DigestHex[];
  readonly status: Core01SubjectStatus;
  readonly revocation_event_ids: readonly DigestHex[];
}

export interface DevNamespace02ExerciseProjection {
  readonly event_id: DigestHex;
  readonly grant_event_id: DigestHex;
  readonly actor_identity: DigestHex;
  readonly actor_key_ref: DigestHex;
  readonly action: DevNamespace02Action;
  readonly scope_path: readonly string[];
  readonly subject: DigestHex;
  readonly authority_lineage: readonly DigestHex[];
  readonly status: Core01SubjectStatus;
  readonly authoritative: boolean;
}

export interface DevNamespace02ReconstructionResult {
  readonly profile: "ion.dev-namespace@0.2";
  readonly status: Core01SubjectStatus;
  readonly namespace_id: DigestHex | null;
  readonly founder_identity: DigestHex | null;
  readonly controller_key_ref: DigestHex | null;
  readonly controller_attribution: string | null;
  readonly mandatory_label: string;
  readonly constitution: DevNamespace02ConstitutionProjection;
  readonly grants: readonly DevNamespace02GrantProjection[];
  readonly exercises: readonly DevNamespace02ExerciseProjection[];
  readonly event_results: readonly DevNamespace02EventResult[];
  readonly operation_limitations: readonly string[];
}

export type DevNamespace03Reason =
  | "applied"
  | "duplicate_bytes"
  | "invalid_event"
  | "core_authority_missing"
  | "core_authority_revoked"
  | "signer_predecessor_missing"
  | "signer_chain_conflict"
  | "foreign_namespace"
  | "dedicated_key_reused"
  | "controller_mismatch"
  | "controller_state_missing"
  | "controller_state_stale"
  | "controller_state_conflict"
  | "controller_acceptance_invalid"
  | "constitution_missing"
  | "constitution_conflict"
  | "capability_missing"
  | "capability_mismatch"
  | "attenuation_action_expanded"
  | "attenuation_scope_expanded"
  | "attenuation_depth_expanded"
  | "attenuation_expiry_expanded"
  | "expiry_unverified"
  | "capability_revoked";

export interface DevNamespace03EventResult {
  readonly input_label: string;
  readonly event_id: DigestHex | null;
  readonly identity_id: DigestHex | null;
  readonly signing_key_ref: DigestHex | null;
  readonly signer_sequence: number | null;
  readonly signer_previous: DigestHex | null;
  readonly namespace_id: DigestHex | null;
  readonly kind: DevNamespace03Kind | null;
  readonly status: Core01SubjectStatus;
  readonly authoritative: boolean;
  readonly disposition: Disposition;
  readonly reason: DevNamespace03Reason;
  readonly missing_dependencies: readonly DigestHex[];
}

export interface DevNamespace03ConstitutionProjection {
  readonly status: Core01SubjectStatus;
  readonly current_event_id: DigestHex | null;
  readonly constitution_digest: DigestHex | null;
  readonly contributing_event_ids: readonly DigestHex[];
}

export interface DevNamespace03ControllerProjection {
  readonly state_event_id: DigestHex;
  readonly previous_state_event_id: DigestHex | null;
  readonly controller_identity: DigestHex;
  readonly controller_key_ref: DigestHex;
  readonly attribution: string;
  readonly current: boolean;
}

export interface DevNamespace03GrantProjection {
  readonly grant_event_id: DigestHex;
  readonly parent_grant_event_id: DigestHex | null;
  readonly grantee_identity: DigestHex;
  readonly grantee_delegation_key_ref: DigestHex;
  readonly grantee_exercise_key_ref: DigestHex;
  readonly actions: readonly DevNamespace03Action[];
  readonly scope_path: readonly string[];
  readonly remaining_depth: number;
  readonly expires_at_ms: number | null;
  readonly authority_lineage: readonly DigestHex[];
  readonly status: Core01SubjectStatus;
  readonly authoritative: boolean;
  readonly revocation_event_ids: readonly DigestHex[];
}

export interface DevNamespace03ExerciseProjection {
  readonly event_id: DigestHex;
  readonly grant_event_id: DigestHex;
  readonly actor_identity: DigestHex;
  readonly actor_key_ref: DigestHex;
  readonly action: DevNamespace03Action;
  readonly scope_path: readonly string[];
  readonly subject: DigestHex;
  readonly authority_lineage: readonly DigestHex[];
  readonly status: Core01SubjectStatus;
  readonly authoritative: boolean;
}

export interface DevNamespace03ReconstructionResult {
  readonly profile: "ion.dev-namespace@0.3";
  readonly status: Core01SubjectStatus;
  readonly namespace_id: DigestHex | null;
  readonly founder_identity: DigestHex | null;
  readonly mandatory_label: string;
  readonly constitution: DevNamespace03ConstitutionProjection;
  readonly controllers: readonly DevNamespace03ControllerProjection[];
  readonly grants: readonly DevNamespace03GrantProjection[];
  readonly exercises: readonly DevNamespace03ExerciseProjection[];
  readonly event_results: readonly DevNamespace03EventResult[];
  readonly operation_limitations: readonly string[];
}

export type Moderation02AuthorityScope =
  | "none"
  | "signer_attribution"
  | "issuer_policy_declaration"
  | "deterministic_issuer_decision";
export type Moderation02MissingProcedure = "appeal_eligibility" | "reviewer_eligibility";
export type Moderation02Reason =
  | "applied"
  | "duplicate_bytes"
  | "invalid_event"
  | "core_authority_missing"
  | "core_authority_revoked"
  | "core_authority_expiring_unsupported"
  | "signer_predecessor_missing"
  | "signer_chain_conflict"
  | "dependency_missing"
  | "dependency_conflict"
  | "policy_issuer_mismatch"
  | "evaluation_mismatch"
  | "appeal_eligibility_unestablished"
  | "reviewer_eligibility_unestablished";

export interface Moderation02EventResult {
  readonly input_label: string;
  readonly event_id: DigestHex | null;
  readonly identity_id: DigestHex | null;
  readonly signing_key_ref: DigestHex | null;
  readonly signer_sequence: number | null;
  readonly signer_previous: DigestHex | null;
  readonly kind: string | null;
  readonly status: Core01SubjectStatus;
  readonly authorized_signer: boolean;
  readonly profile_authoritative: boolean;
  readonly authority_scope: Moderation02AuthorityScope;
  readonly disposition: Disposition;
  readonly reason: Moderation02Reason;
  readonly missing_dependencies: readonly DigestHex[];
  readonly missing_procedures: readonly Moderation02MissingProcedure[];
}

export interface Moderation02AttestationProjection {
  readonly event_id: DigestHex;
  readonly target_event: DigestHex;
  readonly classifier_identity: DigestHex;
  readonly classifier_key_ref: DigestHex;
  readonly classifier_identifier: string;
  readonly model_version: string;
  readonly scores: readonly Moderation02Score[];
  readonly uncertainty_basis_points: number;
  readonly evidence_references: readonly DigestHex[];
  readonly inference_settings_digest: DigestHex;
  readonly truth_status: "unestablished";
  readonly provider_adopted: false;
}

export interface Moderation02PolicyProjection {
  readonly event_id: DigestHex;
  readonly issuer_identity: DigestHex;
  readonly issuer_key_ref: DigestHex;
  readonly policy_identifier: string;
  readonly policy_version: number;
  readonly context: string;
  readonly rules: readonly Moderation02Rule[];
  readonly default_action: Moderation02Action;
  readonly appeal_route: string;
  readonly provider_adopted: false;
}

export interface Moderation02DecisionProjection {
  readonly event_id: DigestHex;
  readonly target_event: DigestHex;
  readonly policy_event_id: DigestHex;
  readonly attestation_event_id: DigestHex;
  readonly issuer_identity: DigestHex;
  readonly issuer_key_ref: DigestHex;
  readonly action: Moderation02Action;
  readonly reason_codes: readonly string[];
  readonly exact_evaluation: true;
  readonly provider_adopted: false;
}

export interface Moderation02AppealProjection {
  readonly event_id: DigestHex;
  readonly decision_event_id: DigestHex;
  readonly appellant_identity: DigestHex;
  readonly statement_digest: DigestHex;
  readonly requested_action: Moderation02Action;
  readonly eligibility_established: false;
  readonly provider_adopted: false;
  readonly mutates_prior_events: false;
}

export interface Moderation02ReviewProjection {
  readonly event_id: DigestHex;
  readonly decision_event_id: DigestHex;
  readonly appeal_event_id: DigestHex | null;
  readonly reviewer_identity: DigestHex;
  readonly outcome: Moderation02Action;
  readonly reason_codes: readonly string[];
  readonly reviewer_identifier: string;
  readonly eligibility_established: false;
  readonly provider_adopted: false;
  readonly mutates_prior_events: false;
}

export interface Moderation02ReconstructionResult {
  readonly profile: "ion.moderation@0.2";
  readonly status: Core01SubjectStatus;
  readonly attestations: readonly Moderation02AttestationProjection[];
  readonly policies: readonly Moderation02PolicyProjection[];
  readonly decisions: readonly Moderation02DecisionProjection[];
  readonly appeals: readonly Moderation02AppealProjection[];
  readonly reviews: readonly Moderation02ReviewProjection[];
  readonly event_results: readonly Moderation02EventResult[];
  readonly operation_limitations: readonly string[];
}

export type Custody02Reason =
  | "applied"
  | "duplicate_bytes"
  | "invalid_event"
  | "core_authority_missing"
  | "core_authority_revoked"
  | "provider_binding_missing"
  | "provider_binding_mismatch"
  | "signer_predecessor_missing"
  | "signer_chain_conflict"
  | "dependency_missing"
  | "request_mismatch"
  | "receipt_mismatch"
  | "audit_mismatch"
  | "release_mismatch"
  | "repair_mismatch";

export interface Custody02EventResult {
  readonly input_label: string;
  readonly event_id: DigestHex | null;
  readonly identity_id: DigestHex | null;
  readonly signing_key_ref: DigestHex | null;
  readonly signer_sequence: number | null;
  readonly signer_previous: DigestHex | null;
  readonly kind: string | null;
  readonly status: Core01SubjectStatus;
  readonly authoritative: boolean;
  readonly disposition: Disposition;
  readonly reason: Custody02Reason;
  readonly missing_dependencies: readonly DigestHex[];
}

export interface Custody02RequestProjection {
  readonly event_id: DigestHex;
  readonly requester_identity: DigestHex;
  readonly object_kind: Custody02ObjectKind;
  readonly object_id: DigestHex;
  readonly byte_length: number;
  readonly retention_duration_ms: number;
  readonly replica_target: number;
  readonly operator_diversity_target: number;
  readonly delivery_class: Custody02DeliveryClass;
  readonly maximum_resource_units: number;
  readonly funding_kind: Custody02FundingKind;
  readonly sponsor_or_contract: DigestHex | null;
}

export interface Custody02ReceiptProjection {
  readonly event_id: DigestHex;
  readonly request_event_id: DigestHex;
  readonly provider_id: DigestHex;
  readonly manifest_id: DigestHex;
  readonly service_identity_id: DigestHex;
  readonly object_id: DigestHex;
  readonly byte_length: number;
  readonly retention_start_ms: number;
  readonly retention_end_ms: number;
  readonly operator_disclosure: string;
  readonly upstream_disclosures: readonly string[];
  readonly released_by: readonly DigestHex[];
}

export interface Custody02AuditProjection {
  readonly event_id: DigestHex;
  readonly receipt_event_id: DigestHex;
  readonly custodian_provider_id: DigestHex;
  readonly auditor_provider_id: DigestHex;
  readonly auditor_manifest_id: DigestHex;
  readonly outcome: Custody02AuditOutcome;
  readonly auditor_distinct_from_custodian: boolean;
  readonly observed_at_ms: number;
}

export interface Custody02RepairProjection {
  readonly event_id: DigestHex;
  readonly failed_audit_event_id: DigestHex;
  readonly surviving_receipt_event_id: DigestHex;
  readonly replacement_receipt_event_id: DigestHex;
  readonly object_id: DigestHex;
  readonly byte_length: number;
  readonly provider_ids: readonly DigestHex[];
  readonly authority_lineage: readonly DigestHex[];
}

export interface Custody02ReconstructionResult {
  readonly profile: "ion.custody@0.2";
  readonly status: Core01SubjectStatus;
  readonly requests: readonly Custody02RequestProjection[];
  readonly receipts: readonly Custody02ReceiptProjection[];
  readonly audits: readonly Custody02AuditProjection[];
  readonly repairs: readonly Custody02RepairProjection[];
  readonly event_results: readonly Custody02EventResult[];
  readonly operation_limitations: readonly string[];
}

export type ProfileReconstructionResult =
  | DevNamespace02ReconstructionResult
  | DevNamespace03ReconstructionResult
  | Moderation02ReconstructionResult
  | Custody02ReconstructionResult;

export type TypedReferenceType =
  | "event_id"
  | "identity_id"
  | "key_id"
  | "key_fingerprint"
  | "blob_digest";

export interface TypedReference {
  readonly type: TypedReferenceType;
  readonly hex: DigestHex;
}

export interface EventIdReference {
  readonly type: "event_id";
  readonly hex: DigestHex;
}

export interface FixtureInputSubject {
  readonly fixture_input_label: string;
}

export interface VerificationRequestSubject {
  readonly verification_request_label: string;
}

export type SubjectReference =
  | TypedReference
  | FixtureInputSubject
  | VerificationRequestSubject;

export interface WireVersion {
  readonly major: number;
  readonly minor: number;
}

export interface VersionedIdentifier {
  readonly id: string;
  readonly major: number;
  readonly minor: number;
}

export interface DeclaredVersions {
  readonly wire: WireVersion | null;
  readonly profiles: readonly VersionedIdentifier[];
}

export type VerificationReasonCode =
  | "ION.VERIFY.SYNTAX.BOUND_EXCEEDED"
  | "ION.VERIFY.SYNTAX.DECODE_FAILED"
  | "ION.VERIFY.SYNTAX.DUPLICATE_FIELD"
  | "ION.VERIFY.SYNTAX.REQUIRED_FIELD_MISSING"
  | "ION.VERIFY.SYNTAX.FIELD_TYPE_INVALID"
  | "ION.VERIFY.SYNTAX.TRAILING_DATA"
  | "ION.VERIFY.SYNTAX.NONCANONICAL_ENCODING"
  | "ION.VERIFY.CRYPTO.SIGNATURE_INVALID"
  | "ION.VERIFY.CRYPTO.SIGNATURE_INPUT_INVALID"
  | "ION.VERIFY.CRYPTO.IDENTIFIER_MISMATCH"
  | "ION.VERIFY.CRYPTO.DIGEST_MISMATCH"
  | "ION.VERIFY.CRYPTO.ALGORITHM_UNSUPPORTED"
  | "ION.VERIFY.CRYPTO.ALGORITHM_FORBIDDEN"
  | "ION.VERIFY.SEMANTICS.SCHEMA_INVALID"
  | "ION.VERIFY.SEMANTICS.PROTOCOL_VERSION_UNSUPPORTED"
  | "ION.VERIFY.SEMANTICS.EVENT_KIND_UNSUPPORTED"
  | "ION.VERIFY.SEMANTICS.CRITICAL_EXTENSION_UNSUPPORTED"
  | "ION.VERIFY.SEMANTICS.OPTIONAL_EXTENSION_PRESERVED"
  | "ION.VERIFY.SEMANTICS.PROFILE_UNSUPPORTED"
  | "ION.VERIFY.SEMANTICS.UNKNOWN_AUTHORITY_FORBIDDEN"
  | "ION.VERIFY.SEMANTICS.SIGNER_SEQUENCE_INVALID"
  | "ION.VERIFY.SEMANTICS.SIGNER_PREVIOUS_INVALID"
  | "ION.VERIFY.SEMANTICS.DELEGATION_INVALID"
  | "ION.VERIFY.OBSERVATION.REQUIRED_EVIDENCE_MISSING"
  | "ION.VERIFY.OBSERVATION.EVIDENCE_INVALID"
  | "ION.VERIFY.OBSERVATION.EFFECTIVE_TIME_UNRESOLVED"
  | "ION.VERIFY.EVIDENCE.REFERENCE_MISSING"
  | "ION.VERIFY.EVIDENCE.REFERENCE_UNVERIFIED"
  | "ION.VERIFY.AUTHORITY.PROOF_MISSING"
  | "ION.VERIFY.AUTHORITY.NOT_REQUESTED"
  | "ION.VERIFY.AUTHORITY.CLAIM_NON_AUTHORITATIVE"
  | "ION.VERIFY.AUTHORITY.ACTION_NOT_GRANTED"
  | "ION.VERIFY.AUTHORITY.SCOPE_MISMATCH"
  | "ION.VERIFY.AUTHORITY.EXPIRED"
  | "ION.VERIFY.AUTHORITY.REVOKED"
  | "ION.VERIFY.AUTHORITY.WITHIN_SCOPE"
  | "ION.VERIFY.STATE.COMPETING_HEADS"
  | "ION.VERIFY.STATE.INCOMPLETE";

export interface VerificationReason {
  readonly code: VerificationReasonCode;
  readonly subject: SubjectReference | null;
  readonly path: string | null;
}

export type SyntaxState =
  | "not_evaluated"
  | "dispatchable"
  | "malformed"
  | "noncanonical"
  | "canonical";

export type CryptographyState =
  | "not_evaluated"
  | "invalid"
  | "unsupported"
  | "valid";

export type SemanticsState =
  | "not_evaluated"
  | "invalid"
  | "unsupported"
  | "valid";

export type ObservationState =
  | "not_required"
  | "not_evaluated"
  | "unobserved"
  | "observed";

export type AuthorityState =
  | "not_requested"
  | "not_evaluated"
  | "unverified"
  | "non_authoritative"
  | "authoritative_within_scope";

export type ReconstructedState =
  | "not_evaluated"
  | "incomplete"
  | "reconstructed"
  | "conflicting";

export type PrimaryVerdict =
  | "malformed"
  | "noncanonical"
  | "unsupported_protocol_version"
  | "unsupported_algorithm"
  | "invalid_signature"
  | "identifier_mismatch"
  | "unsupported_event_kind"
  | "semantic_invalid"
  | "unsupported_critical_extension"
  | "unsupported_profile"
  | "conflicting"
  | "unobserved"
  | "unverified"
  | "valid_non_authoritative"
  | "valid_authoritative_within_scope";

export type Disposition =
  | "reject"
  | "reject_unsupported"
  | "preserve_without_semantic_claim"
  | "preserve_conflict"
  | "preserve_pending_evidence"
  | "accept_without_authority"
  | "accept_authority_within_scope";

export interface SyntaxDimension {
  readonly state: SyntaxState;
}

export interface IdentifierSubresult {
  readonly state: CryptographyState;
  readonly claimed: EventIdReference | null;
  readonly computed: SubjectReference | null;
}

export interface DigestSubresult {
  readonly state: CryptographyState;
  readonly claimed: DigestHex | null;
  readonly computed: DigestHex | null;
}

export interface AlgorithmSubresult {
  readonly state: CryptographyState;
  /**
   * Exact protected-header integer. Preview 0 rejects values outside
   * JavaScript's safe-integer interval before EventId derivation.
   */
  readonly cose_algorithm: number | null;
}

export interface SignatureSubresult {
  readonly state: CryptographyState;
}

export interface CryptographyDimension {
  readonly state: CryptographyState;
  readonly identifier: IdentifierSubresult;
  readonly digest: DigestSubresult;
  readonly algorithm: AlgorithmSubresult;
  readonly signature: SignatureSubresult;
}

export interface SemanticsDimension {
  readonly state: SemanticsState;
  readonly profile: VersionedIdentifier | null;
  readonly unsupported_profiles: readonly VersionedIdentifier[];
  readonly preserved_optional_extensions: readonly VersionedIdentifier[];
  readonly rejected_critical_extensions: readonly VersionedIdentifier[];
}

export interface ObservationDimension {
  readonly state: ObservationState;
  readonly policy_reference: SubjectReference | null;
  readonly accepted_evidence_ids: readonly TypedReference[];
  readonly rejected_evidence_ids: readonly TypedReference[];
}

export interface AuthorityScope {
  readonly action: string;
  readonly resource: SubjectReference | null;
  readonly constraints: readonly string[];
  readonly profile: VersionedIdentifier | null;
  readonly effective_time_basis: SubjectReference | null;
  readonly expires_at_ms: number | null;
}

export interface AuthorityDimension {
  readonly state: AuthorityState;
  readonly scope: AuthorityScope | null;
}

export interface ComputedIdentifiers {
  readonly event_id: DigestHex | null;
  readonly identity_id: DigestHex | null;
  readonly key_id: DigestHex | null;
  readonly key_fingerprint: DigestHex | null;
  readonly blob_digest: DigestHex | null;
}

export interface RootSigningKeyProjection {
  readonly key_id: DigestHex;
  readonly key_fingerprint: DigestHex;
  readonly canonical_descriptor_hex: string;
  readonly genesis_event_id: DigestHex;
  readonly head_event_ids: readonly DigestHex[];
}

export interface DelegatedSigningKeyProjection {
  readonly key_id: DigestHex;
  readonly key_fingerprint: DigestHex;
  readonly canonical_descriptor_hex: string;
  readonly permitted_event_kinds: readonly string[];
  readonly scope: DigestHex | null;
  readonly expires_at_ms: number | null;
  readonly parent_root_key_id: DigestHex;
  readonly delegation_event_id: DigestHex;
  readonly device_event_authority: "not_evaluated";
}

export interface RejectedSubject {
  readonly subject: SubjectReference;
  readonly primary_verdict: PrimaryVerdict;
}

export interface PreservedUnsupportedSubject {
  readonly subject: SubjectReference;
  readonly profiles: readonly VersionedIdentifier[];
  readonly extensions: readonly VersionedIdentifier[];
}

export interface SignerHeads {
  readonly key_id: DigestHex;
  readonly head_event_ids: readonly DigestHex[];
}

export interface StateProjection {
  readonly accepted_event_ids: readonly DigestHex[];
  readonly rejected_subjects: readonly RejectedSubject[];
  readonly preserved_unsupported_subjects: readonly PreservedUnsupportedSubject[];
  readonly identity_id: DigestHex | null;
  readonly genesis_event_id: DigestHex | null;
  readonly root_signing_keys: readonly RootSigningKeyProjection[];
  readonly delegated_signing_keys: readonly DelegatedSigningKeyProjection[];
  readonly revoked_signing_key_ids: readonly DigestHex[];
  readonly known_signer_heads: readonly SignerHeads[];
  readonly competing_heads: readonly SignerHeads[];
  readonly unresolved_dependencies: readonly TypedReference[];
  readonly device_event_authority: "not_evaluated";
}

export interface StateDimension {
  readonly state: ReconstructedState;
  readonly projection: StateProjection;
}

export interface EvidenceSummary {
  readonly evidence_view_id: EvidenceViewIdentifier;
  readonly supplied_reference_ids: readonly TypedReference[];
  readonly missing_reference_ids: readonly TypedReference[];
  readonly unverified_reference_ids: readonly TypedReference[];
  readonly complete_for_requested_operation: boolean;
}

export type OperationLimitations = readonly [
  "completeness_not_globally_provable",
  "device_event_authority_outside_gate1_minimum",
];

/** Full, non-collapsed Ion Core result for the current Gate 1 event operation. */
export interface EventVerificationResult {
  readonly schema_version: "0.0.1-dev";
  readonly taxonomy_version: "0.0.1-dev";
  readonly verification_operation: "event.verify";
  readonly subject: SubjectReference;
  readonly protocol_version: DeclaredVersions;
  readonly computed_identifiers: ComputedIdentifiers;
  readonly primary_verdict: PrimaryVerdict;
  readonly primary_reason_code: VerificationReasonCode;
  readonly reasons: readonly VerificationReason[];
  readonly syntax: SyntaxDimension;
  readonly cryptography: CryptographyDimension;
  readonly semantics: SemanticsDimension;
  readonly observation: ObservationDimension;
  readonly authority: AuthorityDimension;
  readonly state: StateDimension;
  readonly disposition: Disposition;
  readonly evidence: EvidenceSummary;
  readonly operation_limitations: OperationLimitations;
}

/** Exact function exported by the current `wasm-bindgen --target nodejs` glue. */
export interface IonWasmBinding {
  verifyEventInViewJson(
    requestLabel: string,
    inputLabel: string,
    eventBytes: Uint8Array,
    evidenceViewIdHex: string,
  ): string;
  inspectProfileReferencesJson?(inputLabel: string, eventBytes: Uint8Array): string;
  reconstructCore01Json?(
    labelsJson: string,
    lengthsJson: string,
    concatenatedEventBytes: Uint8Array,
  ): string;
  reconstructProfileJson?(
    profile: string,
    coreLabelsJson: string,
    coreLengthsJson: string,
    concatenatedCoreBytes: Uint8Array,
    profileLabelsJson: string,
    profileLengthsJson: string,
    concatenatedProfileBytes: Uint8Array,
    providerLabelsJson: string,
    providerManifestLengthsJson: string,
    concatenatedProviderPublicKeys: Uint8Array,
    concatenatedProviderManifestPayloads: Uint8Array,
    concatenatedProviderManifestSignatures: Uint8Array,
    providerGenesisLengthsJson: string,
    concatenatedProviderIdentityGenesisBytes: Uint8Array,
  ): string;
  signProfileJson?(profile: string, draftJson: string, signingSeed: Uint8Array): string;
}

export interface IonSdk {
  readonly event: {
    verify(request: EventVerifyRequest): EventVerificationResult;
  };
  readonly core01: {
    reconstruct(request: Core01ReconstructionRequest): Core01ReconstructionResult;
  };
  readonly profile: {
    inspectReferences(request: ProfileReferenceInspectionRequest): ProfileReferenceInspectionResult;
    sign(request: ProfileSignRequest): ProfileSignedEvent;
    reconstruct(request: ProfileReconstructionRequest): ProfileReconstructionResult;
  };
}
