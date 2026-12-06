export type RouteId =
  | "welcome"
  | "communities"
  | "feed"
  | "moderation"
  | "publish"
  | "identity"
  | "devices"
  | "link"
  | "recovery"
  | "providers"
  | "diagnostics"
  | "settings";

export type CapabilityState =
  | { state: "available" }
  | { state: "read_only"; reason_code: string }
  | { state: "synthetic_only"; reason_code: string }
  | { state: "blocked"; reason_code: string };

export interface ClientCapability {
  id: string;
  label: string;
  state: CapabilityState;
}

export interface CapabilitySnapshot {
  schema: "ion-client-capabilities/1";
  runtime_surface: "browser_fallback" | "desktop_connected" | "android_read_only_truth_shell" | "android_root_free_pairing" | "android_root_free_pairing_remote_read" | "ios_read_only_truth_shell";
  source: string;
  warning: string;
  connected_read_only: string[];
  connected_local_mutations: string[];
  capabilities: ClientCapability[];
}

export type DiagnosticKey =
  | "invalid"
  | "conflicting"
  | "unsupported"
  | "unobserved"
  | "unverified"
  | "valid_non_authoritative"
  | "authoritative_within_scope";

export interface RecoveredProfileSnapshot {
  state: DiagnosticKey;
  event_id: string | null;
  display_name: string | null;
  biography: string | null;
  avatar_manifest: string | null;
}

export interface RecoveredDeviceSnapshot {
  delegation_event_id: string;
  key_id: string;
  public_key_hex: string;
  permitted_event_kinds: string[];
  scope: string | null;
  expires_at_ms: number | null;
  state: DiagnosticKey;
  authoritative: boolean;
  revoked: boolean;
  secret_present_on_this_installation: boolean;
  accepted_head: string | null;
  observed_heads: string[];
}

export interface RecoveredPublicationSnapshot {
  event_id: string;
  text: string;
  image_manifests: string[];
}

export interface RecoveredRecordSnapshot {
  record_key: string;
  state: DiagnosticKey;
  current_publication: string | null;
  retraction_event_id: string | null;
  publications: RecoveredPublicationSnapshot[];
  missing_dependencies: string[];
}

export interface RecoveredIdentitySnapshot {
  schema_version: "ion-client-engine-snapshot/2";
  identity_id: string;
  reconstruction_state: DiagnosticKey;
  evidence_event_count: number;
  root_secret_present_on_this_installation: boolean;
  profile: RecoveredProfileSnapshot;
  devices: RecoveredDeviceSnapshot[];
  records: RecoveredRecordSnapshot[];
  capabilities: ClientCapability[];
  operation_limitations: string[];
}

export interface SigningReview {
  summaryId: string;
  kind: string;
  impact: number;
  authoredAtMs: number;
  payloadHex: string;
  payloadSha256: string;
  signatureStructureHex: string;
  signatureStructureSha256: string;
  issuerIdentity?: string;
  signingKeyRef?: string;
  signerSequence?: string;
  signerPrevious?: string;
  deviceKeyId?: string;
  devicePublicKeyHex?: string;
  permittedEventKinds?: string[];
  scope?: string;
  expiresAtMs?: number;
}

export interface ProfileFields {
  displayName: string;
  biography: string | null;
}

export interface PreparedIdentityCreation {
  operation: "identity_create";
  signingReview: SigningReview;
  vaultPathLabel: string;
  credentialPathLabel: string;
  warning: string;
}

export interface PreparedProfileUpdate {
  operation: "profile_update";
  signingReview: SigningReview;
  currentProfile: ProfileFields;
  proposedProfile: ProfileFields;
  warning: string;
}

export interface PreparedTextPublication {
  operation: "text_publish";
  signingReview: SigningReview;
  recordKey: string;
  text: string;
  queuePathLabel: string;
  warning: string;
}

export interface LocalAuthorshipQueueEntry {
  eventId: string;
  recordKey: string;
  kind: "content.text.publish";
  state: "queued_provider_unselected";
  imageManifestId?: string;
}

export interface ConfirmedTextPublication {
  snapshot: RecoveredIdentitySnapshot;
  queueEntry: LocalAuthorshipQueueEntry;
}

export interface PreparedImageManifestPublication {
  operation: "image_manifest_publish";
  signingReview: SigningReview;
  previewPngBase64: string;
  mediaType: "image/png";
  width: number;
  height: number;
  byteLength: number;
  sha256: string;
  altText: string;
  warning: string;
}

export interface PreparedImageTextPublication {
  operation: "image_text_publish";
  signingReview: SigningReview;
  recordKey: string;
  text: string;
  imageManifestId: string;
  previewPngBase64: string;
  mediaType: "image/png";
  width: number;
  height: number;
  byteLength: number;
  sha256: string;
  altText: string;
  queuePathLabel: string;
  warning: string;
}

export type BlobDeliveryState =
  | "provider_selected_not_submitted"
  | "submission_in_flight"
  | "submission_outcome_unknown"
  | "endpoint_response_refused"
  | "put_response_observed"
  | "exact_retrieval_verified"
  | "provider_retrieval_mismatch";

export interface LocalImageMediaEntry {
  targetEventId: string;
  manifestEventId: string;
  recordKey: string;
  state: "queued_provider_unselected";
  blob: {
    sha256: string;
    byteLength: number;
    mediaType: "image/png";
    width: number;
    height: number;
  };
  altText: string;
  mediaStoreLabel: string;
}

export interface ConfirmedImagePublication {
  snapshot: RecoveredIdentitySnapshot;
  queueEntry: LocalAuthorshipQueueEntry;
  mediaEntry: LocalImageMediaEntry;
}

export interface LocalAuthorshipQueueSnapshot {
  schema: string;
  identityId: string;
  locationLabel: string;
  initialized: boolean;
  entries: LocalAuthorshipQueueEntry[];
  mediaEntries: LocalImageMediaEntry[];
  recoveredMediaEntries: number;
  discardedUncommittedMediaStages: number;
  recoveredQueueEntries: number;
  warning: string;
}

export type ProviderDeliveryState =
  | "queued_provider_selected"
  | "submission_in_flight"
  | "submission_outcome_unknown"
  | "endpoint_response_refused"
  | "receipt_verified_retrieval_pending"
  | "exact_retrieval_verified"
  | "provider_retrieval_mismatch";

export interface ProviderManifestIntermediaryFee {
  intermediaryIdentity: string;
  feeBasisPoints: number;
}

export interface ProviderManifestQuotas {
  maxEvents: number;
  maxBlobs: number;
  maxEventBytes: number;
  maxBlobBytes: number;
  maxTotalDataBytes: number;
  maxContinuityBundleBytes: number;
  maxSseReplayRecords: number;
  maxConnections: number;
}

export interface ProviderManifestDisclosure {
  manifestVersion: number;
  previousManifestId: string | null;
  protocol: string;
  transportStatus: string;
  providerId: string;
  manifestId: string;
  operatorLabel: string;
  operatorIdentity: string;
  endpoint: string;
  endpoints: string[];
  providerPublicKeyHex: string;
  jurisdictions: string[];
  contentPolicies: string[];
  storageImplementation: string;
  retention: string;
  retentionLimits: string;
  quotaOrPricing: string;
  sponsorshipTerms: string;
  billingPrincipal: string;
  intermediaryFees: ProviderManifestIntermediaryFee[];
  moderationPolicyReferences: string[];
  classifierReferences: string[];
  appealRoutes: string[];
  custodyGuarantees: string[];
  availabilityAuditReferences: string[];
  operatorDisclosures: string[];
  capabilities: string[];
  supportedProtocolVersions: string[];
  supportedProfiles: string[];
  dependencies: string[];
  upstreamDependencies: string[];
  exitExportRoute: string;
  exitAndMigrationProcess: string;
  quotas: ProviderManifestQuotas;
  authoredEventBoundary: string;
}

export type ProviderStatusMode = "normal" | "read_only" | "draining";

export interface ProviderStatusCounts {
  events: number;
  blobs: number;
  admissionUsageRecords: number;
}

export interface ProviderStatusCapacity {
  maxEvents: number;
  maxBlobBytes: number;
  maxTotalDataBytes: number;
  maxConnections: number;
}

export interface ProviderStatusSnapshot {
  schema: "ion.provider-status@0.1";
  providerId: string;
  providerManifestPayloadSha256: string;
  mode: ProviderStatusMode;
  ready: boolean;
  acceptingWrites: boolean;
  admissionRequired: boolean;
  counts: ProviderStatusCounts;
  capacity: ProviderStatusCapacity;
  retentionEnforcement: string;
  lastCatastrophicExitDrill: null;
  limitations: string[];
  observedAtMs: number;
  expiresAtMs: number;
  checkedAtMs: number;
}

export interface ProviderAdmissionQuota {
  maxRequestsPerWindow: number;
  windowSeconds: number;
  maxEvents: number;
  maxBlobs: number;
  maxWriteBytes: number;
}

export interface ProviderAdmissionSnapshot {
  admissionId: string;
  providerId: string;
  identityId: string;
  notBeforeMs: number;
  expiresAtMs: number;
  allowedRoutes: string[];
  quota: ProviderAdmissionQuota;
  statement: string;
  checkedAtMs: number;
}

export interface ProviderBindingSnapshot {
  providerId: string;
  manifestId: string;
  operatorLabel: string;
  operatorIdentity: string;
  endpointOrigin: string;
  signedManifest: ProviderManifestDisclosure;
  negotiationCheckedNow: boolean;
  protocolVersion?: string;
  selectedProfiles: string[];
  acceptedProperties: string[];
  statusCheckedNow: boolean;
  status?: ProviderStatusSnapshot;
  admissionCheckedNow: boolean;
  admission?: ProviderAdmissionSnapshot;
  warning: string;
}

export interface ProviderInspectionSnapshot {
  schema: "ion.provider-inspection@0.1";
  binding: ProviderBindingSnapshot;
  remoteTrust?: {
    selectedManifestSha256: string;
    selectedManifestByteLength: number;
    providerPublicKeySha256: string;
    endpointSource: "native_selected_signed_manifest_file";
    tlsOrigin: "compiled_mozilla_webpki_rustls_tls_1_2_or_later_checked_now";
    dnsBinding: "bounded_public_answers_pinned_for_operation";
    redirects: "disabled";
    proxies: "disabled";
    authority: "none_provider_claims_only";
  };
  warning: string;
}

export interface ProviderComparisonProvider<Side extends "left" | "right"> {
  side: Side;
  manifestSha256: string;
  manifestByteLength: number;
  signedClaim: ProviderManifestDisclosure;
  evidenceStatus: "signed_provider_claim_not_truth_or_current_service";
}

export interface ProviderComparisonSnapshot {
  schema: "ion.provider-comparison@0.1-dev";
  status: "local_signed_claim_comparison_only";
  authority: "none";
  recommendation: "none";
  comparisonSha256: string;
  providerRelationship: "same_operator_declared" | "independence_unverified";
  networkChecked: false;
  providers: [
    ProviderComparisonProvider<"left">,
    ProviderComparisonProvider<"right">,
  ];
  comparison: Array<{
    field: string;
    result: "same" | "different";
  }>;
  limitations: string[];
}

export interface CommunityDisclosureProvider {
  draftRole: "primary" | "secondary";
  manifestSha256: string;
  manifestByteLength: number;
  signedClaim: ProviderManifestDisclosure;
  evidenceStatus: "signed_provider_claim_not_truth_or_current_service";
}

export interface CommunityDisclosureSnapshot {
  schema: "ion.community-client-disclosure@0.1-dev";
  status: "synthetic_pre_enrolment_disclosure_only";
  selectionSha256: string;
  pilotProfile: {
    release: string;
    sha256: string;
    byteLength: number;
    status: "construction_profile_synthetic_data_only";
    participantEnrolmentAuthorised: false;
    formalCoreGatesPassed: "0/10";
    pilotInstrument: "missing";
  };
  communityRules: {
    sha256: string;
    byteLength: number;
    text: string;
    adoptionStatus: "not_assessed_selected_draft_bytes_only";
    mandatoryDevelopmentWarningPresent: true;
  };
  participation: {
    role: "none_not_enrolled";
    state: "invitation_and_enrolment_held_unratified";
    authority: "none";
  };
  providers: CommunityDisclosureProvider[];
  providerRelationship: "same_operator_declared" | "independence_unverified";
  funding: {
    pilotState: "unassigned_blocks_enrolment";
    providerFields: string[];
    evidenceStatus: "signed_provider_disclosures_not_funding_truth";
  };
  retention: {
    pilotState: "not_implemented_blocks_enrolment";
    providerFields: string[];
    evidenceStatus: "signed_provider_disclosures_not_elapsed_retention_or_deletion_proof";
  };
  appeal: {
    humanRouteState: "unassigned_blocks_enrolment";
    providerField: "appeal_routes";
    evidenceStatus: "provider_routes_are_claims_not_an_operated_human_appeal_process";
  };
  limitations: string[];
}

export type ModerationAction =
  | "accept"
  | "label"
  | "quarantine"
  | "escalate"
  | "refuse";

export type ModerationCategory =
  | "graphic_injury"
  | "personal_address"
  | "targeted_threat"
  | "documentary_context";

export type ModerationEventKind =
  | "classification.attest"
  | "policy.publish"
  | "policy.decision"
  | "appeal.submit"
  | "review.decision";

export type ModerationReason =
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

export type ModerationMissingProcedure =
  | "appeal_eligibility"
  | "reviewer_eligibility";

export type ModerationOperationLimitation =
  | "proposed_unratified_profile"
  | "classification_is_attributed_claim_not_truth"
  | "single_classifier_input_only"
  | "appeal_eligibility_procedure_missing"
  | "reviewer_eligibility_procedure_missing"
  | "provider_adoption_and_enforcement_external"
  | "profile_dedicated_nonexpiring_core_device_keys_required"
  | "provider_sdk_and_continuity_dispatch_missing"
  | "selected_folder_not_globally_complete"
  | "no_chronology_or_current_policy_selection";

export type ModerationDisposition =
  | "reject"
  | "reject_unsupported"
  | "preserve_without_semantic_claim"
  | "preserve_conflict"
  | "preserve_pending_evidence"
  | "accept_without_authority"
  | "accept_authority_within_scope";

export type ModerationSubjectStatus =
  | "settled"
  | "conflicting"
  | "unverified"
  | "unsupported"
  | "retracted"
  | "absent";

export interface ModerationScore {
  category: ModerationCategory;
  scoreBasisPoints: number;
}

export interface ModerationCondition {
  category: ModerationCategory;
  comparator: "at_least" | "less_than";
  thresholdBasisPoints: number;
}

export interface ModerationRule {
  conditions: ModerationCondition[];
  action: ModerationAction;
  reasonCode: string;
}

export interface ModerationAttestationProjection {
  eventId: string;
  targetEvent: string;
  classifierIdentity: string;
  classifierKeyRef: string;
  classifierIdentifier: string;
  modelVersion: string;
  scores: ModerationScore[];
  uncertaintyBasisPoints: number;
  evidenceReferences: string[];
  inferenceSettingsDigest: string;
  truthStatus: "unestablished";
  providerAdopted: false;
}

export interface ModerationPolicyProjection {
  eventId: string;
  issuerIdentity: string;
  issuerKeyRef: string;
  policyIdentifier: string;
  policyVersion: number;
  context: string;
  rules: ModerationRule[];
  defaultAction: ModerationAction;
  appealRoute: string;
  providerAdopted: false;
}

export interface ModerationDecisionProjection {
  eventId: string;
  targetEvent: string;
  policyEventId: string;
  attestationEventId: string;
  issuerIdentity: string;
  issuerKeyRef: string;
  action: ModerationAction;
  reasonCodes: string[];
  exactEvaluation: true;
  providerAdopted: false;
}

export interface ModerationAppealProjection {
  eventId: string;
  decisionEventId: string;
  appellantIdentity: string;
  statementDigest: string;
  requestedAction: ModerationAction;
  eligibilityEstablished: false;
  providerAdopted: false;
  mutatesPriorEvents: false;
}

export interface ModerationReviewProjection {
  eventId: string;
  decisionEventId: string;
  appealEventId: string | null;
  reviewerIdentity: string;
  outcome: ModerationAction;
  reasonCodes: string[];
  reviewerIdentifier: string;
  eligibilityEstablished: false;
  providerAdopted: false;
  mutatesPriorEvents: false;
}

export interface ModerationEventResult {
  inputLabel: string;
  eventId: string | null;
  identityId: string | null;
  signingKeyRef: string | null;
  signerSequence: number | null;
  signerPrevious: string | null;
  kind: ModerationEventKind | null;
  status: ModerationSubjectStatus;
  authorizedSigner: boolean;
  profileAuthoritative: boolean;
  authorityScope:
    | "none"
    | "signer_attribution"
    | "issuer_policy_declaration"
    | "deterministic_issuer_decision";
  disposition: ModerationDisposition;
  reason: ModerationReason;
  missingDependencies: string[];
  missingProcedures: ModerationMissingProcedure[];
}

export interface ModerationInspectionSnapshot {
  schema: "ion.community-client-moderation-inspection@0.1";
  profile: "ion.moderation@0.2";
  status: ModerationSubjectStatus;
  sourceLabel: "Selected local evidence folder";
  selectedEventCount: number;
  coreEventCount: number;
  moderationEventCount: number;
  attestations: ModerationAttestationProjection[];
  policies: ModerationPolicyProjection[];
  decisions: ModerationDecisionProjection[];
  appeals: ModerationAppealProjection[];
  reviews: ModerationReviewProjection[];
  eventResults: ModerationEventResult[];
  operationLimitations: ModerationOperationLimitation[];
  warning: string;
}

export type ProviderFeedPublicationState =
  | "current"
  | "superseded"
  | "retracted"
  | "conflicting"
  | "unverified"
  | "unsupported"
  | "valid_non_authoritative";

export interface ProviderFeedCursor {
  observedAtMs: number;
  eventId: string;
}

export interface ProviderFeedItem {
  eventId: string;
  identityId: string;
  recordKey: string | null;
  displayName: string | null;
  profileState: DiagnosticKey;
  publicationState: ProviderFeedPublicationState;
  text: string | null;
  imageManifests: string[];
  authored: {
    atMs: number;
    claim: "signed_event_field_not_effective_time";
  };
  observed: {
    providerId: string;
    atMs: number;
    claim: "signed_provider_receipt_not_global_time";
  };
  effective: {
    procedure: "ion.core@0.1 reconstruction";
    state: ProviderFeedPublicationState;
    atMs: null;
  };
  diagnostics: DiagnosticKey[];
}

export interface ProviderFeedEvidenceSnapshot {
  evidenceSetDigest: string;
  suppliedEventIds: string[];
  conflictEventIds: string[];
  omissionClaim: "selected_provider_supplied_events_only_omitted_events_unknown";
}

export interface ProviderFeedItemSnapshot extends ProviderFeedItem {
  evidence: ProviderFeedEvidenceSnapshot;
}

export interface ProviderFeedSnapshot {
  schema: "ion.community-client-provider-feed@0.1";
  providerId: string;
  providerManifestId: string;
  operatorLabel: string;
  operatorIdentity: string;
  endpointOrigin: string;
  order: "provider_receipt_observed_at_desc_event_id_desc";
  state: "current" | "empty";
  items: ProviderFeedItemSnapshot[];
  nextBefore: ProviderFeedCursor | null;
  limitations: string[];
  warning: string;
}

export interface ProviderDeliveryEvent {
  eventId: string;
  predecessorEventId: string | null;
  state: ProviderDeliveryState;
  attemptCount: number;
  httpStatus?: number;
  refusalCode?: string;
  retryable: boolean;
  receiptObservedAtMs?: string;
  refusalHistory?: ProviderRefusalHistoryEntry[];
}

export interface ProviderRefusalHistoryEntry {
  attemptCount: number;
  observedAtMs: number;
  httpStatus: number;
  refusalCode: string;
  retryable: boolean;
}

export interface ProviderProjectionHistoryEntry {
  observedAtMs: number;
  targetEventId: string;
  exactRetrievalDigest: string;
  projectionDigest: string;
  evidenceSetDigest: string;
  publicationState: ProviderFeedPublicationState;
  conflictEventIds: string[];
  diagnostics: DiagnosticKey[];
  omissionClaim: string;
}

export interface ProviderBlobDeliverySnapshot {
  blobDigest: string;
  byteLength: number;
  state: BlobDeliveryState;
  attemptCount: number;
  httpStatus?: number;
  refusalCode?: string;
  retryable: boolean;
  exactRetrievalCheckedNow: boolean;
  statusCheckedNow: boolean;
  admissionCheckedNow: boolean;
  warning: string;
  refusalHistory?: ProviderRefusalHistoryEntry[];
}

export interface ProviderDeliverySnapshot {
  schema: string;
  identityId: string;
  targetEventId: string;
  binding: ProviderBindingSnapshot;
  blob?: ProviderBlobDeliverySnapshot;
  events: ProviderDeliveryEvent[];
  providerProjection?: ProviderFeedItemSnapshot;
  providerProjectionHistory: ProviderProjectionHistoryEntry[];
  warning: string;
}

export interface ProviderDeliveryQueueSnapshot {
  schema: string;
  identityId: string;
  initialized: boolean;
  entries: ProviderDeliverySnapshot[];
  warning: string;
}

export type OfflineSyncState =
  | "disarmed"
  | "armed_idle"
  | "waiting_for_connectivity"
  | "waiting_backoff"
  | "reconciling_exact_evidence"
  | "submitting_exact_bytes"
  | "blocked_delivery_lock"
  | "blocked_refusal"
  | "blocked_unsupported"
  | "blocked_admission_expired"
  | "retry_budget_exhausted"
  | "conflict_observed"
  | "exact_retrieval_verified";

export interface OfflineSyncTargetSnapshot {
  identityId: string;
  targetEventId: string;
  providerId: string;
  manifestId: string;
  operatorLabel: string;
  endpointOrigin: string;
}

export interface OfflineSyncSnapshot {
  schema: "ion.community-client-offline-sync@0.1";
  state: OfflineSyncState;
  armed: boolean;
  appLifetimeOnly: true;
  target?: OfflineSyncTargetSnapshot;
  sessionWriteAttempts: number;
  maxSessionWriteAttempts: 8;
  nextAttemptAtMs: number | null;
  lastTransitionAtMs: number;
  reasonCode: string | null;
  lastHttpStatus: number | null;
  lastRefusalCode: string | null;
  delivery: ProviderDeliverySnapshot | null;
  warning: string;
}

export interface PublicEventExportSnapshot {
  schema: string;
  identityId: string;
  eventCount: number;
  directoryLabel: string;
  warning: string;
}

interface AndroidPairingCapsuleExportBase {
  schema: "ion-community-client-android-pairing-capsule-export/1";
  identityId: string;
  eventCount: number;
  byteLength: number;
  sha256: string;
  fileLabel: string;
  warning: string;
}

export type AndroidPairingCapsuleExportSnapshot =
  | AndroidPairingCapsuleExportBase & {
    capsuleKind: "continuity";
    capsuleSchema: "ion-client-public-continuity-capsule/1";
    requestId: null;
    delegationEventId: null;
  }
  | AndroidPairingCapsuleExportBase & {
    capsuleKind: "response";
    capsuleSchema: "ion-client-device-pairing-response-capsule/1";
    requestId: string;
    delegationEventId: string;
  };

export interface PublicationBundleExportSnapshot {
  schema: string;
  identityId: string;
  eventCount: number;
  blobCount: number;
  directoryLabel: string;
  warning: string;
}

export interface ContinuityExitBundleExportSnapshot {
  schema: "ion-client-continuity-exit-bundle/1";
  identityId: string;
  eventCount: number;
  blobCount: number;
  providerManifestCount: number;
  relayReceiptCount: number;
  recoveryVaultIncluded: boolean;
  rootRecoveryAvailable: boolean;
  rootManifestSha256: string;
  directoryLabel: string;
  warning: string;
}

export interface ContinuityExitInventorySnapshot {
  eventCount: number;
  eventInventorySha256: string;
  blobCount: number;
  mediaInventorySha256: string;
  deliveryTargetCount: number;
  providerManifestCount: number;
  relayReceiptCount: number;
  providerEvidenceByteLength: number;
  deliveryInventorySha256: string;
}

export interface ProviderSwitchCustodySnapshot {
  encryptedVaultWillBeCopied: boolean;
  separateCredentialWillBeCopied: boolean;
  rootRecoveryAvailable: boolean;
  locallyHeldKeyCount: number;
  statement: string;
}

export interface PreparedProviderSwitch {
  operation: "provider_switch";
  reviewId: string;
  identityId: string;
  targetEventId: string;
  source: ProviderBindingSnapshot;
  replacement: ProviderBindingSnapshot;
  exactEventCount: number;
  blobCount: number;
  continuityInventory: ContinuityExitInventorySnapshot;
  recoveryCustody: ProviderSwitchCustodySnapshot;
  completenessLimitations: string[];
  warning: string;
}

export interface CompletedProviderSwitch {
  schema: "ion-client-provider-switch-result/1";
  sameIdentity: boolean;
  identityId: string;
  sourceProviderId: string;
  replacementProviderId: string;
  delivery: ProviderDeliverySnapshot;
  continuityBundle: ContinuityExitBundleExportSnapshot;
  warning: string;
}

export interface BegunDevicePairing {
  operation: "device_pair_begin";
  requestId: string;
  identityId: string;
  deviceKeyId: string;
  requestPathLabel: string;
  pendingPathLabel: string;
  credentialPathLabel: string;
  warning: string;
}

export interface PreparedDevicePairingApproval {
  operation: "device_pair_approve";
  requestId: string;
  signingReview: SigningReview;
  deviceKeyId: string;
  devicePublicKeyHex: string;
  permittedEventKinds: string[];
  responseDirectoryLabel: string;
  warning: string;
}

export interface ConfirmedDevicePairingApproval {
  snapshot: RecoveredIdentitySnapshot;
  requestId: string;
  responseCreated: true;
}

export interface DeviceRevocationTarget {
  delegationEventId: string;
  keyId: string;
  publicKeyHex: string;
  secretPresentOnThisInstallation: boolean;
  authoritative: boolean;
  revoked: boolean;
  acceptedHead?: string;
}

export interface PreparedDeviceRevocation {
  operation: "device_revoke";
  signingReview: SigningReview;
  target: DeviceRevocationTarget;
  warning: string;
}

export type StatusTone =
  | "neutral"
  | "positive"
  | "informational"
  | "warning"
  | "danger"
  | "violet";

export interface DiagnosticReference {
  key: DiagnosticKey;
  label: string;
  description: string;
  tone: StatusTone;
}

export interface DiagnosticSnapshot {
  schema: "ion.community-client-diagnostic-reference@0.1";
  source: string;
  warning: string;
  states: DiagnosticReference[];
}

export interface ProviderSnapshot {
  schema: "ion.community-client-provider-snapshot@0.1";
  source: string;
  local_reachability: "not_checked";
  configured_endpoints: number;
  signed_claims_checked: number;
  warning: string;
}

export interface ClientSessionSnapshot {
  schema: "ion.community-client-session@0.1";
  source: string;
  identity_loaded: false;
  vault_opened: false;
  keys_created: boolean;
  signatures_produced: boolean;
  provider_requests_made: false;
  warning: string;
}

export type AndroidPairingLifecycle =
  | "absent"
  | "provisioning"
  | "ready_locked"
  | "recovery_required";

export type AndroidPairingPhase = "pending" | "active";

export interface AndroidPairingRequestSummary {
  identityId: string;
  requestId: string;
  deviceKeyId: string;
  permittedEventKinds: string[];
  scope: string | null;
  expiresAtMs: number | null;
}

export interface AndroidPairingSnapshot {
  schemaVersion: "ion-community-client-android-pairing-snapshot/1";
  lifecycle: AndroidPairingLifecycle;
  phase: AndroidPairingPhase | null;
  operation: "begin" | "export_request" | "complete" | "unlock" | null;
  request: AndroidPairingRequestSummary | null;
  delegationEventId: string | null;
  platform: {
    strongBiometric: "not_checked" | "available" | "unavailable";
    keystoreBacking: "not_checked" | "hardware" | "software_or_emulator" | "not_applicable";
  };
  authorityCheckedInThisProcess: boolean;
  rootSecretPresentOnThisInstallation: boolean | null;
  locallyHeldDeviceSecretCount: number | null;
  authoringEnabled: false;
  sessionRetained: false;
  warning: string;
}

export interface AndroidPairingBeginResult {
  schemaVersion: "ion-community-client-android-pairing-begin-result/1";
  snapshot: AndroidPairingSnapshot;
  exportObserved: false;
  warning: string;
}

export interface AndroidPairingExportResult {
  schemaVersion: "ion-community-client-android-pairing-export-result/1";
  snapshot: AndroidPairingSnapshot;
  byteLength: number;
  sha256: string;
  exportObserved: true;
  providerDurabilityProven: false;
  warning: string;
}

export interface AndroidPairingCompletionResult {
  schemaVersion: "ion-community-client-android-pairing-completion-result/1";
  snapshot: AndroidPairingSnapshot;
  authorityCheckedThisInvocation: true;
  rootSecretPresentOnThisInstallation: false;
  locallyHeldDeviceSecretCount: 1;
  authoringEnabled: false;
  warning: string;
}

export interface AndroidPairingUnlockResult {
  schemaVersion: "ion-community-client-android-pairing-unlock-result/1";
  snapshot: AndroidPairingSnapshot;
  vaultReopened: true;
  authorityCheckedThisInvocation: true;
  rootSecretPresentOnThisInstallation: false;
  locallyHeldDeviceSecretCount: 1;
  authoringEnabled: false;
  sessionRetained: false;
  warning: string;
}

export interface RuntimeSnapshots {
  capabilities: CapabilitySnapshot;
  diagnostics: DiagnosticSnapshot;
  providers: ProviderSnapshot;
  session: ClientSessionSnapshot;
}
