#![forbid(unsafe_code)]
//! Filesystem-backed, explicitly provisional Ion provider reference host.
//!
//! Requirements touched: provider portability / No Home Server; immutable,
//! deterministic authored events; separation of authored and observed time;
//! catastrophic exit through exact-byte export. This is a provider role only.
//! It makes no Core or gate conformance claim. Trust is limited to local
//! filesystem integrity and the configured provider receipt key; event validity
//! is recomputed from hostile bytes via ion-core. Preview admission is optional
//! and provider-local. TLS remains a separate deployment boundary and no
//! replication exists.

mod lifecycle;
mod namespace_allocation;
mod namespace_transaction;

#[cfg(unix)]
use std::os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt};
use std::{
    collections::{BTreeMap, BTreeSet},
    env,
    fs::{self, File, OpenOptions},
    io::{self, Read, Write},
    net::{TcpListener, TcpStream},
    path::{Path, PathBuf},
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, AtomicUsize, Ordering},
        mpsc::{self, SyncSender},
    },
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

use ed25519_dalek::{Signature, Signer, SigningKey, Verifier, VerifyingKey};
use fs2::FileExt;
use ion_core::{
    CUSTODY_0_2_INDEPENDENCE_LIMITATION, CUSTODY_0_2_PROFILE, Core00SignedEvent, Core01Evidence,
    Custody02AuditOutcome, Custody02Body, Custody02Draft, Custody02Evidence, Custody02ObjectKind,
    Custody02ProviderBindingEvidence, Custody02Reconstruction, Custody02ReleaseReason,
    DEV_NAMESPACE_0_2_PROFILE, DEV_NAMESPACE_0_3_PROFILE, DevNamespace02Evidence,
    DevNamespace03Evidence, Digest32, Disposition, Moderation02Evidence, create_core_0_0_identity,
    custody_0_2_manifest_id, custody_0_2_provider_id, dev_namespace_0_2_namespace_id,
    dev_namespace_0_3_namespace_id, event_id_from_complete_bytes, identity_id_from_genesis,
    inspect_profile_references, key_id, reconstruct_core_0_1, reconstruct_custody_0_2,
    reconstruct_dev_namespace_0_2, reconstruct_dev_namespace_0_3, reconstruct_moderation_0_2,
    sign_custody_0_2_event,
};
use serde::{Deserialize, Deserializer, Serialize, de::DeserializeOwned};
use serde_json::Value;
use sha2::{Digest, Sha256};
#[cfg(unix)]
use signal_hook::consts::signal::{SIGINT, SIGTERM};

const MAX_EVENT_BYTES: usize = 65_536;
const MAX_BLOB_BYTES: usize = 10 * 1024 * 1024;
const MAX_BLOB_ATTRIBUTION_BYTES: usize = 512;
const MAX_BUNDLE_BYTES: usize = 64 * 1024 * 1024;
const MAX_CONTINUITY_V1_JOURNAL_BYTES: usize = 4 * MAX_BUNDLE_BYTES;
const MAX_CONTINUITY_V1_JOURNAL_FILES: usize = 5_000;
const MAX_CUSTODY_REQUEST_BYTES: usize = 4_500_000;
const MAX_EVENTS: usize = 10_000;
const MAX_BLOBS: usize = 10_000;
const MAX_DATA_BYTES: u64 = 1024 * 1024 * 1024;
const MAX_REPLAY: usize = 100;
const MANIFEST_DOMAIN: &[u8] = b"ion:provider-manifest:v0";
const RECEIPT_DOMAIN: &[u8] = b"ion:relay-receipt:v0";
const CONTINUITY_DOMAIN: &[u8] = b"ion:continuity-bundle:v0";
const CONTINUITY_V1_DOMAIN: &[u8] = b"ion:continuity-bundle:v1";
const CONTINUITY_V1_MEDIA_TYPE: &str = "application/vnd.ion.continuity-bundle.v1+json";
const NEGOTIATION_DOMAIN: &[u8] = b"ion:protocol-negotiation:v0";
const ADMISSION_DOMAIN: &[u8] = b"ion:provider-admission:v0";
const ADMISSION_ID_DOMAIN: &[u8] = b"ion:provider-admission:id:v0\0";
const STATUS_DOMAIN: &[u8] = b"ion:provider-status:v0";
const CUSTODY_SERVICE_SCHEMA: &str = "ion.custody-service-evidence@0.2";
const RECEIPT_STATEMENT: &str =
    "non-authoritative provider observation; no durability or custody promise";
const CORE_0_0_PROFILE: &str = "ion.core@0.0";
const CORE_0_1_PROFILE: &str = "ion.core@0.1";
const MODERATION_0_2_PROFILE: &str = "ion.moderation@0.2";
const MAX_SAFE_JSON_INTEGER: u128 = 9_007_199_254_740_991;
const MAX_RATE_WINDOWS: usize = 4_096;
const MAX_REVOCATIONS: usize = 512;
const MAX_PROVIDER_BINDING_BYTES: usize = 512;
const MAX_PROVIDER_EVENT_METADATA_BYTES: usize = 1024 * 1024;
const MAX_PROVIDER_SERVICE_DOCUMENT_BYTES: usize = MAX_EVENT_BYTES;
const MAX_CHRONOLOGICAL_INDEX_LIMIT: usize = 20;
const MAX_ACTIVE_CHRONOLOGICAL_READS: usize = 2;
const MAX_CHRONOLOGICAL_REQUESTS_PER_MINUTE: usize = 60;
const CHRONOLOGICAL_CACHE_TTL: Duration = Duration::from_secs(30);
const CHRONOLOGICAL_RATE_WINDOW: Duration = Duration::from_secs(60);
const PROVIDER_BINDING_SCHEMA: &str = "ion.provider-instance-binding@0.1";
const CHRONOLOGICAL_INDEX_LIMITATIONS: [&str; 5] = [
    "selected_provider_view_not_globally_complete",
    "receipt_observed_time_is_provider_claim_not_effective_time",
    "event_id_tie_break_is_pagination_only_not_chronology_or_authority",
    "page_membership_and_cursor_are_unsigned_service_metadata",
    "provider_index_does_not_prove_community_membership",
];
type SubscriberRegistry = Arc<Mutex<Vec<(usize, SyncSender<String>)>>>;

#[derive(Clone)]
struct App {
    root: PathBuf,
    data_root_lock_path: PathBuf,
    operator_label: String,
    public_endpoint: String,
    signing_key: SigningKey,
    recent: Arc<Mutex<Vec<String>>>,
    subscribers: SubscriberRegistry,
    next_subscriber_id: Arc<AtomicUsize>,
    active_connections: Arc<AtomicUsize>,
    continuity_exports: Arc<AtomicUsize>,
    continuity_recovery_required: Arc<AtomicUsize>,
    namespace_transaction_recovery_required: Arc<AtomicUsize>,
    write_lock: Arc<Mutex<()>>,
    chronological_cache: Arc<Mutex<Option<ChronologicalCache>>>,
    chronological_generation: Arc<AtomicUsize>,
    active_chronological_reads: Arc<AtomicUsize>,
    chronological_rate_window: Arc<Mutex<Option<ChronologicalRateWindow>>>,
    active_event_mutations: Arc<AtomicUsize>,
    lifecycle_write_blocked: Arc<AtomicBool>,
    admission_required: bool,
    namespace_allocation_required: bool,
    rate_windows: Arc<Mutex<BTreeMap<String, RateWindow>>>,
}

#[derive(Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct ProviderInstanceBinding {
    schema: String,
    provider_id: String,
    provider_public_key_hex: String,
}

#[derive(Clone, Serialize)]
struct ManifestBody<'a> {
    manifest_schema: &'static str,
    manifest_version: u16,
    previous_manifest_id: Option<&'static str>,
    protocol: &'static str,
    transport_status: &'static str,
    provider_id: String,
    operator_label: &'a str,
    operator_identity: &'a str,
    endpoint: String,
    endpoints: Vec<String>,
    provider_public_key_hex: String,
    capabilities: Vec<&'static str>,
    supported_protocol_versions: Vec<&'static str>,
    supported_profiles: Vec<&'static str>,
    jurisdictions: Vec<&'static str>,
    content_policies: Vec<&'static str>,
    storage_implementation: &'static str,
    retention: &'static str,
    retention_limits: &'static str,
    quota_or_pricing: &'static str,
    sponsorship_terms: &'static str,
    billing_principal: &'static str,
    intermediary_fees: Vec<IntermediaryFee>,
    moderation_policy_references: Vec<&'static str>,
    classifier_references: Vec<&'static str>,
    appeal_routes: Vec<&'static str>,
    custody_guarantees: Vec<&'static str>,
    availability_audit_references: Vec<&'static str>,
    operator_disclosures: Vec<&'static str>,
    dependencies: Vec<&'static str>,
    upstream_dependencies: Vec<&'static str>,
    exit_export_route: &'static str,
    exit_and_migration_process: &'static str,
    quotas: Quotas,
    authored_event_boundary: &'static str,
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct SourceManifestEnvelope {
    body: SourceManifestBody,
    signed_payload_hex: String,
    signature_hex: String,
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct SourceManifestBody {
    manifest_schema: String,
    manifest_version: u16,
    previous_manifest_id: Option<String>,
    protocol: String,
    transport_status: String,
    provider_id: String,
    operator_label: String,
    operator_identity: String,
    endpoint: String,
    endpoints: Vec<String>,
    provider_public_key_hex: String,
    capabilities: Vec<String>,
    supported_protocol_versions: Vec<String>,
    supported_profiles: Vec<String>,
    jurisdictions: Vec<String>,
    content_policies: Vec<String>,
    storage_implementation: String,
    retention: String,
    retention_limits: String,
    quota_or_pricing: String,
    sponsorship_terms: String,
    billing_principal: String,
    intermediary_fees: Vec<SourceIntermediaryFee>,
    moderation_policy_references: Vec<String>,
    classifier_references: Vec<String>,
    appeal_routes: Vec<String>,
    custody_guarantees: Vec<String>,
    availability_audit_references: Vec<String>,
    operator_disclosures: Vec<String>,
    dependencies: Vec<String>,
    upstream_dependencies: Vec<String>,
    exit_export_route: String,
    exit_and_migration_process: String,
    quotas: SourceQuotas,
    authored_event_boundary: String,
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct SourceIntermediaryFee {
    intermediary_identity: String,
    fee_basis_points: u16,
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct SourceQuotas {
    max_events: usize,
    max_blobs: usize,
    max_event_bytes: usize,
    max_blob_bytes: usize,
    max_total_data_bytes: u64,
    max_continuity_bundle_bytes: usize,
    max_sse_replay_records: usize,
    max_connections: usize,
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct NegotiationRequest {
    schema: String,
    acceptable_protocol_versions: Vec<String>,
    required_profiles: Vec<String>,
    required_properties: Vec<String>,
    nonce_hex: String,
}

#[derive(Serialize)]
struct NegotiationResponse {
    schema: &'static str,
    provider_id: String,
    provider_manifest_payload_sha256: String,
    request_sha256: String,
    selected_protocol_version: Option<&'static str>,
    selected_profiles: Vec<String>,
    accepted_properties: Vec<String>,
    status: &'static str,
}

#[derive(Clone, Serialize)]
struct Quotas {
    max_events: usize,
    max_blobs: usize,
    max_event_bytes: usize,
    max_blob_bytes: usize,
    max_total_data_bytes: u64,
    max_continuity_bundle_bytes: usize,
    max_sse_replay_records: usize,
    max_connections: usize,
}

#[derive(Clone, Serialize)]
struct IntermediaryFee {
    intermediary_identity: String,
    fee_basis_points: u16,
}

#[derive(Clone, Serialize)]
struct RelayReceiptBody {
    receipt_version: &'static str,
    transport_status: &'static str,
    provider_id: String,
    event_id: String,
    byte_length: usize,
    observed_at_ms: u128,
    statement: &'static str,
}

#[derive(Clone, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
struct RelayReceiptBodyOwned {
    receipt_version: String,
    transport_status: String,
    provider_id: String,
    event_id: String,
    byte_length: usize,
    observed_at_ms: u128,
    statement: String,
}

#[derive(Clone, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
struct RelayReceiptEnvelope {
    body: RelayReceiptBodyOwned,
    signed_payload_hex: String,
    signature_hex: String,
}

#[derive(Serialize)]
struct ChronologicalIndexCursor {
    observed_at_ms: u128,
    event_id: String,
}

#[derive(Serialize)]
struct ChronologicalIndexItem {
    event_id: String,
    receipt: RelayReceiptEnvelope,
}

#[derive(Serialize)]
struct ChronologicalIndexResponse {
    schema: &'static str,
    provider_id: String,
    provider_manifest_id: String,
    order: &'static str,
    items: Vec<ChronologicalIndexItem>,
    next_before: Option<ChronologicalIndexCursor>,
    transport_status: &'static str,
    limitations: [&'static str; 5],
}

struct ChronologicalIndexQuery {
    limit: usize,
    before: Option<(u128, String)>,
}

#[derive(Clone, Eq, PartialEq)]
struct ChronologicalCandidate {
    event_id: String,
    observed_at_ms: u128,
    relay_receipt: RelayReceiptEnvelope,
}

struct ChronologicalCache {
    candidates: Arc<Vec<ChronologicalCandidate>>,
    generation: usize,
    verified_at: Instant,
}

struct ChronologicalCacheSnapshot {
    candidates: Arc<Vec<ChronologicalCandidate>>,
    generation: usize,
}

struct ChronologicalRateWindow {
    started: Instant,
    accepted: usize,
}

enum ChronologicalReadAdmissionError {
    Concurrency,
    Rate(u64),
    Unavailable,
}

struct ActiveChronologicalRead<'a> {
    counter: &'a AtomicUsize,
}

impl Drop for ActiveChronologicalRead<'_> {
    fn drop(&mut self) {
        self.counter.fetch_sub(1, Ordering::SeqCst);
    }
}

struct ChronologicalMutationGuard<'a> {
    app: &'a App,
}

impl Drop for ChronologicalMutationGuard<'_> {
    fn drop(&mut self) {
        self.app.invalidate_chronological_cache();
        self.app
            .chronological_generation
            .fetch_add(1, Ordering::SeqCst);
        self.app
            .active_event_mutations
            .fetch_sub(1, Ordering::SeqCst);
    }
}

#[derive(Serialize)]
struct SignedDocument<T: Serialize> {
    body: T,
    signed_payload_hex: String,
    signature_hex: String,
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct CustodyServiceEvidence {
    schema: String,
    provider_id: String,
    manifest: SourceManifestEnvelope,
    identity_genesis_cbor_hex: String,
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct CustodyReceiptRequest {
    schema: String,
    request_event_cbor_hex: String,
    core_evidence_cbor_hex: Vec<String>,
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct CustodyAuditRequest {
    schema: String,
    request_event_cbor_hex: String,
    receipt_event_cbor_hex: String,
    core_evidence_cbor_hex: Vec<String>,
    custodian_provider_evidence: CustodyServiceEvidence,
    challenge_nonce_hex: String,
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct CustodyReleaseRequest {
    schema: String,
    request_event_cbor_hex: String,
    receipt_event_cbor_hex: String,
    core_evidence_cbor_hex: Vec<String>,
    reason: String,
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct CustodyRepairRequest {
    schema: String,
    request_event_cbor_hex: String,
    failed_receipt_event_cbor_hex: String,
    surviving_receipt_event_cbor_hex: String,
    failed_audit_event_cbor_hex: String,
    core_evidence_cbor_hex: Vec<String>,
    failed_provider_evidence: CustodyServiceEvidence,
    surviving_provider_evidence: CustodyServiceEvidence,
    auditor_provider_evidence: CustodyServiceEvidence,
}

struct CustodyProviderIdentity {
    genesis: Core00SignedEvent,
    identity_id: Digest32,
    root_key_id: Digest32,
}

#[derive(Clone)]
struct OwnedCustodyProviderEvidence {
    label: String,
    public_key: [u8; 32],
    manifest_payload: Vec<u8>,
    manifest_signature: [u8; 64],
    genesis_bytes: Vec<u8>,
    manifest_id: Digest32,
    provider_id: Digest32,
    endpoint: String,
}

impl OwnedCustodyProviderEvidence {
    fn as_binding(&self) -> Custody02ProviderBindingEvidence<'_> {
        Custody02ProviderBindingEvidence {
            label: &self.label,
            public_key: self.public_key,
            signed_manifest_payload: &self.manifest_payload,
            manifest_signature: self.manifest_signature,
            identity_genesis_bytes: &self.genesis_bytes,
        }
    }
}

#[derive(Serialize)]
struct EventAccepted {
    event_id: String,
    profile: String,
    namespace_id: Option<String>,
    disposition: String,
    authoritative: bool,
    verification: &'static str,
    receipt: Value,
}

#[derive(Serialize)]
struct EventMetadata {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    schema: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    schema_version: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    event_id: Option<String>,
    profile: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    kind: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    issuer_identity_id: Option<Value>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    signing_key_id: Option<Value>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    signer_sequence: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    signer_predecessor_event_id: Option<Value>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    reference_index: Option<Value>,
    identity_id: String,
    #[serde(default)]
    namespace_id: Option<String>,
    disposition: String,
    authoritative: bool,
    predecessor_event_id: Option<String>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct EventMetadataV2Wire {
    schema_version: String,
    identity_id: String,
    profile: String,
    namespace_id: Value,
    disposition: String,
    authoritative: bool,
    predecessor_event_id: Value,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct EventMetadataV3Wire {
    schema: String,
    event_id: String,
    profile: String,
    kind: String,
    issuer_identity_id: Value,
    signing_key_id: Value,
    signer_sequence: u64,
    signer_predecessor_event_id: Value,
    reference_index: Value,
    identity_id: String,
    namespace_id: Value,
    disposition: String,
    authoritative: bool,
    predecessor_event_id: Value,
}

fn metadata_nullable_string<E: serde::de::Error>(
    value: Value,
    field: &'static str,
) -> Result<Option<String>, E> {
    match value {
        Value::Null => Ok(None),
        Value::String(value) => Ok(Some(value)),
        _ => Err(E::custom(format!(
            "event metadata {field} must be a string or null"
        ))),
    }
}

impl<'de> Deserialize<'de> for EventMetadata {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        let value = Value::deserialize(deserializer)?;
        if value.get("schema").is_some() {
            let wire: EventMetadataV3Wire =
                serde_json::from_value(value).map_err(serde::de::Error::custom)?;
            return Ok(Self {
                schema: Some(wire.schema),
                schema_version: None,
                event_id: Some(wire.event_id),
                profile: wire.profile,
                kind: Some(wire.kind),
                issuer_identity_id: Some(wire.issuer_identity_id),
                signing_key_id: Some(wire.signing_key_id),
                signer_sequence: Some(wire.signer_sequence),
                signer_predecessor_event_id: Some(wire.signer_predecessor_event_id),
                reference_index: Some(wire.reference_index),
                identity_id: wire.identity_id,
                namespace_id: metadata_nullable_string::<D::Error>(
                    wire.namespace_id,
                    "namespace_id",
                )?,
                disposition: wire.disposition,
                authoritative: wire.authoritative,
                predecessor_event_id: metadata_nullable_string::<D::Error>(
                    wire.predecessor_event_id,
                    "predecessor_event_id",
                )?,
            });
        }
        let wire: EventMetadataV2Wire =
            serde_json::from_value(value).map_err(serde::de::Error::custom)?;
        Ok(Self {
            schema: None,
            schema_version: Some(wire.schema_version),
            event_id: None,
            profile: wire.profile,
            kind: None,
            issuer_identity_id: None,
            signing_key_id: None,
            signer_sequence: None,
            signer_predecessor_event_id: None,
            reference_index: None,
            identity_id: wire.identity_id,
            namespace_id: metadata_nullable_string::<D::Error>(wire.namespace_id, "namespace_id")?,
            disposition: wire.disposition,
            authoritative: wire.authoritative,
            predecessor_event_id: metadata_nullable_string::<D::Error>(
                wire.predecessor_event_id,
                "predecessor_event_id",
            )?,
        })
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct LegacyEventMetadata {
    predecessor_event_id: Value,
}

fn disposition_name(disposition: Disposition) -> &'static str {
    match disposition {
        Disposition::Reject => "reject",
        Disposition::RejectUnsupported => "reject_unsupported",
        Disposition::PreserveWithoutSemanticClaim => "preserve_without_semantic_claim",
        Disposition::PreserveConflict => "preserve_conflict",
        Disposition::PreservePendingEvidence => "preserve_pending_evidence",
        Disposition::AcceptWithoutAuthority => "accept_without_authority",
        Disposition::AcceptAuthorityWithinScope => "accept_authority_within_scope",
    }
}

fn is_dev_namespace_profile(profile: &str) -> bool {
    matches!(
        profile,
        DEV_NAMESPACE_0_2_PROFILE | DEV_NAMESPACE_0_3_PROFILE
    )
}

fn valid_event_metadata(metadata: &EventMetadata) -> bool {
    let common_valid = safe_digest(&metadata.identity_id)
        && matches!(
            metadata.profile.as_str(),
            CORE_0_0_PROFILE
                | CORE_0_1_PROFILE
                | DEV_NAMESPACE_0_2_PROFILE
                | DEV_NAMESPACE_0_3_PROFILE
                | CUSTODY_0_2_PROFILE
                | MODERATION_0_2_PROFILE
        )
        && metadata
            .namespace_id
            .as_ref()
            .is_none_or(|id| safe_digest(id))
        && (is_dev_namespace_profile(&metadata.profile) || metadata.namespace_id.is_none())
        && matches!(
            metadata.disposition.as_str(),
            "accept_authority_within_scope"
                | "accept_without_authority"
                | "preserve_conflict"
                | "preserve_pending_evidence"
                | "preserve_without_semantic_claim"
        )
        && metadata.authoritative == (metadata.disposition == "accept_authority_within_scope")
        && metadata
            .predecessor_event_id
            .as_ref()
            .is_none_or(|id| safe_digest(id));
    if !common_valid {
        return false;
    }
    let is_v2 = metadata.schema.is_none()
        && metadata.schema_version.as_deref().is_some_and(|schema| {
            matches!(
                schema,
                "ion-rust-provider-event-meta/2" | "ion-rust-provider-event-meta/legacy"
            )
        })
        && metadata.event_id.is_none()
        && metadata.kind.is_none()
        && metadata.issuer_identity_id.is_none()
        && metadata.signing_key_id.is_none()
        && metadata.signer_sequence.is_none()
        && metadata.signer_predecessor_event_id.is_none()
        && metadata.reference_index.is_none();
    let nullable_digest =
        |value: &Value| value.is_null() || value.as_str().is_some_and(safe_digest);
    let is_v3 = metadata.schema.as_deref() == Some("ion.provider-event-metadata@3")
        && metadata.schema_version.is_none()
        && metadata.event_id.as_deref().is_some_and(safe_digest)
        && metadata.kind.as_ref().is_some_and(|kind| {
            !kind.is_empty()
                && kind.len() <= 128
                && kind.bytes().all(|byte| byte.is_ascii_graphic())
        })
        && metadata
            .issuer_identity_id
            .as_ref()
            .is_some_and(nullable_digest)
        && metadata
            .signing_key_id
            .as_ref()
            .is_some_and(nullable_digest)
        && metadata.signer_sequence.is_some()
        && metadata
            .signer_predecessor_event_id
            .as_ref()
            .is_some_and(nullable_digest)
        && metadata
            .reference_index
            .as_ref()
            .is_some_and(Value::is_object)
        && metadata
            .signer_predecessor_event_id
            .as_ref()
            .is_some_and(|value| {
                value.as_str() == metadata.predecessor_event_id.as_deref()
                    || (value.is_null() && metadata.predecessor_event_id.is_none())
            })
        && metadata.namespace_id.is_none()
        && !is_dev_namespace_profile(&metadata.profile);
    is_v2 || is_v3
}

fn metadata_profile_matches(metadata: &EventMetadata, projected_profile: &str) -> bool {
    if projected_profile == CORE_0_1_PROFILE {
        matches!(
            metadata.profile.as_str(),
            CORE_0_0_PROFILE | CORE_0_1_PROFILE
        )
    } else {
        metadata.profile == projected_profile
    }
}

fn is_core_metadata(metadata: &EventMetadata) -> bool {
    matches!(
        metadata.profile.as_str(),
        CORE_0_0_PROFILE | CORE_0_1_PROFILE
    )
}

fn metadata_from_inspection(
    event_id: &str,
    event_bytes: &[u8],
    identity_id: String,
    projected_profile: &str,
    disposition: String,
    authoritative: bool,
    predecessor_event_id: Option<String>,
) -> Result<EventMetadata, String> {
    if !safe_digest(event_id)
        || event_id_from_complete_bytes(event_bytes)
            .map(|id| id.to_string())
            .as_deref()
            != Some(event_id)
    {
        return Err("metadata upgrade EventId differs from exact event bytes".into());
    }
    let input_label = format!("continuity-{event_id}");
    let inspection = inspect_profile_references(&input_label, event_bytes)
        .map_err(|_| "metadata_upgrade_required".to_owned())?;
    let inspected_profile = inspection.profile;
    let inspected_identity = inspection
        .issuer_identity_id
        .unwrap_or_else(|| identity_id_from_genesis(inspection.event_id));
    if (projected_profile == CORE_0_1_PROFILE
        && !matches!(inspected_profile, CORE_0_0_PROFILE | CORE_0_1_PROFILE))
        || (projected_profile != CORE_0_1_PROFILE && projected_profile != inspected_profile)
        || inspection.event_id.to_string() != event_id
        || inspected_identity.to_string() != identity_id
        || inspection
            .signer_predecessor_event_id
            .map(|id| id.to_string())
            != predecessor_event_id
        || authoritative != (disposition == "accept_authority_within_scope")
    {
        return Err("metadata_upgrade_required".into());
    }
    let issuer_identity_id = serde_json::to_value(inspection.issuer_identity_id)
        .map_err(|_| "metadata_upgrade_required".to_owned())?;
    let signing_key_id = serde_json::to_value(inspection.signing_key_id)
        .map_err(|_| "metadata_upgrade_required".to_owned())?;
    let signer_predecessor_event_id = serde_json::to_value(inspection.signer_predecessor_event_id)
        .map_err(|_| "metadata_upgrade_required".to_owned())?;
    let signer_sequence = inspection.signer_sequence;
    let kind = inspection.kind.clone();
    let reference_index =
        serde_json::to_value(&inspection).map_err(|_| "metadata_upgrade_required".to_owned())?;
    Ok(EventMetadata {
        schema: Some("ion.provider-event-metadata@3".to_owned()),
        schema_version: None,
        event_id: Some(event_id.to_owned()),
        profile: inspected_profile.to_owned(),
        kind: Some(kind),
        issuer_identity_id: Some(issuer_identity_id),
        signing_key_id: Some(signing_key_id),
        signer_sequence: Some(signer_sequence),
        signer_predecessor_event_id: Some(signer_predecessor_event_id),
        reference_index: Some(reference_index),
        identity_id,
        namespace_id: None,
        disposition,
        authoritative,
        predecessor_event_id,
    })
}

fn metadata_for_verified_event(
    event_id: &str,
    event_bytes: &[u8],
    verified: &VerifiedEvent,
    predecessor_event_id: Option<String>,
) -> Result<EventMetadata, String> {
    if is_dev_namespace_profile(&verified.profile) {
        return Ok(EventMetadata {
            schema: None,
            schema_version: Some("ion-rust-provider-event-meta/2".to_owned()),
            event_id: None,
            profile: verified.profile.clone(),
            kind: None,
            issuer_identity_id: None,
            signing_key_id: None,
            signer_sequence: None,
            signer_predecessor_event_id: None,
            reference_index: None,
            identity_id: verified.identity_id.clone(),
            namespace_id: verified.namespace_id.clone(),
            disposition: verified.disposition.clone(),
            authoritative: verified.authoritative,
            predecessor_event_id,
        });
    }
    metadata_from_inspection(
        event_id,
        event_bytes,
        verified.identity_id.clone(),
        &verified.profile,
        verified.disposition.clone(),
        verified.authoritative,
        predecessor_event_id,
    )
}

fn upgrade_legacy_event_metadata(
    app: &App,
    event_id: &str,
    event_bytes: &[u8],
    legacy: &LegacyEventMetadata,
) -> Result<EventMetadata, String> {
    let legacy_predecessor = match &legacy.predecessor_event_id {
        Value::Null => None,
        Value::String(id) if safe_digest(id) => Some(id.clone()),
        _ => return Err("metadata_upgrade_required".into()),
    };
    let subject_inspection =
        inspect_profile_references(&format!("continuity-{event_id}"), event_bytes)
            .map_err(|_| "metadata_upgrade_required".to_owned())?;
    if !matches!(
        subject_inspection.profile,
        CORE_0_0_PROFILE | CORE_0_1_PROFILE
    ) {
        return Err("metadata_upgrade_required".into());
    }
    let identity_id = subject_inspection
        .issuer_identity_id
        .unwrap_or_else(|| identity_id_from_genesis(subject_inspection.event_id));
    let mut owned = BTreeMap::<String, Vec<u8>>::new();
    for candidate_id in app
        .event_ids()
        .map_err(|_| "metadata_upgrade_required".to_owned())?
    {
        let bytes = fs::read(app.event_path(&candidate_id))
            .map_err(|_| "metadata_upgrade_required".to_owned())?;
        let Ok(inspection) =
            inspect_profile_references(&format!("continuity-{candidate_id}"), &bytes)
        else {
            continue;
        };
        if !matches!(inspection.profile, CORE_0_0_PROFILE | CORE_0_1_PROFILE) {
            continue;
        }
        let candidate_identity = inspection
            .issuer_identity_id
            .unwrap_or_else(|| identity_id_from_genesis(inspection.event_id));
        if candidate_identity == identity_id {
            owned.insert(candidate_id, bytes);
        }
    }
    let evidence: Vec<_> = owned
        .iter()
        .map(|(label, bytes)| Core01Evidence { label, bytes })
        .collect();
    let reconstruction = reconstruct_core_0_1(&evidence, &[], &[])
        .map_err(|_| "metadata_upgrade_required".to_owned())?;
    let result = reconstruction
        .event_results
        .iter()
        .find(|result| {
            result.event_id.map(|id| id.to_string()).as_deref() == Some(event_id)
                && result.identity_id == Some(identity_id)
                && result.kind.is_some()
        })
        .filter(|result| {
            storable_reconstruction_disposition(result.disposition)
                && result.missing_dependencies.is_empty()
                && result.signer_previous.map(|id| id.to_string()) == legacy_predecessor
        })
        .ok_or_else(|| "metadata_upgrade_required".to_owned())?;
    metadata_from_inspection(
        event_id,
        event_bytes,
        identity_id.to_string(),
        CORE_0_1_PROFILE,
        disposition_name(result.disposition).to_owned(),
        result.authoritative,
        legacy_predecessor,
    )
}

#[derive(Clone)]
struct VerifiedEvent {
    identity_id: String,
    profile: String,
    namespace_id: Option<String>,
    disposition: String,
    authoritative: bool,
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct BlobAttribution {
    schema: String,
    blob_digest: String,
    provider_admission_id: String,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct PortableBundle {
    body: PortableBundleBody,
    source_manifest: Value,
    signed_payload_hex: String,
    signature_hex: String,
}

#[derive(Serialize)]
struct PortableBundleOutput<'a> {
    body: PortableBundleBody,
    source_manifest: SignedDocument<ManifestBody<'a>>,
    signed_payload_hex: String,
    signature_hex: String,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct PortableBundleBody {
    identity_id: String,
    events: Vec<PortableEvent>,
    provider_observed_head_event_ids: Vec<String>,
}

#[derive(Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct ContinuityV1ExportRequest {
    schema: String,
    anchor_identity_id: String,
    seed_event_ids: Vec<String>,
    reverse_lineage_event_ids: Vec<String>,
    selected_profiles: Vec<String>,
    inline_blob_ids: Vec<String>,
}

#[derive(Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct ContinuityV1SemanticReference {
    relation: String,
    event_id: String,
}

#[derive(Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct ContinuityV1ObjectReferenceIndex {
    relation: String,
    object_kind: String,
    object_id: String,
    byte_length: Option<u64>,
}

#[derive(Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct ContinuityV1ProviderReferenceIndex {
    relation: String,
    provider_id: String,
    manifest_id: Option<String>,
}

#[derive(Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct ContinuityV1OpaqueReferenceIndex {
    relation: String,
    digest: String,
}

#[derive(Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct ContinuityV1ReferenceIndex {
    schema: String,
    input_label: String,
    event_id: String,
    wire_version: String,
    profile: String,
    kind: String,
    issuer_identity_id: Option<String>,
    signing_key_id: Option<String>,
    signer_sequence: u64,
    signer_predecessor_event_id: Option<String>,
    capability_proof_event_ids: Vec<String>,
    semantic_event_refs: Vec<ContinuityV1SemanticReference>,
    object_refs: Vec<ContinuityV1ObjectReferenceIndex>,
    provider_refs: Vec<ContinuityV1ProviderReferenceIndex>,
    opaque_digest_refs: Vec<ContinuityV1OpaqueReferenceIndex>,
    authority: String,
}

#[derive(Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct ContinuityV1Event {
    event_id: String,
    event_cbor_hex: String,
    role: String,
    reference_index: ContinuityV1ReferenceIndex,
}

#[derive(Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct ContinuityV1ProviderBinding {
    provider_id: String,
    manifest_id: String,
    signed_manifest_payload_hex: String,
    manifest_signature_hex: String,
    identity_genesis_cbor_hex: String,
}

#[derive(Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct ContinuityV1Blob {
    blob_id: String,
    byte_length: u64,
    mode: String,
    bytes_hex: Option<String>,
}

#[derive(Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct ContinuityV1SectionProviderReference {
    provider_id: String,
    manifest_id: String,
}

#[derive(Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct ContinuityV1SectionObjectReference {
    object_kind: String,
    object_id: String,
    byte_length: u64,
}

#[derive(Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct ContinuityV1Section {
    profile: String,
    semantic_event_ids: Vec<String>,
    chain_witness_event_ids: Vec<String>,
    core_authority_event_ids: Vec<String>,
    involved_identity_ids: Vec<String>,
    provider_binding_refs: Vec<ContinuityV1SectionProviderReference>,
    object_refs: Vec<ContinuityV1SectionObjectReference>,
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct ContinuityV1Body {
    schema: String,
    export_request: ContinuityV1ExportRequest,
    events: Vec<ContinuityV1Event>,
    provider_bindings: Vec<ContinuityV1ProviderBinding>,
    blobs: Vec<ContinuityV1Blob>,
    sections: Vec<ContinuityV1Section>,
    source_manifest_id: String,
    completeness: String,
    limitations: Vec<String>,
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct ContinuityV1Bundle {
    body: ContinuityV1Body,
    source_manifest: SourceManifestEnvelope,
    signed_payload_hex: String,
    signature_hex: String,
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct ContinuityV1JournalFile {
    relative_path: String,
    previous_bytes_hex: Value,
    target_bytes_hex: String,
    commit_rank: u8,
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct ContinuityV1Journal {
    schema: String,
    transaction_id: String,
    files: Vec<ContinuityV1JournalFile>,
}

#[derive(Clone, Copy)]
struct ContinuityV1Failure {
    code: &'static str,
    status: u16,
}

#[derive(Serialize)]
struct ContinuityV1ErrorBody {
    schema: &'static str,
    code: &'static str,
}

impl ContinuityV1Failure {
    const fn new(code: &'static str) -> Self {
        Self { code, status: 422 }
    }

    const fn status(code: &'static str, status: u16) -> Self {
        Self { code, status }
    }
}

#[derive(Clone)]
struct ContinuityV1PoolEvent {
    bytes: Vec<u8>,
    inspection: ContinuityV1ReferenceIndex,
    identity_id: String,
}

struct ContinuityV1Closure {
    events: Vec<ContinuityV1Event>,
    providers: Vec<ContinuityV1ProviderBinding>,
    blobs: Vec<ContinuityV1Blob>,
    sections: Vec<ContinuityV1Section>,
}

struct ContinuityExportGuard(Arc<AtomicUsize>);

impl Drop for ContinuityExportGuard {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::SeqCst);
    }
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct PortableEvent {
    event_id: String,
    event_cbor_hex: String,
    predecessor_event_id: Option<String>,
    source_relay_receipt: RelayReceiptEnvelope,
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct AdmissionToken {
    admission: AdmissionEnvelope,
    bearer_secret_hex: String,
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct AdmissionEnvelope {
    body: AdmissionBody,
    signed_payload_hex: String,
    signature_hex: String,
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct AdmissionBody {
    schema: String,
    provider_id: String,
    identity_id: String,
    bearer_secret_sha256: String,
    not_before_ms: u128,
    expires_at_ms: u128,
    allowed_routes: Vec<String>,
    quota: AdmissionQuota,
    statement: String,
}

#[derive(Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct AdmissionQuota {
    max_requests_per_window: u64,
    window_seconds: u64,
    max_events: u64,
    max_blobs: u64,
    max_write_bytes: u64,
}

#[derive(Clone)]
struct AdmissionContext {
    admission_id: String,
    identity_id: String,
    allowed_routes: Vec<String>,
    quota: AdmissionQuota,
}

impl AdmissionContext {
    fn permits(&self, route: &str) -> bool {
        self.allowed_routes
            .binary_search_by(|candidate| candidate.as_str().cmp(route))
            .is_ok()
    }
}

#[derive(Clone)]
struct RateWindow {
    window_started_ms: u128,
    requests: u64,
    window_ms: u128,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct OpsControl {
    schema: String,
    mode: String,
    revoked_admission_ids: Vec<String>,
}

struct EffectiveControl {
    mode: &'static str,
    revoked_admission_ids: Vec<String>,
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct UsageRecord {
    schema: String,
    admission_id: String,
    events: u64,
    blobs: u64,
    imports: u64,
    write_bytes: u64,
    updated_at_ms: u128,
}

struct UsageReservation {
    path: PathBuf,
    previous: Option<Vec<u8>>,
}

#[derive(Serialize)]
struct ProviderStatus {
    schema: &'static str,
    provider_id: String,
    provider_manifest_payload_sha256: String,
    mode: &'static str,
    ready: bool,
    accepting_writes: bool,
    admission_required: bool,
    counts: StatusCounts,
    capacity: StatusCapacity,
    retention_enforcement: &'static str,
    last_catastrophic_exit_drill: Option<&'static str>,
    limitations: Vec<&'static str>,
    observed_at_ms: u128,
    expires_at_ms: u128,
}

#[derive(Serialize)]
struct StatusCapacity {
    max_events: usize,
    max_blob_bytes: usize,
    max_total_data_bytes: u64,
    max_connections: usize,
}

#[derive(Serialize)]
struct StatusCounts {
    events: usize,
    blobs: usize,
    admission_usage_records: usize,
}

#[derive(Clone)]
struct AccessError {
    status: u16,
    message: &'static str,
    retry_after_seconds: Option<u64>,
}

fn main() -> io::Result<()> {
    let arguments = env::args().skip(1).collect::<Vec<_>>();
    match arguments.as_slice() {
        [] => run_server(),
        [command] if command == "provider-id" => {
            let app = App::from_env("127.0.0.1:8080")?;
            println!("{}", app.provider_id());
            Ok(())
        }
        [command, confirmation, provider_id]
            if command == "bind-legacy-root" && confirmation == "--confirm-provider-id" =>
        {
            let app = App::from_env("127.0.0.1:8080")?;
            let _data_root_lock = app.acquire_data_root_lock()?;
            app.bind_legacy_provider_instance(provider_id)?;
            println!("legacy provider data root bound to ProviderId {provider_id}");
            Ok(())
        }
        _ => Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "usage: ion-reference-host [provider-id | bind-legacy-root --confirm-provider-id PROVIDER_ID]",
        )),
    }
}

fn shutdown_flag() -> io::Result<Arc<AtomicBool>> {
    let shutdown = Arc::new(AtomicBool::new(false));
    #[cfg(unix)]
    {
        signal_hook::flag::register(SIGINT, Arc::clone(&shutdown))?;
        signal_hook::flag::register(SIGTERM, Arc::clone(&shutdown))?;
    }
    Ok(shutdown)
}

fn run_server() -> io::Result<()> {
    let listen = env::var("ION_REFERENCE_LISTEN").unwrap_or_else(|_| "127.0.0.1:8080".into());
    let lifecycle_observed_at = lifecycle::observed_at_from_env()?;
    let lifecycle_scheduler_enabled = lifecycle::scheduler_enabled_from_env()?;
    let app = App::from_env(&listen)?;
    let _data_root_lock = app.acquire_data_root_lock()?;
    app.ensure_provider_instance_binding()?;
    app.prepare()?;
    let initial_lifecycle_observed_at = if let Some(observed_at_ms) = lifecycle_observed_at {
        Some(("startup", observed_at_ms))
    } else if lifecycle_scheduler_enabled {
        Some((
            "initial",
            lifecycle::provider_observed_now_ms().map_err(io::Error::other)?,
        ))
    } else {
        None
    };
    if let Some((phase, observed_at_ms)) = initial_lifecycle_observed_at {
        let _writer = app
            .lock_provider_state()
            .map_err(|message| io::Error::new(io::ErrorKind::InvalidData, message))?;
        let evidence = lifecycle::run_pass(&app, observed_at_ms).map_err(|_| {
            io::Error::new(
                io::ErrorKind::InvalidData,
                "provider lifecycle startup pass failed",
            )
        })?;
        eprintln!(
            "provider lifecycle {phase} pass complete mode={} control_status={} recovery_status={} managed={} checked={} integrity_failed={} purge_eligible={} purged={} scheduled_after_ms=none",
            evidence.mode,
            evidence.control_status,
            evidence.recovery_status,
            evidence.managed,
            evidence.checked,
            evidence.integrity_failed,
            evidence.purge_eligible,
            evidence.purged,
        );
        if lifecycle::journal_present(&app.root)? {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "provider lifecycle startup pass left recovery pending",
            ));
        }
    } else if lifecycle::journal_present(&app.root)? {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "provider lifecycle recovery requires an explicit startup pass",
        ));
    }
    let listener = TcpListener::bind(&listen)?;
    listener.set_nonblocking(true)?;
    let shutdown = shutdown_flag()?;
    let mut lifecycle_scheduler =
        lifecycle_scheduler_enabled.then(|| lifecycle::start_scheduler(app.clone()));
    eprintln!("ion reference host (provisional) listening on {listen}");
    while !shutdown.load(Ordering::SeqCst) {
        match listener.accept() {
            Ok((mut stream, _)) => {
                let app = app.clone();
                if app.active_connections.fetch_add(1, Ordering::SeqCst) >= 64 {
                    app.active_connections.fetch_sub(1, Ordering::SeqCst);
                    let _ = stream
                        .write_all(&Response::text(429, "connection quota exceeded").into_bytes());
                    continue;
                }
                std::thread::spawn(move || {
                    if let Err(error) = handle(stream, &app) {
                        eprintln!("request failed: {error}");
                    }
                    app.active_connections.fetch_sub(1, Ordering::SeqCst);
                });
            }
            Err(error) if error.kind() == io::ErrorKind::WouldBlock => {
                std::thread::sleep(Duration::from_millis(50));
            }
            Err(error) if error.kind() == io::ErrorKind::Interrupted => {}
            Err(error) => {
                eprintln!("accept failed: {error}");
                std::thread::sleep(Duration::from_millis(100));
            }
        }
    }
    eprintln!("ion reference host stopping; new connections are closed");
    if let Some(scheduler) = lifecycle_scheduler.as_mut() {
        scheduler.shutdown();
    }
    let connection_deadline = Instant::now() + Duration::from_secs(20);
    while app.active_connections.load(Ordering::SeqCst) > 0 && Instant::now() < connection_deadline
    {
        std::thread::sleep(Duration::from_millis(50));
    }
    if app.active_connections.load(Ordering::SeqCst) > 0 {
        eprintln!("provider shutdown deadline reached with active connections");
    } else {
        eprintln!("ion reference host stopped cleanly");
    }
    Ok(())
}

fn load_provider_seed() -> io::Result<([u8; 32], bool)> {
    let secret_file = env::var_os("ION_REFERENCE_PROVIDER_SECRET_FILE");
    let legacy_hex = env::var_os("ION_REFERENCE_PROVIDER_SECRET_HEX");
    match (secret_file, legacy_hex) {
        (Some(_), Some(_)) => Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "provider secret file and legacy hex environment input are mutually exclusive",
        )),
        (None, None) => Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "ION_REFERENCE_PROVIDER_SECRET_FILE or legacy ION_REFERENCE_PROVIDER_SECRET_HEX is required",
        )),
        (Some(path), None) => {
            if path.is_empty() {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "provider secret file path is empty",
                ));
            }
            let path = PathBuf::from(path);
            let mut raw = read_bounded_regular_file(&path, 32, true)?;
            if raw.len() != 32 {
                raw.fill(0);
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "provider secret file must contain exactly 32 raw bytes",
                ));
            }
            let mut seed = [0_u8; 32];
            seed.copy_from_slice(&raw);
            raw.fill(0);
            Ok((seed, true))
        }
        (None, Some(seed_hex)) => {
            let seed_hex = seed_hex.into_string().map_err(|_| {
                io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "legacy provider seed must be lowercase hexadecimal text",
                )
            })?;
            if seed_hex.len() != 64
                || !seed_hex
                    .bytes()
                    .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
            {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "legacy provider seed must be 64 lowercase hexadecimal characters",
                ));
            }
            let mut raw = hex::decode(seed_hex).map_err(|_| {
                io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "legacy provider seed must be hexadecimal",
                )
            })?;
            let mut seed = [0_u8; 32];
            seed.copy_from_slice(&raw);
            raw.fill(0);
            Ok((seed, false))
        }
    }
}

fn read_bounded_regular_file(path: &Path, maximum: usize, private: bool) -> io::Result<Vec<u8>> {
    #[cfg(not(unix))]
    {
        let metadata = fs::symlink_metadata(path)?;
        if metadata.file_type().is_symlink() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "refusing a symbolic-link input file",
            ));
        }
    }
    let mut options = OpenOptions::new();
    options.read(true);
    #[cfg(unix)]
    options.custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC);
    let mut file = options.open(path)?;
    let metadata = file.metadata()?;
    if !metadata.is_file() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "input path must be a regular file",
        ));
    }
    if metadata.len() > maximum as u64 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "input file violates its byte bound",
        ));
    }
    #[cfg(unix)]
    if private && metadata.mode() & 0o077 != 0 {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "private input file must deny every group and other permission",
        ));
    }
    #[cfg(unix)]
    if private && metadata.nlink() != 1 {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "private input file must not have multiple hard links",
        ));
    }
    let mut bytes = Vec::with_capacity(metadata.len() as usize);
    Read::by_ref(&mut file)
        .take((maximum as u64).saturating_add(1))
        .read_to_end(&mut bytes)?;
    if bytes.len() > maximum {
        bytes.fill(0);
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "input file violates its byte bound",
        ));
    }
    Ok(bytes)
}

fn read_bounded_single_link_file(
    path: &Path,
    maximum: usize,
    exact_length: Option<usize>,
) -> io::Result<Vec<u8>> {
    let initial = fs::symlink_metadata(path)?;
    if !initial.is_file()
        || initial.len() > maximum as u64
        || exact_length.is_some_and(|length| initial.len() != length as u64)
    {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "stored path is not a bounded regular file",
        ));
    }
    #[cfg(unix)]
    if initial.nlink() != 1 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "stored path must not have multiple hard links",
        ));
    }

    let mut options = OpenOptions::new();
    options.read(true);
    #[cfg(unix)]
    options.custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC);
    let mut file = options.open(path)?;
    let opened = file.metadata()?;
    if !opened.is_file()
        || opened.len() != initial.len()
        || exact_length.is_some_and(|length| opened.len() != length as u64)
    {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "stored path changed during bounded open",
        ));
    }
    #[cfg(unix)]
    if opened.nlink() != 1 || opened.dev() != initial.dev() || opened.ino() != initial.ino() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "stored path changed during bounded open",
        ));
    }

    let mut bytes = Vec::with_capacity(opened.len() as usize);
    Read::by_ref(&mut file)
        .take(opened.len().saturating_add(1))
        .read_to_end(&mut bytes)?;
    if bytes.len() as u64 != opened.len() {
        bytes.fill(0);
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "stored path changed outside its byte bound",
        ));
    }
    Ok(bytes)
}

fn provider_identity(signing_key: &SigningKey) -> (String, String) {
    let public = VerifyingKey::from(signing_key).to_bytes();
    let provider_id = hex::encode(Sha256::digest(
        [b"ion:provider-id:v0\0".as_slice(), public.as_slice()].concat(),
    ));
    (provider_id, hex::encode(public))
}

fn default_data_root_lock_path(root: &Path) -> io::Result<PathBuf> {
    let name = root
        .file_name()
        .and_then(|name| name.to_str())
        .ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::InvalidInput,
                "provider data root needs a final path component",
            )
        })?;
    let parent = root.parent().unwrap_or_else(|| Path::new("."));
    Ok(parent.join(format!(".{name}.ion-provider.lock")))
}

fn data_root_is_empty(root: &Path) -> io::Result<bool> {
    let metadata = match fs::symlink_metadata(root) {
        Ok(metadata) => metadata,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(true),
        Err(error) => return Err(error),
    };
    if metadata.file_type().is_symlink() || !metadata.is_dir() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "provider data root must be a real directory",
        ));
    }
    Ok(fs::read_dir(root)?.next().is_none())
}

fn prepare_private_directory(path: &Path) -> io::Result<()> {
    fs::create_dir_all(path)?;
    let metadata = fs::symlink_metadata(path)?;
    if metadata.file_type().is_symlink() || !metadata.is_dir() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "provider state path must be a real directory",
        ));
    }
    #[cfg(unix)]
    fs::set_permissions(path, fs::Permissions::from_mode(0o700))?;
    Ok(())
}

fn prepare_managed_directory(path: &Path) -> io::Result<()> {
    match fs::create_dir(path) {
        Ok(()) => {}
        Err(error) if error.kind() == io::ErrorKind::AlreadyExists => {}
        Err(error) => return Err(error),
    }
    let metadata = fs::symlink_metadata(path)?;
    if metadata.file_type().is_symlink() || !metadata.is_dir() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "provider managed state path must be a real directory",
        ));
    }
    #[cfg(unix)]
    fs::set_permissions(path, fs::Permissions::from_mode(0o700))?;
    Ok(())
}

fn write_new_private_file(path: &Path, bytes: &[u8]) -> io::Result<()> {
    let parent = path
        .parent()
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "file has no parent"))?;
    prepare_private_directory(parent)?;
    let mut options = OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    options.mode(0o600);
    let mut file = options.open(path)?;
    file.write_all(bytes)?;
    file.sync_all()?;
    File::open(parent)?.sync_all()
}

fn valid_https_endpoint(value: &str) -> bool {
    if value.len() > 2_048
        || !value.is_ascii()
        || value.bytes().any(|byte| byte.is_ascii_whitespace())
    {
        return false;
    }
    let Some(authority) = value.strip_prefix("https://") else {
        return false;
    };
    if authority.is_empty() || authority.bytes().any(|byte| b"/?#\\".contains(&byte)) {
        return false;
    }
    let (host, port) = match authority.rsplit_once(':') {
        Some((host, port)) => (host, Some(port)),
        None => (authority, None),
    };
    if host.is_empty()
        || host.len() > 253
        || host.split('.').any(|label| {
            label.is_empty()
                || label.len() > 63
                || !label
                    .bytes()
                    .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-')
                || !label
                    .as_bytes()
                    .first()
                    .is_some_and(u8::is_ascii_alphanumeric)
                || !label
                    .as_bytes()
                    .last()
                    .is_some_and(u8::is_ascii_alphanumeric)
        })
    {
        return false;
    }
    match port {
        None => true,
        Some(port) => {
            !port.is_empty()
                && port.bytes().all(|byte| byte.is_ascii_digit())
                && port.parse::<u16>().is_ok_and(|port| port != 0)
        }
    }
}

impl App {
    fn invalidate_chronological_cache(&self) {
        if let Ok(mut cache) = self.chronological_cache.lock() {
            *cache = None;
        }
    }

    fn begin_chronological_mutation(&self) -> ChronologicalMutationGuard<'_> {
        self.active_event_mutations.fetch_add(1, Ordering::SeqCst);
        self.chronological_generation.fetch_add(1, Ordering::SeqCst);
        self.invalidate_chronological_cache();
        ChronologicalMutationGuard { app: self }
    }

    fn try_begin_chronological_read(&self) -> Option<ActiveChronologicalRead<'_>> {
        let previous = self
            .active_chronological_reads
            .fetch_add(1, Ordering::SeqCst);
        if previous >= MAX_ACTIVE_CHRONOLOGICAL_READS {
            self.active_chronological_reads
                .fetch_sub(1, Ordering::SeqCst);
            return None;
        }
        Some(ActiveChronologicalRead {
            counter: &self.active_chronological_reads,
        })
    }

    fn try_begin_chronological_request(
        &self,
    ) -> Result<ActiveChronologicalRead<'_>, ChronologicalReadAdmissionError> {
        let active = self
            .try_begin_chronological_read()
            .ok_or(ChronologicalReadAdmissionError::Concurrency)?;
        let now = Instant::now();
        let mut window = self
            .chronological_rate_window
            .lock()
            .map_err(|_| ChronologicalReadAdmissionError::Unavailable)?;
        let state = window.get_or_insert(ChronologicalRateWindow {
            started: now,
            accepted: 0,
        });
        if now.duration_since(state.started) >= CHRONOLOGICAL_RATE_WINDOW {
            *state = ChronologicalRateWindow {
                started: now,
                accepted: 0,
            };
        }
        if state.accepted >= MAX_CHRONOLOGICAL_REQUESTS_PER_MINUTE {
            let remaining =
                CHRONOLOGICAL_RATE_WINDOW.saturating_sub(now.duration_since(state.started));
            let retry_after_seconds = remaining
                .as_secs()
                .saturating_add(u64::from(remaining.subsec_nanos() != 0))
                .max(1);
            return Err(ChronologicalReadAdmissionError::Rate(retry_after_seconds));
        }
        state.accepted += 1;
        Ok(active)
    }

    fn acquire_data_root_lock(&self) -> io::Result<File> {
        let mut options = OpenOptions::new();
        options.read(true).write(true).create(true);
        #[cfg(unix)]
        {
            options
                .mode(0o600)
                .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC);
        }
        let file = options.open(&self.data_root_lock_path)?;
        let metadata = file.metadata()?;
        if !metadata.is_file() || metadata.len() != 0 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "provider data-root lock must be an empty regular file",
            ));
        }
        #[cfg(unix)]
        if metadata.mode() & 0o077 != 0 {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "provider data-root lock must deny every group and other permission",
            ));
        }
        #[cfg(unix)]
        if metadata.nlink() != 1 {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "provider data-root lock must not have multiple hard links",
            ));
        }
        FileExt::try_lock_exclusive(&file).map_err(|error| {
            if error.kind() == io::ErrorKind::WouldBlock {
                io::Error::new(
                    io::ErrorKind::WouldBlock,
                    "provider data root is already locked by another process",
                )
            } else {
                error
            }
        })?;
        Ok(file)
    }

    fn provider_binding_path(&self) -> PathBuf {
        self.root.join("ops/provider-instance.json")
    }

    fn expected_provider_binding(&self) -> ProviderInstanceBinding {
        let (provider_id, provider_public_key_hex) = provider_identity(&self.signing_key);
        ProviderInstanceBinding {
            schema: PROVIDER_BINDING_SCHEMA.to_owned(),
            provider_id,
            provider_public_key_hex,
        }
    }

    fn validate_provider_binding(&self, bytes: &[u8]) -> io::Result<()> {
        let binding: ProviderInstanceBinding = serde_json::from_slice(bytes).map_err(|_| {
            io::Error::new(
                io::ErrorKind::InvalidData,
                "provider instance binding is malformed",
            )
        })?;
        let canonical = serde_json::to_vec(&binding).map_err(io::Error::other)?;
        if canonical != bytes {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "provider instance binding is not canonical",
            ));
        }
        let expected = self.expected_provider_binding();
        if binding.schema != PROVIDER_BINDING_SCHEMA
            || !safe_digest(&binding.provider_id)
            || !safe_digest(&binding.provider_public_key_hex)
        {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "provider instance binding violates its closed schema",
            ));
        }
        if binding.provider_id != expected.provider_id
            || binding.provider_public_key_hex != expected.provider_public_key_hex
        {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "configured provider key does not match this data root; silent provider identity rotation is refused",
            ));
        }
        Ok(())
    }

    fn write_expected_provider_binding(&self) -> io::Result<()> {
        let binding = self.expected_provider_binding();
        let bytes = serde_json::to_vec(&binding).map_err(io::Error::other)?;
        write_new_private_file(&self.provider_binding_path(), &bytes)
    }

    fn ensure_provider_instance_binding(&self) -> io::Result<()> {
        let binding_path = self.provider_binding_path();
        match read_bounded_regular_file(&binding_path, MAX_PROVIDER_BINDING_BYTES, false) {
            Ok(bytes) => self.validate_provider_binding(&bytes),
            Err(error) if error.kind() == io::ErrorKind::NotFound => {
                if !data_root_is_empty(&self.root)? {
                    return Err(io::Error::new(
                        io::ErrorKind::PermissionDenied,
                        "nonempty legacy provider data root has no provider-instance binding; use the explicit offline bind-legacy-root command",
                    ));
                }
                prepare_private_directory(&self.root)?;
                self.write_expected_provider_binding()
            }
            Err(error) => Err(error),
        }
    }

    fn bind_legacy_provider_instance(&self, confirmed_provider_id: &str) -> io::Result<()> {
        if !safe_digest(confirmed_provider_id) || confirmed_provider_id != self.provider_id() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "legacy binding confirmation does not match the configured provider key",
            ));
        }
        if data_root_is_empty(&self.root)? {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "legacy binding requires an existing nonempty provider data root",
            ));
        }
        let binding_path = self.provider_binding_path();
        match fs::symlink_metadata(&binding_path) {
            Ok(_) => {
                return Err(io::Error::new(
                    io::ErrorKind::AlreadyExists,
                    "provider instance binding already exists",
                ));
            }
            Err(error) if error.kind() == io::ErrorKind::NotFound => {}
            Err(error) => return Err(error),
        }
        self.write_expected_provider_binding()
    }

    fn from_env(listen: &str) -> io::Result<Self> {
        let root = PathBuf::from(env::var("ION_REFERENCE_DATA").unwrap_or_else(|_| "data".into()));
        if root.as_os_str().is_empty() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "ION_REFERENCE_DATA must not be empty",
            ));
        }
        let explicit_lock_path = env::var_os("ION_REFERENCE_DATA_LOCK_FILE");
        let lock_path_was_explicit = explicit_lock_path.is_some();
        let data_root_lock_path = match explicit_lock_path {
            Some(path) if path.is_empty() => {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "ION_REFERENCE_DATA_LOCK_FILE must not be empty",
                ));
            }
            Some(path) => PathBuf::from(path),
            None => default_data_root_lock_path(&root)?,
        };
        if data_root_lock_path == root || data_root_lock_path.starts_with(&root) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "provider data-root lock must live outside the replaceable data root",
            ));
        }
        let operator_label = env::var("ION_REFERENCE_OPERATOR_LABEL")
            .unwrap_or_else(|_| "local development operator".into());
        if operator_label.is_empty() || operator_label.len() > 128 || !operator_label.is_ascii() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "invalid ION_REFERENCE_OPERATOR_LABEL",
            ));
        }
        let (mut bytes, secret_from_file) = load_provider_seed()?;
        let signing_key = SigningKey::from_bytes(&bytes);
        bytes.fill(0);
        let admission_required = match env::var("ION_REFERENCE_PREVIEW_ADMISSION").as_deref() {
            Err(env::VarError::NotPresent) | Ok("open") => false,
            Ok("required") => true,
            _ => {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "ION_REFERENCE_PREVIEW_ADMISSION must be open or required",
                ));
            }
        };
        let namespace_allocation_required =
            match env::var("ION_REFERENCE_NAMESPACE_ALLOCATION").as_deref() {
                Err(env::VarError::NotPresent) | Ok("optional") => false,
                Ok("required") => true,
                _ => {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidInput,
                        "ION_REFERENCE_NAMESPACE_ALLOCATION must be optional or required",
                    ));
                }
            };
        let public_endpoint = env::var("ION_REFERENCE_PUBLIC_ENDPOINT")
            .unwrap_or_else(|_| format!("http://{listen}"));
        match env::var("ION_REFERENCE_DEPLOYMENT_MODE").as_deref() {
            Err(env::VarError::NotPresent) | Ok("development") => {}
            Ok("community-pilot") => {
                if !admission_required {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidInput,
                        "community-pilot deployment requires Preview admission",
                    ));
                }
                if !secret_from_file {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidInput,
                        "community-pilot deployment requires a provider secret file",
                    ));
                }
                if !valid_https_endpoint(&public_endpoint) {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidInput,
                        "community-pilot deployment requires an explicit bounded HTTPS public endpoint",
                    ));
                }
                if !lock_path_was_explicit {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidInput,
                        "community-pilot deployment requires an explicit data-root lock file",
                    ));
                }
            }
            _ => {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "ION_REFERENCE_DEPLOYMENT_MODE must be development or community-pilot",
                ));
            }
        }
        Ok(Self {
            root,
            data_root_lock_path,
            operator_label,
            public_endpoint,
            signing_key,
            recent: Arc::new(Mutex::new(Vec::new())),
            subscribers: Arc::new(Mutex::new(Vec::new())),
            next_subscriber_id: Arc::new(AtomicUsize::new(0)),
            active_connections: Arc::new(AtomicUsize::new(0)),
            continuity_exports: Arc::new(AtomicUsize::new(0)),
            continuity_recovery_required: Arc::new(AtomicUsize::new(0)),
            namespace_transaction_recovery_required: Arc::new(AtomicUsize::new(0)),
            write_lock: Arc::new(Mutex::new(())),
            chronological_cache: Arc::new(Mutex::new(None)),
            chronological_generation: Arc::new(AtomicUsize::new(0)),
            active_chronological_reads: Arc::new(AtomicUsize::new(0)),
            chronological_rate_window: Arc::new(Mutex::new(None)),
            active_event_mutations: Arc::new(AtomicUsize::new(0)),
            lifecycle_write_blocked: Arc::new(AtomicBool::new(false)),
            admission_required,
            namespace_allocation_required,
            rate_windows: Arc::new(Mutex::new(BTreeMap::new())),
        })
    }

    fn prepare(&self) -> io::Result<()> {
        // Create managed state one level at a time. A pre-existing `ops`,
        // `events`, `custody`, or `continuity` symlink must be rejected before
        // any descendant can be created through it.
        prepare_private_directory(&self.root)?;
        for name in ["events", "ops"] {
            prepare_managed_directory(&self.root.join(name))?;
        }
        for name in ["ops/namespace-usage", "ops/rust-namespace-transactions"] {
            prepare_managed_directory(&self.root.join(name))?;
        }
        // Resolve the bounded event/accounting journal before broader startup.
        namespace_transaction::recover(&self.root)?;
        for name in ["blobs", "custody", "continuity"] {
            prepare_managed_directory(&self.root.join(name))?;
        }
        for name in [
            "custody/providers",
            "continuity/v1",
            "continuity/v1-transactions",
            "ops/usage",
        ] {
            prepare_managed_directory(&self.root.join(name))?;
        }
        namespace_allocation::load_policy(
            &self.root,
            &VerifyingKey::from(&self.signing_key).to_bytes(),
            self.namespace_allocation_required,
        )
        .map_err(|failure| io::Error::new(io::ErrorKind::InvalidData, failure.message()))?;
        // Lifecycle owns both exact blob and attribution preimages while its
        // journal is present. Preparation must leave either for recovery under
        // the host writer boundary instead of treating attribution as orphaned.
        let lifecycle_recovery_pending = lifecycle::journal_present(&self.root)?;
        recover_continuity_v1_transactions(self)?;
        for entry in fs::read_dir(self.root.join("events"))? {
            let entry = entry?;
            if !entry.file_type()?.is_file() {
                continue;
            }
            let name = entry.file_name();
            let name = name.to_string_lossy();
            let event_id = name
                .strip_suffix(".meta.json")
                .or_else(|| name.strip_suffix(".receipt.json"))
                .or_else(|| name.strip_suffix(".source-receipt.json"))
                .or_else(|| {
                    let (id, provider_and_suffix) = name.split_once(".source-receipt.")?;
                    let provider_id = provider_and_suffix.strip_suffix(".json")?;
                    (safe_digest(id) && safe_digest(provider_id)).then_some(id)
                });
            if event_id.is_some_and(|id| safe_digest(id) && !self.event_path(id).exists()) {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "orphan event metadata or receipt is preserved; exact event recovery is required",
                ));
            }
        }
        let blobs_directory = self.root.join("blobs");
        let mut removed_orphan_attribution = false;
        for entry in fs::read_dir(&blobs_directory)? {
            let entry = entry?;
            let name = entry.file_name();
            let name = name.to_string_lossy();
            if let Some(blob_id) = name.strip_suffix(".meta.json") {
                if lifecycle_recovery_pending || !safe_digest(blob_id) {
                    continue;
                }
                let blob_present = match fs::symlink_metadata(self.blob_path(blob_id)) {
                    Ok(_) => true,
                    Err(error) if error.kind() == io::ErrorKind::NotFound => false,
                    Err(error) => return Err(error),
                };
                if !blob_present {
                    if !entry.file_type()?.is_file() {
                        return Err(io::Error::new(
                            io::ErrorKind::InvalidData,
                            "orphan blob attribution is not a regular file",
                        ));
                    }
                    fs::remove_file(entry.path())?;
                    removed_orphan_attribution = true;
                }
            }
        }
        if removed_orphan_attribution {
            sync_directory(&blobs_directory)?;
        }
        for event_id in self.event_ids()? {
            let event_bytes = fs::read(self.event_path(&event_id))?;
            let metadata_path = self.metadata_path(&event_id);
            let stored_bytes = fs::read(&metadata_path)?;
            let stored = serde_json::from_slice::<EventMetadata>(&stored_bytes).ok();
            if stored.is_none() {
                let legacy: LegacyEventMetadata =
                    serde_json::from_slice(&stored_bytes).map_err(|_| {
                        io::Error::new(
                            io::ErrorKind::InvalidData,
                            "metadata_upgrade_required: stored event metadata is malformed",
                        )
                    })?;
                let upgraded =
                    upgrade_legacy_event_metadata(self, &event_id, &event_bytes, &legacy).map_err(
                        |message| {
                            io::Error::new(
                                io::ErrorKind::InvalidData,
                                format!("metadata_upgrade_required: {message}"),
                            )
                        },
                    )?;
                let desired_bytes = serde_json::to_vec(&upgraded).map_err(|_| {
                    io::Error::new(
                        io::ErrorKind::InvalidData,
                        "metadata_upgrade_required: legacy migration serialization failed",
                    )
                })?;
                atomic_write(&metadata_path, &desired_bytes)?;
                continue;
            }
            let stored = stored.expect("checked");
            if !valid_event_metadata(&stored) {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "metadata_upgrade_required: stored event metadata violates its closed schema",
                ));
            }
            if is_dev_namespace_profile(&stored.profile) {
                continue;
            }
            let desired = metadata_from_inspection(
                &event_id,
                &event_bytes,
                stored.identity_id.clone(),
                &stored.profile,
                stored.disposition.clone(),
                stored.authoritative,
                stored.predecessor_event_id.clone(),
            )
            .map_err(|message| {
                io::Error::new(
                    io::ErrorKind::InvalidData,
                    format!("metadata_upgrade_required: {message}"),
                )
            })?;
            let desired_bytes = serde_json::to_vec(&desired).map_err(|_| {
                io::Error::new(
                    io::ErrorKind::InvalidData,
                    "metadata_upgrade_required: v3 metadata serialization failed",
                )
            })?;
            if stored.schema.as_deref() == Some("ion.provider-event-metadata@3") {
                if stored_bytes != desired_bytes {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "metadata_upgrade_required: v3 cache differs from exact event inspection",
                    ));
                }
            } else {
                atomic_write(&metadata_path, &desired_bytes)?;
            }
        }
        Ok(())
    }

    fn event_path(&self, id: &str) -> PathBuf {
        self.root.join("events").join(format!("{id}.cbor"))
    }
    fn receipt_path(&self, id: &str) -> PathBuf {
        self.root.join("events").join(format!("{id}.receipt.json"))
    }
    fn metadata_path(&self, id: &str) -> PathBuf {
        self.root.join("events").join(format!("{id}.meta.json"))
    }
    fn source_receipt_path(&self, id: &str, provider_id: &str) -> PathBuf {
        self.root
            .join("events")
            .join(format!("{id}.source-receipt.{provider_id}.json"))
    }
    fn blob_path(&self, id: &str) -> PathBuf {
        self.root.join("blobs").join(id)
    }
    fn blob_metadata_path(&self, id: &str) -> PathBuf {
        self.root.join("blobs").join(format!("{id}.meta.json"))
    }
    fn provider_id(&self) -> String {
        provider_identity(&self.signing_key).0
    }
    fn namespace_transaction_blocked(&self) -> bool {
        self.namespace_transaction_recovery_required
            .load(Ordering::SeqCst)
            != 0
    }
    fn lock_provider_state(&self) -> Result<std::sync::MutexGuard<'_, ()>, &'static str> {
        let guard = self
            .write_lock
            .lock()
            .map_err(|_| "provider writer boundary is unavailable")?;
        if self.namespace_transaction_blocked() {
            return Err("provider namespace transaction recovery is required");
        }
        Ok(guard)
    }
    fn custody_identity(&self) -> Result<CustodyProviderIdentity, String> {
        let public_key = VerifyingKey::from(&self.signing_key).to_bytes();
        let nonce: [u8; 32] = Sha256::digest(
            [
                ion_core::CUSTODY_0_2_PROVIDER_IDENTITY_NONCE_DOMAIN,
                public_key.as_slice(),
            ]
            .concat(),
        )
        .into();
        let genesis = create_core_0_0_identity(&self.signing_key.to_bytes(), &nonce)
            .map_err(|error| format!("provider service identity failed: {error}"))?;
        let identity_id = identity_id_from_genesis(genesis.event_id);
        let root_key_id = key_id(identity_id, &public_key);
        Ok(CustodyProviderIdentity {
            genesis,
            identity_id,
            root_key_id,
        })
    }
    fn custody_service_evidence(&self) -> Result<CustodyServiceEvidence, String> {
        let identity = self.custody_identity()?;
        let manifest = serde_json::from_value(
            serde_json::to_value(self.manifest())
                .map_err(|_| "provider manifest serialization failed".to_owned())?,
        )
        .map_err(|_| "provider manifest closed-shape conversion failed".to_owned())?;
        Ok(CustodyServiceEvidence {
            schema: CUSTODY_SERVICE_SCHEMA.to_owned(),
            provider_id: self.provider_id(),
            manifest,
            identity_genesis_cbor_hex: hex::encode(identity.genesis.bytes),
        })
    }
    fn control(&self) -> Result<EffectiveControl, &'static str> {
        let bytes = match fs::read(self.root.join("ops/control.json")) {
            Ok(bytes) => bytes,
            Err(error) if error.kind() == io::ErrorKind::NotFound => {
                return Ok(EffectiveControl {
                    mode: "normal",
                    revoked_admission_ids: Vec::new(),
                });
            }
            Err(_) => return Err("operator control is unreadable"),
        };
        if bytes.is_empty() || bytes.len() > 65_536 {
            return Err("operator control violates its byte bound");
        }
        let control: OpsControl =
            serde_json::from_slice(&bytes).map_err(|_| "operator control is malformed")?;
        if control.schema != "ion.provider-ops-control/1"
            || !matches!(control.mode.as_str(), "normal" | "read_only" | "draining")
            || control
                .revoked_admission_ids
                .iter()
                .any(|id| !safe_digest(id))
            || control.revoked_admission_ids.len() > MAX_REVOCATIONS
            || !strictly_sorted(&control.revoked_admission_ids)
        {
            return Err("operator control violates the closed profile");
        }
        Ok(EffectiveControl {
            mode: match control.mode.as_str() {
                "normal" => "normal",
                "read_only" => "read_only",
                "draining" => "draining",
                _ => unreachable!("validated mode"),
            },
            revoked_admission_ids: control.revoked_admission_ids,
        })
    }
    fn usage_path(&self, admission_id: &str) -> PathBuf {
        self.root
            .join("ops/usage")
            .join(format!("{admission_id}.json"))
    }
    fn status(&self) -> (u16, SignedDocument<ProviderStatus>) {
        let observed_at_ms = now_ms();
        let (mut status_code, mut mode, ready, mut accepting_writes, control_invalid) =
            match self.control() {
                Ok(control) => (
                    200,
                    control.mode,
                    control.mode != "draining",
                    control.mode == "normal",
                    false,
                ),
                Err(_) => (503, "read_only", false, false, true),
            };
        let lifecycle_scheduler_failed = self.lifecycle_write_blocked.load(Ordering::SeqCst);
        if lifecycle_scheduler_failed {
            status_code = 503;
            if mode == "normal" {
                mode = "read_only";
            }
            accepting_writes = false;
        }
        let manifest = self.manifest();
        let manifest_payload = hex::decode(&manifest.signed_payload_hex).unwrap_or_default();
        let events = self.event_ids().map(|ids| ids.len()).unwrap_or(0);
        let blobs = count_digest_files(&self.root.join("blobs")).unwrap_or(0);
        let admission_usage_records = count_usage_files(&self.root.join("ops/usage")).unwrap_or(0);
        (
            status_code,
            self.signed(
                STATUS_DOMAIN,
                ProviderStatus {
                    schema: "ion.provider-status@0.1",
                    provider_id: self.provider_id(),
                    provider_manifest_payload_sha256: hex::encode(Sha256::digest(
                        &manifest_payload,
                    )),
                    mode,
                    ready,
                    accepting_writes,
                    admission_required: self.admission_required,
                    counts: StatusCounts {
                        events,
                        blobs,
                        admission_usage_records,
                    },
                    capacity: StatusCapacity {
                        max_events: MAX_EVENTS,
                        max_blob_bytes: MAX_BLOB_BYTES,
                        max_total_data_bytes: MAX_DATA_BYTES,
                        max_connections: 64,
                    },
                    retention_enforcement: "not_implemented",
                    last_catastrophic_exit_drill: None,
                    limitations: {
                        let mut limitations =
                            vec!["coarse local counts are not independently audited"];
                        if lifecycle_scheduler_failed {
                            limitations.push("lifecycle scheduler failed; writes fail closed");
                        }
                        if control_invalid {
                            limitations.push("operator control is invalid; writes fail closed");
                        }
                        limitations.extend([
                            "retention enforcement is not implemented",
                            "status is a short-lived provider assertion",
                        ]);
                        limitations
                    },
                    observed_at_ms,
                    expires_at_ms: observed_at_ms.saturating_add(30_000),
                },
            ),
        )
    }
    fn authorize_write(
        &self,
        headers: &BTreeMap<String, String>,
        allowed_route: &str,
    ) -> Result<Option<AdmissionContext>, AccessError> {
        let control = self.control().map_err(|_| AccessError {
            status: 503,
            message: "operator control invalid; writes fail closed",
            retry_after_seconds: Some(30),
        })?;
        if self.lifecycle_write_blocked.load(Ordering::SeqCst) {
            return Err(AccessError {
                status: 503,
                message: "provider lifecycle scheduler failed; writes are disabled",
                retry_after_seconds: Some(30),
            });
        }
        if control.mode != "normal" {
            return Err(AccessError {
                status: 503,
                message: if control.mode == "draining" {
                    "provider is draining; writes are disabled"
                } else {
                    "provider is read-only; writes are disabled"
                },
                retry_after_seconds: Some(30),
            });
        }
        if !self.admission_required {
            return Ok(None);
        }
        let authorization = headers.get("authorization").ok_or(AccessError {
            status: 401,
            message: "Ion admission is required",
            retry_after_seconds: None,
        })?;
        let encoded = authorization
            .strip_prefix("Ion-Admission ")
            .filter(|value| {
                !value.is_empty() && !value.bytes().any(|byte| byte.is_ascii_whitespace())
            })
            .ok_or(AccessError {
                status: 401,
                message: "invalid Ion admission authorization scheme",
                retry_after_seconds: None,
            })?;
        let token_bytes = decode_base64url(encoded).ok_or(AccessError {
            status: 401,
            message: "invalid Ion admission encoding",
            retry_after_seconds: None,
        })?;
        if token_bytes.is_empty() || token_bytes.len() > 16_384 {
            return Err(AccessError {
                status: 401,
                message: "Ion admission token violates its byte bound",
                retry_after_seconds: None,
            });
        }
        let token: AdmissionToken =
            serde_json::from_slice(&token_bytes).map_err(|_| AccessError {
                status: 401,
                message: "invalid Ion admission token",
                retry_after_seconds: None,
            })?;
        if serde_json::to_vec(&token)
            .map(|bytes| bytes != token_bytes)
            .unwrap_or(true)
        {
            return Err(AccessError {
                status: 401,
                message: "Ion admission token is not deterministic JSON",
                retry_after_seconds: None,
            });
        }
        let provider_key_hex = hex::encode(VerifyingKey::from(&self.signing_key).to_bytes());
        verify_signed_parts(
            ADMISSION_DOMAIN,
            &token.admission.body,
            &token.admission.signed_payload_hex,
            &token.admission.signature_hex,
            &provider_key_hex,
        )
        .map_err(|_| AccessError {
            status: 401,
            message: "Ion admission signature or payload invalid",
            retry_after_seconds: None,
        })?;
        let canonical_payload =
            serde_json::to_vec(&token.admission.body).map_err(|_| AccessError {
                status: 401,
                message: "Ion admission payload serialization failed",
                retry_after_seconds: None,
            })?;
        if hex::decode(&token.admission.signed_payload_hex).as_deref()
            != Ok(canonical_payload.as_slice())
            || !is_lower_hex(&token.admission.signed_payload_hex)
            || token.admission.signature_hex.len() != 128
            || !is_lower_hex(&token.admission.signature_hex)
        {
            return Err(AccessError {
                status: 401,
                message: "Ion admission payload is not deterministic JSON",
                retry_after_seconds: None,
            });
        }
        let body = token.admission.body;
        let quota = &body.quota;
        if body.schema != "ion.provider-admission@0.1"
            || body.provider_id != self.provider_id()
            || !safe_digest(&body.identity_id)
            || !safe_digest(&body.bearer_secret_sha256)
            || body.not_before_ms >= body.expires_at_ms
            || !bounded_sorted_routes(&body.allowed_routes)
            || quota.max_requests_per_window == 0
            || quota.max_requests_per_window > 10_000
            || quota.window_seconds == 0
            || quota.window_seconds > 3_600
            || quota.max_events == 0
            || quota.max_events > MAX_EVENTS as u64
            || quota.max_blobs == 0
            || quota.max_blobs > MAX_BLOBS as u64
            || quota.max_write_bytes == 0
            || quota.max_write_bytes > MAX_DATA_BYTES
            || body.expires_at_ms.saturating_sub(body.not_before_ms) > 30 * 24 * 60 * 60 * 1_000
            || body.statement
                != "provider-local/no identity membership capability validity authority"
        {
            return Err(AccessError {
                status: 401,
                message: "Ion admission violates the closed profile",
                retry_after_seconds: None,
            });
        }
        let now = now_ms();
        if now < body.not_before_ms || now >= body.expires_at_ms {
            return Err(AccessError {
                status: 401,
                message: "Ion admission is not currently valid",
                retry_after_seconds: None,
            });
        }
        if body
            .allowed_routes
            .binary_search_by(|route| route.as_str().cmp(allowed_route))
            .is_err()
        {
            return Err(AccessError {
                status: 403,
                message: "Ion admission does not permit this route",
                retry_after_seconds: None,
            });
        }
        if !safe_digest(&token.bearer_secret_hex) {
            return Err(AccessError {
                status: 401,
                message: "Ion admission bearer secret invalid",
                retry_after_seconds: None,
            });
        }
        let secret = hex::decode(&token.bearer_secret_hex).map_err(|_| AccessError {
            status: 401,
            message: "Ion admission bearer secret invalid",
            retry_after_seconds: None,
        })?;
        if secret.len() != 32 {
            return Err(AccessError {
                status: 401,
                message: "Ion admission bearer secret invalid",
                retry_after_seconds: None,
            });
        }
        let expected_secret: [u8; 32] = hex::decode(&body.bearer_secret_sha256)
            .ok()
            .and_then(|raw| raw.try_into().ok())
            .ok_or(AccessError {
                status: 401,
                message: "Ion admission bearer digest invalid",
                retry_after_seconds: None,
            })?;
        let actual_secret: [u8; 32] = Sha256::digest(&secret).into();
        if !constant_time_equal(&expected_secret, &actual_secret) {
            return Err(AccessError {
                status: 401,
                message: "Ion admission bearer secret mismatch",
                retry_after_seconds: None,
            });
        }
        let payload =
            hex::decode(&token.admission.signed_payload_hex).map_err(|_| AccessError {
                status: 401,
                message: "Ion admission payload encoding invalid",
                retry_after_seconds: None,
            })?;
        let signature = hex::decode(&token.admission.signature_hex).map_err(|_| AccessError {
            status: 401,
            message: "Ion admission signature encoding invalid",
            retry_after_seconds: None,
        })?;
        let admission_id = hex::encode(Sha256::digest(
            [
                ADMISSION_ID_DOMAIN,
                payload.as_slice(),
                signature.as_slice(),
            ]
            .concat(),
        ));
        if control
            .revoked_admission_ids
            .binary_search(&admission_id)
            .is_ok()
        {
            return Err(AccessError {
                status: 403,
                message: "Ion admission has been revoked by this provider",
                retry_after_seconds: None,
            });
        }
        let credential = AdmissionContext {
            admission_id: admission_id.clone(),
            identity_id: body.identity_id,
            allowed_routes: body.allowed_routes,
            quota: body.quota,
        };
        let usage = load_usage(self, &credential).map_err(|_| AccessError {
            status: 503,
            message: "Ion admission usage is unavailable",
            retry_after_seconds: Some(30),
        })?;
        let resource_exhausted = match allowed_route {
            "blob.put" => usage.blobs >= credential.quota.max_blobs,
            "continuity.import" | "event.submit" => usage.events >= credential.quota.max_events,
            _ => true,
        };
        if resource_exhausted || usage.write_bytes >= credential.quota.max_write_bytes {
            return Err(AccessError {
                status: 429,
                message: "Ion admission persistent write quota exceeded",
                retry_after_seconds: None,
            });
        }
        let window_ms = u128::from(credential.quota.window_seconds) * 1_000;
        let window_started_ms = now / window_ms * window_ms;
        let mut windows = self.rate_windows.lock().expect("rate window lock");
        windows.retain(|_, entry| entry.window_started_ms.saturating_add(entry.window_ms) > now);
        if !windows.contains_key(&admission_id) && windows.len() >= MAX_RATE_WINDOWS {
            return Err(AccessError {
                status: 503,
                message: "provider admission rate table is at capacity",
                retry_after_seconds: Some(credential.quota.window_seconds),
            });
        }
        let entry = windows.entry(admission_id.clone()).or_insert(RateWindow {
            window_started_ms,
            requests: 0,
            window_ms,
        });
        if entry.window_started_ms != window_started_ms || entry.window_ms != window_ms {
            *entry = RateWindow {
                window_started_ms,
                requests: 0,
                window_ms,
            };
        }
        if entry.requests >= credential.quota.max_requests_per_window {
            let remaining_ms = entry
                .window_started_ms
                .saturating_add(entry.window_ms)
                .saturating_sub(now);
            return Err(AccessError {
                status: 429,
                message: "Ion admission request quota exceeded",
                retry_after_seconds: Some(
                    u64::try_from(remaining_ms.div_ceil(1_000)).unwrap_or(u64::MAX),
                ),
            });
        }
        entry.requests += 1;
        Ok(Some(credential))
    }
    fn manifest(&self) -> SignedDocument<ManifestBody<'_>> {
        let public = VerifyingKey::from(&self.signing_key).to_bytes();
        let endpoint = self.public_endpoint.clone();
        let body = ManifestBody {
            manifest_schema: "ion.provider-manifest@0.2",
            manifest_version: 1,
            previous_manifest_id: None,
            protocol: "ion-reference-host-v0",
            transport_status: "provisional",
            provider_id: self.provider_id(),
            operator_label: &self.operator_label,
            operator_identity: &self.operator_label,
            endpoint: endpoint.clone(),
            endpoints: vec![format!("ion.transport@0.1={endpoint}")],
            provider_public_key_hex: hex::encode(public),
            capabilities: vec![
                "blob",
                "continuity",
                "custody",
                "indexing",
                "relay",
                "serving",
            ],
            supported_protocol_versions: vec!["ion.transport@0.1"],
            supported_profiles: vec![
                "ion.core@0.0",
                "ion.core@0.1",
                "ion.custody@0.2",
                "ion.dev-namespace@0.2",
                "ion.dev-namespace@0.3",
                "ion.moderation@0.2",
            ],
            jurisdictions: vec!["local-development-unspecified"],
            content_policies: vec!["public-development-only"],
            storage_implementation: "local filesystem",
            retention: "operator-managed development storage; per-request custody promises are attributable but unenforced",
            retention_limits: "no elapsed-retention proof; bounded development store",
            quota_or_pricing: "no charge; fixed development quotas",
            sponsorship_terms: "none",
            billing_principal: "direct provider; no intermediary billing principal",
            intermediary_fees: vec![],
            moderation_policy_references: vec![],
            classifier_references: vec![],
            appeal_routes: vec![],
            custody_guarantees: vec![
                "ion.custody@0.2 signed promise only; no elapsed-retention guarantee",
            ],
            availability_audit_references: vec![
                "POST /v0/custody/audits (complete EVENT EventId or BLOB SHA-256; loopback Preview)",
            ],
            operator_disclosures: vec![
                "self-asserted local development operator; organisational independence unverified",
            ],
            dependencies: vec!["ed25519-dalek", "ion-core", "serde_json", "sha2"],
            upstream_dependencies: vec!["local filesystem", "local operating system"],
            exit_export_route: "GET /v0/continuity/{identity_id}",
            exit_and_migration_process: "signed continuity export; user may import exact bytes into another compatible host",
            quotas: Quotas {
                max_events: MAX_EVENTS,
                max_blobs: MAX_BLOBS,
                max_event_bytes: MAX_EVENT_BYTES,
                max_blob_bytes: MAX_BLOB_BYTES,
                max_total_data_bytes: MAX_DATA_BYTES,
                max_continuity_bundle_bytes: MAX_BUNDLE_BYTES,
                max_sse_replay_records: MAX_REPLAY,
                max_connections: 64,
            },
            authored_event_boundary: "provider metadata is excluded from authored CBOR event bytes",
        };
        self.signed(MANIFEST_DOMAIN, body)
    }
    fn negotiation(
        &self,
        request_bytes: &[u8],
    ) -> Result<SignedDocument<NegotiationResponse>, String> {
        if request_bytes.is_empty() || request_bytes.len() > 8_192 {
            return Err("negotiation request must be 1..8192 bytes".into());
        }
        let request: NegotiationRequest = serde_json::from_slice(request_bytes)
            .map_err(|_| "negotiation request must be strict JSON".to_owned())?;
        if serde_json::to_vec(&request).map_err(|_| "request serialization failed".to_owned())?
            != request_bytes
        {
            return Err("negotiation request must use the exact canonical JSON form".into());
        }
        if request.schema != "ion.protocol-negotiation-request@0.1"
            || !bounded_sorted_tokens(&request.acceptable_protocol_versions, 1, 8)
            || !bounded_sorted_tokens(&request.required_profiles, 1, 8)
            || !bounded_sorted_tokens(&request.required_properties, 1, 8)
            || !safe_digest(&request.nonce_hex)
        {
            return Err("negotiation request violates the closed profile".into());
        }
        let supported_versions = ["ion.transport@0.1"];
        let supported_profiles = [
            "ion.core@0.0",
            "ion.core@0.1",
            "ion.custody@0.2",
            "ion.dev-namespace@0.2",
            "ion.dev-namespace@0.3",
            "ion.moderation@0.2",
        ];
        let supported_properties = [
            "continuity-export",
            "exact-event-bytes",
            "signed-provider-manifest",
            "signed-relay-receipts",
        ];
        let selected_protocol_version = request
            .acceptable_protocol_versions
            .iter()
            .rev()
            .find(|version| supported_versions.contains(&version.as_str()))
            .map(|_| "ion.transport@0.1");
        let supported = selected_protocol_version.is_some()
            && request
                .required_profiles
                .iter()
                .all(|profile| supported_profiles.contains(&profile.as_str()))
            && request
                .required_properties
                .iter()
                .all(|property| supported_properties.contains(&property.as_str()));
        let manifest = self.manifest();
        let manifest_payload = hex::decode(&manifest.signed_payload_hex)
            .map_err(|_| "manifest payload encoding failed".to_owned())?;
        Ok(self.signed(
            NEGOTIATION_DOMAIN,
            NegotiationResponse {
                schema: "ion.protocol-negotiation-response@0.1",
                provider_id: self.provider_id(),
                provider_manifest_payload_sha256: hex::encode(Sha256::digest(&manifest_payload)),
                request_sha256: hex::encode(Sha256::digest(request_bytes)),
                selected_protocol_version: supported.then_some("ion.transport@0.1"),
                selected_profiles: if supported {
                    request.required_profiles
                } else {
                    Vec::new()
                },
                accepted_properties: if supported {
                    request.required_properties
                } else {
                    Vec::new()
                },
                status: if supported { "accepted" } else { "rejected" },
            },
        ))
    }
    fn receipt(&self, event_id: &str, byte_length: usize) -> SignedDocument<RelayReceiptBody> {
        let observed_at_ms = now_ms();
        self.signed(
            RECEIPT_DOMAIN,
            RelayReceiptBody {
                receipt_version: "ion-reference-receipt-v0",
                transport_status: "provisional",
                provider_id: self.provider_id(),
                event_id: event_id.to_owned(),
                byte_length,
                observed_at_ms,
                statement: RECEIPT_STATEMENT,
            },
        )
    }
    fn signed<T: Serialize>(&self, domain: &[u8], body: T) -> SignedDocument<T> {
        let payload = serde_json::to_vec(&body).expect("service document is serializable");
        SignedDocument {
            signature_hex: hex::encode(self.sign(domain, &payload)),
            signed_payload_hex: hex::encode(&payload),
            body,
        }
    }
    fn sign(&self, domain: &[u8], message: &[u8]) -> [u8; 64] {
        let mut payload = Vec::with_capacity(domain.len() + message.len());
        payload.extend_from_slice(domain);
        payload.push(0);
        payload.extend_from_slice(message);
        self.signing_key.sign(&payload).to_bytes()
    }
    fn data_bytes(&self) -> io::Result<u64> {
        directory_bytes(&self.root)
    }
    fn event_ids(&self) -> io::Result<Vec<String>> {
        file_ids(&self.root.join("events"), ".cbor")
    }
}

fn handle(mut stream: TcpStream, app: &App) -> io::Result<()> {
    stream.set_read_timeout(Some(std::time::Duration::from_secs(10)))?;
    let request = Request::read(&mut stream, app)?;
    let response = route(request, app);
    stream.write_all(&response.into_bytes())?;
    stream.flush()
}

struct Request {
    method: String,
    path: String,
    headers: BTreeMap<String, String>,
    body: Vec<u8>,
    write_access: Option<Result<Option<AdmissionContext>, AccessError>>,
    early_error: Option<(u16, &'static str)>,
}
impl Request {
    fn read(stream: &mut TcpStream, app: &App) -> io::Result<Self> {
        let mut raw = Vec::new();
        let mut byte = [0_u8; 1];
        while raw.len() <= 16_384 {
            stream.read_exact(&mut byte)?;
            raw.push(byte[0]);
            if raw.ends_with(b"\r\n\r\n") {
                break;
            }
        }
        if !raw.ends_with(b"\r\n\r\n") {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "headers too large",
            ));
        }
        let split = raw.len() - 4;
        let header = std::str::from_utf8(&raw[..split])
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "invalid HTTP headers"))?;
        let mut lines = header.split("\r\n");
        let first = lines
            .next()
            .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "missing request line"))?;
        let mut first = first.split_whitespace();
        let method = first
            .next()
            .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "missing method"))?
            .to_owned();
        let path = first
            .next()
            .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "missing path"))?
            .to_owned();
        if !matches!(first.next(), Some("HTTP/1.0" | "HTTP/1.1"))
            || first.next().is_some()
            || !matches!(method.as_str(), "GET" | "POST" | "PUT" | "HEAD")
        {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "unsupported request",
            ));
        }
        let mut headers = BTreeMap::new();
        for line in lines {
            let (key, value) = line
                .split_once(':')
                .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "bad header"))?;
            if key.len() > 80 || value.len() > 4096 {
                return Err(io::Error::new(io::ErrorKind::InvalidData, "header bound"));
            }
            let normalized = key.to_ascii_lowercase();
            if headers
                .insert(normalized, value.trim().to_owned())
                .is_some()
            {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "duplicate HTTP header",
                ));
            }
        }
        if headers.contains_key("transfer-encoding") {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "transfer-encoding is unsupported",
            ));
        }
        let declared = headers
            .get("content-length")
            .map(|length| {
                length
                    .parse::<usize>()
                    .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "bad content-length"))
            })
            .transpose()?
            .unwrap_or(0);
        let route_path = path.split('?').next().unwrap_or("");
        let route_token = match (method.as_str(), route_path) {
            ("POST", "/v0/events") => Some("event.submit"),
            ("POST", "/v0/continuity/import") => Some("continuity.import"),
            ("POST", "/v1/continuity/import") => Some("continuity.import"),
            ("POST", candidate) if candidate.starts_with("/v0/custody/") => Some("event.submit"),
            ("PUT", candidate) if candidate.starts_with("/v0/blobs/") => Some("blob.put"),
            _ => None,
        };
        let mut write_access = route_token.map(|token| app.authorize_write(&headers, token));
        if route_path == "/v0/custody/repairs" {
            write_access = write_access.map(|access| {
                access.and_then(|admission| {
                    let Some(credential) = admission.as_ref() else {
                        return Ok(admission);
                    };
                    if !credential.permits("blob.put") {
                        return Err(AccessError {
                            status: 403,
                            message: "Ion admission does not permit custody repair blob writes",
                            retry_after_seconds: None,
                        });
                    }
                    let usage = load_usage(app, credential).map_err(|_| AccessError {
                        status: 503,
                        message: "Ion admission usage is unavailable",
                        retry_after_seconds: Some(30),
                    })?;
                    if usage.blobs >= credential.quota.max_blobs {
                        return Err(AccessError {
                            status: 429,
                            message: "Ion admission persistent blob quota exceeded",
                            retry_after_seconds: None,
                        });
                    }
                    Ok(admission)
                })
            });
        }
        if route_path == "/v1/continuity/import" {
            write_access = write_access.map(|access| {
                access.and_then(|admission| {
                    let Some(credential) = admission.as_ref() else {
                        return Ok(admission);
                    };
                    if !credential.permits("blob.put") {
                        return Err(AccessError {
                            status: 403,
                            message: "Ion admission does not permit continuity blob writes",
                            retry_after_seconds: None,
                        });
                    }
                    let usage = load_usage(app, credential).map_err(|_| AccessError {
                        status: 503,
                        message: "Ion admission usage is unavailable",
                        retry_after_seconds: Some(30),
                    })?;
                    if usage.events >= credential.quota.max_events
                        || usage.blobs >= credential.quota.max_blobs
                        || usage.write_bytes >= credential.quota.max_write_bytes
                    {
                        return Err(AccessError {
                            status: 429,
                            message: "Ion admission persistent write quota exceeded",
                            retry_after_seconds: None,
                        });
                    }
                    Ok(admission)
                })
            });
        }
        if write_access.as_ref().is_some_and(Result::is_err) {
            return Ok(Self {
                method,
                path,
                headers,
                body: Vec::new(),
                write_access,
                early_error: None,
            });
        }
        let route_body_limit = match (method.as_str(), route_path) {
            ("POST", "/v0/events") => MAX_EVENT_BYTES,
            ("POST", "/v0/continuity/import") => MAX_BUNDLE_BYTES,
            ("POST", "/v1/continuity/export") => 8_192,
            ("POST", "/v1/continuity/import") => MAX_BUNDLE_BYTES,
            ("POST", candidate) if candidate.starts_with("/v0/custody/") => {
                MAX_CUSTODY_REQUEST_BYTES
            }
            ("PUT", candidate) if candidate.starts_with("/v0/blobs/") => MAX_BLOB_BYTES,
            ("POST", "/v0/negotiate") => 8_192,
            _ => 0,
        };
        if declared > route_body_limit {
            return Ok(Self {
                method,
                path,
                headers,
                body: Vec::new(),
                write_access,
                early_error: Some((413, "request exceeds route body bound")),
            });
        }
        let mut body = vec![0_u8; declared];
        stream.read_exact(&mut body)?;
        Ok(Self {
            method,
            path,
            headers,
            body,
            write_access,
            early_error: None,
        })
    }
}

struct Response {
    status: u16,
    content_type: &'static str,
    body: Vec<u8>,
    extra: Vec<(&'static str, String)>,
}
impl Response {
    fn json<T: Serialize>(status: u16, value: &T) -> Self {
        Self {
            status,
            content_type: "application/json; charset=utf-8",
            body: serde_json::to_vec(value)
                .unwrap_or_else(|_| b"{\"error\":\"serialization\"}".to_vec()),
            extra: vec![],
        }
    }
    fn text(status: u16, value: &str) -> Self {
        Self {
            status,
            content_type: "application/json; charset=utf-8",
            body: format!("{{\"error\":{}}}", serde_json::to_string(value).unwrap()).into_bytes(),
            extra: vec![],
        }
    }
    fn binary(status: u16, content_type: &'static str, body: Vec<u8>) -> Self {
        Self {
            status,
            content_type,
            body,
            extra: vec![],
        }
    }
    fn into_bytes(self) -> Vec<u8> {
        let reason = match self.status {
            200 => "OK",
            201 => "Created",
            204 => "No Content",
            400 => "Bad Request",
            401 => "Unauthorized",
            403 => "Forbidden",
            404 => "Not Found",
            409 => "Conflict",
            413 => "Payload Too Large",
            422 => "Unprocessable Content",
            429 => "Too Many Requests",
            503 => "Service Unavailable",
            _ => "Internal Server Error",
        };
        let mut head = format!(
            "HTTP/1.1 {} {}\r\nContent-Type: {}\r\nContent-Length: {}\r\nCache-Control: no-store\r\nX-Content-Type-Options: nosniff\r\nConnection: close\r\n",
            self.status,
            reason,
            self.content_type,
            self.body.len()
        );
        for (key, value) in self.extra {
            head.push_str(&format!("{key}: {value}\r\n"));
        }
        head.push_str("\r\n");
        let mut out = head.into_bytes();
        out.extend_from_slice(&self.body);
        out
    }
}

fn access_error_response(error: AccessError) -> Response {
    let mut response = Response::text(error.status, error.message);
    if let Some(seconds) = error.retry_after_seconds {
        response.extra.push(("Retry-After", seconds.to_string()));
    }
    response
}

fn route(request: Request, app: &App) -> Response {
    if app
        .namespace_transaction_recovery_required
        .load(Ordering::SeqCst)
        != 0
        && request.path.split('?').next() != Some("/healthz")
    {
        return Response::text(503, "provider namespace transaction recovery is required");
    }
    if app.continuity_recovery_required.load(Ordering::SeqCst) != 0
        && request.path.split('?').next() != Some("/healthz")
    {
        if request.path.split('?').next().is_some_and(|path| {
            matches!(
                (request.method.as_str(), path),
                ("POST", "/v1/continuity/export" | "/v1/continuity/import")
            )
        }) {
            return continuity_v1_error(ContinuityV1Failure::status("persistence_failed", 503));
        }
        return Response::text(503, "continuity transaction recovery is required");
    }
    if let Some((status, message)) = request.early_error {
        if request.path.split('?').next().is_some_and(|path| {
            matches!(
                (request.method.as_str(), path),
                ("POST", "/v1/continuity/export" | "/v1/continuity/import")
            )
        }) {
            let code = if request.path.starts_with("/v1/continuity/export") {
                "request_invalid"
            } else {
                "bundle_noncanonical"
            };
            return continuity_v1_error(ContinuityV1Failure::status(code, status));
        }
        return Response::text(status, message);
    }
    let path = request.path.split('?').next().unwrap_or("");
    let event_mutation_route = matches!(
        (request.method.as_str(), path),
        (
            "POST",
            "/v0/events"
                | "/v0/continuity/import"
                | "/v1/continuity/import"
                | "/v0/custody/receipts"
                | "/v0/custody/audits"
                | "/v0/custody/releases"
                | "/v0/custody/repairs"
        )
    );
    let _chronological_mutation = (event_mutation_route
        && request.write_access.as_ref().is_some_and(Result::is_ok))
    .then(|| app.begin_chronological_mutation());
    match (request.method.as_str(), path) {
        ("GET", "/healthz") => Response::json(
            200,
            &serde_json::json!({"status":"alive","transport_status":"provisional"}),
        ),
        ("GET", "/readyz") => match app.control() {
            Ok(control) if control.mode != "draining" => {
                let mode = if app.lifecycle_write_blocked.load(Ordering::SeqCst)
                    && control.mode == "normal"
                {
                    "read_only"
                } else {
                    control.mode
                };
                Response::json(
                    200,
                    &serde_json::json!({"status":"ready","mode":mode,"transport_status":"provisional"}),
                )
            }
            Ok(_) => {
                let mut response = Response::text(503, "provider is draining");
                response.extra.push(("Retry-After", "30".to_owned()));
                response
            }
            Err(_) => {
                let mut response = Response::text(503, "operator control invalid");
                response.extra.push(("Retry-After", "30".to_owned()));
                response
            }
        },
        ("GET", "/v0/manifest") => Response::json(200, &app.manifest()),
        ("GET", "/v0/status") => {
            let _read = match app.lock_provider_state() {
                Ok(guard) => guard,
                Err(message) => return Response::text(503, message),
            };
            let (status, document) = app.status();
            Response::json(status, &document)
        }
        ("GET", "/v0/index/chronological") => chronological_index_route(&request.path, app),
        ("GET", "/v0/custody/service") => match app.custody_service_evidence() {
            Ok(evidence) => Response::json(200, &evidence),
            Err(message) => Response::text(500, &message),
        },
        ("POST", "/v0/negotiate") => {
            if request
                .headers
                .get("content-type")
                .is_none_or(|value| value.split(';').next() != Some("application/json"))
            {
                Response::text(400, "negotiation request must be application/json")
            } else {
                match app.negotiation(&request.body) {
                    Ok(response) => Response::json(200, &response),
                    Err(message) => Response::text(422, &message),
                }
            }
        }
        ("POST", "/v0/events") => match request
            .write_access
            .clone()
            .expect("write route pre-authorized")
        {
            Ok(admission) => submit_event(&request, app, admission.as_ref()),
            Err(error) => access_error_response(error),
        },
        ("POST", "/v0/custody/receipts") => custody_receipt_route(&request, app),
        ("POST", "/v0/custody/audits") => custody_audit_route(&request, app),
        ("POST", "/v0/custody/releases") => custody_release_route(&request, app),
        ("POST", "/v0/custody/repairs") => custody_repair_route(&request, app),
        ("GET", "/v0/subscribe") => sse_replay(app),
        ("POST", "/v0/continuity/import") => match request
            .write_access
            .clone()
            .expect("write route pre-authorized")
        {
            Ok(admission) => import_bundle(&request.body, app, admission.as_ref()),
            Err(error) => access_error_response(error),
        },
        ("POST", "/v1/continuity/export") => {
            let _read = match app.lock_provider_state() {
                Ok(guard) => guard,
                Err(_) => {
                    return continuity_v1_error(ContinuityV1Failure::status(
                        "persistence_failed",
                        503,
                    ));
                }
            };
            if app.continuity_recovery_required.load(Ordering::SeqCst) != 0 {
                continuity_v1_error(ContinuityV1Failure::status("persistence_failed", 503))
            } else {
                export_continuity_v1(&request, app)
            }
        }
        ("POST", "/v1/continuity/import") => match request
            .write_access
            .clone()
            .expect("v1 continuity import pre-authorized")
        {
            Ok(admission) => import_continuity_v1(&request, app, admission.as_ref()),
            Err(error) => continuity_v1_error(ContinuityV1Failure::status(
                "persistence_failed",
                error.status,
            )),
        },
        _ if path.starts_with("/v0/continuity/") && request.method == "GET" => {
            let _read = match app.lock_provider_state() {
                Ok(guard) => guard,
                Err(message) => return Response::text(503, message),
            };
            export_bundle(path.trim_start_matches("/v0/continuity/"), app)
        }
        _ if path.starts_with("/v0/events/") && request.method == "GET" => {
            let _read = match app.lock_provider_state() {
                Ok(guard) => guard,
                Err(message) => return Response::text(503, message),
            };
            event_route(path.trim_start_matches("/v0/events/"), app)
        }
        _ if path.starts_with("/v0/identities/") && request.method == "GET" => {
            let _read = match app.lock_provider_state() {
                Ok(guard) => guard,
                Err(message) => return Response::text(503, message),
            };
            identity_query(path.trim_start_matches("/v0/identities/"), app)
        }
        _ if path.starts_with("/v0/blobs/") => {
            if request.method == "PUT" {
                match request
                    .write_access
                    .clone()
                    .expect("write route pre-authorized")
                {
                    Ok(admission) => blob_route(
                        &request,
                        path.trim_start_matches("/v0/blobs/"),
                        app,
                        admission.as_ref(),
                    ),
                    Err(error) => access_error_response(error),
                }
            } else {
                let _read = match app.lock_provider_state() {
                    Ok(guard) => guard,
                    Err(message) => return Response::text(503, message),
                };
                blob_route(&request, path.trim_start_matches("/v0/blobs/"), app, None)
            }
        }
        _ => Response::text(404, "route not found"),
    }
}

fn parse_custody_json<T>(request: &Request) -> Result<T, String>
where
    T: DeserializeOwned + Serialize,
{
    if request.body.is_empty() || request.body.len() > MAX_CUSTODY_REQUEST_BYTES {
        return Err("custody request violates its byte bound".into());
    }
    if request
        .headers
        .get("content-type")
        .is_none_or(|value| value.split(';').next() != Some("application/json"))
    {
        return Err("custody request must be application/json".into());
    }
    let value: T = serde_json::from_slice(&request.body)
        .map_err(|_| "custody request violates its closed JSON shape".to_owned())?;
    Ok(value)
}

fn custody_admission(request: &Request) -> Result<Option<AdmissionContext>, Response> {
    match request
        .write_access
        .clone()
        .expect("custody write route pre-authorized")
    {
        Ok(admission) => Ok(admission),
        Err(error) => Err(access_error_response(error)),
    }
}

fn decode_custody_event(label: &str, value: &str) -> Result<(Digest32, Vec<u8>), String> {
    if value.is_empty() || value.len() > MAX_EVENT_BYTES * 2 || !is_lower_hex(value) {
        return Err(format!("{label} violates the event encoding bound"));
    }
    let bytes = hex::decode(value).map_err(|_| format!("{label} is not hexadecimal"))?;
    let event_id = event_id_from_complete_bytes(&bytes)
        .ok_or_else(|| format!("{label} is not one complete canonical Ion event"))?;
    Ok((event_id, bytes))
}

fn decode_custody_core_evidence(values: &[String]) -> Result<Vec<Vec<u8>>, String> {
    if values.len() > 88 {
        return Err("custody Core evidence exceeds the Core input bound".into());
    }
    let mut output = Vec::with_capacity(values.len());
    let mut previous = None;
    for (index, value) in values.iter().enumerate() {
        let (event_id, bytes) = decode_custody_event(&format!("core_evidence[{index}]"), value)?;
        if previous.is_some_and(|last| last >= event_id) {
            return Err("custody Core evidence must be strictly EventId-sorted".into());
        }
        previous = Some(event_id);
        output.push(bytes);
    }
    Ok(output)
}

fn owned_custody_provider_evidence(
    value: &CustodyServiceEvidence,
) -> Result<OwnedCustodyProviderEvidence, String> {
    if value.schema != CUSTODY_SERVICE_SCHEMA || !safe_digest(&value.provider_id) {
        return Err("custody provider evidence violates its closed envelope".into());
    }
    let manifest_value = serde_json::to_value(&value.manifest)
        .map_err(|_| "custody provider manifest serialization failed".to_owned())?;
    let envelope = verify_source_manifest(&manifest_value)?;
    if envelope.body.provider_id != value.provider_id
        || !envelope
            .body
            .capabilities
            .iter()
            .any(|capability| capability == "custody")
        || !envelope
            .body
            .supported_profiles
            .iter()
            .any(|profile| profile == CUSTODY_0_2_PROFILE)
    {
        return Err("custody provider manifest lacks the exact provider/profile binding".into());
    }
    let public_key: [u8; 32] = hex::decode(&envelope.body.provider_public_key_hex)
        .map_err(|_| "custody provider public key is invalid".to_owned())?
        .try_into()
        .map_err(|_| "custody provider public key is invalid".to_owned())?;
    let manifest_payload = hex::decode(&envelope.signed_payload_hex)
        .map_err(|_| "custody manifest payload encoding is invalid".to_owned())?;
    let manifest_signature: [u8; 64] = hex::decode(&envelope.signature_hex)
        .map_err(|_| "custody manifest signature encoding is invalid".to_owned())?
        .try_into()
        .map_err(|_| "custody manifest signature encoding is invalid".to_owned())?;
    let genesis_bytes = hex::decode(&value.identity_genesis_cbor_hex)
        .map_err(|_| "custody service genesis encoding is invalid".to_owned())?;
    if genesis_bytes.is_empty() || genesis_bytes.len() > MAX_EVENT_BYTES {
        return Err("custody service genesis violates the event bound".into());
    }
    let provider_id = custody_0_2_provider_id(&public_key);
    if provider_id.to_string() != value.provider_id {
        return Err("custody service ProviderId does not match its manifest key".into());
    }
    Ok(OwnedCustodyProviderEvidence {
        label: value.provider_id.clone(),
        public_key,
        manifest_id: custody_0_2_manifest_id(&manifest_payload, &manifest_signature),
        provider_id,
        manifest_payload,
        manifest_signature,
        genesis_bytes,
        endpoint: envelope.body.endpoint,
    })
}

fn same_custody_provider_evidence(
    left: &OwnedCustodyProviderEvidence,
    right: &OwnedCustodyProviderEvidence,
) -> bool {
    left.provider_id == right.provider_id
        && left.manifest_id == right.manifest_id
        && left.public_key == right.public_key
        && left.manifest_payload == right.manifest_payload
        && left.manifest_signature == right.manifest_signature
        && left.genesis_bytes == right.genesis_bytes
        && left.endpoint == right.endpoint
}

fn merge_custody_provider_evidence(
    mut left: Vec<OwnedCustodyProviderEvidence>,
    right: Vec<OwnedCustodyProviderEvidence>,
) -> Result<Vec<OwnedCustodyProviderEvidence>, String> {
    for candidate in right {
        if let Some(existing) = left.iter().find(|existing| {
            existing.provider_id == candidate.provider_id
                && existing.manifest_id == candidate.manifest_id
        }) {
            if !same_custody_provider_evidence(existing, &candidate) {
                return Err("custody provider evidence conflicts for one manifest".into());
            }
            continue;
        }
        left.push(candidate);
    }
    left.sort_by_key(|provider| (provider.provider_id, provider.manifest_id));
    if left.len() > 32 {
        return Err("custody provider evidence exceeds the profile bound".into());
    }
    Ok(left)
}

fn local_custody_provider_evidence(app: &App) -> Result<Vec<OwnedCustodyProviderEvidence>, String> {
    let directory = app.root.join("custody/providers");
    let mut entries: Vec<_> = fs::read_dir(directory)
        .map_err(|_| "stored custody provider evidence is unavailable".to_owned())?
        .collect::<Result<_, _>>()
        .map_err(|_| "stored custody provider evidence is unavailable".to_owned())?;
    entries.sort_by_key(|entry| entry.file_name());
    if entries.len() > 32 {
        return Err("stored custody provider evidence exceeds the profile bound".into());
    }
    let mut providers = Vec::with_capacity(entries.len());
    for entry in entries {
        let file_type = entry
            .file_type()
            .map_err(|_| "stored custody provider evidence metadata failed".to_owned())?;
        let name = entry.file_name();
        let name = name.to_string_lossy();
        let Some(manifest_id) = name.strip_suffix(".json") else {
            return Err("stored custody provider evidence has an unexpected file".into());
        };
        if !file_type.is_file() || file_type.is_symlink() || !safe_digest(manifest_id) {
            return Err("stored custody provider evidence has an invalid file".into());
        }
        let bytes = fs::read(entry.path())
            .map_err(|_| "stored custody provider evidence read failed".to_owned())?;
        if bytes.is_empty() || bytes.len() > 196_608 {
            return Err("stored custody provider evidence violates its byte bound".into());
        }
        let evidence: CustodyServiceEvidence = serde_json::from_slice(&bytes)
            .map_err(|_| "stored custody provider evidence is malformed".to_owned())?;
        let provider = owned_custody_provider_evidence(&evidence)?;
        if provider.manifest_id.to_string() != manifest_id {
            return Err("stored custody provider evidence filename differs".into());
        }
        providers.push(provider);
    }
    merge_custody_provider_evidence(Vec::new(), providers)
}

struct CustodyStagedFile {
    bytes: Vec<u8>,
    previous: Option<Vec<u8>>,
    commit_rank: u8,
}

fn continuity_v1_digest_path(value: &str, prefix: &str, suffix: &str) -> bool {
    value
        .strip_prefix(prefix)
        .and_then(|rest| rest.strip_suffix(suffix))
        .is_some_and(safe_digest)
}

fn valid_continuity_v1_transaction_target(value: &str) -> bool {
    continuity_v1_digest_path(value, "events/", ".cbor")
        || continuity_v1_digest_path(value, "events/", ".meta.json")
        || continuity_v1_digest_path(value, "events/", ".receipt.json")
        || continuity_v1_digest_path(value, "blobs/", ".meta.json")
        || continuity_v1_digest_path(value, "custody/providers/", ".json")
        || continuity_v1_digest_path(value, "continuity/v1/", ".json")
        || continuity_v1_digest_path(value, "ops/usage/", ".json")
        || value.strip_prefix("blobs/").is_some_and(safe_digest)
}

fn continuity_v1_relative_target(app: &App, path: &Path) -> Result<String, String> {
    let relative = path
        .strip_prefix(&app.root)
        .ok()
        .and_then(Path::to_str)
        .ok_or_else(|| "continuity transaction target is outside the data root".to_owned())?;
    if !valid_continuity_v1_transaction_target(relative) {
        return Err("continuity transaction target violates the closed path set".into());
    }
    Ok(relative.to_owned())
}

fn continuity_v1_previous_bytes(value: &Value) -> Result<Option<Vec<u8>>, String> {
    match value {
        Value::Null => Ok(None),
        Value::String(encoded) if is_lower_hex(encoded) => hex::decode(encoded)
            .map(Some)
            .map_err(|_| "continuity transaction preimage is invalid".to_owned()),
        _ => Err("continuity transaction preimage is invalid".into()),
    }
}

fn validate_continuity_v1_journal(
    app: &App,
    journal: &ContinuityV1Journal,
) -> Result<Vec<(PathBuf, CustodyStagedFile)>, String> {
    if journal.schema != "ion.continuity-import-transaction@1"
        || !safe_digest(&journal.transaction_id)
        || journal.files.is_empty()
        || journal.files.len() > MAX_CONTINUITY_V1_JOURNAL_FILES
    {
        return Err("continuity transaction violates its closed envelope".into());
    }
    let mut files = Vec::with_capacity(journal.files.len());
    let mut previous_key: Option<(u8, &str)> = None;
    let expected_marker = format!("continuity/v1/{}.json", journal.transaction_id);
    let mut marker_seen = false;
    for file in &journal.files {
        let key = (file.commit_rank, file.relative_path.as_str());
        if file.commit_rank > 2
            || !valid_continuity_v1_transaction_target(&file.relative_path)
            || previous_key.is_some_and(|previous| previous >= key)
            || !is_lower_hex(&file.target_bytes_hex)
        {
            return Err("continuity transaction contains an invalid file entry".into());
        }
        previous_key = Some(key);
        let previous = continuity_v1_previous_bytes(&file.previous_bytes_hex)?;
        let bytes = hex::decode(&file.target_bytes_hex)
            .map_err(|_| "continuity transaction target bytes are invalid".to_owned())?;
        if previous.as_deref() == Some(bytes.as_slice()) {
            return Err("continuity transaction contains an unchanged target".into());
        }
        if file.commit_rank == 2 {
            if file.relative_path != expected_marker
                || marker_seen
                || bytes.is_empty()
                || bytes.len() > MAX_BUNDLE_BYTES
                || hex::encode(Sha256::digest(&bytes)) != journal.transaction_id
            {
                return Err("continuity transaction final marker is invalid".into());
            }
            marker_seen = true;
        }
        files.push((
            app.root.join(&file.relative_path),
            CustodyStagedFile {
                bytes,
                previous,
                commit_rank: file.commit_rank,
            },
        ));
    }
    if !marker_seen {
        return Err("continuity transaction omits its final source marker".into());
    }
    Ok(files)
}

fn current_file_bytes(path: &Path) -> Result<Option<Vec<u8>>, String> {
    match fs::read(path) {
        Ok(bytes) => Ok(Some(bytes)),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(None),
        Err(_) => Err("continuity transaction target is unreadable".into()),
    }
}

fn sync_directories<'a>(paths: impl IntoIterator<Item = &'a PathBuf>) -> io::Result<()> {
    let directories: BTreeSet<_> = paths
        .into_iter()
        .filter_map(|path| path.parent().map(Path::to_path_buf))
        .collect();
    for directory in directories {
        File::open(directory)?.sync_all()?;
    }
    Ok(())
}

fn continuity_v1_journal_path(app: &App, transaction_id: &str) -> PathBuf {
    app.root
        .join("continuity/v1-transactions")
        .join(format!("{transaction_id}.json"))
}

fn write_continuity_v1_journal(
    app: &App,
    transaction_id: &str,
    files: &BTreeMap<PathBuf, CustodyStagedFile>,
) -> Result<PathBuf, String> {
    if !safe_digest(transaction_id)
        || files.is_empty()
        || files.len() > MAX_CONTINUITY_V1_JOURNAL_FILES
    {
        return Err("continuity transaction exceeds its closed bound".into());
    }
    let transaction_root = app.root.join("continuity/v1-transactions");
    if fs::read_dir(&transaction_root)
        .map_err(|_| "continuity transaction index is unavailable".to_owned())?
        .next()
        .is_some()
    {
        return Err("continuity transaction recovery is required".into());
    }
    let mut journal_files = Vec::with_capacity(files.len());
    for (path, file) in files {
        journal_files.push(ContinuityV1JournalFile {
            relative_path: continuity_v1_relative_target(app, path)?,
            previous_bytes_hex: file
                .previous
                .as_ref()
                .map_or(Value::Null, |bytes| Value::String(hex::encode(bytes))),
            target_bytes_hex: hex::encode(&file.bytes),
            commit_rank: file.commit_rank,
        });
    }
    journal_files.sort_by(|left, right| {
        (left.commit_rank, left.relative_path.as_str())
            .cmp(&(right.commit_rank, right.relative_path.as_str()))
    });
    let journal = ContinuityV1Journal {
        schema: "ion.continuity-import-transaction@1".to_owned(),
        transaction_id: transaction_id.to_owned(),
        files: journal_files,
    };
    validate_continuity_v1_journal(app, &journal)?;
    let bytes = serde_json::to_vec(&journal)
        .map_err(|_| "continuity transaction serialization failed".to_owned())?;
    if bytes.len() > MAX_CONTINUITY_V1_JOURNAL_BYTES {
        return Err("continuity transaction journal exceeds its byte bound".into());
    }
    let path = continuity_v1_journal_path(app, transaction_id);
    atomic_write(&path, &bytes)
        .map_err(|_| "continuity transaction journal persistence failed".to_owned())?;
    File::open(&transaction_root)
        .and_then(|directory| directory.sync_all())
        .map_err(|_| "continuity transaction journal sync failed".to_owned())?;
    app.continuity_recovery_required.store(1, Ordering::SeqCst);
    Ok(path)
}

fn recover_continuity_v1_transactions(app: &App) -> io::Result<()> {
    let transaction_root = app.root.join("continuity/v1-transactions");
    let mut journal = None;
    let mut temporary = None;
    for entry in fs::read_dir(&transaction_root)? {
        let entry = entry?;
        if !entry.file_type()?.is_file() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "continuity transaction directory contains a non-file",
            ));
        }
        let name = entry.file_name();
        let name = name.to_string_lossy();
        if let Some(id) = name.strip_suffix(".json").filter(|id| safe_digest(id)) {
            if journal.replace((id.to_owned(), entry.path())).is_some() {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "multiple continuity transactions require recovery",
                ));
            }
        } else if name.strip_suffix(".tmp").is_some_and(safe_digest) {
            if temporary.replace(entry.path()).is_some() {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "multiple continuity transaction temporaries exist",
                ));
            }
        } else {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "continuity transaction directory contains an invalid file",
            ));
        }
    }
    if journal.is_none() {
        if let Some(path) = temporary {
            fs::remove_file(path)?;
            File::open(&transaction_root)?.sync_all()?;
        }
        return Ok(());
    }
    if temporary.is_some() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "continuity transaction journal has an ambiguous temporary",
        ));
    }
    let (transaction_id, journal_path) = journal.expect("checked");
    let raw = fs::read(&journal_path)?;
    if raw.is_empty() || raw.len() > MAX_CONTINUITY_V1_JOURNAL_BYTES {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "continuity transaction journal violates its byte bound",
        ));
    }
    let value: ContinuityV1Journal = serde_json::from_slice(&raw).map_err(|_| {
        io::Error::new(
            io::ErrorKind::InvalidData,
            "continuity transaction journal is malformed",
        )
    })?;
    if value.transaction_id != transaction_id
        || serde_json::to_vec(&value).ok().as_deref() != Some(raw.as_slice())
    {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "continuity transaction journal is noncanonical",
        ));
    }
    let files = validate_continuity_v1_journal(app, &value)
        .map_err(|message| io::Error::new(io::ErrorKind::InvalidData, message))?;
    let all_targets = files.iter().try_fold(true, |all, (path, file)| {
        current_file_bytes(path).map(|current| all && current.as_deref() == Some(&file.bytes))
    });
    let all_targets =
        all_targets.map_err(|message| io::Error::new(io::ErrorKind::InvalidData, message))?;
    if !all_targets {
        for (path, file) in files.iter().rev() {
            let current = current_file_bytes(path)
                .map_err(|message| io::Error::new(io::ErrorKind::InvalidData, message))?;
            if current == file.previous {
                continue;
            }
            if current.as_deref() != Some(file.bytes.as_slice()) {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "continuity transaction target diverged during recovery",
                ));
            }
            match &file.previous {
                Some(bytes) => atomic_write(path, bytes)?,
                None => fs::remove_file(path)?,
            }
        }
    }
    for (path, _) in &files {
        let temporary = path.with_extension("tmp");
        if temporary.exists() {
            fs::remove_file(temporary)?;
        }
    }
    sync_directories(files.iter().map(|(path, _)| path))?;
    fs::remove_file(journal_path)?;
    File::open(transaction_root)?.sync_all()
}

#[derive(Default)]
struct CustodyMutation {
    files: BTreeMap<PathBuf, CustodyStagedFile>,
    new_event_ids: BTreeSet<String>,
    added_events: u64,
    added_blobs: u64,
    added_provider_evidence: u64,
    added_imports: u64,
}

impl CustodyMutation {
    fn stage_file(
        &mut self,
        path: PathBuf,
        bytes: Vec<u8>,
        commit_marker: bool,
    ) -> Result<bool, String> {
        self.stage_file_rank(path, bytes, u8::from(commit_marker), false)
    }

    fn stage_reconciled_file(
        &mut self,
        path: PathBuf,
        bytes: Vec<u8>,
        commit_rank: u8,
    ) -> Result<bool, String> {
        self.stage_file_rank(path, bytes, commit_rank, true)
    }

    fn stage_final_file(&mut self, path: PathBuf, bytes: Vec<u8>) -> Result<bool, String> {
        self.stage_file_rank(path, bytes, 2, false)
    }

    fn stage_file_rank(
        &mut self,
        path: PathBuf,
        bytes: Vec<u8>,
        commit_rank: u8,
        allow_replacement: bool,
    ) -> Result<bool, String> {
        if let Some(staged) = self.files.get(&path) {
            if staged.bytes != bytes || staged.commit_rank != commit_rank {
                return Err("custody operation stages conflicting bytes for one path".into());
            }
            return Ok(false);
        }
        match fs::read(&path) {
            Ok(existing) if existing == bytes => Ok(false),
            Ok(existing) if allow_replacement => {
                self.files.insert(
                    path,
                    CustodyStagedFile {
                        bytes,
                        previous: Some(existing),
                        commit_rank,
                    },
                );
                Ok(true)
            }
            Ok(_) => Err("custody operation conflicts with existing stored bytes".into()),
            Err(error) if error.kind() == io::ErrorKind::NotFound => {
                self.files.insert(
                    path,
                    CustodyStagedFile {
                        bytes,
                        previous: None,
                        commit_rank,
                    },
                );
                Ok(true)
            }
            Err(_) => Err("custody operation cannot inspect an existing storage path".into()),
        }
    }

    fn stage_provider_evidence(
        &mut self,
        app: &App,
        evidence: &CustodyServiceEvidence,
    ) -> Result<(), String> {
        let provider = owned_custody_provider_evidence(evidence)?;
        let bytes = serde_json::to_vec(evidence)
            .map_err(|_| "custody provider evidence serialization failed".to_owned())?;
        let path = app
            .root
            .join("custody/providers")
            .join(format!("{}.json", provider.manifest_id));
        if self.stage_file(path, bytes, false)? {
            self.added_provider_evidence = self
                .added_provider_evidence
                .checked_add(1)
                .ok_or_else(|| "custody provider evidence count overflow".to_owned())?;
        }
        Ok(())
    }

    fn stage_event(
        &mut self,
        app: &App,
        event_id: Digest32,
        event_bytes: &[u8],
        result: &ion_core::Custody02EventResult,
    ) -> Result<Value, String> {
        let event_id_text = event_id.to_string();
        if event_bytes.is_empty()
            || event_bytes.len() > MAX_EVENT_BYTES
            || event_id_from_complete_bytes(event_bytes) != Some(event_id)
            || result.event_id != Some(event_id)
            || result.identity_id.is_none()
            || result.kind.is_none()
            || matches!(
                result.disposition,
                Disposition::Reject | Disposition::RejectUnsupported
            )
        {
            return Err("custody event lacks a closed storage result".into());
        }
        let metadata = metadata_for_verified_event(
            &event_id_text,
            event_bytes,
            &VerifiedEvent {
                identity_id: result.identity_id.expect("checked").to_string(),
                profile: CUSTODY_0_2_PROFILE.to_owned(),
                namespace_id: None,
                disposition: disposition_name(result.disposition).to_owned(),
                authoritative: result.authoritative,
            },
            result.signer_previous.map(|value| value.to_string()),
        )?;
        let metadata_bytes = serde_json::to_vec(&metadata)
            .map_err(|_| "custody event metadata serialization failed".to_owned())?;
        let event_path = app.event_path(&event_id_text);
        if let Some(staged) = self.files.get(&event_path) {
            if staged.bytes != event_bytes || staged.commit_rank != 1 {
                return Err("custody operation stages conflicting EventId bytes".into());
            }
            if self
                .files
                .get(&app.metadata_path(&event_id_text))
                .is_none_or(|file| file.commit_rank != 0 || file.bytes != metadata_bytes)
            {
                return Err("custody operation stages conflicting event metadata".into());
            }
            let receipt_bytes = self
                .files
                .get(&app.receipt_path(&event_id_text))
                .map(|file| file.bytes.as_slice())
                .ok_or_else(|| "staged custody relay receipt is unavailable".to_owned())?;
            return serde_json::from_slice(receipt_bytes)
                .map_err(|_| "staged custody relay receipt is malformed".to_owned());
        }
        if event_path.exists() {
            if fs::read(&event_path).map_or(true, |bytes| bytes != event_bytes)
                || fs::read(app.metadata_path(&event_id_text)).ok().as_deref()
                    != Some(metadata_bytes.as_slice())
            {
                return Err("stored custody EventId differs from generated evidence".into());
            }
            let stored_receipt = fs::read(app.receipt_path(&event_id_text))
                .ok()
                .and_then(|bytes| serde_json::from_slice::<Value>(&bytes).ok())
                .ok_or_else(|| "stored custody relay receipt is unavailable".to_owned())?;
            let provider_key_hex = hex::encode(VerifyingKey::from(&app.signing_key).to_bytes());
            verify_relay_receipt(
                &stored_receipt,
                &provider_key_hex,
                &app.provider_id(),
                &event_id_text,
                event_bytes.len(),
            )?;
            return Ok(stored_receipt);
        }
        let receipt = serde_json::to_value(app.receipt(&event_id_text, event_bytes.len()))
            .map_err(|_| "custody relay receipt serialization failed".to_owned())?;
        let receipt_bytes = serde_json::to_vec(&receipt)
            .map_err(|_| "custody relay receipt serialization failed".to_owned())?;
        self.stage_file(app.metadata_path(&event_id_text), metadata_bytes, false)?;
        self.stage_file(app.receipt_path(&event_id_text), receipt_bytes, false)?;
        if !self.stage_file(event_path, event_bytes.to_vec(), true)? {
            return Err("custody event commit marker changed during staging".into());
        }
        self.new_event_ids.insert(event_id_text);
        self.added_events = self
            .added_events
            .checked_add(1)
            .ok_or_else(|| "custody event count overflow".to_owned())?;
        Ok(receipt)
    }

    fn stage_authoritative_event(
        &mut self,
        app: &App,
        reconstruction: &Custody02Reconstruction,
        event_id: Digest32,
        event_bytes: &[u8],
    ) -> Result<Value, String> {
        let result = verified_custody_result(reconstruction, event_id)?;
        self.stage_event(app, event_id, event_bytes, result)
    }

    fn stage_core_evidence(
        &mut self,
        app: &App,
        core_events: &[Vec<u8>],
        providers: &[OwnedCustodyProviderEvidence],
    ) -> Result<(), String> {
        let mut inputs = BTreeMap::<String, Vec<u8>>::new();
        let mut supplied = BTreeSet::new();
        for bytes in core_events {
            let event_id = event_id_from_complete_bytes(bytes)
                .ok_or_else(|| "custody Core evidence contains an invalid Ion event".to_owned())?
                .to_string();
            if inputs
                .insert(event_id.clone(), bytes.clone())
                .is_some_and(|existing| existing != *bytes)
            {
                return Err("custody Core evidence has conflicting EventId bytes".into());
            }
            supplied.insert(event_id);
        }
        for provider in providers {
            let event_id = event_id_from_complete_bytes(&provider.genesis_bytes)
                .ok_or_else(|| "custody provider genesis is invalid Core evidence".to_owned())?
                .to_string();
            if inputs
                .insert(event_id, provider.genesis_bytes.clone())
                .is_some_and(|existing| existing != provider.genesis_bytes)
            {
                return Err("custody provider genesis conflicts with Core evidence".into());
            }
        }
        let evidence: Vec<_> = inputs
            .iter()
            .map(|(label, bytes)| Core01Evidence { label, bytes })
            .collect();
        let reconstruction = reconstruct_core_0_1(&evidence, &[], &[])
            .map_err(|error| format!("custody Core reconstruction failed: {error}"))?;
        for event_id in supplied {
            let bytes = &inputs[&event_id];
            let result = reconstruction
                .event_results
                .iter()
                .find(|result| {
                    result.event_id.map(|id| id.to_string()).as_deref() == Some(&event_id)
                })
                .filter(|result| {
                    result.identity_id.is_some()
                        && result.kind.is_some()
                        && !matches!(
                            result.disposition,
                            Disposition::Reject | Disposition::RejectUnsupported
                        )
                        && result.missing_dependencies.is_empty()
                })
                .ok_or_else(|| {
                    "custody Core evidence is not closed storable authority".to_owned()
                })?;
            self.stage_verified_event(
                app,
                &event_id,
                bytes,
                &VerifiedEvent {
                    identity_id: result.identity_id.expect("checked").to_string(),
                    profile: CORE_0_1_PROFILE.to_owned(),
                    namespace_id: None,
                    disposition: disposition_name(result.disposition).to_owned(),
                    authoritative: result.authoritative,
                },
                result.signer_previous.map(|id| id.to_string()),
            )?;
        }
        Ok(())
    }

    fn stage_verified_event(
        &mut self,
        app: &App,
        event_id: &str,
        event_bytes: &[u8],
        verified: &VerifiedEvent,
        predecessor_event_id: Option<String>,
    ) -> Result<(), String> {
        if event_bytes.is_empty()
            || event_bytes.len() > MAX_EVENT_BYTES
            || event_id_from_complete_bytes(event_bytes)
                .map(|id| id.to_string())
                .as_deref()
                != Some(event_id)
        {
            return Err("continuity event fails exact identifier or byte bound".into());
        }
        let metadata =
            metadata_for_verified_event(event_id, event_bytes, verified, predecessor_event_id)?;
        let metadata_bytes = serde_json::to_vec(&metadata)
            .map_err(|_| "continuity metadata serialization failed".to_owned())?;
        let event_path = app.event_path(event_id);
        if event_path.exists() {
            if fs::read(&event_path).map_or(true, |bytes| bytes != event_bytes) {
                return Err("stored continuity event conflicts with imported exact bytes".into());
            }
            let stored_metadata_bytes = fs::read(app.metadata_path(event_id))
                .map_err(|_| "metadata_upgrade_required".to_owned())?;
            let stored_metadata: EventMetadata = serde_json::from_slice(&stored_metadata_bytes)
                .map_err(|_| "metadata_upgrade_required".to_owned())?;
            if !valid_event_metadata(&stored_metadata)
                || stored_metadata.schema.as_deref() != Some("ion.provider-event-metadata@3")
            {
                return Err("metadata_upgrade_required".into());
            }
            let reinspected = metadata_from_inspection(
                event_id,
                event_bytes,
                stored_metadata.identity_id.clone(),
                &stored_metadata.profile,
                stored_metadata.disposition.clone(),
                stored_metadata.authoritative,
                stored_metadata.predecessor_event_id.clone(),
            )
            .map_err(|_| "metadata_upgrade_required".to_owned())?;
            if serde_json::to_vec(&reinspected).ok().as_deref()
                != Some(stored_metadata_bytes.as_slice())
            {
                return Err("metadata_upgrade_required".into());
            }
            let receipt_path = app.receipt_path(event_id);
            let local_key = hex::encode(VerifyingKey::from(&app.signing_key).to_bytes());
            let receipt_valid = fs::read(receipt_path)
                .ok()
                .and_then(|bytes| serde_json::from_slice::<Value>(&bytes).ok())
                .is_some_and(|receipt| {
                    verify_relay_receipt(
                        &receipt,
                        &local_key,
                        &app.provider_id(),
                        event_id,
                        event_bytes.len(),
                    )
                    .is_ok()
                });
            if !receipt_valid {
                return Err("stored continuity relay receipt is unavailable or invalid".into());
            }
            return Ok(());
        }
        let receipt = serde_json::to_vec(&app.receipt(event_id, event_bytes.len()))
            .map_err(|_| "continuity receipt serialization failed".to_owned())?;
        self.stage_file(app.metadata_path(event_id), metadata_bytes, false)?;
        self.stage_file(app.receipt_path(event_id), receipt, false)?;
        if !self.stage_file(event_path, event_bytes.to_vec(), true)? {
            return Err("continuity event commit marker changed during staging".into());
        }
        self.new_event_ids.insert(event_id.to_owned());
        self.added_events = self
            .added_events
            .checked_add(1)
            .ok_or_else(|| "continuity event count overflow".to_owned())?;
        Ok(())
    }

    fn stage_blob(
        &mut self,
        app: &App,
        object_id: Digest32,
        bytes: &[u8],
        admission: Option<&AdmissionContext>,
    ) -> Result<(), String> {
        let id = object_id.to_string();
        if bytes.is_empty()
            || bytes.len() > MAX_BLOB_BYTES
            || hex::encode(Sha256::digest(bytes)) != id
        {
            return Err("repaired blob bytes fail their signed identifier or bound".into());
        }
        let path = app.blob_path(&id);
        if path.exists() {
            if fs::read(&path).map_or(true, |stored| stored != bytes) {
                return Err("stored repair target differs from exact surviving bytes".into());
            }
            let attribution: BlobAttribution = fs::read(app.blob_metadata_path(&id))
                .ok()
                .and_then(|stored| serde_json::from_slice(&stored).ok())
                .ok_or_else(|| "stored repair target attribution is unavailable".to_owned())?;
            if attribution.schema != "ion.provider-blob-attribution/0.1"
                || attribution.blob_digest != id
                || (attribution.provider_admission_id != "open"
                    && !safe_digest(&attribution.provider_admission_id))
            {
                return Err("stored repair target attribution is invalid".into());
            }
            return Ok(());
        }
        let attribution = BlobAttribution {
            schema: "ion.provider-blob-attribution/0.1".to_owned(),
            blob_digest: id.clone(),
            provider_admission_id: admission
                .map(|credential| credential.admission_id.clone())
                .unwrap_or_else(|| "open".to_owned()),
        };
        let attribution_bytes = serde_json::to_vec(&attribution)
            .map_err(|_| "repair attribution serialization failed".to_owned())?;
        self.stage_file(app.blob_metadata_path(&id), attribution_bytes, false)?;
        if self.stage_file(path, bytes.to_vec(), true)? {
            self.added_blobs = self
                .added_blobs
                .checked_add(1)
                .ok_or_else(|| "custody blob count overflow".to_owned())?;
        }
        Ok(())
    }

    fn commit(self, app: &App, admission: Option<&AdmissionContext>) -> Result<(), String> {
        self.commit_inner(app, admission, None)
    }

    fn commit_continuity(
        self,
        app: &App,
        admission: Option<&AdmissionContext>,
        transaction_id: &str,
    ) -> Result<(), String> {
        self.commit_inner(app, admission, Some(transaction_id))
    }

    fn commit_inner(
        mut self,
        app: &App,
        admission: Option<&AdmissionContext>,
        continuity_transaction_id: Option<&str>,
    ) -> Result<(), String> {
        let current_events = app
            .event_ids()
            .map_err(|_| "event index unavailable".to_owned())?
            .len() as u64;
        if current_events.saturating_add(self.added_events) > MAX_EVENTS as u64 {
            return Err("event quota exceeded".into());
        }
        let current_blobs = count_digest_files(&app.root.join("blobs"))
            .map_err(|_| "blob index unavailable".to_owned())? as u64;
        if current_blobs.saturating_add(self.added_blobs) > MAX_BLOBS as u64 {
            return Err("blob quota exceeded".into());
        }
        let current_providers = local_custody_provider_evidence(app)?.len() as u64;
        if current_providers.saturating_add(self.added_provider_evidence) > 32 {
            return Err("custody provider evidence quota exceeded".into());
        }
        let persisted_bytes = self.files.values().try_fold(0_u64, |total, file| {
            let previous = file.previous.as_ref().map_or(0, Vec::len);
            let growth = file.bytes.len().saturating_sub(previous) as u64;
            total
                .checked_add(growth)
                .ok_or_else(|| "custody persisted byte count overflow".to_owned())
        })?;
        if app
            .data_bytes()
            .map_err(|_| "provider data usage is unavailable".to_owned())?
            .saturating_add(persisted_bytes)
            > MAX_DATA_BYTES
        {
            return Err("data quota exceeded".into());
        }
        let mut usage_reservation = None;
        if let Some(credential) = admission.filter(|_| {
            self.added_events != 0
                || self.added_blobs != 0
                || self.added_imports != 0
                || persisted_bytes != 0
        }) {
            let mut usage = load_usage(app, credential)?;
            if !usage_allows(
                &usage,
                credential,
                self.added_events,
                self.added_blobs,
                persisted_bytes,
            ) {
                return Err("Ion admission persistent write quota exceeded".into());
            }
            usage.events += self.added_events;
            usage.blobs += self.added_blobs;
            usage.imports = usage.imports.saturating_add(self.added_imports);
            usage.write_bytes += persisted_bytes;
            usage.updated_at_ms = now_ms();
            if continuity_transaction_id.is_some() {
                let usage_bytes = serde_json::to_vec(&usage)
                    .map_err(|_| "Ion admission usage serialization failed".to_owned())?;
                self.stage_reconciled_file(
                    app.usage_path(&credential.admission_id),
                    usage_bytes,
                    0,
                )?;
            } else {
                usage_reservation = Some(
                    reserve_usage(app, credential, &usage)
                        .map_err(|_| "Ion admission usage persistence failed".to_owned())?,
                );
            }
        }
        let journal_path = continuity_transaction_id
            .filter(|_| !self.files.is_empty())
            .map(|transaction_id| write_continuity_v1_journal(app, transaction_id, &self.files))
            .transpose()?;
        let mut written = Vec::<(PathBuf, Option<Vec<u8>>)>::new();
        let mut failure = None;
        'commit: for commit_rank in [0, 1, 2] {
            for (path, file) in &self.files {
                if file.commit_rank != commit_rank {
                    continue;
                }
                let unchanged = match (&file.previous, fs::read(path)) {
                    (None, Err(error)) if error.kind() == io::ErrorKind::NotFound => true,
                    (Some(previous), Ok(current)) if current == *previous => true,
                    _ => false,
                };
                if !unchanged {
                    failure = Some("custody storage changed during transaction commit".to_owned());
                    break 'commit;
                }
                if atomic_write(path, &file.bytes).is_err() {
                    failure = Some("custody operation persistence failed".to_owned());
                    break 'commit;
                }
                written.push((path.clone(), file.previous.clone()));
            }
        }
        if let Some(message) = failure {
            for path in self.files.keys() {
                let _ = fs::remove_file(path.with_extension("tmp"));
            }
            let mut storage_rolled_back = true;
            for (path, previous) in written.drain(..).rev() {
                let result = match previous {
                    Some(bytes) => atomic_write(&path, &bytes),
                    None => fs::remove_file(path),
                };
                if result.is_err() {
                    storage_rolled_back = false;
                }
            }
            if storage_rolled_back {
                if let Some(path) = journal_path.as_ref() {
                    if sync_directories(self.files.keys()).is_err()
                        || fs::remove_file(path).is_err()
                        || File::open(app.root.join("continuity/v1-transactions"))
                            .and_then(|directory| directory.sync_all())
                            .is_err()
                    {
                        storage_rolled_back = false;
                    } else {
                        app.continuity_recovery_required.store(0, Ordering::SeqCst);
                    }
                } else if let Some(reservation) = usage_reservation {
                    rollback_usage(reservation);
                }
            }
            if !storage_rolled_back && journal_path.is_some() {
                app.continuity_recovery_required.store(1, Ordering::SeqCst);
            }
            return Err(message);
        }
        if let Some(path) = journal_path {
            sync_directories(self.files.keys())
                .map_err(|_| "continuity transaction target sync failed".to_owned())?;
            fs::remove_file(path)
                .map_err(|_| "continuity transaction journal cleanup failed".to_owned())?;
            File::open(app.root.join("continuity/v1-transactions"))
                .and_then(|directory| directory.sync_all())
                .map_err(|_| "continuity transaction journal cleanup sync failed".to_owned())?;
            app.continuity_recovery_required.store(0, Ordering::SeqCst);
        }
        let mut recent = app.recent.lock().expect("recent lock");
        let mut subscribers = app.subscribers.lock().expect("subscriber lock");
        for event_id in self.new_event_ids {
            recent.push(event_id.clone());
            if recent.len() > MAX_REPLAY {
                recent.remove(0);
            }
            subscribers.retain(|(_, sender)| sender.try_send(event_id.clone()).is_ok());
        }
        Ok(())
    }
}

fn local_custody_events(app: &App) -> Result<Vec<Vec<u8>>, String> {
    let mut events = Vec::new();
    for event_id in app
        .event_ids()
        .map_err(|_| "custody event index is unavailable".to_owned())?
    {
        let bytes = fs::read(app.event_path(&event_id))
            .map_err(|_| "stored event bytes are unavailable during custody signing".to_owned())?;
        let complete_event_id = event_id_from_complete_bytes(&bytes)
            .ok_or_else(|| "stored event bytes are invalid during custody signing".to_owned())?;
        if complete_event_id.to_string() != event_id {
            return Err("stored event bytes or filename are invalid during custody signing".into());
        }
        let metadata_bytes = fs::read(app.metadata_path(&event_id)).map_err(|_| {
            "stored event metadata is unavailable during custody signing".to_owned()
        })?;
        let metadata: EventMetadata = serde_json::from_slice(&metadata_bytes)
            .map_err(|_| "stored event metadata is malformed during custody signing".to_owned())?;
        if !valid_event_metadata(&metadata) {
            return Err("stored event metadata is invalid during custody signing".into());
        }
        let custody_probe = custody_reconstruction(vec![bytes.clone()], Vec::new(), &[])?;
        let parsed_custody = custody_probe.event_results.iter().find(|result| {
            result.event_id == Some(complete_event_id)
                && result.identity_id.is_some()
                && result.kind.is_some()
        });
        if parsed_custody.is_some() != (metadata.profile == CUSTODY_0_2_PROFILE) {
            return Err("stored event bytes differ from their custody profile metadata".into());
        }
        if metadata.profile == CUSTODY_0_2_PROFILE {
            let parsed = parsed_custody.expect("profile binding checked");
            if parsed.identity_id.map(|identity| identity.to_string())
                != Some(metadata.identity_id.clone())
                || parsed.signer_previous.map(|previous| previous.to_string())
                    != metadata.predecessor_event_id
            {
                return Err("stored custody event bytes differ from their metadata".into());
            }
            events.push(bytes);
        }
    }
    if events.len() > 256 {
        return Err("stored custody event count exceeds the profile bound".into());
    }
    Ok(events)
}

fn custody_reconstruction(
    events: Vec<Vec<u8>>,
    core_events: Vec<Vec<u8>>,
    providers: &[OwnedCustodyProviderEvidence],
) -> Result<Custody02Reconstruction, String> {
    let mut event_map = BTreeMap::new();
    for bytes in events {
        let event_id = event_id_from_complete_bytes(&bytes)
            .ok_or_else(|| "custody evidence contains an invalid Ion event".to_owned())?;
        match event_map.get(&event_id) {
            Some(existing) if existing != &bytes => {
                return Err("custody evidence has conflicting EventId bytes".into());
            }
            Some(_) => {}
            None => {
                event_map.insert(event_id, bytes);
            }
        }
    }
    let mut core_map = BTreeMap::new();
    for bytes in core_events.into_iter().chain(
        providers
            .iter()
            .map(|provider| provider.genesis_bytes.clone()),
    ) {
        let event_id = event_id_from_complete_bytes(&bytes)
            .ok_or_else(|| "custody Core evidence contains an invalid Ion event".to_owned())?;
        match core_map.get(&event_id) {
            Some(existing) if existing != &bytes => {
                return Err("custody Core evidence has conflicting EventId bytes".into());
            }
            Some(_) => {}
            None => {
                core_map.insert(event_id, bytes);
            }
        }
    }
    let event_labels: Vec<_> = event_map.keys().map(ToString::to_string).collect();
    let event_values: Vec<_> = event_map.into_values().collect();
    let evidence: Vec<_> = event_labels
        .iter()
        .zip(&event_values)
        .map(|(label, bytes)| Custody02Evidence { label, bytes })
        .collect();
    let core_labels: Vec<_> = core_map.keys().map(ToString::to_string).collect();
    let core_values: Vec<_> = core_map.into_values().collect();
    let core_evidence: Vec<_> = core_labels
        .iter()
        .zip(&core_values)
        .map(|(label, bytes)| Core01Evidence { label, bytes })
        .collect();
    let provider_evidence: Vec<_> = providers
        .iter()
        .map(OwnedCustodyProviderEvidence::as_binding)
        .collect();
    reconstruct_custody_0_2(&evidence, &core_evidence, &provider_evidence)
        .map_err(|error| format!("custody reconstruction failed: {error}"))
}

fn custody_request_projection(
    reconstruction: &Custody02Reconstruction,
    event_id: Digest32,
) -> Result<ion_core::Custody02RequestProjection, String> {
    let result = reconstruction
        .event_results
        .iter()
        .find(|result| result.event_id == Some(event_id))
        .ok_or_else(|| "custody request is absent from the reconstruction".to_owned())?;
    if !result.authoritative || result.disposition != Disposition::AcceptAuthorityWithinScope {
        return Err("custody request is not authoritative within its Core scope".into());
    }
    let request = reconstruction
        .requests
        .iter()
        .find(|request| request.event_id == event_id)
        .cloned()
        .ok_or_else(|| "custody request projection is unavailable".to_owned())?;
    if request.funding_kind == ion_core::Custody02FundingKind::Sponsor
        || request.sponsor_or_contract.is_some()
    {
        return Err("Preview custody routes do not implement sponsor settlement".into());
    }
    Ok(request)
}

fn enforce_custody_admission_identity(
    admission: Option<&AdmissionContext>,
    request: &ion_core::Custody02RequestProjection,
) -> Result<(), String> {
    if admission
        .is_some_and(|credential| credential.identity_id != request.requester_identity.to_string())
    {
        return Err("custody request identity differs from Ion admission identity".into());
    }
    Ok(())
}

fn custody_provider_chain_position_with(
    app: &App,
    additional_events: &[Vec<u8>],
    additional_providers: &[OwnedCustodyProviderEvidence],
) -> Result<(u64, Digest32), String> {
    let identity = app.custody_identity()?;
    let providers = merge_custody_provider_evidence(
        local_custody_provider_evidence(app)?,
        additional_providers.to_vec(),
    )?;
    let mut events = local_custody_events(app)?;
    events.extend(additional_events.iter().cloned());
    let reconstruction =
        custody_reconstruction(events, vec![identity.genesis.bytes.clone()], &providers)?;
    let mut links: BTreeMap<(u64, Option<Digest32>), Vec<Digest32>> = BTreeMap::new();
    let mut all = BTreeSet::new();
    for result in &reconstruction.event_results {
        let Some(event_id) = result.event_id else {
            continue;
        };
        if result.identity_id != Some(identity.identity_id)
            || result.signing_key_ref != Some(identity.root_key_id)
            || !matches!(
                result.kind.as_deref(),
                Some("custody.receipt" | "custody.audit" | "custody.release" | "custody.repair")
            )
        {
            continue;
        }
        if matches!(
            result.disposition,
            Disposition::Reject | Disposition::RejectUnsupported
        ) {
            return Err("stored provider custody event is invalid".into());
        }
        let sequence = result
            .signer_sequence
            .ok_or_else(|| "stored provider custody event lacks a signer sequence".to_owned())?;
        links
            .entry((sequence, result.signer_previous))
            .or_default()
            .push(event_id);
        all.insert(event_id);
    }
    let mut sequence = 1_u64;
    let mut predecessor = identity.genesis.event_id;
    let mut visited = BTreeSet::new();
    loop {
        let candidates = links
            .get(&(sequence, Some(predecessor)))
            .cloned()
            .unwrap_or_default();
        match candidates.as_slice() {
            [] => break,
            [event_id] => {
                visited.insert(*event_id);
                predecessor = *event_id;
                sequence = sequence
                    .checked_add(1)
                    .ok_or_else(|| "provider custody signer sequence overflow".to_owned())?;
            }
            _ => return Err("provider custody signer chain is forked".into()),
        }
    }
    if visited != all {
        return Err("provider custody signer chain has unconnected history".into());
    }
    Ok((sequence, predecessor))
}

fn sign_provider_custody_event_at(
    app: &App,
    body: Custody02Body,
    signer_sequence: u64,
    signer_previous: Digest32,
) -> Result<ion_core::Custody02SignedEvent, String> {
    let identity = app.custody_identity()?;
    let authored_at_ms = u64::try_from(now_ms())
        .map_err(|_| "provider custody authored time exceeds the safe integer range".to_owned())?;
    sign_custody_0_2_event(
        &Custody02Draft {
            issuer_identity: identity.identity_id,
            signing_key_ref: identity.root_key_id,
            signer_sequence,
            signer_previous: Some(signer_previous),
            authored_at_ms,
            capability_proofs: vec![],
            body,
        },
        &app.signing_key.to_bytes(),
    )
    .map_err(|error| format!("provider custody signing failed: {error}"))
}

fn verified_custody_result(
    reconstruction: &Custody02Reconstruction,
    event_id: Digest32,
) -> Result<&ion_core::Custody02EventResult, String> {
    let result = reconstruction
        .event_results
        .iter()
        .find(|result| result.event_id == Some(event_id))
        .ok_or_else(|| "generated custody event is absent from reconstruction".to_owned())?;
    if !result.authoritative || result.disposition != Disposition::AcceptAuthorityWithinScope {
        return Err(format!(
            "generated custody event is not authoritative: {:?}",
            result.reason
        ));
    }
    Ok(result)
}

fn read_local_custody_object(
    app: &App,
    kind: Custody02ObjectKind,
    object_id: Digest32,
    byte_length: u64,
) -> Result<Vec<u8>, String> {
    let expected = usize::try_from(byte_length)
        .map_err(|_| "custody object length exceeds this host".to_owned())?;
    let maximum = match kind {
        Custody02ObjectKind::Event => MAX_EVENT_BYTES,
        Custody02ObjectKind::Blob => MAX_BLOB_BYTES,
    };
    if expected == 0 || expected > maximum {
        return Err("custody object length violates the host bound".into());
    }
    let path = match kind {
        Custody02ObjectKind::Event => app.event_path(&object_id.to_string()),
        Custody02ObjectKind::Blob => app.blob_path(&object_id.to_string()),
    };
    let path_metadata = fs::symlink_metadata(&path)
        .map_err(|_| "custody object is not locally retrievable".to_owned())?;
    if !path_metadata.file_type().is_file() || path_metadata.len() != byte_length {
        return Err("custody object bytes do not match the signed request".into());
    }
    let mut file =
        File::open(&path).map_err(|_| "custody object is not locally retrievable".to_owned())?;
    let opened_metadata = file
        .metadata()
        .map_err(|_| "custody object is not locally retrievable".to_owned())?;
    if !opened_metadata.is_file() || opened_metadata.len() != byte_length {
        return Err("custody object changed while being read".into());
    }
    #[cfg(unix)]
    if path_metadata.dev() != opened_metadata.dev() || path_metadata.ino() != opened_metadata.ino()
    {
        return Err("custody object changed while being read".into());
    }
    let mut bytes = vec![0_u8; expected];
    file.read_exact(&mut bytes)
        .map_err(|_| "custody object changed while being read".to_owned())?;
    let mut trailing = [0_u8; 1];
    if file
        .read(&mut trailing)
        .map_err(|_| "custody object changed while being read".to_owned())?
        != 0
    {
        return Err("custody object changed while being read".into());
    }
    let final_path_metadata = fs::symlink_metadata(&path)
        .map_err(|_| "custody object changed while being read".to_owned())?;
    let final_opened_metadata = file
        .metadata()
        .map_err(|_| "custody object changed while being read".to_owned())?;
    if !final_path_metadata.file_type().is_file()
        || final_path_metadata.len() != byte_length
        || final_opened_metadata.len() != byte_length
    {
        return Err("custody object changed while being read".into());
    }
    #[cfg(unix)]
    if final_path_metadata.dev() != opened_metadata.dev()
        || final_path_metadata.ino() != opened_metadata.ino()
        || final_opened_metadata.dev() != opened_metadata.dev()
        || final_opened_metadata.ino() != opened_metadata.ino()
    {
        return Err("custody object changed while being read".into());
    }
    if bytes.len() != expected
        || match kind {
            Custody02ObjectKind::Event => event_id_from_complete_bytes(&bytes) != Some(object_id),
            Custody02ObjectKind::Blob => {
                hex::encode(Sha256::digest(&bytes)) != object_id.to_string()
            }
        }
    {
        return Err("custody object bytes do not match the signed request".into());
    }
    Ok(bytes)
}

fn fetch_loopback_custody_object(
    endpoint: &str,
    kind: Custody02ObjectKind,
    object_id: Digest32,
    byte_length: u64,
) -> Result<Vec<u8>, String> {
    let authority = endpoint
        .strip_prefix("http://")
        .ok_or_else(|| "Preview custody retrieval requires loopback HTTP".to_owned())?;
    let authority = authority.strip_suffix('/').unwrap_or(authority);
    if authority.contains('/')
        || !(authority.starts_with("127.0.0.1:") || authority.starts_with("[::1]:"))
    {
        return Err("Preview custody retrieval rejects non-loopback endpoints".into());
    }
    let expected = usize::try_from(byte_length)
        .map_err(|_| "custody object length exceeds this host".to_owned())?;
    let maximum = match kind {
        Custody02ObjectKind::Event => MAX_EVENT_BYTES,
        Custody02ObjectKind::Blob => MAX_BLOB_BYTES,
    };
    if expected == 0 || expected > maximum {
        return Err("custody object length violates the host bound".into());
    }
    let path = match kind {
        Custody02ObjectKind::Event => format!("/v0/events/{object_id}"),
        Custody02ObjectKind::Blob => format!("/v0/blobs/{object_id}"),
    };
    let mut stream = TcpStream::connect(authority)
        .map_err(|_| "custody source endpoint is unavailable".to_owned())?;
    stream
        .set_read_timeout(Some(Duration::from_secs(10)))
        .map_err(|_| "custody source timeout setup failed".to_owned())?;
    stream
        .set_write_timeout(Some(Duration::from_secs(10)))
        .map_err(|_| "custody source timeout setup failed".to_owned())?;
    write!(
        stream,
        "GET {path} HTTP/1.1\r\nHost: {authority}\r\nConnection: close\r\n\r\n"
    )
    .map_err(|_| "custody source request failed".to_owned())?;
    stream
        .flush()
        .map_err(|_| "custody source request failed".to_owned())?;
    let mut response = Vec::new();
    stream
        .take((expected + 65_537) as u64)
        .read_to_end(&mut response)
        .map_err(|_| "custody source response failed".to_owned())?;
    let split = response
        .windows(4)
        .position(|window| window == b"\r\n\r\n")
        .ok_or_else(|| "custody source response lacks a bounded HTTP head".to_owned())?;
    if split > 65_536 {
        return Err("custody source response head exceeds its bound".into());
    }
    let head = std::str::from_utf8(&response[..split])
        .map_err(|_| "custody source response head is not UTF-8".to_owned())?;
    let mut lines = head.split("\r\n");
    if !matches!(lines.next(), Some("HTTP/1.1 200 OK" | "HTTP/1.0 200 OK")) {
        return Err("custody source did not return the requested object".into());
    }
    let mut content_length = None;
    let mut content_type = None;
    for line in lines {
        let (name, value) = line
            .split_once(':')
            .ok_or_else(|| "custody source response header is malformed".to_owned())?;
        if name.eq_ignore_ascii_case("transfer-encoding") {
            return Err("custody source transfer encoding is unsupported".into());
        }
        if name.eq_ignore_ascii_case("content-length") {
            if content_length.is_some() {
                return Err("custody source repeated Content-Length".into());
            }
            content_length = Some(
                value
                    .trim()
                    .parse::<usize>()
                    .map_err(|_| "custody source Content-Length is invalid".to_owned())?,
            );
        }
        if name.eq_ignore_ascii_case("content-type") {
            if content_type.is_some() {
                return Err("custody source repeated Content-Type".into());
            }
            content_type = Some(value.trim().split(';').next().unwrap_or(""));
        }
    }
    let expected_content_type = match kind {
        Custody02ObjectKind::Event => "application/ion-event+cbor",
        Custody02ObjectKind::Blob => "application/octet-stream",
    };
    if content_type != Some(expected_content_type) {
        return Err("custody source media type differs from the signed object kind".into());
    }
    let body = response[(split + 4)..].to_vec();
    if content_length != Some(expected) || body.len() != expected {
        return Err("custody source byte length differs from the signed claim".into());
    }
    if match kind {
        Custody02ObjectKind::Event => event_id_from_complete_bytes(&body) != Some(object_id),
        Custody02ObjectKind::Blob => hex::encode(Sha256::digest(&body)) != object_id.to_string(),
    } {
        return Err("custody source bytes differ from the signed object identifier".into());
    }
    Ok(body)
}

fn custody_operation_error(message: String) -> Response {
    let status = if message.contains("admission identity") {
        403
    } else if message.contains("quota exceeded") {
        429
    } else if message.contains("persistence failed")
        || message.contains("unavailable")
        || message.contains("serialization failed")
    {
        503
    } else {
        422
    };
    Response::text(status, &message)
}

fn custody_receipt_route(request: &Request, app: &App) -> Response {
    let admission = match custody_admission(request) {
        Ok(admission) => admission,
        Err(response) => return response,
    };
    let _write = match app.lock_provider_state() {
        Ok(guard) => guard,
        Err(message) => return Response::text(503, message),
    };
    if app.lifecycle_write_blocked.load(Ordering::SeqCst) {
        return Response::text(
            503,
            "provider lifecycle scheduler failed; writes are disabled",
        );
    }
    let operation = (|| -> Result<Value, String> {
        let input: CustodyReceiptRequest = parse_custody_json(request)?;
        if input.schema != "ion.custody-receipt-request@0.2" {
            return Err("custody receipt request schema is unsupported".into());
        }
        let (request_event_id, request_bytes) =
            decode_custody_event("request_event_cbor_hex", &input.request_event_cbor_hex)?;
        let core_events = decode_custody_core_evidence(&input.core_evidence_cbor_hex)?;
        let self_evidence = owned_custody_provider_evidence(&app.custody_service_evidence()?)?;
        let mut providers = merge_custody_provider_evidence(
            local_custody_provider_evidence(app)?,
            vec![owned_custody_provider_evidence(
                &app.custody_service_evidence()?,
            )?],
        )?;
        let mut evidence = local_custody_events(app)?;
        evidence.push(request_bytes.clone());
        let initial = custody_reconstruction(evidence, core_events.clone(), &providers)?;
        let request_projection = custody_request_projection(&initial, request_event_id)?;
        enforce_custody_admission_identity(admission.as_ref(), &request_projection)?;
        read_local_custody_object(
            app,
            request_projection.object_kind,
            request_projection.object_id,
            request_projection.byte_length,
        )?;
        let now = u64::try_from(now_ms())
            .map_err(|_| "custody receipt time exceeds the safe integer range".to_owned())?;
        let retention_end_ms = now
            .checked_add(request_projection.retention_duration_ms)
            .ok_or_else(|| "custody receipt term overflows".to_owned())?;
        providers =
            merge_custody_provider_evidence(local_custody_provider_evidence(app)?, providers)?;
        let chain_inputs = vec![request_bytes.clone()];
        let (signer_sequence, signer_previous) =
            custody_provider_chain_position_with(app, &chain_inputs, &providers)?;
        let signed = sign_provider_custody_event_at(
            app,
            Custody02Body::CustodyReceipt {
                request_event_id,
                provider_id: self_evidence.provider_id,
                manifest_id: self_evidence.manifest_id,
                object_kind: request_projection.object_kind,
                object_id: request_projection.object_id,
                byte_length: request_projection.byte_length,
                retention_start_ms: now,
                retention_end_ms,
                service_class: "preview-exact-byte".to_owned(),
                operator_disclosure: app.operator_label.clone(),
                upstream_disclosures: vec![
                    "local filesystem".to_owned(),
                    "local operating system".to_owned(),
                ],
                funding_reference: None,
                limitation: CUSTODY_0_2_INDEPENDENCE_LIMITATION.to_owned(),
            },
            signer_sequence,
            signer_previous,
        )?;
        let mut full_evidence = local_custody_events(app)?;
        full_evidence.push(request_bytes.clone());
        full_evidence.push(signed.bytes.clone());
        let reconstruction =
            custody_reconstruction(full_evidence, core_events.clone(), &providers)?;
        let mut mutation = CustodyMutation::default();
        mutation.stage_core_evidence(app, &core_events, &providers)?;
        mutation.stage_provider_evidence(app, &app.custody_service_evidence()?)?;
        mutation.stage_authoritative_event(
            app,
            &reconstruction,
            request_event_id,
            &request_bytes,
        )?;
        let relay_receipt = mutation.stage_authoritative_event(
            app,
            &reconstruction,
            signed.event_id,
            &signed.bytes,
        )?;
        mutation.commit(app, admission.as_ref())?;
        Ok(serde_json::json!({
            "schema":"ion.custody-operation-result@0.2",
            "operation":"custody.receipt",
            "request_event_id":request_event_id,
            "custody_event_cbor_hex":hex::encode(&signed.bytes),
            "custody_event_id":signed.event_id,
            "provider_evidence":app.custody_service_evidence()?,
            "relay_receipt":relay_receipt,
            "reconstruction":reconstruction,
            "limitation":"signed current-byte promise; no elapsed-retention or organisational-independence proof"
        }))
    })();
    match operation {
        Ok(value) => Response::json(201, &value),
        Err(message) => custody_operation_error(message),
    }
}

fn custody_audit_route(request: &Request, app: &App) -> Response {
    let admission = match custody_admission(request) {
        Ok(admission) => admission,
        Err(response) => return response,
    };
    let _write = match app.lock_provider_state() {
        Ok(guard) => guard,
        Err(message) => return Response::text(503, message),
    };
    if app.lifecycle_write_blocked.load(Ordering::SeqCst) {
        return Response::text(
            503,
            "provider lifecycle scheduler failed; writes are disabled",
        );
    }
    let operation = (|| -> Result<Value, String> {
        let input: CustodyAuditRequest = parse_custody_json(request)?;
        if input.schema != "ion.custody-audit-request@0.2" {
            return Err("custody audit request schema is unsupported".into());
        }
        let (request_event_id, request_bytes) =
            decode_custody_event("request_event_cbor_hex", &input.request_event_cbor_hex)?;
        let (receipt_event_id, receipt_bytes) =
            decode_custody_event("receipt_event_cbor_hex", &input.receipt_event_cbor_hex)?;
        let challenge_nonce: [u8; 32] = hex::decode(&input.challenge_nonce_hex)
            .map_err(|_| "custody audit challenge nonce is invalid".to_owned())?
            .try_into()
            .map_err(|_| "custody audit challenge nonce must be 32 bytes".to_owned())?;
        if hex::encode(challenge_nonce) != input.challenge_nonce_hex {
            return Err("custody audit challenge nonce must be lowercase hex".into());
        }
        let core_events = decode_custody_core_evidence(&input.core_evidence_cbor_hex)?;
        let custodian = owned_custody_provider_evidence(&input.custodian_provider_evidence)?;
        let self_evidence = owned_custody_provider_evidence(&app.custody_service_evidence()?)?;
        let custodian_provider_id = custodian.provider_id;
        let custodian_manifest_id = custodian.manifest_id;
        let self_provider_id = self_evidence.provider_id;
        let self_manifest_id = self_evidence.manifest_id;
        let mut providers = merge_custody_provider_evidence(
            local_custody_provider_evidence(app)?,
            vec![custodian, self_evidence],
        )?;
        let custodian_index = providers
            .iter()
            .position(|provider| {
                provider.provider_id == custodian_provider_id
                    && provider.manifest_id == custodian_manifest_id
            })
            .ok_or_else(|| "custody audit provider evidence is unavailable".to_owned())?;
        let mut evidence = local_custody_events(app)?;
        evidence.extend([request_bytes.clone(), receipt_bytes.clone()]);
        let initial = custody_reconstruction(evidence, core_events.clone(), &providers)?;
        let request_projection = custody_request_projection(&initial, request_event_id)?;
        enforce_custody_admission_identity(admission.as_ref(), &request_projection)?;
        let receipt = initial
            .receipts
            .iter()
            .find(|receipt| receipt.event_id == receipt_event_id)
            .cloned()
            .ok_or_else(|| "custody audit receipt is not authoritative".to_owned())?;
        verified_custody_result(&initial, receipt_event_id)?;
        if receipt.request_event_id != request_event_id
            || receipt.provider_id != custodian_provider_id
            || receipt.manifest_id != custodian_manifest_id
            || receipt.object_id != request_projection.object_id
            || receipt.byte_length != request_projection.byte_length
            || custodian_provider_id == self_provider_id
        {
            return Err("custody audit receipt/provider/request binding differs".into());
        }
        let fetched = fetch_loopback_custody_object(
            &providers[custodian_index].endpoint,
            request_projection.object_kind,
            request_projection.object_id,
            request_projection.byte_length,
        );
        let (outcome, observed_object_id, observed_byte_length, retrieval_status) = match fetched {
            Ok(bytes) => (
                Custody02AuditOutcome::Passed,
                Some(request_projection.object_id),
                bytes.len() as u64,
                "passed",
            ),
            Err(_) => (Custody02AuditOutcome::Failed, None, 0, "failed"),
        };
        let observed_at_ms = u64::try_from(now_ms())
            .map_err(|_| "custody audit time exceeds the safe integer range".to_owned())?;
        providers =
            merge_custody_provider_evidence(local_custody_provider_evidence(app)?, providers)?;
        let chain_inputs = vec![request_bytes.clone(), receipt_bytes.clone()];
        let (signer_sequence, signer_previous) =
            custody_provider_chain_position_with(app, &chain_inputs, &providers)?;
        let signed = sign_provider_custody_event_at(
            app,
            Custody02Body::CustodyAudit {
                receipt_event_id,
                custodian_provider_id,
                auditor_provider_id: self_provider_id,
                auditor_manifest_id: self_manifest_id,
                object_id: request_projection.object_id,
                byte_length: request_projection.byte_length,
                challenge_nonce,
                outcome,
                observed_object_id,
                observed_byte_length,
                observed_at_ms,
            },
            signer_sequence,
            signer_previous,
        )?;
        let mut full_evidence = local_custody_events(app)?;
        full_evidence.extend([
            request_bytes.clone(),
            receipt_bytes.clone(),
            signed.bytes.clone(),
        ]);
        let reconstruction =
            custody_reconstruction(full_evidence, core_events.clone(), &providers)?;
        let mut mutation = CustodyMutation::default();
        mutation.stage_core_evidence(app, &core_events, &providers)?;
        mutation.stage_provider_evidence(app, &input.custodian_provider_evidence)?;
        mutation.stage_provider_evidence(app, &app.custody_service_evidence()?)?;
        mutation.stage_authoritative_event(
            app,
            &reconstruction,
            request_event_id,
            &request_bytes,
        )?;
        mutation.stage_authoritative_event(
            app,
            &reconstruction,
            receipt_event_id,
            &receipt_bytes,
        )?;
        let relay_receipt = mutation.stage_authoritative_event(
            app,
            &reconstruction,
            signed.event_id,
            &signed.bytes,
        )?;
        mutation.commit(app, admission.as_ref())?;
        Ok(serde_json::json!({
            "schema":"ion.custody-operation-result@0.2",
            "operation":"custody.audit",
            "request_event_id":request_event_id,
            "receipt_event_id":receipt_event_id,
            "custody_event_cbor_hex":hex::encode(&signed.bytes),
            "custody_event_id":signed.event_id,
            "retrieval_status":retrieval_status,
            "provider_evidence":app.custody_service_evidence()?,
            "relay_receipt":relay_receipt,
            "reconstruction":reconstruction,
            "limitation":"complete-object loopback observation; no schedule or organisational-independence proof"
        }))
    })();
    match operation {
        Ok(value) => Response::json(201, &value),
        Err(message) => custody_operation_error(message),
    }
}

fn custody_release_route(request: &Request, app: &App) -> Response {
    let admission = match custody_admission(request) {
        Ok(admission) => admission,
        Err(response) => return response,
    };
    let _write = match app.lock_provider_state() {
        Ok(guard) => guard,
        Err(message) => return Response::text(503, message),
    };
    if app.lifecycle_write_blocked.load(Ordering::SeqCst) {
        return Response::text(
            503,
            "provider lifecycle scheduler failed; writes are disabled",
        );
    }
    let operation = (|| -> Result<Value, String> {
        let input: CustodyReleaseRequest = parse_custody_json(request)?;
        if input.schema != "ion.custody-release-request@0.2" {
            return Err("custody release request schema is unsupported".into());
        }
        let (request_event_id, request_bytes) =
            decode_custody_event("request_event_cbor_hex", &input.request_event_cbor_hex)?;
        let (receipt_event_id, receipt_bytes) =
            decode_custody_event("receipt_event_cbor_hex", &input.receipt_event_cbor_hex)?;
        let reason = match input.reason.as_str() {
            "requested" => Custody02ReleaseReason::Requested,
            "term_ended" => Custody02ReleaseReason::TermEnded,
            "provider_policy" => Custody02ReleaseReason::ProviderPolicy,
            _ => return Err("custody release reason is unsupported".into()),
        };
        let core_events = decode_custody_core_evidence(&input.core_evidence_cbor_hex)?;
        let self_evidence = owned_custody_provider_evidence(&app.custody_service_evidence()?)?;
        let mut providers = merge_custody_provider_evidence(
            local_custody_provider_evidence(app)?,
            vec![owned_custody_provider_evidence(
                &app.custody_service_evidence()?,
            )?],
        )?;
        let mut evidence = local_custody_events(app)?;
        evidence.extend([request_bytes.clone(), receipt_bytes.clone()]);
        let initial = custody_reconstruction(evidence, core_events.clone(), &providers)?;
        let request_projection = custody_request_projection(&initial, request_event_id)?;
        enforce_custody_admission_identity(admission.as_ref(), &request_projection)?;
        let receipt = initial
            .receipts
            .iter()
            .find(|receipt| receipt.event_id == receipt_event_id)
            .cloned()
            .ok_or_else(|| "custody release receipt is not authoritative".to_owned())?;
        verified_custody_result(&initial, receipt_event_id)?;
        if receipt.request_event_id != request_event_id
            || receipt.provider_id != self_evidence.provider_id
            || receipt.manifest_id != self_evidence.manifest_id
        {
            return Err("custody release may only close this provider's exact receipt".into());
        }
        let released_at_ms = u64::try_from(now_ms())
            .map_err(|_| "custody release time exceeds the safe integer range".to_owned())?;
        providers =
            merge_custody_provider_evidence(local_custody_provider_evidence(app)?, providers)?;
        let chain_inputs = vec![request_bytes.clone(), receipt_bytes.clone()];
        let (signer_sequence, signer_previous) =
            custody_provider_chain_position_with(app, &chain_inputs, &providers)?;
        let signed = sign_provider_custody_event_at(
            app,
            Custody02Body::CustodyRelease {
                receipt_event_id,
                provider_id: self_evidence.provider_id,
                manifest_id: self_evidence.manifest_id,
                released_at_ms,
                reason,
            },
            signer_sequence,
            signer_previous,
        )?;
        let mut full_evidence = local_custody_events(app)?;
        full_evidence.extend([
            request_bytes.clone(),
            receipt_bytes.clone(),
            signed.bytes.clone(),
        ]);
        let reconstruction =
            custody_reconstruction(full_evidence, core_events.clone(), &providers)?;
        let mut mutation = CustodyMutation::default();
        mutation.stage_core_evidence(app, &core_events, &providers)?;
        mutation.stage_provider_evidence(app, &app.custody_service_evidence()?)?;
        mutation.stage_authoritative_event(
            app,
            &reconstruction,
            request_event_id,
            &request_bytes,
        )?;
        mutation.stage_authoritative_event(
            app,
            &reconstruction,
            receipt_event_id,
            &receipt_bytes,
        )?;
        let relay_receipt = mutation.stage_authoritative_event(
            app,
            &reconstruction,
            signed.event_id,
            &signed.bytes,
        )?;
        mutation.commit(app, admission.as_ref())?;
        Ok(serde_json::json!({
            "schema":"ion.custody-operation-result@0.2",
            "operation":"custody.release",
            "request_event_id":request_event_id,
            "receipt_event_id":receipt_event_id,
            "custody_event_cbor_hex":hex::encode(&signed.bytes),
            "custody_event_id":signed.event_id,
            "provider_evidence":app.custody_service_evidence()?,
            "relay_receipt":relay_receipt,
            "reconstruction":reconstruction,
            "limitation":"release closes a provider claim; it does not erase prior evidence or shared object bytes"
        }))
    })();
    match operation {
        Ok(value) => Response::json(201, &value),
        Err(message) => custody_operation_error(message),
    }
}

fn custody_repair_route(request: &Request, app: &App) -> Response {
    let admission = match custody_admission(request) {
        Ok(admission) => admission,
        Err(response) => return response,
    };
    let _write = match app.lock_provider_state() {
        Ok(guard) => guard,
        Err(message) => return Response::text(503, message),
    };
    if app.lifecycle_write_blocked.load(Ordering::SeqCst) {
        return Response::text(
            503,
            "provider lifecycle scheduler failed; writes are disabled",
        );
    }
    let operation = (|| -> Result<Value, String> {
        let input: CustodyRepairRequest = parse_custody_json(request)?;
        if input.schema != "ion.custody-repair-request@0.2" {
            return Err("custody repair request schema is unsupported".into());
        }
        let (request_event_id, request_bytes) =
            decode_custody_event("request_event_cbor_hex", &input.request_event_cbor_hex)?;
        let (failed_receipt_event_id, failed_receipt_bytes) = decode_custody_event(
            "failed_receipt_event_cbor_hex",
            &input.failed_receipt_event_cbor_hex,
        )?;
        let (surviving_receipt_event_id, surviving_receipt_bytes) = decode_custody_event(
            "surviving_receipt_event_cbor_hex",
            &input.surviving_receipt_event_cbor_hex,
        )?;
        let (failed_audit_event_id, failed_audit_bytes) = decode_custody_event(
            "failed_audit_event_cbor_hex",
            &input.failed_audit_event_cbor_hex,
        )?;
        let core_events = decode_custody_core_evidence(&input.core_evidence_cbor_hex)?;
        let failed = owned_custody_provider_evidence(&input.failed_provider_evidence)?;
        let surviving = owned_custody_provider_evidence(&input.surviving_provider_evidence)?;
        let auditor = owned_custody_provider_evidence(&input.auditor_provider_evidence)?;
        let self_evidence = owned_custody_provider_evidence(&app.custody_service_evidence()?)?;
        let failed_provider_id = failed.provider_id;
        let failed_manifest_id = failed.manifest_id;
        let surviving_provider_id = surviving.provider_id;
        let surviving_manifest_id = surviving.manifest_id;
        let auditor_provider_id = auditor.provider_id;
        let auditor_manifest_id = auditor.manifest_id;
        let replacement_provider_id = self_evidence.provider_id;
        let replacement_manifest_id = self_evidence.manifest_id;
        let mut providers = merge_custody_provider_evidence(
            local_custody_provider_evidence(app)?,
            vec![failed, surviving, auditor, self_evidence],
        )?;
        let mut evidence = local_custody_events(app)?;
        evidence.extend([
            request_bytes.clone(),
            failed_receipt_bytes.clone(),
            surviving_receipt_bytes.clone(),
            failed_audit_bytes.clone(),
        ]);
        let initial = custody_reconstruction(evidence, core_events.clone(), &providers)?;
        let request_projection = custody_request_projection(&initial, request_event_id)?;
        enforce_custody_admission_identity(admission.as_ref(), &request_projection)?;
        if request_projection.object_kind != Custody02ObjectKind::Blob {
            return Err("EVENT custody repair is unsupported in ion.custody@0.2: \
                 the request lacks dependency and provider-metadata closure"
                .into());
        }
        let failed_receipt = initial
            .receipts
            .iter()
            .find(|receipt| receipt.event_id == failed_receipt_event_id)
            .cloned()
            .ok_or_else(|| "failed-provider custody receipt is not authoritative".to_owned())?;
        let surviving_receipt = initial
            .receipts
            .iter()
            .find(|receipt| receipt.event_id == surviving_receipt_event_id)
            .cloned()
            .ok_or_else(|| "surviving-provider custody receipt is not authoritative".to_owned())?;
        let failed_audit = initial
            .audits
            .iter()
            .find(|audit| audit.event_id == failed_audit_event_id)
            .cloned()
            .ok_or_else(|| "failed custody audit is not authoritative".to_owned())?;
        verified_custody_result(&initial, failed_receipt_event_id)?;
        verified_custody_result(&initial, surviving_receipt_event_id)?;
        verified_custody_result(&initial, failed_audit_event_id)?;
        if failed_receipt.request_event_id != request_event_id
            || surviving_receipt.request_event_id != request_event_id
            || failed_receipt.provider_id != failed_provider_id
            || failed_receipt.manifest_id != failed_manifest_id
            || surviving_receipt.provider_id != surviving_provider_id
            || surviving_receipt.manifest_id != surviving_manifest_id
            || failed_audit.receipt_event_id != failed_receipt_event_id
            || failed_audit.custodian_provider_id != failed_provider_id
            || failed_audit.auditor_provider_id != auditor_provider_id
            || failed_audit.auditor_manifest_id != auditor_manifest_id
            || failed_audit.outcome != Custody02AuditOutcome::Failed
            || failed_receipt.object_id != request_projection.object_id
            || surviving_receipt.object_id != request_projection.object_id
            || failed_receipt.byte_length != request_projection.byte_length
            || surviving_receipt.byte_length != request_projection.byte_length
            || failed_provider_id == surviving_provider_id
            || failed_provider_id == replacement_provider_id
            || surviving_provider_id == replacement_provider_id
        {
            return Err("custody repair lineage/provider/object binding differs".into());
        }
        let surviving_bytes = fetch_loopback_custody_object(
            &providers
                .iter()
                .find(|provider| {
                    provider.provider_id == surviving_provider_id
                        && provider.manifest_id == surviving_manifest_id
                })
                .ok_or_else(|| "surviving provider evidence is unavailable".to_owned())?
                .endpoint,
            request_projection.object_kind,
            request_projection.object_id,
            request_projection.byte_length,
        )?;
        let now = u64::try_from(now_ms())
            .map_err(|_| "custody repair time exceeds the safe integer range".to_owned())?;
        let retention_end_ms = now
            .checked_add(request_projection.retention_duration_ms)
            .ok_or_else(|| "custody replacement term overflows".to_owned())?;
        providers =
            merge_custody_provider_evidence(local_custody_provider_evidence(app)?, providers)?;
        let chain_inputs = vec![
            request_bytes.clone(),
            failed_receipt_bytes.clone(),
            surviving_receipt_bytes.clone(),
            failed_audit_bytes.clone(),
        ];
        let (signer_sequence, signer_previous) =
            custody_provider_chain_position_with(app, &chain_inputs, &providers)?;
        let replacement = sign_provider_custody_event_at(
            app,
            Custody02Body::CustodyReceipt {
                request_event_id,
                provider_id: replacement_provider_id,
                manifest_id: replacement_manifest_id,
                object_kind: request_projection.object_kind,
                object_id: request_projection.object_id,
                byte_length: request_projection.byte_length,
                retention_start_ms: now,
                retention_end_ms,
                service_class: "preview-repaired-exact-byte".to_owned(),
                operator_disclosure: app.operator_label.clone(),
                upstream_disclosures: vec![
                    "local filesystem".to_owned(),
                    "local operating system".to_owned(),
                ],
                funding_reference: None,
                limitation: CUSTODY_0_2_INDEPENDENCE_LIMITATION.to_owned(),
            },
            signer_sequence,
            signer_previous,
        )?;
        let repaired_at_ms = u64::try_from(now_ms())
            .map_err(|_| "custody repair time exceeds the safe integer range".to_owned())?;
        let repair_sequence = signer_sequence
            .checked_add(1)
            .ok_or_else(|| "provider custody signer sequence overflow".to_owned())?;
        let repair = sign_provider_custody_event_at(
            app,
            Custody02Body::CustodyRepair {
                failed_audit_event_id,
                surviving_receipt_event_id,
                replacement_receipt_event_id: replacement.event_id,
                coordinator_provider_id: replacement_provider_id,
                coordinator_manifest_id: replacement_manifest_id,
                object_id: request_projection.object_id,
                byte_length: request_projection.byte_length,
                repaired_at_ms,
                limitation: CUSTODY_0_2_INDEPENDENCE_LIMITATION.to_owned(),
            },
            repair_sequence,
            replacement.event_id,
        )?;
        let mut full_evidence = local_custody_events(app)?;
        full_evidence.extend([
            request_bytes.clone(),
            failed_receipt_bytes.clone(),
            surviving_receipt_bytes.clone(),
            failed_audit_bytes.clone(),
            replacement.bytes.clone(),
            repair.bytes.clone(),
        ]);
        let reconstruction =
            custody_reconstruction(full_evidence, core_events.clone(), &providers)?;
        let mut mutation = CustodyMutation::default();
        mutation.stage_core_evidence(app, &core_events, &providers)?;
        for evidence in [
            &input.failed_provider_evidence,
            &input.surviving_provider_evidence,
            &input.auditor_provider_evidence,
        ] {
            mutation.stage_provider_evidence(app, evidence)?;
        }
        mutation.stage_provider_evidence(app, &app.custody_service_evidence()?)?;
        for (event_id, bytes) in [
            (request_event_id, request_bytes.as_slice()),
            (failed_receipt_event_id, failed_receipt_bytes.as_slice()),
            (
                surviving_receipt_event_id,
                surviving_receipt_bytes.as_slice(),
            ),
            (failed_audit_event_id, failed_audit_bytes.as_slice()),
        ] {
            mutation.stage_authoritative_event(app, &reconstruction, event_id, bytes)?;
        }
        mutation.stage_blob(
            app,
            request_projection.object_id,
            &surviving_bytes,
            admission.as_ref(),
        )?;
        let replacement_relay_receipt = mutation.stage_authoritative_event(
            app,
            &reconstruction,
            replacement.event_id,
            &replacement.bytes,
        )?;
        let repair_relay_receipt = mutation.stage_authoritative_event(
            app,
            &reconstruction,
            repair.event_id,
            &repair.bytes,
        )?;
        mutation.commit(app, admission.as_ref())?;
        Ok(serde_json::json!({
            "schema":"ion.custody-operation-result@0.2",
            "operation":"custody.repair",
            "request_event_id":request_event_id,
            "failed_audit_event_id":failed_audit_event_id,
            "surviving_receipt_event_id":surviving_receipt_event_id,
            "replacement_receipt_event_cbor_hex":hex::encode(&replacement.bytes),
            "replacement_receipt_event_id":replacement.event_id,
            "replacement_relay_receipt":replacement_relay_receipt,
            "custody_event_cbor_hex":hex::encode(&repair.bytes),
            "custody_event_id":repair.event_id,
            "provider_evidence":app.custody_service_evidence()?,
            "relay_receipt":repair_relay_receipt,
            "reconstruction":reconstruction,
            "limitation":"one exact local repair; no scheduled operation, elapsed retention, or organisational-independence proof"
        }))
    })();
    match operation {
        Ok(value) => Response::json(201, &value),
        Err(message) => custody_operation_error(message),
    }
}

fn commit_namespace_transaction(
    app: &App,
    namespace_usage: Vec<namespace_allocation::PreparedUsage>,
    mut updates: Vec<namespace_transaction::Update>,
) -> Result<(), namespace_transaction::Failure> {
    updates.extend(namespace_usage.into_iter().map(|usage| {
        let (path, bytes) = usage.into_parts();
        namespace_transaction::Update::new(path, bytes)
    }));
    app.namespace_transaction_recovery_required
        .store(1, Ordering::SeqCst);
    let result = namespace_transaction::commit(&app.root, updates);
    let transaction_closed = match &result {
        Ok(()) => true,
        Err(failure) => failure.safe_to_release_external_reservations(),
    };
    if transaction_closed {
        app.namespace_transaction_recovery_required
            .store(0, Ordering::SeqCst);
    }
    result
}

fn namespace_usage_net_growth(
    prepared: &[namespace_allocation::PreparedUsage],
) -> Result<u64, String> {
    prepared.iter().try_fold(0_u64, |total, usage| {
        let growth = usage
            .net_persistent_growth()
            .map_err(|failure| failure.message().to_owned())?;
        total
            .checked_add(growth)
            .ok_or_else(|| "provider namespace usage byte growth overflow".to_owned())
    })
}

fn regular_file_net_growth(path: &Path, intended_length: usize) -> io::Result<u64> {
    let previous_length = match fs::symlink_metadata(path) {
        Ok(metadata) if metadata.file_type().is_file() && !metadata.file_type().is_symlink() => {
            metadata.len()
        }
        Ok(_) => {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "persistent usage target is not a regular file",
            ));
        }
        Err(error) if error.kind() == io::ErrorKind::NotFound => 0,
        Err(error) => return Err(error),
    };
    Ok((intended_length as u64).saturating_sub(previous_length))
}

fn admission_usage_net_growth(
    app: &App,
    credential: &AdmissionContext,
    usage: &UsageRecord,
) -> Result<u64, String> {
    let intended = serde_json::to_vec(usage)
        .map_err(|_| "Ion admission usage serialization failed".to_owned())?;
    regular_file_net_growth(&app.usage_path(&credential.admission_id), intended.len())
        .map_err(|_| "Ion admission usage record is unavailable".to_owned())
}

fn enforce_global_data_quota(
    app: &App,
    content_growth: u64,
    namespace_usage_growth: u64,
    admission_usage_growth: u64,
) -> Result<(), String> {
    let total_growth = content_growth
        .checked_add(namespace_usage_growth)
        .and_then(|growth| growth.checked_add(admission_usage_growth))
        .ok_or_else(|| "provider data byte growth overflow".to_owned())?;
    if app
        .data_bytes()
        .map_err(|_| "data quota unavailable".to_owned())?
        .saturating_add(total_growth)
        > MAX_DATA_BYTES
    {
        return Err("data quota exceeded".to_owned());
    }
    Ok(())
}

fn submit_event(request: &Request, app: &App, admission: Option<&AdmissionContext>) -> Response {
    if request.body.is_empty() || request.body.len() > MAX_EVENT_BYTES {
        return Response::text(413, "event must be 1..65536 bytes");
    }
    if request
        .headers
        .get("content-type")
        .is_none_or(|value| value.split(';').next() != Some("application/ion-event+cbor"))
    {
        return Response::text(400, "event body must be application/ion-event+cbor");
    }
    let predecessor = request.headers.get("ion-predecessor-event-id").cloned();
    if predecessor.as_ref().is_some_and(|id| !safe_digest(id)) {
        return Response::text(400, "invalid predecessor selector");
    }
    let Some(event_id) = event_id_from_complete_bytes(&request.body).map(|id| id.to_string())
    else {
        return Response::text(422, "event has no complete canonical identifier");
    };
    let path = app.event_path(&event_id);
    let _write = match app.lock_provider_state() {
        Ok(guard) => guard,
        Err(message) => return Response::text(503, message),
    };
    if app.lifecycle_write_blocked.load(Ordering::SeqCst) {
        return Response::text(
            503,
            "provider lifecycle scheduler failed; writes are disabled",
        );
    }
    let verified = match verify_event_for_storage(app, &event_id, &request.body, &predecessor) {
        Ok(verified) => verified,
        Err(message) => return Response::text(422, &message),
    };
    if admission.is_some_and(|credential| verified.identity_id != credential.identity_id) {
        return Response::text(403, "event identity differs from Ion admission identity");
    }
    let is_new = !path.exists();
    let provider_key_hex = hex::encode(VerifyingKey::from(&app.signing_key).to_bytes());
    if !is_new {
        match fs::read(&path) {
            Ok(stored) if stored == request.body => {}
            Ok(_) => return Response::text(409, "stored EventId bytes differ"),
            Err(_) => return Response::text(503, "stored EventId bytes are unavailable"),
        }
        let metadata_path = app.metadata_path(&event_id);
        let Some((metadata_bytes, metadata)) = fs::read(&metadata_path).ok().and_then(|bytes| {
            serde_json::from_slice::<EventMetadata>(&bytes)
                .ok()
                .map(|metadata| (bytes, metadata))
        }) else {
            return Response::text(503, "stored event metadata is unavailable or inconsistent");
        };
        if !valid_event_metadata(&metadata)
            || metadata.identity_id != verified.identity_id
            || !metadata_profile_matches(&metadata, &verified.profile)
            || (metadata.namespace_id.is_some() && metadata.namespace_id != verified.namespace_id)
            || metadata.predecessor_event_id != predecessor
        {
            return Response::text(503, "stored event metadata is unavailable or inconsistent");
        }
        let receipt = fs::read(app.receipt_path(&event_id))
            .ok()
            .and_then(|bytes| serde_json::from_slice::<Value>(&bytes).ok());
        let Some(receipt) = receipt else {
            return Response::text(503, "stored relay receipt is unavailable");
        };
        if verify_relay_receipt(
            &receipt,
            &provider_key_hex,
            &app.provider_id(),
            &event_id,
            request.body.len(),
        )
        .is_err()
        {
            return Response::text(503, "stored relay receipt is invalid or inconsistent");
        }
        let desired_metadata = match metadata_for_verified_event(
            &event_id,
            &request.body,
            &verified,
            predecessor.clone(),
        ) {
            Ok(metadata) => serde_json::to_vec(&metadata).expect("metadata serializable"),
            Err(_) => return Response::text(503, "metadata_upgrade_required"),
        };
        if desired_metadata != metadata_bytes {
            let growth = desired_metadata.len().saturating_sub(metadata_bytes.len()) as u64;
            let namespace_policy = if is_dev_namespace_profile(&verified.profile) {
                match namespace_allocation::load_policy(
                    &app.root,
                    &VerifyingKey::from(&app.signing_key).to_bytes(),
                    app.namespace_allocation_required,
                ) {
                    Ok(policy) => policy,
                    Err(failure) => return Response::text(503, failure.message()),
                }
            } else {
                None
            };
            let namespace_charges = if is_dev_namespace_profile(&verified.profile) && growth != 0 {
                let Some(namespace_id) = verified.namespace_id.clone() else {
                    return Response::text(503, "verified namespace selector is unavailable");
                };
                vec![namespace_allocation::Charge {
                    profile_id: verified.profile.clone(),
                    namespace_id,
                    events: 0,
                    retained_bytes: growth,
                }]
            } else {
                Vec::new()
            };
            let namespace_usage = match namespace_allocation::prepare_usage(
                &app.root,
                namespace_policy.as_ref(),
                &namespace_charges,
            ) {
                Ok(usage) => usage,
                Err(namespace_allocation::Failure::NamespaceUnallocated) => {
                    return Response::text(
                        403,
                        namespace_allocation::Failure::NamespaceUnallocated.message(),
                    );
                }
                Err(namespace_allocation::Failure::NamespaceQuotaExceeded) => {
                    return Response::text(
                        429,
                        namespace_allocation::Failure::NamespaceQuotaExceeded.message(),
                    );
                }
                Err(failure) => return Response::text(503, failure.message()),
            };
            let namespace_usage_growth = match namespace_usage_net_growth(&namespace_usage) {
                Ok(growth) => growth,
                Err(message) => return Response::text(503, &message),
            };
            if let Err(message) = enforce_global_data_quota(app, growth, namespace_usage_growth, 0)
            {
                let status = if message == "data quota exceeded" {
                    429
                } else {
                    503
                };
                return Response::text(status, &message);
            }
            if namespace_usage.is_empty() {
                if atomic_write(&metadata_path, &desired_metadata).is_err() {
                    return Response::text(500, "event metadata migration failed");
                }
            } else if let Err(failure) = commit_namespace_transaction(
                app,
                namespace_usage,
                vec![namespace_transaction::Update::new(
                    metadata_path,
                    desired_metadata,
                )],
            ) {
                return Response::text(500, failure.message());
            }
        }
        return Response::json(
            201,
            &EventAccepted {
                event_id,
                profile: verified.profile.clone(),
                namespace_id: verified.namespace_id.clone(),
                disposition: verified.disposition.clone(),
                authoritative: verified.authoritative,
                verification: "verified_by_closed_core_profile_registry",
                receipt,
            },
        );
    }
    let mut usage = match admission {
        Some(credential) => match load_usage(app, credential) {
            Ok(usage) => Some(usage),
            Err(message) => return Response::text(503, &message),
        },
        None => None,
    };
    if admission
        .zip(usage.as_ref())
        .is_some_and(|(credential, usage)| {
            !usage_allows(usage, credential, 1, 0, request.body.len() as u64)
        })
    {
        return Response::text(429, "Ion admission persistent write quota exceeded");
    }
    let metadata_bytes =
        match metadata_for_verified_event(&event_id, &request.body, &verified, predecessor.clone())
        {
            Ok(metadata) => serde_json::to_vec(&metadata).expect("metadata serializable"),
            Err(_) => return Response::text(422, "reference inspection failed"),
        };
    let receipt = serde_json::to_value(app.receipt(&event_id, request.body.len()))
        .expect("receipt serializable");
    let receipt_bytes = serde_json::to_vec(&receipt).expect("receipt serializable");
    let persisted_bytes = request
        .body
        .len()
        .saturating_add(metadata_bytes.len())
        .saturating_add(receipt_bytes.len()) as u64;
    let namespace_policy = if is_dev_namespace_profile(&verified.profile) {
        match namespace_allocation::load_policy(
            &app.root,
            &VerifyingKey::from(&app.signing_key).to_bytes(),
            app.namespace_allocation_required,
        ) {
            Ok(policy) => policy,
            Err(failure) => return Response::text(503, failure.message()),
        }
    } else {
        None
    };
    let namespace_charges = if is_dev_namespace_profile(&verified.profile) {
        let Some(namespace_id) = verified.namespace_id.clone() else {
            return Response::text(503, "verified namespace selector is unavailable");
        };
        vec![namespace_allocation::Charge {
            profile_id: verified.profile.clone(),
            namespace_id,
            events: 1,
            retained_bytes: persisted_bytes,
        }]
    } else {
        Vec::new()
    };
    let namespace_usage = match namespace_allocation::prepare_usage(
        &app.root,
        namespace_policy.as_ref(),
        &namespace_charges,
    ) {
        Ok(usage) => usage,
        Err(namespace_allocation::Failure::NamespaceUnallocated) => {
            return Response::text(
                403,
                namespace_allocation::Failure::NamespaceUnallocated.message(),
            );
        }
        Err(namespace_allocation::Failure::NamespaceQuotaExceeded) => {
            return Response::text(
                429,
                namespace_allocation::Failure::NamespaceQuotaExceeded.message(),
            );
        }
        Err(failure) => return Response::text(503, failure.message()),
    };
    let ids = match app.event_ids() {
        Ok(ids) => ids,
        Err(_) => return Response::text(500, "event index unavailable"),
    };
    if ids.len() >= MAX_EVENTS {
        return Response::text(429, "event quota exceeded");
    }
    let namespace_usage_growth = match namespace_usage_net_growth(&namespace_usage) {
        Ok(growth) => growth,
        Err(message) => return Response::text(503, &message),
    };
    let mut admission_usage_growth = 0_u64;
    if let (Some(credential), Some(usage)) = (admission, usage.as_mut()) {
        usage.events += 1;
        usage.write_bytes = usage.write_bytes.saturating_add(request.body.len() as u64);
        usage.updated_at_ms = now_ms();
        admission_usage_growth = match admission_usage_net_growth(app, credential, usage) {
            Ok(growth) => growth,
            Err(message) => return Response::text(503, &message),
        };
    }
    if let Err(message) = enforce_global_data_quota(
        app,
        persisted_bytes,
        namespace_usage_growth,
        admission_usage_growth,
    ) {
        let status = if message == "data quota exceeded" {
            429
        } else {
            503
        };
        return Response::text(status, &message);
    }
    let mut usage_reservation = None;
    if let (Some(credential), Some(usage)) = (admission, usage.as_ref()) {
        usage_reservation = match reserve_usage(app, credential, usage) {
            Ok(reservation) => Some(reservation),
            Err(_) => return Response::text(500, "Ion admission usage persistence failed"),
        };
    }
    let metadata_path = app.metadata_path(&event_id);
    let receipt_path = app.receipt_path(&event_id);
    if namespace_usage.is_empty() {
        let mut written = Vec::new();
        if atomic_write(&metadata_path, &metadata_bytes).is_err() {
            if let Some(reservation) = usage_reservation.take() {
                rollback_usage(reservation);
            }
            return Response::text(500, "event metadata persistence failed");
        }
        written.push(metadata_path);
        if atomic_write(&receipt_path, &receipt_bytes).is_err() {
            if rollback_written(&mut written) {
                if let Some(reservation) = usage_reservation.take() {
                    rollback_usage(reservation);
                }
                return Response::text(500, "receipt persistence failed");
            }
            return Response::text(
                500,
                "receipt persistence failed; cleanup incomplete and quota reservation retained",
            );
        }
        written.push(receipt_path);
        // Exact event bytes are the commit marker; reads and indexes only key off .cbor.
        if atomic_write(&path, &request.body).is_err() {
            if rollback_written(&mut written) {
                if let Some(reservation) = usage_reservation.take() {
                    rollback_usage(reservation);
                }
                return Response::text(500, "event persistence failed");
            }
            return Response::text(
                500,
                "event persistence failed; cleanup incomplete and quota reservation retained",
            );
        }
    } else {
        let updates = vec![
            namespace_transaction::Update::new(metadata_path, metadata_bytes),
            namespace_transaction::Update::new(receipt_path, receipt_bytes),
            namespace_transaction::Update::new(path.clone(), request.body.clone()),
        ];
        if let Err(failure) = commit_namespace_transaction(app, namespace_usage, updates) {
            if failure.safe_to_release_external_reservations() {
                if let Some(reservation) = usage_reservation.take() {
                    rollback_usage(reservation);
                }
            }
            return Response::text(500, failure.message());
        }
    }
    let mut recent = app.recent.lock().expect("recent lock");
    recent.push(event_id.clone());
    if recent.len() > MAX_REPLAY {
        recent.remove(0);
    }
    let mut subscribers = app.subscribers.lock().expect("subscriber lock");
    subscribers.retain(|(_, sender)| sender.try_send(event_id.clone()).is_ok());
    Response::json(
        201,
        &EventAccepted {
            event_id,
            profile: verified.profile,
            namespace_id: verified.namespace_id,
            disposition: verified.disposition,
            authoritative: verified.authoritative,
            verification: "verified_by_closed_core_profile_registry",
            receipt,
        },
    )
}

fn event_route(suffix: &str, app: &App) -> Response {
    let (id, receipt) = suffix
        .strip_suffix("/receipt")
        .map(|id| (id, true))
        .unwrap_or((suffix, false));
    if !safe_digest(id) {
        return Response::text(400, "invalid event identifier");
    }
    if receipt {
        return match fs::read(app.receipt_path(id)) {
            Ok(bytes) => Response::binary(200, "application/json; charset=utf-8", bytes),
            Err(error) if error.kind() == io::ErrorKind::NotFound => {
                Response::text(404, "receipt not found")
            }
            Err(_) => Response::text(500, "receipt read failed"),
        };
    }
    match fs::read(app.event_path(id)) {
        Ok(bytes) => Response::binary(200, "application/ion-event+cbor", bytes),
        Err(error) if error.kind() == io::ErrorKind::NotFound => {
            Response::text(404, "event not found")
        }
        Err(_) => Response::text(500, "event read failed"),
    }
}

fn canonical_safe_decimal(value: &str) -> Option<u128> {
    if value.is_empty()
        || (value.len() > 1 && value.starts_with('0'))
        || !value.bytes().all(|byte| byte.is_ascii_digit())
    {
        return None;
    }
    value
        .parse::<u128>()
        .ok()
        .filter(|parsed| *parsed <= MAX_SAFE_JSON_INTEGER)
}

fn parse_chronological_index_query(
    raw_path: &str,
) -> Result<ChronologicalIndexQuery, &'static str> {
    let query = raw_path
        .strip_prefix("/v0/index/chronological?")
        .ok_or("chronological index requires a canonical query")?;
    if query.contains('%') {
        return Err("chronological index query must not use percent encoding");
    }
    let fields: Vec<_> = query.split('&').collect();
    let parse_limit = |field: &str| {
        let value = field.strip_prefix("limit=")?;
        let value = canonical_safe_decimal(value)?;
        usize::try_from(value)
            .ok()
            .filter(|limit| (1..=MAX_CHRONOLOGICAL_INDEX_LIMIT).contains(limit))
    };
    match fields.as_slice() {
        [limit] => Ok(ChronologicalIndexQuery {
            limit: parse_limit(limit).ok_or("chronological index limit must be canonical 1..20")?,
            before: None,
        }),
        [limit, observed_at, event_id] => {
            let limit =
                parse_limit(limit).ok_or("chronological index limit must be canonical 1..20")?;
            let observed_at = observed_at
                .strip_prefix("before_observed_at_ms=")
                .and_then(canonical_safe_decimal)
                .ok_or("chronological index cursor time must be a canonical safe decimal")?;
            let event_id = event_id
                .strip_prefix("before_event_id=")
                .filter(|value| safe_digest(value))
                .ok_or("chronological index cursor EventId must be lowercase hexadecimal")?;
            Ok(ChronologicalIndexQuery {
                limit,
                before: Some((observed_at, event_id.to_owned())),
            })
        }
        _ => Err("chronological index query has duplicate, unknown, reordered, or partial fields"),
    }
}

fn verified_chronological_candidate(
    app: &App,
    event_id: &str,
    provider_id: &str,
    provider_key_hex: &str,
) -> Result<Option<ChronologicalCandidate>, String> {
    let event_bytes = read_bounded_regular_file(&app.event_path(event_id), MAX_EVENT_BYTES, false)
        .map_err(|_| "stored event bytes are unavailable or exceed their bound".to_owned())?;
    if event_id_from_complete_bytes(&event_bytes)
        .map(|derived| derived.to_string())
        .as_deref()
        != Some(event_id)
    {
        return Err("stored event bytes differ from their EventId".into());
    }
    let metadata_bytes = read_bounded_regular_file(
        &app.metadata_path(event_id),
        MAX_PROVIDER_EVENT_METADATA_BYTES,
        false,
    )
    .map_err(|_| "stored event metadata is unavailable or exceeds its bound".to_owned())?;
    let metadata: EventMetadata = serde_json::from_slice(&metadata_bytes)
        .map_err(|_| "stored event metadata violates its closed schema".to_owned())?;
    if !valid_event_metadata(&metadata) {
        return Err("stored event metadata violates its closed schema".into());
    }
    if metadata.schema.as_deref() == Some("ion.provider-event-metadata@3") {
        let inspected = metadata_from_inspection(
            event_id,
            &event_bytes,
            metadata.identity_id.clone(),
            &metadata.profile,
            metadata.disposition.clone(),
            metadata.authoritative,
            metadata.predecessor_event_id.clone(),
        )
        .map_err(|_| "stored v3 metadata differs from exact event inspection".to_owned())?;
        if serde_json::to_vec(&inspected).ok().as_deref() != Some(metadata_bytes.as_slice()) {
            return Err("stored v3 metadata differs from exact event inspection".into());
        }
    }
    if metadata.schema.as_deref() != Some("ion.provider-event-metadata@3")
        || metadata.profile != CORE_0_1_PROFILE
        || metadata.kind.as_deref() != Some("content.text.publish")
    {
        return Ok(None);
    }

    let receipt_bytes = read_bounded_regular_file(
        &app.receipt_path(event_id),
        MAX_PROVIDER_SERVICE_DOCUMENT_BYTES,
        false,
    )
    .map_err(|_| "stored relay receipt is unavailable or exceeds its bound".to_owned())?;
    let relay_receipt: RelayReceiptEnvelope = serde_json::from_slice(&receipt_bytes)
        .map_err(|_| "stored relay receipt violates its closed envelope".to_owned())?;
    verify_relay_receipt_envelope(
        &relay_receipt,
        provider_key_hex,
        provider_id,
        event_id,
        event_bytes.len(),
    )
    .map_err(|_| "stored relay receipt is invalid or inconsistent".to_owned())?;
    Ok(Some(ChronologicalCandidate {
        event_id: event_id.to_owned(),
        observed_at_ms: relay_receipt.body.observed_at_ms,
        relay_receipt,
    }))
}

fn chronological_candidates(app: &App) -> Result<Vec<ChronologicalCandidate>, String> {
    let event_ids = file_ids(&app.root.join("events"), ".cbor")
        .map_err(|_| "event index is unavailable".to_owned())?;
    let metadata_ids = file_ids(&app.root.join("events"), ".meta.json")
        .map_err(|_| "event metadata index is unavailable".to_owned())?;
    let receipt_ids = file_ids(&app.root.join("events"), ".receipt.json")
        .map_err(|_| "relay receipt index is unavailable".to_owned())?;
    if event_ids.len() > MAX_EVENTS {
        return Err("event index exceeds the disclosed provider quota".into());
    }
    if event_ids != metadata_ids || event_ids != receipt_ids {
        return Err(
            "event bytes, v3 metadata, and relay receipts do not form an exact committed set"
                .into(),
        );
    }

    let provider_id = app.provider_id();
    let provider_key_hex = hex::encode(VerifyingKey::from(&app.signing_key).to_bytes());
    let mut candidates = Vec::new();
    for event_id in event_ids {
        if let Some(candidate) =
            verified_chronological_candidate(app, &event_id, &provider_id, &provider_key_hex)?
        {
            candidates.push(candidate);
        }
    }
    candidates.sort_by(|left, right| {
        right
            .observed_at_ms
            .cmp(&left.observed_at_ms)
            .then_with(|| right.event_id.cmp(&left.event_id))
    });
    Ok(candidates)
}

fn cached_chronological_snapshot(
    app: &App,
    generation: usize,
) -> Result<Option<ChronologicalCacheSnapshot>, String> {
    let cache = app
        .chronological_cache
        .lock()
        .map_err(|_| "chronological index cache is unavailable".to_owned())?;
    Ok(cache
        .as_ref()
        .filter(|cached| {
            cached.generation == generation
                && cached.verified_at.elapsed() <= CHRONOLOGICAL_CACHE_TTL
        })
        .map(|cached| ChronologicalCacheSnapshot {
            candidates: Arc::clone(&cached.candidates),
            generation: cached.generation,
        }))
}

fn chronological_cache_snapshot(app: &App) -> Result<ChronologicalCacheSnapshot, String> {
    if app.namespace_transaction_blocked() {
        return Err("provider namespace transaction recovery is required".into());
    }
    if app.active_event_mutations.load(Ordering::SeqCst) != 0 {
        return Err("event mutation is in progress".into());
    }
    let generation = app.chronological_generation.load(Ordering::SeqCst);
    if let Some(snapshot) = cached_chronological_snapshot(app, generation)? {
        if app.namespace_transaction_blocked() {
            return Err("provider namespace transaction recovery is required".into());
        }
        return Ok(snapshot);
    }

    // Cold or expired refreshes are single-flight and share the existing writer
    // boundary. Fresh cache hits never take that boundary.
    let _refresh = app
        .lock_provider_state()
        .map_err(|message| message.to_owned())?;
    if app.active_event_mutations.load(Ordering::SeqCst) != 0 {
        return Err("event mutation is in progress".into());
    }
    let generation = app.chronological_generation.load(Ordering::SeqCst);
    if let Some(snapshot) = cached_chronological_snapshot(app, generation)? {
        if app.namespace_transaction_blocked() {
            return Err("provider namespace transaction recovery is required".into());
        }
        return Ok(snapshot);
    }

    let candidates = Arc::new(chronological_candidates(app)?);
    if app.namespace_transaction_blocked()
        || app.active_event_mutations.load(Ordering::SeqCst) != 0
        || app.chronological_generation.load(Ordering::SeqCst) != generation
    {
        return Err("event evidence changed during chronological index refresh".into());
    }
    let snapshot = ChronologicalCacheSnapshot {
        candidates: Arc::clone(&candidates),
        generation,
    };
    let mut cache = app
        .chronological_cache
        .lock()
        .map_err(|_| "chronological index cache is unavailable".to_owned())?;
    *cache = Some(ChronologicalCache {
        candidates,
        generation,
        verified_at: Instant::now(),
    });
    Ok(snapshot)
}

fn verify_cached_chronological_page(
    app: &App,
    candidates: &[ChronologicalCandidate],
    generation: usize,
) -> Result<(), String> {
    if app.namespace_transaction_blocked()
        || app.active_event_mutations.load(Ordering::SeqCst) != 0
        || app.chronological_generation.load(Ordering::SeqCst) != generation
    {
        return Err("event evidence changed during chronological index read".into());
    }
    let provider_id = app.provider_id();
    let provider_key_hex = hex::encode(VerifyingKey::from(&app.signing_key).to_bytes());
    for cached in candidates {
        let current = verified_chronological_candidate(
            app,
            &cached.event_id,
            &provider_id,
            &provider_key_hex,
        )?;
        if current.as_ref() != Some(cached) {
            return Err(
                "cached chronological candidate differs from exact persisted evidence".into(),
            );
        }
    }
    if app.namespace_transaction_blocked()
        || app.active_event_mutations.load(Ordering::SeqCst) != 0
        || app.chronological_generation.load(Ordering::SeqCst) != generation
    {
        return Err("event evidence changed during chronological index read".into());
    }
    Ok(())
}

fn current_provider_manifest_id(app: &App) -> Result<String, String> {
    let manifest = app.manifest();
    let payload = hex::decode(manifest.signed_payload_hex)
        .map_err(|_| "provider manifest payload encoding failed".to_owned())?;
    let signature: [u8; 64] = hex::decode(manifest.signature_hex)
        .map_err(|_| "provider manifest signature encoding failed".to_owned())?
        .try_into()
        .map_err(|_| "provider manifest signature length is invalid".to_owned())?;
    Ok(custody_0_2_manifest_id(&payload, &signature).to_string())
}

fn chronological_index_route(raw_path: &str, app: &App) -> Response {
    let _active_read = match app.try_begin_chronological_request() {
        Ok(active) => active,
        Err(ChronologicalReadAdmissionError::Concurrency) => {
            let mut response = Response::text(429, "chronological index request quota exceeded");
            response.extra.push(("Retry-After", "1".to_owned()));
            return response;
        }
        Err(ChronologicalReadAdmissionError::Rate(retry_after_seconds)) => {
            let mut response = Response::text(429, "chronological index request quota exceeded");
            response
                .extra
                .push(("Retry-After", retry_after_seconds.to_string()));
            return response;
        }
        Err(ChronologicalReadAdmissionError::Unavailable) => {
            return Response::text(503, "chronological index request gate is unavailable");
        }
    };
    let query = match parse_chronological_index_query(raw_path) {
        Ok(query) => query,
        Err(message) => return Response::text(400, message),
    };
    let snapshot = match chronological_cache_snapshot(app) {
        Ok(snapshot) => snapshot,
        Err(message) => return Response::text(503, &message),
    };
    let mut candidates: Vec<_> = snapshot
        .candidates
        .iter()
        .filter(|candidate| {
            query
                .before
                .as_ref()
                .is_none_or(|(before_observed_at_ms, before_event_id)| {
                    candidate.observed_at_ms < *before_observed_at_ms
                        || (candidate.observed_at_ms == *before_observed_at_ms
                            && candidate.event_id < *before_event_id)
                })
        })
        .take(query.limit + 1)
        .cloned()
        .collect();
    let has_more = candidates.len() > query.limit;
    candidates.truncate(query.limit);
    if let Err(message) = verify_cached_chronological_page(app, &candidates, snapshot.generation) {
        return Response::text(503, &message);
    }
    let next_before = has_more.then(|| {
        let last = candidates
            .last()
            .expect("a positive page limit with more results has a last item");
        ChronologicalIndexCursor {
            observed_at_ms: last.observed_at_ms,
            event_id: last.event_id.clone(),
        }
    });
    let provider_manifest_id = match current_provider_manifest_id(app) {
        Ok(manifest_id) => manifest_id,
        Err(message) => return Response::text(500, &message),
    };
    let response = ChronologicalIndexResponse {
        schema: "ion.provider-chronological-index@0.1",
        provider_id: app.provider_id(),
        provider_manifest_id,
        order: "provider_receipt_observed_at_desc_event_id_desc",
        items: candidates
            .into_iter()
            .map(|candidate| ChronologicalIndexItem {
                event_id: candidate.event_id,
                receipt: candidate.relay_receipt,
            })
            .collect(),
        next_before,
        transport_status: "provisional",
        limitations: CHRONOLOGICAL_INDEX_LIMITATIONS,
    };
    let body = match serde_json::to_vec(&response) {
        Ok(body) if body.len() <= MAX_PROVIDER_SERVICE_DOCUMENT_BYTES => body,
        Ok(_) => {
            return Response::text(
                500,
                "chronological index exceeds the 64 KiB service-document bound",
            );
        }
        Err(_) => return Response::text(500, "chronological index serialization failed"),
    };
    Response::binary(200, "application/json; charset=utf-8", body)
}

fn identity_query(suffix: &str, app: &App) -> Response {
    let Some((identity, query)) = suffix.split_once('/') else {
        return Response::text(404, "identity route not found");
    };
    if !safe_digest(identity) {
        return Response::text(400, "invalid identity identifier");
    }
    let mut events = Vec::new();
    let mut evidence = Vec::new();
    let mut predecessors = BTreeSet::new();
    for id in app.event_ids().unwrap_or_default() {
        let metadata = fs::read(app.metadata_path(&id))
            .ok()
            .and_then(|raw| serde_json::from_slice::<EventMetadata>(&raw).ok());
        if metadata
            .as_ref()
            .is_some_and(|value| valid_event_metadata(value) && value.identity_id == identity)
        {
            let metadata = metadata.expect("filtered metadata");
            events.push(id.clone());
            evidence.push(serde_json::json!({
                "event_id": id,
                "profile": metadata.profile,
                "namespace_id": metadata.namespace_id,
                "disposition": metadata.disposition,
                "authoritative": metadata.authoritative,
            }));
            if let Some(predecessor) = metadata.predecessor_event_id {
                predecessors.insert(predecessor);
            }
        }
    }
    let heads: BTreeSet<_> = events
        .iter()
        .filter(|id| !predecessors.contains(*id))
        .cloned()
        .collect();
    match query {
        "events" => Response::json(
            200,
            &serde_json::json!({"identity_id":identity,"event_ids":events,"evidence":evidence,"transport_status":"provisional","limitation":"selected-provider fetch selectors only; omitted identity events remain unknown; every absence-sensitive reconstruction state is relative to the exact events supplied by this provider; identity_id is the signed issuer/derived Core identity selector; only authoritative=true with accept_authority_within_scope may be applied as authority"}),
        ),
        "heads" => {
            let head_evidence: Vec<_> = evidence
                .iter()
                .filter(|item| {
                    item.get("event_id")
                        .and_then(Value::as_str)
                        .is_some_and(|id| heads.contains(id))
                })
                .collect();
            Response::json(
                200,
                &serde_json::json!({"identity_id":identity,"head_event_ids":heads,"head_evidence":head_evidence,"transport_status":"provisional","limitation":"heads are stored evidence lineages, not verified identity authority; inspect each disposition and authoritative flag"}),
            )
        }
        _ => Response::text(404, "identity route not found"),
    }
}

fn blob_route(
    request: &Request,
    id: &str,
    app: &App,
    admission: Option<&AdmissionContext>,
) -> Response {
    if !safe_digest(id) {
        return Response::text(400, "invalid blob digest");
    }
    let path = app.blob_path(id);
    match request.method.as_str() {
        "PUT" => {
            if request.body.len() > MAX_BLOB_BYTES {
                return Response::text(413, "blob exceeds 10 MiB bound");
            }
            let computed = hex::encode(Sha256::digest(&request.body));
            if computed != id {
                return Response::text(422, "blob digest mismatch");
            }
            let _write = match app.lock_provider_state() {
                Ok(guard) => guard,
                Err(message) => return Response::text(503, message),
            };
            if app.lifecycle_write_blocked.load(Ordering::SeqCst) {
                return Response::text(
                    503,
                    "provider lifecycle scheduler failed; writes are disabled",
                );
            }
            let blob_metadata = match fs::symlink_metadata(&path) {
                Ok(metadata) => Some(metadata),
                Err(error) if error.kind() == io::ErrorKind::NotFound => None,
                Err(_) => {
                    return Response::text(409, "stored blob bytes differ or are unavailable");
                }
            };
            if blob_metadata.is_some() {
                if read_bounded_single_link_file(&path, MAX_BLOB_BYTES, Some(request.body.len()))
                    .map_or(true, |bytes| bytes != request.body)
                {
                    return Response::text(409, "stored blob bytes differ or are unavailable");
                }
                let attribution = read_bounded_single_link_file(
                    &app.blob_metadata_path(id),
                    MAX_BLOB_ATTRIBUTION_BYTES,
                    None,
                )
                .ok()
                .and_then(|bytes| serde_json::from_slice::<BlobAttribution>(&bytes).ok());
                if attribution.is_none_or(|value| {
                    value.schema != "ion.provider-blob-attribution/0.1"
                        || value.blob_digest != id
                        || (value.provider_admission_id != "open"
                            && !safe_digest(&value.provider_admission_id))
                }) {
                    return Response::text(
                        503,
                        "stored blob attribution is unavailable or inconsistent",
                    );
                }
                return Response::json(
                    201,
                    &serde_json::json!({"blob_digest":id,"byte_length":request.body.len(),"transport_status":"provisional"}),
                );
            }
            let metadata_path = app.blob_metadata_path(id);
            match fs::symlink_metadata(&metadata_path) {
                Ok(_) => {
                    return Response::text(
                        503,
                        "stored blob attribution exists without its blob commit marker",
                    );
                }
                Err(error) if error.kind() == io::ErrorKind::NotFound => {}
                Err(_) => {
                    return Response::text(
                        503,
                        "stored blob attribution is unavailable or inconsistent",
                    );
                }
            }
            let mut usage = match admission {
                Some(credential) => match load_usage(app, credential) {
                    Ok(usage) => Some(usage),
                    Err(message) => return Response::text(503, &message),
                },
                None => None,
            };
            if admission
                .zip(usage.as_ref())
                .is_some_and(|(credential, usage)| {
                    !usage_allows(usage, credential, 0, 1, request.body.len() as u64)
                })
            {
                return Response::text(429, "Ion admission persistent write quota exceeded");
            }
            if count_digest_files(&app.root.join("blobs")).unwrap_or(usize::MAX) >= MAX_BLOBS {
                return Response::text(429, "blob quota exceeded");
            }
            let attribution = BlobAttribution {
                schema: "ion.provider-blob-attribution/0.1".to_owned(),
                blob_digest: id.to_owned(),
                provider_admission_id: admission
                    .map(|credential| credential.admission_id.clone())
                    .unwrap_or_else(|| "open".to_owned()),
            };
            let attribution_bytes =
                serde_json::to_vec(&attribution).expect("blob attribution serializable");
            let persisted_bytes = request.body.len().saturating_add(attribution_bytes.len()) as u64;
            let mut usage_reservation = None;
            if let (Some(credential), Some(usage)) = (admission, usage.as_mut()) {
                usage.blobs += 1;
                usage.write_bytes = usage.write_bytes.saturating_add(request.body.len() as u64);
                usage.updated_at_ms = now_ms();
                usage_reservation = match reserve_usage(app, credential, usage) {
                    Ok(reservation) => Some(reservation),
                    Err(_) => return Response::text(500, "Ion admission usage persistence failed"),
                };
            }
            if app
                .data_bytes()
                .unwrap_or(u64::MAX)
                .saturating_add(persisted_bytes)
                > MAX_DATA_BYTES
            {
                if let Some(reservation) = usage_reservation.take() {
                    rollback_usage(reservation);
                }
                return Response::text(429, "data quota exceeded");
            }
            let blobs_directory = path.parent().expect("blob path has parent");
            let mut attribution_committed = false;
            let mut blob_committed = false;
            let write_result = (|| -> io::Result<()> {
                atomic_write(&metadata_path, &attribution_bytes)?;
                attribution_committed = true;
                sync_directory(blobs_directory)?;
                // Exact blob bytes are the commit marker; public reads key only off this path.
                atomic_write(&path, &request.body)?;
                blob_committed = true;
                sync_directory(blobs_directory)
            })();
            if write_result.is_err() {
                // Once the blob path is installed, a failed directory sync leaves
                // durability ambiguous. Preserve both files and conservative usage.
                if !blob_committed {
                    let mut cleanup_durable = !attribution_committed;
                    if attribution_committed
                        && fs::remove_file(&metadata_path).is_ok()
                        && sync_directory(blobs_directory).is_ok()
                    {
                        cleanup_durable = true;
                    }
                    if cleanup_durable {
                        if let Some(reservation) = usage_reservation.take() {
                            rollback_usage(reservation);
                        }
                    }
                }
                return Response::text(500, "blob persistence failed");
            }
            Response::json(
                201,
                &serde_json::json!({"blob_digest":id,"byte_length":request.body.len(),"transport_status":"provisional"}),
            )
        }
        "GET" => match read_bounded_single_link_file(&path, MAX_BLOB_BYTES, None) {
            Ok(bytes) if hex::encode(Sha256::digest(&bytes)) == id => {
                Response::binary(200, "application/octet-stream", bytes)
            }
            Err(error) if error.kind() == io::ErrorKind::NotFound => {
                Response::text(404, "blob not found")
            }
            _ => Response::text(503, "stored blob bytes are unavailable or inconsistent"),
        },
        "HEAD" => match read_bounded_single_link_file(&path, MAX_BLOB_BYTES, None) {
            Ok(bytes) if hex::encode(Sha256::digest(&bytes)) == id => {
                let mut response = Response::binary(200, "application/octet-stream", vec![]);
                response
                    .extra
                    .push(("X-Ion-Blob-Length", bytes.len().to_string()));
                response
            }
            Err(error) if error.kind() == io::ErrorKind::NotFound => {
                Response::text(404, "blob not found")
            }
            _ => Response::text(503, "stored blob bytes are unavailable or inconsistent"),
        },
        _ => Response::text(404, "blob route not found"),
    }
}

fn sse_replay(app: &App) -> Response {
    let recent = app.recent.lock().expect("recent lock").clone();
    let (sender, receiver) = mpsc::sync_channel(1);
    let subscriber_id = app.next_subscriber_id.fetch_add(1, Ordering::Relaxed);
    {
        let mut subscribers = app.subscribers.lock().expect("subscriber lock");
        if subscribers.len() >= 64 {
            return Response::text(429, "subscription quota exceeded");
        }
        subscribers.push((subscriber_id, sender));
    }
    let mut body = String::from(": provisional subscription; event ids only\n\n");
    for id in recent.into_iter().take(MAX_REPLAY) {
        body.push_str("event: ion-event\ndata: ");
        body.push_str(
            &serde_json::json!({"event_id":id,"transport_status":"provisional"}).to_string(),
        );
        body.push_str("\n\n");
    }
    if let Ok(id) = receiver.recv_timeout(std::time::Duration::from_secs(25)) {
        body.push_str("event: ion-event\ndata: ");
        body.push_str(
            &serde_json::json!({"event_id":id,"transport_status":"provisional"}).to_string(),
        );
        body.push_str("\n\n");
    } else {
        body.push_str(": keepalive timeout; reconnect\n\n");
    }
    app.subscribers
        .lock()
        .expect("subscriber lock")
        .retain(|(id, _)| *id != subscriber_id);
    if app.namespace_transaction_blocked() {
        return Response::text(503, "provider namespace transaction recovery is required");
    }
    Response::binary(200, "text/event-stream; charset=utf-8", body.into_bytes())
}

fn continuity_v1_error(failure: ContinuityV1Failure) -> Response {
    Response::json(
        failure.status,
        &ContinuityV1ErrorBody {
            schema: "ion.continuity-error@1",
            code: failure.code,
        },
    )
}

fn valid_continuity_v1_request(request: &ContinuityV1ExportRequest) -> bool {
    valid_continuity_v1_request_shape(request) && !continuity_v1_has_unknown_profile(request)
}

fn valid_continuity_v1_request_shape(request: &ContinuityV1ExportRequest) -> bool {
    request.schema == "ion.continuity-export-request@1"
        && safe_digest(&request.anchor_identity_id)
        && (1..=32).contains(&request.seed_event_ids.len())
        && request.seed_event_ids.iter().all(|id| safe_digest(id))
        && strictly_sorted(&request.seed_event_ids)
        && request.reverse_lineage_event_ids.len() <= 64
        && request
            .reverse_lineage_event_ids
            .iter()
            .all(|id| safe_digest(id))
        && strictly_sorted(&request.reverse_lineage_event_ids)
        && !request.selected_profiles.is_empty()
        && request.selected_profiles.len() <= 2
        && strictly_sorted(&request.selected_profiles)
        && request.inline_blob_ids.len() <= 16
        && request.inline_blob_ids.iter().all(|id| safe_digest(id))
        && strictly_sorted(&request.inline_blob_ids)
}

fn continuity_v1_has_unknown_profile(request: &ContinuityV1ExportRequest) -> bool {
    request.selected_profiles.iter().any(|profile| {
        !matches!(
            profile.as_str(),
            CUSTODY_0_2_PROFILE | MODERATION_0_2_PROFILE
        )
    })
}

fn continuity_v1_inspection(
    event_id: &str,
    event_bytes: &[u8],
) -> Result<ContinuityV1ReferenceIndex, ContinuityV1Failure> {
    if event_id_from_complete_bytes(event_bytes)
        .map(|id| id.to_string())
        .as_deref()
        != Some(event_id)
    {
        return Err(ContinuityV1Failure::new("reference_inspection_failed"));
    }
    let label = format!("continuity-{event_id}");
    let inspected = inspect_profile_references(&label, event_bytes)
        .map_err(|_| ContinuityV1Failure::new("profile_version_unsupported"))?;
    let value = serde_json::to_value(inspected)
        .map_err(|_| ContinuityV1Failure::new("reference_inspection_failed"))?;
    let parsed: ContinuityV1ReferenceIndex = serde_json::from_value(value)
        .map_err(|_| ContinuityV1Failure::new("reference_inspection_failed"))?;
    if parsed.schema != "profile.inspect-references@1"
        || parsed.input_label != label
        || parsed.event_id != event_id
        || parsed.wire_version != "0.0"
        || parsed.authority != "not_evaluated"
    {
        return Err(ContinuityV1Failure::new("reference_inspection_failed"));
    }
    Ok(parsed)
}

#[derive(Clone)]
struct ContinuityV1MetadataEntry {
    profile: String,
    identity_id: String,
    inspection: ContinuityV1ReferenceIndex,
}

fn load_local_continuity_v1_event(
    app: &App,
    event_id: &str,
    missing_code: &'static str,
    metadata: &BTreeMap<String, ContinuityV1MetadataEntry>,
    unsupported_ids: &BTreeSet<String>,
    pool: &mut BTreeMap<String, ContinuityV1PoolEvent>,
) -> Result<(), ContinuityV1Failure> {
    if pool.contains_key(event_id) {
        return Ok(());
    }
    if unsupported_ids.contains(event_id) {
        return Err(ContinuityV1Failure::new("profile_version_unsupported"));
    }
    let cached = metadata
        .get(event_id)
        .ok_or_else(|| ContinuityV1Failure::new(missing_code))?;
    let bytes =
        fs::read(app.event_path(event_id)).map_err(|_| ContinuityV1Failure::new(missing_code))?;
    let inspection = continuity_v1_inspection(event_id, &bytes)?;
    let inspected_identity = inspection.issuer_identity_id.clone().unwrap_or_else(|| {
        identity_id_from_genesis(
            event_id_from_complete_bytes(&bytes).expect("inspected exact event"),
        )
        .to_string()
    });
    if cached.profile != inspection.profile
        || cached.identity_id != inspected_identity
        || serde_json::to_value(&cached.inspection).ok() != serde_json::to_value(&inspection).ok()
    {
        return Err(ContinuityV1Failure::new("metadata_upgrade_required"));
    }
    pool.insert(
        event_id.to_owned(),
        ContinuityV1PoolEvent {
            bytes,
            inspection,
            identity_id: cached.identity_id.clone(),
        },
    );
    Ok(())
}

fn continuity_v1_profile_selected(request: &ContinuityV1ExportRequest, profile: &str) -> bool {
    matches!(profile, CUSTODY_0_2_PROFILE | MODERATION_0_2_PROFILE)
        && request
            .selected_profiles
            .binary_search_by(|candidate| candidate.as_str().cmp(profile))
            .is_ok()
}

fn continuity_v1_recursive_relation(profile: &str, relation: &str) -> bool {
    match profile {
        CUSTODY_0_2_PROFILE => matches!(
            relation,
            "availability_request"
                | "audited_receipt"
                | "released_receipt"
                | "failed_audit"
                | "replacement_receipt"
                | "surviving_receipt"
        ),
        MODERATION_0_2_PROFILE => matches!(
            relation,
            "appealed_decision"
                | "attestation"
                | "policy"
                | "reviewed_appeal"
                | "reviewed_decision"
        ),
        _ => false,
    }
}

fn continuity_v1_leaf_relation(profile: &str, relation: &str) -> bool {
    matches!(
        (profile, relation),
        (CUSTODY_0_2_PROFILE, "requested_event_object")
            | (MODERATION_0_2_PROFILE, "classified_target")
            | (MODERATION_0_2_PROFILE, "decision_target")
    )
}

fn continuity_v1_reverse_relation(profile: &str, relation: &str) -> bool {
    continuity_v1_recursive_relation(profile, relation)
        || matches!(
            (profile, relation),
            (MODERATION_0_2_PROFILE, "classified_target")
                | (MODERATION_0_2_PROFILE, "decision_target")
        )
}

fn load_local_continuity_v1_pool(
    app: &App,
    request: &ContinuityV1ExportRequest,
    providers: &BTreeMap<(String, String), ContinuityV1ProviderEntry>,
) -> Result<BTreeMap<String, ContinuityV1PoolEvent>, ContinuityV1Failure> {
    let mut metadata = BTreeMap::new();
    let mut unsupported_ids = BTreeSet::new();
    for event_id in app
        .event_ids()
        .map_err(|_| ContinuityV1Failure::new("evidence_incomplete"))?
    {
        let path = app.metadata_path(&event_id);
        if fs::metadata(&path)
            .map_err(|_| ContinuityV1Failure::new("metadata_upgrade_required"))?
            .len()
            > 262_144
        {
            return Err(ContinuityV1Failure::new("metadata_upgrade_required"));
        }
        let raw =
            fs::read(path).map_err(|_| ContinuityV1Failure::new("metadata_upgrade_required"))?;
        let value: EventMetadata = serde_json::from_slice(&raw)
            .map_err(|_| ContinuityV1Failure::new("metadata_upgrade_required"))?;
        if !valid_event_metadata(&value) {
            return Err(ContinuityV1Failure::new("metadata_upgrade_required"));
        }
        if is_dev_namespace_profile(&value.profile) {
            unsupported_ids.insert(event_id);
            continue;
        }
        if value.schema.as_deref() != Some("ion.provider-event-metadata@3")
            || value.event_id.as_deref() != Some(&event_id)
        {
            return Err(ContinuityV1Failure::new("metadata_upgrade_required"));
        }
        let inspection: ContinuityV1ReferenceIndex = serde_json::from_value(
            value
                .reference_index
                .ok_or_else(|| ContinuityV1Failure::new("metadata_upgrade_required"))?,
        )
        .map_err(|_| ContinuityV1Failure::new("metadata_upgrade_required"))?;
        if inspection.event_id != event_id {
            return Err(ContinuityV1Failure::new("metadata_upgrade_required"));
        }
        metadata.insert(
            event_id,
            ContinuityV1MetadataEntry {
                profile: value.profile,
                identity_id: value.identity_id,
                inspection,
            },
        );
    }

    let mut pool = BTreeMap::new();
    let mut semantic: BTreeSet<String> = request.seed_event_ids.iter().cloned().collect();
    let mut reverse_remaining: BTreeSet<String> =
        request.reverse_lineage_event_ids.iter().cloned().collect();
    let mut processed = BTreeSet::new();
    let mut requested_subject_ids = BTreeSet::new();
    for event_id in semantic.iter().chain(reverse_remaining.iter()) {
        load_local_continuity_v1_event(
            app,
            event_id,
            "event_unavailable",
            &metadata,
            &unsupported_ids,
            &mut pool,
        )?;
        if !continuity_v1_profile_selected(request, &pool[event_id].inspection.profile) {
            return Err(ContinuityV1Failure::new("profile_version_unsupported"));
        }
    }
    loop {
        let pending: Vec<_> = semantic.difference(&processed).cloned().collect();
        for event_id in pending {
            processed.insert(event_id.clone());
            let inspection = pool[&event_id].inspection.clone();
            if !continuity_v1_profile_selected(request, &inspection.profile) {
                return Err(ContinuityV1Failure::new("profile_version_unsupported"));
            }
            for reference in inspection.semantic_event_refs {
                if continuity_v1_leaf_relation(&inspection.profile, &reference.relation) {
                    requested_subject_ids.insert(reference.event_id);
                    continue;
                }
                if !continuity_v1_recursive_relation(&inspection.profile, &reference.relation) {
                    return Err(ContinuityV1Failure::new("reference_inspection_failed"));
                }
                load_local_continuity_v1_event(
                    app,
                    &reference.event_id,
                    "evidence_incomplete",
                    &metadata,
                    &unsupported_ids,
                    &mut pool,
                )?;
                if pool[&reference.event_id].inspection.profile != inspection.profile {
                    return Err(ContinuityV1Failure::new("profile_version_unsupported"));
                }
                semantic.insert(reference.event_id);
            }
        }
        let mut admitted = Vec::new();
        for candidate_id in &reverse_remaining {
            let candidate_profile = &pool[candidate_id].inspection.profile;
            if pool[candidate_id]
                .inspection
                .semantic_event_refs
                .iter()
                .any(|reference| {
                    continuity_v1_reverse_relation(candidate_profile, &reference.relation)
                        && semantic.contains(&reference.event_id)
                        && pool
                            .get(&reference.event_id)
                            .is_some_and(|target| target.inspection.profile == *candidate_profile)
                })
            {
                admitted.push(candidate_id.clone());
            }
        }
        for candidate_id in admitted {
            reverse_remaining.remove(&candidate_id);
            semantic.insert(candidate_id);
        }
        if semantic.is_subset(&processed) {
            break;
        }
    }
    if !reverse_remaining.is_empty() {
        return Err(ContinuityV1Failure::new("reverse_lineage_unconnected"));
    }

    let signer_pairs: BTreeSet<_> = semantic
        .iter()
        .map(|event_id| &pool[event_id].inspection)
        .map(|inspection| {
            Ok((
                inspection.profile.clone(),
                inspection
                    .issuer_identity_id
                    .clone()
                    .ok_or_else(|| ContinuityV1Failure::new("evidence_incomplete"))?,
                inspection
                    .signing_key_id
                    .clone()
                    .ok_or_else(|| ContinuityV1Failure::new("evidence_incomplete"))?,
            ))
        })
        .collect::<Result<_, ContinuityV1Failure>>()?;
    let witness_ids: Vec<_> = metadata
        .iter()
        .filter(|(_, entry)| continuity_v1_profile_selected(request, &entry.profile))
        .filter(|(_, entry)| {
            entry
                .inspection
                .issuer_identity_id
                .as_ref()
                .zip(entry.inspection.signing_key_id.as_ref())
                .is_some_and(|(identity, key)| {
                    signer_pairs.contains(&(entry.profile.clone(), identity.clone(), key.clone()))
                })
        })
        .map(|(event_id, _)| event_id.clone())
        .collect();
    for event_id in witness_ids {
        load_local_continuity_v1_event(
            app,
            &event_id,
            "evidence_incomplete",
            &metadata,
            &unsupported_ids,
            &mut pool,
        )?;
    }

    let mut involved_identities: BTreeSet<_> = semantic
        .iter()
        .map(|event_id| pool[event_id].identity_id.clone())
        .collect();
    let provider_keys: BTreeSet<_> = pool
        .values()
        .filter(|event| {
            event.inspection.profile == CUSTODY_0_2_PROFILE
                && event
                    .inspection
                    .issuer_identity_id
                    .as_ref()
                    .zip(event.inspection.signing_key_id.as_ref())
                    .is_some_and(|(identity, key)| {
                        signer_pairs.contains(&(
                            CUSTODY_0_2_PROFILE.to_owned(),
                            identity.clone(),
                            key.clone(),
                        ))
                    })
        })
        .flat_map(|event| &event.inspection.provider_refs)
        .filter_map(|reference| {
            reference
                .manifest_id
                .as_ref()
                .map(|manifest| (reference.provider_id.clone(), manifest.clone()))
        })
        .collect();
    let mut provider_genesis_ids = BTreeSet::new();
    for key in provider_keys {
        let provider = providers
            .get(&key)
            .ok_or_else(|| ContinuityV1Failure::new("provider_evidence_invalid_or_conflicting"))?;
        involved_identities.insert(provider.service_identity_id.clone());
        provider_genesis_ids.insert(provider.genesis_event_id.clone());
    }
    for event_id in requested_subject_ids {
        if provider_genesis_ids.contains(&event_id) {
            continue;
        }
        load_local_continuity_v1_event(
            app,
            &event_id,
            "evidence_incomplete",
            &metadata,
            &unsupported_ids,
            &mut pool,
        )?;
    }
    let core_ids: Vec<_> = metadata
        .iter()
        .filter(|(_, entry)| {
            matches!(entry.profile.as_str(), CORE_0_0_PROFILE | CORE_0_1_PROFILE)
                && involved_identities.contains(&entry.identity_id)
        })
        .map(|(event_id, _)| event_id.clone())
        .collect();
    if core_ids.len() > 1_024 {
        return Err(ContinuityV1Failure::new("closure_bound_exceeded"));
    }
    for event_id in core_ids {
        load_local_continuity_v1_event(
            app,
            &event_id,
            "evidence_incomplete",
            &metadata,
            &unsupported_ids,
            &mut pool,
        )?;
    }
    if pool.len() > 1_344 {
        return Err(ContinuityV1Failure::new("closure_bound_exceeded"));
    }
    Ok(pool)
}

#[derive(Clone)]
struct ContinuityV1ProviderEntry {
    record: ContinuityV1ProviderBinding,
    owned: OwnedCustodyProviderEvidence,
    service_identity_id: String,
    genesis_event_id: String,
}

fn continuity_v1_provider_entry(
    record: ContinuityV1ProviderBinding,
) -> Result<ContinuityV1ProviderEntry, ContinuityV1Failure> {
    if !safe_digest(&record.provider_id)
        || !safe_digest(&record.manifest_id)
        || record.signed_manifest_payload_hex.is_empty()
        || record.signed_manifest_payload_hex.len() > 64 * 1024 * 2
        || !is_lower_hex(&record.signed_manifest_payload_hex)
        || record.manifest_signature_hex.len() != 128
        || !is_lower_hex(&record.manifest_signature_hex)
        || record.identity_genesis_cbor_hex.is_empty()
        || record.identity_genesis_cbor_hex.len() > MAX_EVENT_BYTES * 2
        || !is_lower_hex(&record.identity_genesis_cbor_hex)
    {
        return Err(ContinuityV1Failure::new(
            "provider_evidence_invalid_or_conflicting",
        ));
    }
    let payload = hex::decode(&record.signed_manifest_payload_hex)
        .map_err(|_| ContinuityV1Failure::new("provider_evidence_invalid_or_conflicting"))?;
    let body: SourceManifestBody = serde_json::from_slice(&payload)
        .map_err(|_| ContinuityV1Failure::new("provider_evidence_invalid_or_conflicting"))?;
    let manifest = SourceManifestEnvelope {
        body,
        signed_payload_hex: record.signed_manifest_payload_hex.clone(),
        signature_hex: record.manifest_signature_hex.clone(),
    };
    let evidence = CustodyServiceEvidence {
        schema: CUSTODY_SERVICE_SCHEMA.to_owned(),
        provider_id: record.provider_id.clone(),
        manifest,
        identity_genesis_cbor_hex: record.identity_genesis_cbor_hex.clone(),
    };
    let owned = owned_custody_provider_evidence(&evidence)
        .map_err(|_| ContinuityV1Failure::new("provider_evidence_invalid_or_conflicting"))?;
    if owned.provider_id.to_string() != record.provider_id
        || owned.manifest_id.to_string() != record.manifest_id
    {
        return Err(ContinuityV1Failure::new(
            "provider_evidence_invalid_or_conflicting",
        ));
    }
    let genesis_id = event_id_from_complete_bytes(&owned.genesis_bytes)
        .ok_or_else(|| ContinuityV1Failure::new("provider_evidence_invalid_or_conflicting"))?;
    Ok(ContinuityV1ProviderEntry {
        service_identity_id: identity_id_from_genesis(genesis_id).to_string(),
        genesis_event_id: genesis_id.to_string(),
        record,
        owned,
    })
}

fn load_local_continuity_v1_providers(
    app: &App,
) -> Result<BTreeMap<(String, String), ContinuityV1ProviderEntry>, ContinuityV1Failure> {
    let mut providers = BTreeMap::new();
    let directory = app.root.join("custody/providers");
    for entry in fs::read_dir(directory)
        .map_err(|_| ContinuityV1Failure::new("provider_evidence_invalid_or_conflicting"))?
    {
        let entry = entry
            .map_err(|_| ContinuityV1Failure::new("provider_evidence_invalid_or_conflicting"))?;
        if !entry
            .file_type()
            .map_err(|_| ContinuityV1Failure::new("provider_evidence_invalid_or_conflicting"))?
            .is_file()
        {
            continue;
        }
        let file_name = entry.file_name();
        let Some(manifest_id) = file_name
            .to_str()
            .and_then(|name| name.strip_suffix(".json"))
            .filter(|id| safe_digest(id))
        else {
            continue;
        };
        let evidence: CustodyServiceEvidence =
            serde_json::from_slice(&fs::read(entry.path()).map_err(|_| {
                ContinuityV1Failure::new("provider_evidence_invalid_or_conflicting")
            })?)
            .map_err(|_| ContinuityV1Failure::new("provider_evidence_invalid_or_conflicting"))?;
        let owned = owned_custody_provider_evidence(&evidence)
            .map_err(|_| ContinuityV1Failure::new("provider_evidence_invalid_or_conflicting"))?;
        if owned.manifest_id.to_string() != manifest_id {
            return Err(ContinuityV1Failure::new(
                "provider_evidence_invalid_or_conflicting",
            ));
        }
        let record = ContinuityV1ProviderBinding {
            provider_id: owned.provider_id.to_string(),
            manifest_id: owned.manifest_id.to_string(),
            signed_manifest_payload_hex: hex::encode(&owned.manifest_payload),
            manifest_signature_hex: hex::encode(owned.manifest_signature),
            identity_genesis_cbor_hex: hex::encode(&owned.genesis_bytes),
        };
        let provider = continuity_v1_provider_entry(record)?;
        let key = (
            provider.record.provider_id.clone(),
            provider.record.manifest_id.clone(),
        );
        if providers.insert(key, provider).is_some() {
            return Err(ContinuityV1Failure::new(
                "provider_evidence_invalid_or_conflicting",
            ));
        }
    }
    Ok(providers)
}

fn continuity_v1_resolve_object(
    event_id: &str,
    pool: &BTreeMap<String, ContinuityV1PoolEvent>,
    visiting: &mut BTreeSet<String>,
) -> Result<Option<(String, String, u64)>, ContinuityV1Failure> {
    if !visiting.insert(event_id.to_owned()) {
        return Err(ContinuityV1Failure::new("evidence_incomplete"));
    }
    let event = pool
        .get(event_id)
        .ok_or_else(|| ContinuityV1Failure::new("evidence_incomplete"))?;
    let mut resolved = None;
    for object in &event.inspection.object_refs {
        if matches!(object.object_kind.as_str(), "event" | "blob") {
            let length = object
                .byte_length
                .ok_or_else(|| ContinuityV1Failure::new("evidence_incomplete"))?;
            let candidate = (object.object_kind.clone(), object.object_id.clone(), length);
            if resolved
                .as_ref()
                .is_some_and(|existing| existing != &candidate)
            {
                return Err(ContinuityV1Failure::new("evidence_incomplete"));
            }
            resolved = Some(candidate);
        }
    }
    if resolved.is_none() {
        for reference in &event.inspection.semantic_event_refs {
            let candidate = continuity_v1_resolve_object(&reference.event_id, pool, visiting)?;
            if let Some(candidate) = candidate {
                if resolved
                    .as_ref()
                    .is_some_and(|existing| existing != &candidate)
                {
                    return Err(ContinuityV1Failure::new("evidence_incomplete"));
                }
                resolved = Some(candidate);
            }
        }
    }
    visiting.remove(event_id);
    Ok(resolved)
}

fn build_custody_continuity_v1_closure(
    request: &ContinuityV1ExportRequest,
    pool: &BTreeMap<String, ContinuityV1PoolEvent>,
    available_providers: &BTreeMap<(String, String), ContinuityV1ProviderEntry>,
    local_blob_root: Option<&Path>,
    imported_blobs: Option<&BTreeMap<String, ContinuityV1Blob>>,
) -> Result<ContinuityV1Closure, ContinuityV1Failure> {
    if !valid_continuity_v1_request(request) {
        return Err(ContinuityV1Failure::status("request_invalid", 400));
    }
    if request.selected_profiles != [CUSTODY_0_2_PROFILE] {
        return Err(ContinuityV1Failure::new("profile_version_unsupported"));
    }
    let reverse_relations = [
        "audited_receipt",
        "availability_request",
        "failed_audit",
        "released_receipt",
        "replacement_receipt",
        "surviving_receipt",
    ];
    let mut semantic: BTreeSet<String> = request.seed_event_ids.iter().cloned().collect();
    let mut reverse_remaining: BTreeSet<String> =
        request.reverse_lineage_event_ids.iter().cloned().collect();
    let mut referenced_subjects = BTreeSet::new();
    for seed in &semantic {
        let event = pool
            .get(seed)
            .ok_or_else(|| ContinuityV1Failure::new("event_unavailable"))?;
        if event.inspection.profile != CUSTODY_0_2_PROFILE {
            return Err(ContinuityV1Failure::new("profile_version_unsupported"));
        }
    }
    loop {
        let before = (
            semantic.len(),
            reverse_remaining.len(),
            referenced_subjects.len(),
        );
        for event_id in semantic.clone() {
            let event = pool
                .get(&event_id)
                .ok_or_else(|| ContinuityV1Failure::new("evidence_incomplete"))?;
            if event.inspection.profile != CUSTODY_0_2_PROFILE {
                return Err(ContinuityV1Failure::new("profile_version_unsupported"));
            }
            for reference in &event.inspection.semantic_event_refs {
                if reference.relation == "requested_event_object" {
                    if let Some(referenced) = pool.get(&reference.event_id) {
                        if !matches!(
                            referenced.inspection.profile.as_str(),
                            CORE_0_0_PROFILE
                                | CORE_0_1_PROFILE
                                | CUSTODY_0_2_PROFILE
                                | "ion.moderation@0.2"
                        ) {
                            return Err(ContinuityV1Failure::new("profile_version_unsupported"));
                        }
                    }
                    referenced_subjects.insert(reference.event_id.clone());
                } else {
                    let referenced = pool
                        .get(&reference.event_id)
                        .ok_or_else(|| ContinuityV1Failure::new("evidence_incomplete"))?;
                    if referenced.inspection.profile != CUSTODY_0_2_PROFILE {
                        return Err(ContinuityV1Failure::new("profile_version_unsupported"));
                    }
                    semantic.insert(reference.event_id.clone());
                }
            }
        }
        for candidate_id in reverse_remaining.clone() {
            let candidate = pool
                .get(&candidate_id)
                .ok_or_else(|| ContinuityV1Failure::new("event_unavailable"))?;
            if candidate.inspection.profile != CUSTODY_0_2_PROFILE {
                return Err(ContinuityV1Failure::new("profile_version_unsupported"));
            }
            if candidate
                .inspection
                .semantic_event_refs
                .iter()
                .any(|reference| {
                    reverse_relations.contains(&reference.relation.as_str())
                        && semantic.contains(&reference.event_id)
                })
            {
                semantic.insert(candidate_id.clone());
                reverse_remaining.remove(&candidate_id);
            }
        }
        if before
            == (
                semantic.len(),
                reverse_remaining.len(),
                referenced_subjects.len(),
            )
        {
            break;
        }
    }
    if !reverse_remaining.is_empty() {
        return Err(ContinuityV1Failure::new("reverse_lineage_unconnected"));
    }

    let mut signer_pairs = BTreeSet::new();
    let mut involved_identities = BTreeSet::new();
    for event_id in &semantic {
        let inspection = &pool[event_id].inspection;
        let identity = inspection
            .issuer_identity_id
            .as_ref()
            .ok_or_else(|| ContinuityV1Failure::new("evidence_incomplete"))?;
        let key = inspection
            .signing_key_id
            .as_ref()
            .ok_or_else(|| ContinuityV1Failure::new("evidence_incomplete"))?;
        signer_pairs.insert((identity.clone(), key.clone()));
        involved_identities.insert(identity.clone());
    }
    let mut chain_witnesses = BTreeSet::new();
    for (identity, key) in &signer_pairs {
        let group: Vec<_> = pool
            .iter()
            .filter(|(_, event)| {
                event.inspection.profile == CUSTODY_0_2_PROFILE
                    && event.inspection.issuer_identity_id.as_ref() == Some(identity)
                    && event.inspection.signing_key_id.as_ref() == Some(key)
            })
            .map(|(id, _)| id.clone())
            .collect();
        if group.is_empty() {
            return Err(ContinuityV1Failure::new("evidence_incomplete"));
        }
        for event_id in group {
            if !semantic.contains(&event_id) {
                chain_witnesses.insert(event_id);
            }
        }
    }

    let mut provider_keys = BTreeSet::new();
    for event_id in semantic.iter().chain(chain_witnesses.iter()) {
        let inspection = &pool[event_id].inspection;
        for reference in &inspection.provider_refs {
            if let Some(manifest_id) = &reference.manifest_id {
                provider_keys.insert((reference.provider_id.clone(), manifest_id.clone()));
                continue;
            }
            let failure = || {
                ContinuityV1Failure::new(if semantic.contains(event_id) {
                    "evidence_incomplete"
                } else {
                    "checkpoint_required"
                })
            };
            if reference.relation != "audited_custodian" {
                return Err(failure());
            }
            let mut audited_receipts = inspection
                .semantic_event_refs
                .iter()
                .filter(|candidate| candidate.relation == "audited_receipt");
            let audited_receipt = audited_receipts.next().ok_or_else(failure)?;
            if audited_receipts.next().is_some() {
                return Err(failure());
            }
            let receipt = pool.get(&audited_receipt.event_id).ok_or_else(failure)?;
            let mut receipt_providers =
                receipt.inspection.provider_refs.iter().filter(|candidate| {
                    candidate.relation == "receipt_provider"
                        && candidate.provider_id == reference.provider_id
                        && candidate.manifest_id.is_some()
                });
            let receipt_provider = receipt_providers.next().ok_or_else(failure)?;
            if receipt_providers.next().is_some() {
                return Err(failure());
            }
            provider_keys.insert((
                receipt_provider.provider_id.clone(),
                receipt_provider.manifest_id.clone().expect("filtered"),
            ));
        }
    }
    if provider_keys.len() > 32 {
        return Err(ContinuityV1Failure::new("closure_bound_exceeded"));
    }
    let mut selected_providers = Vec::new();
    let mut provider_genesis_ids = BTreeSet::new();
    for key in &provider_keys {
        let provider = available_providers
            .get(key)
            .ok_or_else(|| ContinuityV1Failure::new("provider_evidence_invalid_or_conflicting"))?;
        involved_identities.insert(provider.service_identity_id.clone());
        provider_genesis_ids.insert(provider.genesis_event_id.clone());
        selected_providers.push(provider.clone());
    }
    for event_id in &referenced_subjects {
        if let Some(event) = pool.get(event_id) {
            if provider_genesis_ids.contains(event_id)
                && selected_providers.iter().any(|provider| {
                    provider.genesis_event_id == *event_id
                        && provider.owned.genesis_bytes != event.bytes
                })
            {
                return Err(ContinuityV1Failure::new(
                    "provider_evidence_invalid_or_conflicting",
                ));
            }
        } else if !provider_genesis_ids.contains(event_id) {
            return Err(ContinuityV1Failure::new("evidence_incomplete"));
        }
    }

    for (identity, key) in &signer_pairs {
        for (event_id, event) in pool.iter().filter(|(_, event)| {
            event.inspection.profile == CUSTODY_0_2_PROFILE
                && event.inspection.issuer_identity_id.as_ref() == Some(identity)
                && event.inspection.signing_key_id.as_ref() == Some(key)
        }) {
            let sequence = event.inspection.signer_sequence;
            match &event.inspection.signer_predecessor_event_id {
                None if sequence == 0 => {}
                Some(previous) if sequence > 0 => {
                    if let Some(parent) = pool.get(previous) {
                        if parent.inspection.profile != CUSTODY_0_2_PROFILE
                            || parent.inspection.issuer_identity_id.as_ref() != Some(identity)
                            || parent.inspection.signing_key_id.as_ref() != Some(key)
                            || parent.inspection.signer_sequence.checked_add(1) != Some(sequence)
                        {
                            return Err(ContinuityV1Failure::new("evidence_incomplete"));
                        }
                    } else if sequence != 1 || !provider_genesis_ids.contains(previous) {
                        return Err(ContinuityV1Failure::new("evidence_incomplete"));
                    }
                }
                _ => return Err(ContinuityV1Failure::new("evidence_incomplete")),
            }
            if event_id
                == event
                    .inspection
                    .signer_predecessor_event_id
                    .as_deref()
                    .unwrap_or("")
            {
                return Err(ContinuityV1Failure::new("evidence_incomplete"));
            }
        }
    }

    let mut core_authority = BTreeSet::new();
    for (event_id, event) in pool {
        if matches!(
            event.inspection.profile.as_str(),
            CORE_0_0_PROFILE | CORE_0_1_PROFILE
        ) && involved_identities.contains(&event.identity_id)
            && !provider_genesis_ids.contains(event_id)
        {
            core_authority.insert(event_id.clone());
        }
    }
    for event_id in semantic.iter().chain(chain_witnesses.iter()) {
        for proof in &pool[event_id].inspection.capability_proof_event_ids {
            if !core_authority.contains(proof) {
                return Err(ContinuityV1Failure::new("evidence_incomplete"));
            }
        }
    }
    let mut bounded_core_ids = core_authority.clone();
    bounded_core_ids.extend(provider_genesis_ids.iter().cloned());
    bounded_core_ids.extend(referenced_subjects.iter().filter_map(|event_id| {
        pool.get(event_id)
            .filter(|event| {
                matches!(
                    event.inspection.profile.as_str(),
                    CORE_0_0_PROFILE | CORE_0_1_PROFILE
                )
            })
            .map(|_| event_id.clone())
    }));
    let non_core_ids: BTreeSet<_> = semantic
        .iter()
        .chain(chain_witnesses.iter())
        .chain(referenced_subjects.iter())
        .filter(|id| {
            pool.get(*id).is_some_and(|event| {
                !matches!(
                    event.inspection.profile.as_str(),
                    CORE_0_0_PROFILE | CORE_0_1_PROFILE
                )
            })
        })
        .cloned()
        .collect();
    let non_core_bytes = non_core_ids
        .iter()
        .try_fold(0usize, |total, id| total.checked_add(pool[id].bytes.len()));
    let core_bytes = bounded_core_ids.iter().try_fold(0usize, |total, id| {
        let byte_length = pool.get(id).map(|event| event.bytes.len()).or_else(|| {
            selected_providers
                .iter()
                .find(|provider| provider.genesis_event_id == *id)
                .map(|provider| provider.owned.genesis_bytes.len())
        })?;
        total.checked_add(byte_length)
    });
    if non_core_ids.len() > 256
        || non_core_bytes.is_none_or(|bytes| bytes > 2 * 1024 * 1024)
        || bounded_core_ids.len() > 1_024
        || core_bytes.is_none_or(|bytes| bytes > 16 * 1024 * 1024)
    {
        return Err(ContinuityV1Failure::new("closure_bound_exceeded"));
    }

    let mut section_objects = BTreeMap::<(u8, String), ContinuityV1SectionObjectReference>::new();
    for event_id in &semantic {
        let inspection = &pool[event_id].inspection;
        for object in &inspection.object_refs {
            let resolved = match object.object_kind.as_str() {
                "event" | "blob" => Some((
                    object.object_kind.clone(),
                    object.object_id.clone(),
                    object
                        .byte_length
                        .ok_or_else(|| ContinuityV1Failure::new("evidence_incomplete"))?,
                )),
                "dependency_typed" => {
                    continuity_v1_resolve_object(event_id, pool, &mut BTreeSet::new())?
                }
                _ => return Err(ContinuityV1Failure::new("evidence_incomplete")),
            }
            .ok_or_else(|| ContinuityV1Failure::new("evidence_incomplete"))?;
            if resolved.1 != object.object_id
                || object
                    .byte_length
                    .is_some_and(|length| length != resolved.2)
            {
                return Err(ContinuityV1Failure::new("evidence_incomplete"));
            }
            if resolved.0 == "event" {
                let exact_length = pool
                    .get(&resolved.1)
                    .map(|event| event.bytes.len() as u64)
                    .or_else(|| {
                        selected_providers
                            .iter()
                            .find(|provider| provider.genesis_event_id == resolved.1)
                            .map(|provider| provider.owned.genesis_bytes.len() as u64)
                    })
                    .ok_or_else(|| ContinuityV1Failure::new("evidence_incomplete"))?;
                if exact_length != resolved.2 {
                    return Err(ContinuityV1Failure::new("evidence_incomplete"));
                }
            }
            let order = if resolved.0 == "event" { 0 } else { 1 };
            let record = ContinuityV1SectionObjectReference {
                object_kind: resolved.0,
                object_id: resolved.1.clone(),
                byte_length: resolved.2,
            };
            if section_objects
                .insert((order, resolved.1), record)
                .is_some_and(|old| old.byte_length != resolved.2)
            {
                return Err(ContinuityV1Failure::new("evidence_incomplete"));
            }
        }
    }
    if section_objects.len() > 256 {
        return Err(ContinuityV1Failure::new("closure_bound_exceeded"));
    }
    for object in section_objects
        .values()
        .filter(|object| object.object_kind == "event")
    {
        if !referenced_subjects.contains(&object.object_id) {
            return Err(ContinuityV1Failure::new("evidence_incomplete"));
        }
    }

    let blob_objects: BTreeMap<_, _> = section_objects
        .values()
        .filter(|object| object.object_kind == "blob")
        .map(|object| (object.object_id.clone(), object.byte_length))
        .collect();
    if request
        .inline_blob_ids
        .iter()
        .any(|id| !blob_objects.contains_key(id))
    {
        return Err(ContinuityV1Failure::new("blob_invalid_or_unavailable"));
    }
    let mut blobs = Vec::new();
    let mut inline_total = 0usize;
    for (blob_id, byte_length) in &blob_objects {
        if *byte_length == 0 || *byte_length > MAX_BLOB_BYTES as u64 {
            return Err(ContinuityV1Failure::new("blob_invalid_or_unavailable"));
        }
        let record = if let Some(records) = imported_blobs {
            let value = records
                .get(blob_id)
                .ok_or_else(|| ContinuityV1Failure::new("blob_invalid_or_unavailable"))?
                .clone();
            if value.byte_length != *byte_length
                || !matches!(
                    value.mode.as_str(),
                    "referenced_only" | "inline_exact" | "unavailable_at_export"
                )
                || (request.inline_blob_ids.binary_search(blob_id).is_err()
                    && value.mode == "inline_exact")
                || (request.inline_blob_ids.binary_search(blob_id).is_ok()
                    && !matches!(
                        value.mode.as_str(),
                        "inline_exact" | "unavailable_at_export"
                    ))
                || (value.mode == "inline_exact") != value.bytes_hex.is_some()
            {
                return Err(ContinuityV1Failure::new("blob_invalid_or_unavailable"));
            }
            if let Some(encoded) = &value.bytes_hex {
                if encoded.len() > MAX_BLOB_BYTES * 2 || !is_lower_hex(encoded) {
                    return Err(ContinuityV1Failure::new("blob_invalid_or_unavailable"));
                }
                let bytes = hex::decode(encoded)
                    .map_err(|_| ContinuityV1Failure::new("blob_invalid_or_unavailable"))?;
                if bytes.len() as u64 != *byte_length
                    || hex::encode(Sha256::digest(&bytes)) != *blob_id
                {
                    return Err(ContinuityV1Failure::new("blob_invalid_or_unavailable"));
                }
                inline_total = inline_total
                    .checked_add(bytes.len())
                    .ok_or_else(|| ContinuityV1Failure::new("closure_bound_exceeded"))?;
            }
            value
        } else {
            let path = local_blob_root
                .ok_or_else(|| ContinuityV1Failure::new("blob_invalid_or_unavailable"))?
                .join(blob_id);
            let local = fs::read(path).ok();
            if request.inline_blob_ids.binary_search(blob_id).is_ok() {
                match local {
                    Some(bytes) => {
                        if bytes.len() as u64 != *byte_length
                            || hex::encode(Sha256::digest(&bytes)) != *blob_id
                        {
                            return Err(ContinuityV1Failure::new("blob_invalid_or_unavailable"));
                        }
                        inline_total = inline_total
                            .checked_add(bytes.len())
                            .ok_or_else(|| ContinuityV1Failure::new("closure_bound_exceeded"))?;
                        ContinuityV1Blob {
                            blob_id: blob_id.clone(),
                            byte_length: *byte_length,
                            mode: "inline_exact".to_owned(),
                            bytes_hex: Some(hex::encode(bytes)),
                        }
                    }
                    None => ContinuityV1Blob {
                        blob_id: blob_id.clone(),
                        byte_length: *byte_length,
                        mode: "unavailable_at_export".to_owned(),
                        bytes_hex: None,
                    },
                }
            } else {
                ContinuityV1Blob {
                    blob_id: blob_id.clone(),
                    byte_length: *byte_length,
                    mode: if local.is_some() {
                        "referenced_only"
                    } else {
                        "unavailable_at_export"
                    }
                    .to_owned(),
                    bytes_hex: None,
                }
            }
        };
        blobs.push(record);
    }
    if inline_total > 10 * 1024 * 1024 {
        return Err(ContinuityV1Failure::new("closure_bound_exceeded"));
    }
    if imported_blobs.is_some_and(|records| records.len() != blobs.len()) {
        return Err(ContinuityV1Failure::new("reconstruction_mismatch"));
    }

    let mut core_inputs = BTreeMap::<String, Vec<u8>>::new();
    for event_id in &core_authority {
        core_inputs.insert(event_id.clone(), pool[event_id].bytes.clone());
    }
    for provider in &selected_providers {
        core_inputs.insert(
            provider.genesis_event_id.clone(),
            provider.owned.genesis_bytes.clone(),
        );
    }
    let core_evidence: Vec<_> = core_inputs
        .iter()
        .map(|(label, bytes)| Core01Evidence { label, bytes })
        .collect();
    let core_reconstruction = reconstruct_core_0_1(&core_evidence, &[], &[])
        .map_err(|_| ContinuityV1Failure::new("reconstruction_mismatch"))?;
    for event_id in &core_authority {
        let result = core_reconstruction
            .event_results
            .iter()
            .find(|result| result.event_id.map(|id| id.to_string()).as_ref() == Some(event_id))
            .ok_or_else(|| ContinuityV1Failure::new("reconstruction_mismatch"))?;
        if result.identity_id.is_none()
            || result.kind.is_none()
            || matches!(
                result.disposition,
                Disposition::Reject | Disposition::RejectUnsupported
            )
            || !result.missing_dependencies.is_empty()
        {
            return Err(ContinuityV1Failure::new("evidence_incomplete"));
        }
    }
    let custody_ids: BTreeSet<_> = semantic
        .iter()
        .chain(chain_witnesses.iter())
        .cloned()
        .collect();
    let custody_evidence: Vec<_> = custody_ids
        .iter()
        .map(|id| Custody02Evidence {
            label: id,
            bytes: pool[id].bytes.as_slice(),
        })
        .collect();
    let provider_evidence: Vec<_> = selected_providers
        .iter()
        .map(|provider| provider.owned.as_binding())
        .collect();
    let reconstruction =
        reconstruct_custody_0_2(&custody_evidence, &core_evidence, &provider_evidence)
            .map_err(|_| ContinuityV1Failure::new("reconstruction_mismatch"))?;
    for event_id in &semantic {
        let result = reconstruction
            .event_results
            .iter()
            .find(|result| result.event_id.map(|id| id.to_string()).as_ref() == Some(event_id))
            .ok_or_else(|| ContinuityV1Failure::new("reconstruction_mismatch"))?;
        if matches!(
            result.disposition,
            Disposition::Reject | Disposition::RejectUnsupported
        ) || !result.missing_dependencies.is_empty()
        {
            return Err(ContinuityV1Failure::new("evidence_incomplete"));
        }
    }
    for event_id in &chain_witnesses {
        let result = reconstruction
            .event_results
            .iter()
            .find(|result| result.event_id.map(|id| id.to_string()).as_ref() == Some(event_id))
            .ok_or_else(|| ContinuityV1Failure::new("reconstruction_mismatch"))?;
        if matches!(
            result.disposition,
            Disposition::Reject | Disposition::RejectUnsupported
        ) || !result.missing_dependencies.is_empty()
        {
            return Err(ContinuityV1Failure::new("checkpoint_required"));
        }
    }

    let mut roles = BTreeMap::<String, &'static str>::new();
    for event_id in &referenced_subjects {
        if !provider_genesis_ids.contains(event_id) {
            roles.insert(event_id.clone(), "referenced_subject");
        }
    }
    for event_id in &core_authority {
        roles.insert(event_id.clone(), "core_authority");
    }
    for event_id in &chain_witnesses {
        roles.insert(event_id.clone(), "chain_witness");
    }
    for event_id in &semantic {
        roles.insert(event_id.clone(), "semantic");
    }
    let events = roles
        .into_iter()
        .map(|(event_id, role)| {
            let event = &pool[&event_id];
            ContinuityV1Event {
                event_id,
                event_cbor_hex: hex::encode(&event.bytes),
                role: role.to_owned(),
                reference_index: event.inspection.clone(),
            }
        })
        .collect();
    let mut core_authority_event_ids: BTreeSet<_> = core_authority;
    core_authority_event_ids.extend(provider_genesis_ids);
    let section = ContinuityV1Section {
        profile: CUSTODY_0_2_PROFILE.to_owned(),
        semantic_event_ids: semantic.into_iter().collect(),
        chain_witness_event_ids: chain_witnesses.into_iter().collect(),
        core_authority_event_ids: core_authority_event_ids.into_iter().collect(),
        involved_identity_ids: involved_identities.into_iter().collect(),
        provider_binding_refs: provider_keys
            .into_iter()
            .map(
                |(provider_id, manifest_id)| ContinuityV1SectionProviderReference {
                    provider_id,
                    manifest_id,
                },
            )
            .collect(),
        object_refs: section_objects.into_values().collect(),
    };
    Ok(ContinuityV1Closure {
        events,
        providers: selected_providers
            .into_iter()
            .map(|provider| provider.record)
            .collect(),
        blobs,
        sections: vec![section],
    })
}

fn build_moderation_continuity_v1_closure(
    request: &ContinuityV1ExportRequest,
    pool: &BTreeMap<String, ContinuityV1PoolEvent>,
) -> Result<ContinuityV1Closure, ContinuityV1Failure> {
    if request.selected_profiles != [MODERATION_0_2_PROFILE] || !request.inline_blob_ids.is_empty()
    {
        return Err(ContinuityV1Failure::new("profile_version_unsupported"));
    }
    let mut semantic: BTreeSet<String> = request.seed_event_ids.iter().cloned().collect();
    let mut reverse_remaining: BTreeSet<String> =
        request.reverse_lineage_event_ids.iter().cloned().collect();
    let mut referenced_subjects = BTreeSet::new();
    for event_id in semantic.iter().chain(reverse_remaining.iter()) {
        let event = pool
            .get(event_id)
            .ok_or_else(|| ContinuityV1Failure::new("event_unavailable"))?;
        if event.inspection.profile != MODERATION_0_2_PROFILE {
            return Err(ContinuityV1Failure::new("profile_version_unsupported"));
        }
    }
    let mut processed = BTreeSet::new();
    loop {
        let mut progressed = false;
        for event_id in semantic.difference(&processed).cloned().collect::<Vec<_>>() {
            processed.insert(event_id.clone());
            progressed = true;
            let event = pool
                .get(&event_id)
                .ok_or_else(|| ContinuityV1Failure::new("evidence_incomplete"))?;
            if event.inspection.profile != MODERATION_0_2_PROFILE
                || !event.inspection.provider_refs.is_empty()
                || !event.inspection.object_refs.is_empty()
            {
                return Err(ContinuityV1Failure::new("reference_inspection_failed"));
            }
            for reference in &event.inspection.semantic_event_refs {
                if continuity_v1_recursive_relation(MODERATION_0_2_PROFILE, &reference.relation) {
                    let dependency = pool
                        .get(&reference.event_id)
                        .ok_or_else(|| ContinuityV1Failure::new("evidence_incomplete"))?;
                    if dependency.inspection.profile != MODERATION_0_2_PROFILE {
                        return Err(ContinuityV1Failure::new("profile_version_unsupported"));
                    }
                    semantic.insert(reference.event_id.clone());
                } else if continuity_v1_leaf_relation(MODERATION_0_2_PROFILE, &reference.relation) {
                    referenced_subjects.insert(reference.event_id.clone());
                } else {
                    return Err(ContinuityV1Failure::new("reference_inspection_failed"));
                }
            }
        }
        for candidate_id in reverse_remaining.clone() {
            let candidate = pool
                .get(&candidate_id)
                .ok_or_else(|| ContinuityV1Failure::new("event_unavailable"))?;
            if candidate
                .inspection
                .semantic_event_refs
                .iter()
                .any(|reference| {
                    continuity_v1_reverse_relation(MODERATION_0_2_PROFILE, &reference.relation)
                        && semantic.contains(&reference.event_id)
                })
            {
                semantic.insert(candidate_id.clone());
                reverse_remaining.remove(&candidate_id);
                progressed = true;
            }
        }
        if !progressed {
            break;
        }
    }
    if !reverse_remaining.is_empty() {
        return Err(ContinuityV1Failure::new("reverse_lineage_unconnected"));
    }

    let mut signer_pairs = BTreeSet::new();
    let mut involved_identities = BTreeSet::new();
    for event_id in &semantic {
        let inspection = &pool[event_id].inspection;
        let identity = inspection
            .issuer_identity_id
            .clone()
            .ok_or_else(|| ContinuityV1Failure::new("evidence_incomplete"))?;
        let key = inspection
            .signing_key_id
            .clone()
            .ok_or_else(|| ContinuityV1Failure::new("evidence_incomplete"))?;
        signer_pairs.insert((identity.clone(), key));
        involved_identities.insert(identity);
    }
    let chain_witnesses: BTreeSet<_> = pool
        .iter()
        .filter(|(_, event)| event.inspection.profile == MODERATION_0_2_PROFILE)
        .filter(|(_, event)| {
            event
                .inspection
                .issuer_identity_id
                .as_ref()
                .zip(event.inspection.signing_key_id.as_ref())
                .is_some_and(|(identity, key)| {
                    signer_pairs.contains(&(identity.clone(), key.clone()))
                })
        })
        .map(|(event_id, _)| event_id.clone())
        .filter(|event_id| !semantic.contains(event_id))
        .collect();
    for event_id in semantic.iter().chain(chain_witnesses.iter()) {
        let event = &pool[event_id];
        if !event.inspection.provider_refs.is_empty() || !event.inspection.object_refs.is_empty() {
            return Err(ContinuityV1Failure::new("reference_inspection_failed"));
        }
        let identity = event
            .inspection
            .issuer_identity_id
            .as_ref()
            .ok_or_else(|| ContinuityV1Failure::new("evidence_incomplete"))?;
        let key = event
            .inspection
            .signing_key_id
            .as_ref()
            .ok_or_else(|| ContinuityV1Failure::new("evidence_incomplete"))?;
        involved_identities.insert(identity.clone());
        match &event.inspection.signer_predecessor_event_id {
            None if event.inspection.signer_sequence == 0 => {}
            Some(previous) if event.inspection.signer_sequence > 0 => {
                let parent = pool
                    .get(previous)
                    .ok_or_else(|| ContinuityV1Failure::new("evidence_incomplete"))?;
                if parent.inspection.profile != MODERATION_0_2_PROFILE
                    || parent.inspection.issuer_identity_id.as_ref() != Some(identity)
                    || parent.inspection.signing_key_id.as_ref() != Some(key)
                    || parent.inspection.signer_sequence.checked_add(1)
                        != Some(event.inspection.signer_sequence)
                {
                    return Err(ContinuityV1Failure::new("evidence_incomplete"));
                }
            }
            _ => return Err(ContinuityV1Failure::new("evidence_incomplete")),
        }
    }
    for event_id in &referenced_subjects {
        let leaf = pool
            .get(event_id)
            .ok_or_else(|| ContinuityV1Failure::new("evidence_incomplete"))?;
        if !matches!(
            leaf.inspection.profile.as_str(),
            CORE_0_0_PROFILE | CORE_0_1_PROFILE | CUSTODY_0_2_PROFILE | MODERATION_0_2_PROFILE
        ) {
            return Err(ContinuityV1Failure::new("profile_version_unsupported"));
        }
    }

    let core_authority: BTreeSet<_> = pool
        .iter()
        .filter(|(_, event)| {
            matches!(
                event.inspection.profile.as_str(),
                CORE_0_0_PROFILE | CORE_0_1_PROFILE
            ) && involved_identities.contains(&event.identity_id)
        })
        .map(|(event_id, _)| event_id.clone())
        .collect();
    for event_id in semantic.iter().chain(chain_witnesses.iter()) {
        if pool[event_id]
            .inspection
            .capability_proof_event_ids
            .iter()
            .any(|proof| !core_authority.contains(proof))
        {
            return Err(ContinuityV1Failure::new("evidence_incomplete"));
        }
    }
    let non_core_ids: BTreeSet<_> = semantic
        .iter()
        .chain(chain_witnesses.iter())
        .chain(referenced_subjects.iter())
        .filter(|event_id| {
            !matches!(
                pool[*event_id].inspection.profile.as_str(),
                CORE_0_0_PROFILE | CORE_0_1_PROFILE
            )
        })
        .cloned()
        .collect();
    let non_core_bytes = non_core_ids
        .iter()
        .try_fold(0usize, |total, id| total.checked_add(pool[id].bytes.len()));
    let core_bytes = core_authority
        .iter()
        .try_fold(0usize, |total, id| total.checked_add(pool[id].bytes.len()));
    if non_core_ids.len() > 256
        || non_core_bytes.is_none_or(|bytes| bytes > 2 * 1024 * 1024)
        || core_authority.len() > 1_024
        || core_bytes.is_none_or(|bytes| bytes > 16 * 1024 * 1024)
    {
        return Err(ContinuityV1Failure::new("closure_bound_exceeded"));
    }

    let core_evidence: Vec<_> = core_authority
        .iter()
        .map(|event_id| Core01Evidence {
            label: event_id,
            bytes: pool[event_id].bytes.as_slice(),
        })
        .collect();
    let core_reconstruction = reconstruct_core_0_1(&core_evidence, &[], &[])
        .map_err(|_| ContinuityV1Failure::new("reconstruction_mismatch"))?;
    for event_id in &core_authority {
        let result = core_reconstruction
            .event_results
            .iter()
            .find(|result| result.event_id.map(|id| id.to_string()).as_ref() == Some(event_id))
            .ok_or_else(|| ContinuityV1Failure::new("reconstruction_mismatch"))?;
        if result.identity_id.is_none()
            || result.kind.is_none()
            || matches!(
                result.disposition,
                Disposition::Reject | Disposition::RejectUnsupported
            )
            || !result.missing_dependencies.is_empty()
        {
            return Err(ContinuityV1Failure::new("evidence_incomplete"));
        }
    }
    let profile_ids: BTreeSet<_> = semantic
        .iter()
        .chain(chain_witnesses.iter())
        .cloned()
        .collect();
    let profile_evidence: Vec<_> = profile_ids
        .iter()
        .map(|event_id| Moderation02Evidence {
            label: event_id,
            bytes: pool[event_id].bytes.as_slice(),
        })
        .collect();
    let reconstruction = reconstruct_moderation_0_2(&profile_evidence, &core_evidence)
        .map_err(|_| ContinuityV1Failure::new("reconstruction_mismatch"))?;
    for event_id in &semantic {
        let result = reconstruction
            .event_results
            .iter()
            .find(|result| result.event_id.map(|id| id.to_string()).as_ref() == Some(event_id))
            .ok_or_else(|| ContinuityV1Failure::new("reconstruction_mismatch"))?;
        if matches!(
            result.disposition,
            Disposition::Reject | Disposition::RejectUnsupported
        ) || !result.missing_dependencies.is_empty()
        {
            return Err(ContinuityV1Failure::new("evidence_incomplete"));
        }
    }
    for event_id in &chain_witnesses {
        let result = reconstruction
            .event_results
            .iter()
            .find(|result| result.event_id.map(|id| id.to_string()).as_ref() == Some(event_id))
            .ok_or_else(|| ContinuityV1Failure::new("reconstruction_mismatch"))?;
        if matches!(
            result.disposition,
            Disposition::Reject | Disposition::RejectUnsupported
        ) || !result.missing_dependencies.is_empty()
        {
            return Err(ContinuityV1Failure::new("checkpoint_required"));
        }
    }

    let mut roles = BTreeMap::<String, &'static str>::new();
    for event_id in &referenced_subjects {
        roles.insert(event_id.clone(), "referenced_subject");
    }
    for event_id in &core_authority {
        roles.insert(event_id.clone(), "core_authority");
    }
    for event_id in &chain_witnesses {
        roles.insert(event_id.clone(), "chain_witness");
    }
    for event_id in &semantic {
        roles.insert(event_id.clone(), "semantic");
    }
    let events = roles
        .into_iter()
        .map(|(event_id, role)| {
            let event = &pool[&event_id];
            ContinuityV1Event {
                event_id,
                event_cbor_hex: hex::encode(&event.bytes),
                role: role.to_owned(),
                reference_index: event.inspection.clone(),
            }
        })
        .collect();
    Ok(ContinuityV1Closure {
        events,
        providers: Vec::new(),
        blobs: Vec::new(),
        sections: vec![ContinuityV1Section {
            profile: MODERATION_0_2_PROFILE.to_owned(),
            semantic_event_ids: semantic.into_iter().collect(),
            chain_witness_event_ids: chain_witnesses.into_iter().collect(),
            core_authority_event_ids: core_authority.into_iter().collect(),
            involved_identity_ids: involved_identities.into_iter().collect(),
            provider_binding_refs: Vec::new(),
            object_refs: Vec::new(),
        }],
    })
}

fn continuity_v1_role_rank(role: &str) -> u8 {
    match role {
        "semantic" => 0,
        "chain_witness" => 1,
        "core_authority" => 2,
        _ => 3,
    }
}

fn build_continuity_v1_closure(
    request: &ContinuityV1ExportRequest,
    pool: &BTreeMap<String, ContinuityV1PoolEvent>,
    available_providers: &BTreeMap<(String, String), ContinuityV1ProviderEntry>,
    local_blob_root: Option<&Path>,
    imported_blobs: Option<&BTreeMap<String, ContinuityV1Blob>>,
) -> Result<ContinuityV1Closure, ContinuityV1Failure> {
    if !valid_continuity_v1_request(request) {
        return Err(ContinuityV1Failure::status("request_invalid", 400));
    }
    let mut closures = Vec::new();
    for profile in &request.selected_profiles {
        let mut subrequest = request.clone();
        subrequest.selected_profiles = vec![profile.clone()];
        subrequest.seed_event_ids.retain(|event_id| {
            pool.get(event_id)
                .is_some_and(|event| event.inspection.profile == *profile)
        });
        subrequest.reverse_lineage_event_ids.retain(|event_id| {
            pool.get(event_id)
                .is_some_and(|event| event.inspection.profile == *profile)
        });
        if subrequest.seed_event_ids.is_empty() {
            return Err(ContinuityV1Failure::status("request_invalid", 400));
        }
        if profile == CUSTODY_0_2_PROFILE {
            closures.push(build_custody_continuity_v1_closure(
                &subrequest,
                pool,
                available_providers,
                local_blob_root,
                imported_blobs,
            )?);
        } else if profile == MODERATION_0_2_PROFILE {
            subrequest.inline_blob_ids.clear();
            closures.push(build_moderation_continuity_v1_closure(&subrequest, pool)?);
        } else {
            return Err(ContinuityV1Failure::new("profile_version_unsupported"));
        }
    }
    if !request
        .selected_profiles
        .iter()
        .any(|profile| profile == CUSTODY_0_2_PROFILE)
        && imported_blobs.is_some_and(|blobs| !blobs.is_empty())
    {
        return Err(ContinuityV1Failure::new("reconstruction_mismatch"));
    }
    let mut events = BTreeMap::<String, ContinuityV1Event>::new();
    let mut providers = BTreeMap::<(String, String), ContinuityV1ProviderBinding>::new();
    let mut blobs = BTreeMap::<String, ContinuityV1Blob>::new();
    let mut sections = Vec::new();
    for closure in closures {
        for event in closure.events {
            if let Some(existing) = events.get(&event.event_id) {
                if existing.event_cbor_hex != event.event_cbor_hex
                    || serde_json::to_value(&existing.reference_index).ok()
                        != serde_json::to_value(&event.reference_index).ok()
                {
                    return Err(ContinuityV1Failure::new("reconstruction_mismatch"));
                }
                if continuity_v1_role_rank(&event.role) >= continuity_v1_role_rank(&existing.role) {
                    continue;
                }
            }
            events.insert(event.event_id.clone(), event);
        }
        for provider in closure.providers {
            let key = (provider.provider_id.clone(), provider.manifest_id.clone());
            if providers
                .insert(key, provider.clone())
                .is_some_and(|existing| {
                    serde_json::to_value(existing).ok() != serde_json::to_value(provider).ok()
                })
            {
                return Err(ContinuityV1Failure::new(
                    "provider_evidence_invalid_or_conflicting",
                ));
            }
        }
        for blob in closure.blobs {
            if blobs
                .insert(blob.blob_id.clone(), blob.clone())
                .is_some_and(|existing| {
                    serde_json::to_value(existing).ok() != serde_json::to_value(blob).ok()
                })
            {
                return Err(ContinuityV1Failure::new("reconstruction_mismatch"));
            }
        }
        sections.extend(closure.sections);
    }
    sections.sort_by(|left, right| left.profile.cmp(&right.profile));
    let non_core: Vec<_> = events
        .values()
        .filter(|event| {
            !matches!(
                event.reference_index.profile.as_str(),
                CORE_0_0_PROFILE | CORE_0_1_PROFILE
            )
        })
        .collect();
    let core: Vec<_> = events
        .values()
        .filter(|event| {
            matches!(
                event.reference_index.profile.as_str(),
                CORE_0_0_PROFILE | CORE_0_1_PROFILE
            )
        })
        .collect();
    let encoded_len = |event: &&ContinuityV1Event| event.event_cbor_hex.len() / 2;
    if non_core.len() > 256
        || non_core.iter().map(encoded_len).sum::<usize>() > 2 * 1024 * 1024
        || core.len() > 1_024
        || core.iter().map(encoded_len).sum::<usize>() > 16 * 1024 * 1024
        || providers.len() > 32
        || blobs.len() > 256
    {
        return Err(ContinuityV1Failure::new("closure_bound_exceeded"));
    }
    Ok(ContinuityV1Closure {
        events: events.into_values().collect(),
        providers: providers.into_values().collect(),
        blobs: blobs.into_values().collect(),
        sections,
    })
}

fn current_source_manifest(app: &App) -> Result<SourceManifestEnvelope, ContinuityV1Failure> {
    serde_json::from_value(
        serde_json::to_value(app.manifest())
            .map_err(|_| ContinuityV1Failure::new("source_attribution_invalid"))?,
    )
    .map_err(|_| ContinuityV1Failure::new("source_attribution_invalid"))
}

fn source_manifest_id(manifest: &SourceManifestEnvelope) -> Result<String, ContinuityV1Failure> {
    let payload = hex::decode(&manifest.signed_payload_hex)
        .map_err(|_| ContinuityV1Failure::new("source_attribution_invalid"))?;
    let signature: [u8; 64] = hex::decode(&manifest.signature_hex)
        .map_err(|_| ContinuityV1Failure::new("source_attribution_invalid"))?
        .try_into()
        .map_err(|_| ContinuityV1Failure::new("source_attribution_invalid"))?;
    Ok(custody_0_2_manifest_id(&payload, &signature).to_string())
}

fn export_continuity_v1(request: &Request, app: &App) -> Response {
    if app
        .continuity_exports
        .compare_exchange(0, 1, Ordering::SeqCst, Ordering::SeqCst)
        .is_err()
    {
        let mut response =
            continuity_v1_error(ContinuityV1Failure::status("closure_bound_exceeded", 429));
        response.extra.push(("Retry-After", "1".to_owned()));
        return response;
    }
    let _export_guard = ContinuityExportGuard(Arc::clone(&app.continuity_exports));
    let operation = (|| -> Result<Response, ContinuityV1Failure> {
        if request
            .headers
            .get("content-type")
            .is_none_or(|value| value != "application/json")
            || request.body.is_empty()
            || request.body.len() > 8_192
        {
            return Err(ContinuityV1Failure::status("request_invalid", 400));
        }
        let export_request: ContinuityV1ExportRequest = serde_json::from_slice(&request.body)
            .map_err(|_| ContinuityV1Failure::status("request_invalid", 400))?;
        if serde_json::to_vec(&export_request).map_or(true, |canonical| canonical != request.body)
            || !valid_continuity_v1_request_shape(&export_request)
        {
            return Err(ContinuityV1Failure::status("request_invalid", 400));
        }
        if continuity_v1_has_unknown_profile(&export_request) {
            return Err(ContinuityV1Failure::new("profile_version_unsupported"));
        }
        let providers = load_local_continuity_v1_providers(app)?;
        let pool = load_local_continuity_v1_pool(app, &export_request, &providers)?;
        let closure = build_continuity_v1_closure(
            &export_request,
            &pool,
            &providers,
            Some(&app.root.join("blobs")),
            None,
        )?;
        let source_manifest = current_source_manifest(app)?;
        let body = ContinuityV1Body {
            schema: "ion.continuity-bundle@1".to_owned(),
            export_request,
            events: closure.events,
            provider_bindings: closure.providers,
            blobs: closure.blobs,
            sections: closure.sections,
            source_manifest_id: source_manifest_id(&source_manifest)?,
            completeness: "complete".to_owned(),
            limitations: vec![
                "chain_witnesses_may_correlate_unrelated_public_claims".to_owned(),
                "not_globally_complete".to_owned(),
            ],
        };
        let payload = serde_json::to_vec(&body)
            .map_err(|_| ContinuityV1Failure::new("persistence_failed"))?;
        let bundle = ContinuityV1Bundle {
            signature_hex: hex::encode(app.sign(CONTINUITY_V1_DOMAIN, &payload)),
            signed_payload_hex: hex::encode(&payload),
            body,
            source_manifest,
        };
        let bytes = serde_json::to_vec(&bundle)
            .map_err(|_| ContinuityV1Failure::new("persistence_failed"))?;
        if bytes.len() > MAX_BUNDLE_BYTES {
            return Err(ContinuityV1Failure::new("closure_bound_exceeded"));
        }
        Ok(Response::binary(200, CONTINUITY_V1_MEDIA_TYPE, bytes))
    })();
    operation.unwrap_or_else(continuity_v1_error)
}

fn provider_binding_evidence(
    binding: &ContinuityV1ProviderBinding,
) -> Result<CustodyServiceEvidence, ContinuityV1Failure> {
    let payload = hex::decode(&binding.signed_manifest_payload_hex)
        .map_err(|_| ContinuityV1Failure::new("provider_evidence_invalid_or_conflicting"))?;
    let body: SourceManifestBody = serde_json::from_slice(&payload)
        .map_err(|_| ContinuityV1Failure::new("provider_evidence_invalid_or_conflicting"))?;
    Ok(CustodyServiceEvidence {
        schema: CUSTODY_SERVICE_SCHEMA.to_owned(),
        provider_id: binding.provider_id.clone(),
        manifest: SourceManifestEnvelope {
            body,
            signed_payload_hex: binding.signed_manifest_payload_hex.clone(),
            signature_hex: binding.manifest_signature_hex.clone(),
        },
        identity_genesis_cbor_hex: binding.identity_genesis_cbor_hex.clone(),
    })
}

fn classify_continuity_v1_parse_failure(bytes: &[u8]) -> ContinuityV1Failure {
    let Ok(value) = serde_json::from_slice::<Value>(bytes) else {
        return ContinuityV1Failure::status("bundle_noncanonical", 400);
    };
    let schema = value
        .get("body")
        .and_then(|body| body.get("schema"))
        .and_then(Value::as_str);
    match schema {
        None if value
            .get("body")
            .and_then(|body| body.get("identity_id"))
            .is_some() =>
        {
            ContinuityV1Failure::new("downgrade_refused")
        }
        Some("ion.continuity-bundle@1") => ContinuityV1Failure::new("bundle_noncanonical"),
        _ => ContinuityV1Failure::new("bundle_version_unsupported"),
    }
}

fn import_continuity_v1(
    request: &Request,
    app: &App,
    admission: Option<&AdmissionContext>,
) -> Response {
    let operation = (|| -> Result<Response, ContinuityV1Failure> {
        if request.headers.get("content-type").map(String::as_str) != Some(CONTINUITY_V1_MEDIA_TYPE)
            || request.body.is_empty()
            || request.body.len() > MAX_BUNDLE_BYTES
        {
            return Err(ContinuityV1Failure::status("bundle_noncanonical", 400));
        }
        let bundle: ContinuityV1Bundle = serde_json::from_slice(&request.body)
            .map_err(|_| classify_continuity_v1_parse_failure(&request.body))?;
        if serde_json::to_vec(&bundle).map_or(true, |canonical| canonical != request.body) {
            return Err(ContinuityV1Failure::new("bundle_noncanonical"));
        }
        if bundle
            .body
            .blobs
            .iter()
            .any(|blob| blob.mode == "inline_exact")
            && admission.is_some_and(|credential| !credential.permits("blob.put"))
        {
            return Err(ContinuityV1Failure::status("request_invalid", 403));
        }
        if bundle.body.schema != "ion.continuity-bundle@1" {
            return Err(ContinuityV1Failure::new("bundle_version_unsupported"));
        }
        if !valid_continuity_v1_request_shape(&bundle.body.export_request) {
            return Err(ContinuityV1Failure::new("bundle_noncanonical"));
        }
        if continuity_v1_has_unknown_profile(&bundle.body.export_request) {
            return Err(ContinuityV1Failure::new("profile_version_unsupported"));
        }
        if admission.is_some_and(|credential| {
            credential.identity_id != bundle.body.export_request.anchor_identity_id
        }) {
            return Err(ContinuityV1Failure::status("request_invalid", 403));
        }
        if bundle.body.completeness != "complete"
            || bundle.body.limitations
                != [
                    "chain_witnesses_may_correlate_unrelated_public_claims",
                    "not_globally_complete",
                ]
        {
            return Err(ContinuityV1Failure::new("bundle_noncanonical"));
        }
        let manifest_value = serde_json::to_value(&bundle.source_manifest)
            .map_err(|_| ContinuityV1Failure::new("source_attribution_invalid"))?;
        let verified_source = verify_source_manifest(&manifest_value)
            .map_err(|_| ContinuityV1Failure::new("source_attribution_invalid"))?;
        if source_manifest_id(&verified_source)? != bundle.body.source_manifest_id {
            return Err(ContinuityV1Failure::new("source_attribution_invalid"));
        }
        verify_signed_parts(
            CONTINUITY_V1_DOMAIN,
            &bundle.body,
            &bundle.signed_payload_hex,
            &bundle.signature_hex,
            &verified_source.body.provider_public_key_hex,
        )
        .map_err(|_| ContinuityV1Failure::new("source_attribution_invalid"))?;

        let non_core_count = bundle
            .body
            .events
            .iter()
            .filter(|event| {
                !matches!(
                    event.reference_index.profile.as_str(),
                    CORE_0_0_PROFILE | CORE_0_1_PROFILE
                )
            })
            .count();
        let core_count = bundle.body.events.len().saturating_sub(non_core_count);
        if non_core_count > 256
            || core_count > 1_024
            || bundle.body.provider_bindings.len() > 32
            || bundle.body.blobs.len() > 256
        {
            return Err(ContinuityV1Failure::new("closure_bound_exceeded"));
        }

        let mut pool = BTreeMap::new();
        let mut previous_event_id = None;
        for record in &bundle.body.events {
            if !safe_digest(&record.event_id)
                || previous_event_id
                    .as_ref()
                    .is_some_and(|previous| previous >= &record.event_id)
                || !matches!(
                    record.role.as_str(),
                    "semantic" | "chain_witness" | "core_authority" | "referenced_subject"
                )
                || record.event_cbor_hex.is_empty()
                || record.event_cbor_hex.len() > MAX_EVENT_BYTES * 2
                || !is_lower_hex(&record.event_cbor_hex)
            {
                return Err(ContinuityV1Failure::new("bundle_noncanonical"));
            }
            previous_event_id = Some(record.event_id.clone());
            let bytes = hex::decode(&record.event_cbor_hex)
                .map_err(|_| ContinuityV1Failure::new("bundle_noncanonical"))?;
            let inspection = continuity_v1_inspection(&record.event_id, &bytes)?;
            if serde_json::to_value(&inspection).ok()
                != serde_json::to_value(&record.reference_index).ok()
            {
                return Err(ContinuityV1Failure::new("reconstruction_mismatch"));
            }
            let identity_id = inspection.issuer_identity_id.clone().unwrap_or_else(|| {
                identity_id_from_genesis(
                    event_id_from_complete_bytes(&bytes).expect("inspected event"),
                )
                .to_string()
            });
            pool.insert(
                record.event_id.clone(),
                ContinuityV1PoolEvent {
                    bytes,
                    inspection,
                    identity_id,
                },
            );
        }
        let mut providers = BTreeMap::new();
        let mut previous_provider = None;
        for record in &bundle.body.provider_bindings {
            let key = (record.provider_id.clone(), record.manifest_id.clone());
            if previous_provider
                .as_ref()
                .is_some_and(|previous| previous >= &key)
            {
                return Err(ContinuityV1Failure::new(
                    "provider_evidence_invalid_or_conflicting",
                ));
            }
            previous_provider = Some(key.clone());
            let provider = continuity_v1_provider_entry(record.clone())?;
            if providers.insert(key, provider).is_some() {
                return Err(ContinuityV1Failure::new(
                    "provider_evidence_invalid_or_conflicting",
                ));
            }
        }
        let mut blob_records = BTreeMap::new();
        for record in &bundle.body.blobs {
            if !safe_digest(&record.blob_id)
                || blob_records
                    .insert(record.blob_id.clone(), record.clone())
                    .is_some()
            {
                return Err(ContinuityV1Failure::new("bundle_noncanonical"));
            }
        }
        if blob_records.keys().cloned().collect::<Vec<_>>()
            != bundle
                .body
                .blobs
                .iter()
                .map(|blob| blob.blob_id.clone())
                .collect::<Vec<_>>()
        {
            return Err(ContinuityV1Failure::new("bundle_noncanonical"));
        }
        let closure = build_continuity_v1_closure(
            &bundle.body.export_request,
            &pool,
            &providers,
            None,
            Some(&blob_records),
        )?;
        if serde_json::to_value(&closure.events).ok()
            != serde_json::to_value(&bundle.body.events).ok()
            || serde_json::to_value(&closure.providers).ok()
                != serde_json::to_value(&bundle.body.provider_bindings).ok()
            || serde_json::to_value(&closure.blobs).ok()
                != serde_json::to_value(&bundle.body.blobs).ok()
            || serde_json::to_value(&closure.sections).ok()
                != serde_json::to_value(&bundle.body.sections).ok()
        {
            return Err(ContinuityV1Failure::new("reconstruction_mismatch"));
        }

        let _write = app
            .lock_provider_state()
            .map_err(|_| ContinuityV1Failure::new("persistence_failed"))?;
        if app.lifecycle_write_blocked.load(Ordering::SeqCst) {
            return Err(ContinuityV1Failure::new("persistence_failed"));
        }
        let mut mutation = CustodyMutation::default();
        for binding in &bundle.body.provider_bindings {
            mutation
                .stage_provider_evidence(app, &provider_binding_evidence(binding)?)
                .map_err(|_| ContinuityV1Failure::new("persistence_failed"))?;
        }
        for record in &bundle.body.events {
            let pooled = &pool[&record.event_id];
            let verified = VerifiedEvent {
                identity_id: pooled.identity_id.clone(),
                profile: pooled.inspection.profile.clone(),
                namespace_id: None,
                disposition: "preserve_without_semantic_claim".to_owned(),
                authoritative: false,
            };
            mutation
                .stage_verified_event(
                    app,
                    &record.event_id,
                    &pooled.bytes,
                    &verified,
                    pooled.inspection.signer_predecessor_event_id.clone(),
                )
                .map_err(|message| {
                    if message == "metadata_upgrade_required" {
                        ContinuityV1Failure::status("metadata_upgrade_required", 503)
                    } else {
                        ContinuityV1Failure::new("persistence_failed")
                    }
                })?;
        }
        for blob in bundle
            .body
            .blobs
            .iter()
            .filter(|blob| blob.mode == "inline_exact")
        {
            let bytes = hex::decode(blob.bytes_hex.as_ref().expect("validated inline blob"))
                .map_err(|_| ContinuityV1Failure::new("blob_invalid_or_unavailable"))?;
            let object_id = Digest32::new(
                hex::decode(&blob.blob_id)
                    .map_err(|_| ContinuityV1Failure::new("blob_invalid_or_unavailable"))?
                    .try_into()
                    .map_err(|_| ContinuityV1Failure::new("blob_invalid_or_unavailable"))?,
            );
            mutation
                .stage_blob(app, object_id, &bytes, admission)
                .map_err(|_| ContinuityV1Failure::new("persistence_failed"))?;
        }
        let bundle_id = hex::encode(Sha256::digest(&request.body));
        let marker_path = app
            .root
            .join("continuity/v1")
            .join(format!("{bundle_id}.json"));
        let bundle_existed = marker_path.exists();
        mutation
            .stage_final_file(marker_path, request.body.clone())
            .map_err(|_| ContinuityV1Failure::new("persistence_failed"))?;
        mutation.added_imports = u64::from(!bundle_existed);
        let imported_events = mutation.added_events;
        let imported_blobs = mutation.added_blobs;
        mutation
            .commit_continuity(app, admission, &bundle_id)
            .map_err(|_| ContinuityV1Failure::new("persistence_failed"))?;
        Ok(Response::json(
            201,
            &serde_json::json!({
                "schema":"ion.continuity-import-result@1",
                "imported_events":imported_events,
                "imported_blobs":imported_blobs,
                "verification":"source attribution verified; closure re-inspected and independently reconstructed",
                "transport_status":"provisional"
            }),
        ))
    })();
    operation.unwrap_or_else(continuity_v1_error)
}

fn export_bundle(identity: &str, app: &App) -> Response {
    if !safe_digest(identity) {
        return Response::text(400, "invalid identity identifier");
    }
    let manifest = app.manifest();
    let local_key_hex = hex::encode(VerifyingKey::from(&app.signing_key).to_bytes());
    let local_provider_id = app.provider_id();
    let mut events = Vec::new();
    let mut heads = BTreeSet::new();
    let metadata_by_id: BTreeMap<_, _> = app
        .event_ids()
        .unwrap_or_default()
        .into_iter()
        .filter_map(|id| {
            fs::read(app.metadata_path(&id))
                .ok()
                .and_then(|raw| serde_json::from_slice::<EventMetadata>(&raw).ok())
                .filter(valid_event_metadata)
                .map(|metadata| (id, metadata))
        })
        .collect();
    let mut included_identities = BTreeSet::from([identity.to_owned()]);
    let included_namespaces: BTreeSet<_> = metadata_by_id
        .values()
        .filter_map(|metadata| {
            (metadata.identity_id == identity && is_dev_namespace_profile(&metadata.profile))
                .then(|| {
                    metadata
                        .namespace_id
                        .as_ref()
                        .map(|namespace| (metadata.profile.clone(), namespace.clone()))
                })
                .flatten()
        })
        .collect();
    for metadata in metadata_by_id.values() {
        if is_dev_namespace_profile(&metadata.profile)
            && metadata.namespace_id.as_ref().is_some_and(|namespace| {
                included_namespaces.contains(&(metadata.profile.clone(), namespace.clone()))
            })
        {
            included_identities.insert(metadata.identity_id.clone());
        }
    }
    for (id, stored_metadata) in metadata_by_id {
        let included = if is_core_metadata(&stored_metadata) {
            included_identities.contains(&stored_metadata.identity_id)
        } else if is_dev_namespace_profile(&stored_metadata.profile) {
            stored_metadata.identity_id == identity
                || stored_metadata
                    .namespace_id
                    .as_ref()
                    .is_some_and(|namespace| {
                        included_namespaces
                            .contains(&(stored_metadata.profile.clone(), namespace.clone()))
                    })
        } else {
            false
        };
        if included {
            let bytes = match fs::read(app.event_path(&id)) {
                Ok(bytes) => bytes,
                Err(_) => continue,
            };
            let predecessor_event_id = stored_metadata.predecessor_event_id;
            let source_relay_receipt = match fs::read(app.receipt_path(&id))
                .ok()
                .and_then(|raw| serde_json::from_slice::<RelayReceiptEnvelope>(&raw).ok())
            {
                Some(value)
                    if verify_relay_receipt_envelope(
                        &value,
                        &local_key_hex,
                        &local_provider_id,
                        &id,
                        bytes.len(),
                    )
                    .is_ok() =>
                {
                    value
                }
                _ => return Response::text(500, "stored relay receipt is unavailable or invalid"),
            };
            events.push(PortableEvent {
                event_id: id,
                event_cbor_hex: hex::encode(bytes),
                predecessor_event_id,
                source_relay_receipt,
            });
        }
    }
    for event in &events {
        heads.insert(event.event_id.clone());
    }
    for event in &events {
        if let Some(predecessor) = &event.predecessor_event_id {
            heads.remove(predecessor);
        }
    }
    let body = PortableBundleBody {
        identity_id: identity.to_owned(),
        events,
        provider_observed_head_event_ids: heads.into_iter().collect(),
    };
    let signed = app.signed(CONTINUITY_DOMAIN, &body);
    let signed_payload_hex = signed.signed_payload_hex;
    let signature_hex = signed.signature_hex;
    let bundle = PortableBundleOutput {
        body,
        source_manifest: manifest,
        signed_payload_hex,
        signature_hex,
    };
    match serde_json::to_vec(&bundle) {
        Ok(bytes) if bytes.len() <= MAX_BUNDLE_BYTES => {
            Response::binary(200, "application/vnd.ion.continuity-bundle+json", bytes)
        }
        Ok(_) => Response::text(413, "continuity bundle exceeds 64 MiB bound"),
        Err(_) => Response::text(500, "continuity serialization failed"),
    }
}

fn import_bundle(input: &[u8], app: &App, admission: Option<&AdmissionContext>) -> Response {
    match parse_and_import_bundle(input, app, admission) {
        Ok(events) => Response::json(
            201,
            &serde_json::json!({"imported_events":events,"verification":"source signatures verified and all event bytes replayed by ion_core","transport_status":"provisional"}),
        ),
        Err(message) => {
            let status = if message == "continuity identity differs from Ion admission identity"
                || message == namespace_allocation::Failure::NamespaceUnallocated.message()
            {
                403
            } else if message.contains("quota exceeded") {
                429
            } else if message.starts_with("Ion admission usage")
                || message.starts_with("stored ")
                || message.contains("persistence failed")
                || message.contains("unavailable")
            {
                503
            } else {
                422
            };
            Response::text(status, &message)
        }
    }
}
fn parse_and_import_bundle(
    input: &[u8],
    app: &App,
    admission: Option<&AdmissionContext>,
) -> Result<usize, String> {
    if input.is_empty() || input.len() > MAX_BUNDLE_BYTES {
        return Err("invalid or oversized continuity bundle".into());
    }
    let bundle: PortableBundle =
        serde_json::from_slice(input).map_err(|_| "invalid continuity JSON".to_owned())?;
    let source_manifest = verify_source_manifest(&bundle.source_manifest)
        .map_err(|message| format!("source manifest: {message}"))?;
    let key_hex = &source_manifest.body.provider_public_key_hex;
    let source_provider = &source_manifest.body.provider_id;
    verify_signed_parts(
        CONTINUITY_DOMAIN,
        &bundle.body,
        &bundle.signed_payload_hex,
        &bundle.signature_hex,
        key_hex,
    )
    .map_err(|message| format!("continuity bundle: {message}"))?;
    if !safe_digest(&bundle.body.identity_id) || bundle.body.events.len() > 1_024 {
        return Err("continuity identity or event bound".into());
    }
    let mut pending = BTreeMap::new();
    let mut aggregate_bytes = 0_usize;
    for event in bundle.body.events {
        if !safe_digest(&event.event_id) || event.event_cbor_hex.len() > MAX_EVENT_BYTES * 2 {
            return Err("invalid continuity event identifier or bound".into());
        }
        let bytes = hex::decode(&event.event_cbor_hex)
            .map_err(|_| "invalid continuity event encoding".to_owned())?;
        aggregate_bytes = aggregate_bytes
            .checked_add(bytes.len())
            .ok_or_else(|| "continuity aggregate overflow".to_owned())?;
        if aggregate_bytes > 16 * 1024 * 1024 {
            return Err("continuity event aggregate exceeds 16 MiB".into());
        }
        if event_id_from_complete_bytes(&bytes)
            .is_none_or(|computed| computed.to_string() != event.event_id)
        {
            return Err("continuity event identifier mismatch".into());
        }
        if let Some(predecessor) = &event.predecessor_event_id {
            if !safe_digest(predecessor) {
                return Err("invalid continuity predecessor selector".into());
            }
        }
        verify_relay_receipt_envelope(
            &event.source_relay_receipt,
            key_hex,
            source_provider,
            &event.event_id,
            bytes.len(),
        )
        .map_err(|message| format!("source {message}"))?;
        if pending
            .insert(
                event.event_id.clone(),
                (
                    bytes,
                    event.predecessor_event_id,
                    event.source_relay_receipt,
                ),
            )
            .is_some()
        {
            return Err("duplicate continuity event identifier".into());
        }
    }
    if admission.is_some_and(|credential| credential.identity_id != bundle.body.identity_id) {
        return Err("continuity identity differs from Ion admission identity".into());
    }
    let _write = app.lock_provider_state().map_err(str::to_owned)?;
    if app.lifecycle_write_blocked.load(Ordering::SeqCst) {
        return Err("provider lifecycle scheduler failed; writes are disabled".into());
    }
    let mut core_ids = BTreeSet::new();
    let mut profile_candidates = BTreeMap::<String, DevNamespaceCandidate>::new();
    let mut relevant_identities = BTreeSet::new();
    let mut relevant_namespaces = BTreeSet::<(String, String)>::new();
    for (id, (bytes, _, _)) in &pending {
        let core_input = [Core01Evidence { label: id, bytes }];
        let core_candidate = reconstruct_core_0_1(&core_input, &[], &[])
            .map_err(|error| format!("Core classification failed: {error}"))?;
        let classifiable_core = core_candidate.event_results.iter().find(|result| {
            result
                .event_id
                .as_ref()
                .is_some_and(|value| value.to_string() == *id)
                && result.identity_id.is_some()
                && result.kind.is_some()
                && classifiable_core_disposition(result.disposition)
        });
        if let Some(result) = classifiable_core {
            core_ids.insert(id.clone());
            relevant_identities.insert(result.identity_id.as_ref().expect("checked").to_string());
            continue;
        }
        let Some(candidate) = classify_dev_namespace_event(id, bytes)? else {
            return Err("continuity event is outside the closed supported profile registry".into());
        };
        relevant_identities.insert(candidate.identity_id.clone());
        relevant_namespaces.insert((candidate.profile.clone(), candidate.namespace_id.clone()));
        profile_candidates.insert(id.clone(), candidate);
    }
    let mut core_view: BTreeMap<String, Vec<u8>> = core_ids
        .iter()
        .map(|id| {
            (
                id.clone(),
                pending.get(id).expect("classified pending event").0.clone(),
            )
        })
        .collect();
    let mut profile_view_0_2 = BTreeMap::<String, Vec<u8>>::new();
    let mut profile_view_0_3 = BTreeMap::<String, Vec<u8>>::new();
    for (id, candidate) in &profile_candidates {
        let bytes = pending.get(id).expect("classified pending event").0.clone();
        match candidate.profile.as_str() {
            DEV_NAMESPACE_0_2_PROFILE => {
                profile_view_0_2.insert(id.clone(), bytes);
            }
            DEV_NAMESPACE_0_3_PROFILE => {
                profile_view_0_3.insert(id.clone(), bytes);
            }
            _ => return Err("continuity profile classifier escaped the closed registry".into()),
        }
    }
    let mut stored_metadata = BTreeMap::new();
    for id in app
        .event_ids()
        .map_err(|_| "stored event index is unavailable".to_owned())?
    {
        let metadata: EventMetadata = serde_json::from_slice(
            &fs::read(app.metadata_path(&id))
                .map_err(|_| "stored event metadata is unavailable".to_owned())?,
        )
        .map_err(|_| "stored event metadata is malformed".to_owned())?;
        if !valid_event_metadata(&metadata) {
            return Err("stored event metadata violates the closed schema".into());
        }
        if is_dev_namespace_profile(&metadata.profile)
            && metadata.namespace_id.as_ref().is_some_and(|namespace| {
                relevant_namespaces.contains(&(metadata.profile.clone(), namespace.clone()))
            })
        {
            let bytes = fs::read(app.event_path(&id))
                .map_err(|_| "stored profile event bytes are unavailable".to_owned())?;
            match metadata.profile.as_str() {
                DEV_NAMESPACE_0_2_PROFILE => {
                    profile_view_0_2.entry(id.clone()).or_insert(bytes);
                }
                DEV_NAMESPACE_0_3_PROFILE => {
                    profile_view_0_3.entry(id.clone()).or_insert(bytes);
                }
                _ => unreachable!("filtered dev-namespace profile"),
            }
            relevant_identities.insert(metadata.identity_id.clone());
        }
        stored_metadata.insert(id, metadata);
    }
    for (id, metadata) in stored_metadata {
        if is_core_metadata(&metadata) && relevant_identities.contains(&metadata.identity_id) {
            core_view.entry(id.clone()).or_insert(
                fs::read(app.event_path(&id))
                    .map_err(|_| "stored Core event bytes are unavailable".to_owned())?,
            );
        }
    }
    let core_evidence: Vec<_> = core_view
        .iter()
        .map(|(label, bytes)| Core01Evidence { label, bytes })
        .collect();
    let core_reconstruction = reconstruct_core_0_1(&core_evidence, &[], &[])
        .map_err(|error| format!("continuity Core reconstruction failed: {error}"))?;
    let mut verified = BTreeMap::<String, VerifiedEvent>::new();
    for id in &core_ids {
        let (_, predecessor, _) = pending.get(id).expect("classified pending event");
        let subject = core_reconstruction.event_results.iter().find(|result| {
            result
                .event_id
                .as_ref()
                .is_some_and(|value| value.to_string() == *id)
        });
        let Some(subject) = subject.filter(|result| {
            result.identity_id.is_some()
                && result.missing_dependencies.is_empty()
                && storable_reconstruction_disposition(result.disposition)
        }) else {
            return Err("continuity event is not storable Core history".into());
        };
        if subject.signer_previous.as_ref().map(ToString::to_string) != *predecessor {
            return Err("continuity predecessor differs from the signed Core predecessor".into());
        }
        verified.insert(
            id.clone(),
            VerifiedEvent {
                identity_id: subject.identity_id.as_ref().expect("checked").to_string(),
                profile: CORE_0_1_PROFILE.to_owned(),
                namespace_id: None,
                disposition: disposition_name(subject.disposition).to_owned(),
                authoritative: subject.authoritative,
            },
        );
    }
    for (id, candidate) in &profile_candidates {
        let (_, predecessor, _) = pending.get(id).expect("classified pending event");
        let view = match candidate.profile.as_str() {
            DEV_NAMESPACE_0_2_PROFILE => &profile_view_0_2,
            DEV_NAMESPACE_0_3_PROFILE => &profile_view_0_3,
            _ => return Err("continuity profile classifier escaped the closed registry".into()),
        };
        let mut event = reconstruct_dev_namespace_for_storage(
            &candidate.profile,
            id,
            &candidate.identity_id,
            predecessor,
            view,
            &core_evidence,
        )
        .map_err(|error| format!("continuity {error}"))?;
        if event
            .namespace_id
            .as_ref()
            .is_some_and(|reconstructed| reconstructed != &candidate.namespace_id)
        {
            return Err(
                "continuity classified and reconstructed namespace selectors differ".into(),
            );
        }
        event.namespace_id = Some(candidate.namespace_id.clone());
        verified.insert(id.clone(), event);
    }
    if !verified
        .values()
        .any(|event| event.identity_id == bundle.body.identity_id)
    {
        return Err("continuity bundle lacks evidence for its subject identity".into());
    }
    let local_key_hex = hex::encode(VerifyingKey::from(&app.signing_key).to_bytes());
    let local_provider_id = app.provider_id();
    let mut metadata_replacements = BTreeMap::<String, (Vec<u8>, Vec<u8>)>::new();
    for (id, (bytes, predecessor, _)) in &pending {
        if !app.event_path(id).exists() {
            continue;
        }
        let stored_bytes = fs::read(app.event_path(id))
            .map_err(|_| "stored event bytes are unavailable".to_owned())?;
        if stored_bytes != *bytes {
            return Err("stored EventId bytes differ from continuity bytes".into());
        }
        let metadata_path = app.metadata_path(id);
        let (metadata_bytes, metadata) = fs::read(&metadata_path)
            .ok()
            .and_then(|raw| {
                serde_json::from_slice::<EventMetadata>(&raw)
                    .ok()
                    .map(|metadata| (raw, metadata))
            })
            .ok_or_else(|| "stored event metadata is unavailable or malformed".to_owned())?;
        let event_verification = verified
            .get(id)
            .ok_or_else(|| "verified continuity metadata is unavailable".to_owned())?;
        if !valid_event_metadata(&metadata)
            || metadata.identity_id != event_verification.identity_id
            || !metadata_profile_matches(&metadata, &event_verification.profile)
            || (metadata.namespace_id.is_some()
                && metadata.namespace_id != event_verification.namespace_id)
            || metadata.predecessor_event_id != *predecessor
        {
            return Err("stored event metadata differs from continuity lineage".into());
        }
        let local_receipt = fs::read(app.receipt_path(id))
            .ok()
            .and_then(|raw| serde_json::from_slice::<Value>(&raw).ok())
            .ok_or_else(|| "stored local relay receipt is unavailable or malformed".to_owned())?;
        verify_relay_receipt(
            &local_receipt,
            &local_key_hex,
            &local_provider_id,
            id,
            bytes.len(),
        )
        .map_err(|message| format!("stored local {message}"))?;
        let desired_metadata = serde_json::to_vec(&metadata_for_verified_event(
            id,
            bytes,
            event_verification,
            predecessor.clone(),
        )?)
        .expect("metadata serializable");
        if desired_metadata != metadata_bytes {
            metadata_replacements.insert(id.clone(), (metadata_bytes, desired_metadata));
        }
        let source_path = app.source_receipt_path(id, source_provider);
        if source_path.exists() {
            let stored_source = fs::read(source_path)
                .ok()
                .and_then(|raw| serde_json::from_slice::<RelayReceiptEnvelope>(&raw).ok())
                .ok_or_else(|| {
                    "stored source relay receipt is unavailable or malformed".to_owned()
                })?;
            verify_relay_receipt_envelope(
                &stored_source,
                key_hex,
                source_provider,
                id,
                bytes.len(),
            )
            .map_err(|message| format!("stored source {message}"))?;
        }
    }
    let new_events = pending
        .keys()
        .filter(|id| !app.event_path(id).exists())
        .count();
    if app
        .event_ids()
        .map_err(|_| "event index unavailable".to_owned())?
        .len()
        .saturating_add(new_events)
        > MAX_EVENTS
    {
        return Err("event quota exceeded".into());
    }
    let event_bytes_added: u64 = pending
        .iter()
        .filter(|(id, _)| !app.event_path(id).exists())
        .map(|(_, (bytes, _, _))| bytes.len() as u64)
        .sum();
    let mut sidecars = BTreeMap::new();
    let mut source_additions = BTreeMap::new();
    let mut persisted_added = 0_u64;
    for (previous, replacement) in metadata_replacements.values() {
        persisted_added =
            persisted_added.saturating_add(replacement.len().saturating_sub(previous.len()) as u64);
    }
    for (id, (bytes, predecessor, source_receipt)) in &pending {
        let source_bytes = serde_json::to_vec(source_receipt).expect("source receipt serializable");
        if !app.source_receipt_path(id, source_provider).exists() {
            persisted_added = persisted_added.saturating_add(source_bytes.len() as u64);
            source_additions.insert(id.clone(), source_bytes);
        }
        if !app.event_path(id).exists() {
            let event_verification = verified
                .get(id)
                .ok_or_else(|| "verified continuity metadata is unavailable".to_owned())?;
            let metadata_bytes = serde_json::to_vec(&metadata_for_verified_event(
                id,
                bytes,
                event_verification,
                predecessor.clone(),
            )?)
            .expect("metadata serializable");
            let receipt_bytes =
                serde_json::to_vec(&app.receipt(id, bytes.len())).expect("receipt serializable");
            persisted_added = persisted_added
                .saturating_add(bytes.len() as u64)
                .saturating_add(metadata_bytes.len() as u64)
                .saturating_add(receipt_bytes.len() as u64);
            sidecars.insert(id.clone(), (metadata_bytes, receipt_bytes));
        }
    }
    let mut namespace_charges = Vec::new();
    for (id, (bytes, _, _)) in &pending {
        let event_verification = verified
            .get(id)
            .ok_or_else(|| "verified continuity metadata is unavailable".to_owned())?;
        if !is_dev_namespace_profile(&event_verification.profile) {
            continue;
        }
        let namespace_id = event_verification
            .namespace_id
            .clone()
            .ok_or_else(|| "verified namespace selector is unavailable".to_owned())?;
        let created = sidecars.contains_key(id);
        let mut retained_bytes = 0_u64;
        if created {
            let (metadata_bytes, receipt_bytes) = sidecars
                .get(id)
                .ok_or_else(|| "event sidecar preparation failed".to_owned())?;
            retained_bytes = retained_bytes
                .saturating_add(bytes.len() as u64)
                .saturating_add(metadata_bytes.len() as u64)
                .saturating_add(receipt_bytes.len() as u64);
        }
        if let Some(source_bytes) = source_additions.get(id) {
            retained_bytes = retained_bytes.saturating_add(source_bytes.len() as u64);
        }
        if let Some((previous, replacement)) = metadata_replacements.get(id) {
            retained_bytes = retained_bytes
                .saturating_add(replacement.len().saturating_sub(previous.len()) as u64);
        }
        if created || retained_bytes != 0 {
            namespace_charges.push(namespace_allocation::Charge {
                profile_id: event_verification.profile.clone(),
                namespace_id,
                events: u64::from(created),
                retained_bytes,
            });
        }
    }
    let namespace_policy = if namespace_charges.is_empty() {
        None
    } else {
        namespace_allocation::load_policy(
            &app.root,
            &VerifyingKey::from(&app.signing_key).to_bytes(),
            app.namespace_allocation_required,
        )
        .map_err(|failure| failure.message().to_owned())?
    };
    let namespace_usage = namespace_allocation::prepare_usage(
        &app.root,
        namespace_policy.as_ref(),
        &namespace_charges,
    )
    .map_err(|failure| failure.message().to_owned())?;
    let admission_added = event_bytes_added;
    let mut usage = admission
        .map(|credential| load_usage(app, credential))
        .transpose()?;
    if admission
        .zip(usage.as_ref())
        .is_some_and(|(credential, usage)| {
            !usage_allows(usage, credential, new_events as u64, 0, admission_added)
        })
    {
        return Err("Ion admission persistent write quota exceeded".into());
    }
    let namespace_usage_growth = namespace_usage_net_growth(&namespace_usage)?;
    let mut admission_usage_growth = 0_u64;
    if let (Some(credential), Some(usage)) = (admission, usage.as_mut()) {
        usage.events = usage.events.saturating_add(new_events as u64);
        usage.imports = usage.imports.saturating_add(1);
        usage.write_bytes = usage.write_bytes.saturating_add(admission_added);
        usage.updated_at_ms = now_ms();
        admission_usage_growth = admission_usage_net_growth(app, credential, usage)?;
    }
    enforce_global_data_quota(
        app,
        persisted_added,
        namespace_usage_growth,
        admission_usage_growth,
    )?;
    let mut usage_reservation = None;
    if let (Some(credential), Some(usage)) = (admission, usage.as_ref()) {
        usage_reservation = Some(
            reserve_usage(app, credential, usage)
                .map_err(|_| "Ion admission usage persistence failed".to_owned())?,
        );
    }
    if !namespace_usage.is_empty() {
        let mut updates = Vec::new();
        for (id, (bytes, _, _)) in &pending {
            let event_path = app.event_path(id);
            if !event_path.exists() {
                let (metadata_bytes, receipt_bytes) = sidecars
                    .get(id)
                    .ok_or_else(|| "event sidecar preparation failed".to_owned())?;
                updates.push(namespace_transaction::Update::new(
                    app.metadata_path(id),
                    metadata_bytes.clone(),
                ));
                updates.push(namespace_transaction::Update::new(
                    app.receipt_path(id),
                    receipt_bytes.clone(),
                ));
            }
            if let Some((_, replacement)) = metadata_replacements.get(id) {
                updates.push(namespace_transaction::Update::new(
                    app.metadata_path(id),
                    replacement.clone(),
                ));
            }
            if let Some(source_bytes) = source_additions.get(id) {
                updates.push(namespace_transaction::Update::new(
                    app.source_receipt_path(id, source_provider),
                    source_bytes.clone(),
                ));
            }
            if !event_path.exists() {
                updates.push(namespace_transaction::Update::new(
                    event_path,
                    bytes.clone(),
                ));
            }
        }
        if let Err(failure) = commit_namespace_transaction(app, namespace_usage, updates) {
            if failure.safe_to_release_external_reservations() {
                if let Some(reservation) = usage_reservation.take() {
                    rollback_usage(reservation);
                }
            }
            return Err(failure.message().to_owned());
        }
        return Ok(pending.len());
    }
    let mut written = Vec::new();
    let mut replaced = Vec::new();
    let write_result = (|| -> Result<(), String> {
        for (id, (bytes, _, _)) in &pending {
            let event_path = app.event_path(id);
            if !event_path.exists() {
                let (metadata_bytes, receipt_bytes) = sidecars
                    .get(id)
                    .ok_or_else(|| "event sidecar preparation failed".to_owned())?;
                let metadata_path = app.metadata_path(id);
                atomic_write(&metadata_path, metadata_bytes)
                    .map_err(|_| "metadata persistence failed".to_owned())?;
                written.push(metadata_path);
                let receipt_path = app.receipt_path(id);
                atomic_write(&receipt_path, receipt_bytes)
                    .map_err(|_| "receipt persistence failed".to_owned())?;
                written.push(receipt_path);
            }
            if let Some((previous, replacement)) = metadata_replacements.get(id) {
                let metadata_path = app.metadata_path(id);
                atomic_write(&metadata_path, replacement)
                    .map_err(|_| "stored event metadata reconciliation failed".to_owned())?;
                replaced.push((metadata_path, previous.clone()));
            }
            if let Some(source_bytes) = source_additions.get(id) {
                let source_path = app.source_receipt_path(id, source_provider);
                atomic_write(&source_path, source_bytes)
                    .map_err(|_| "source receipt persistence failed".to_owned())?;
                written.push(source_path);
            }
            if !event_path.exists() {
                // Exact event bytes are the commit marker for this imported record.
                atomic_write(&event_path, bytes)
                    .map_err(|_| "event persistence failed".to_owned())?;
                written.push(event_path);
            }
        }
        Ok(())
    })();
    if let Err(error) = write_result {
        let removed = rollback_written(&mut written);
        let restored = rollback_replaced(&mut replaced);
        if removed && restored {
            if let Some(reservation) = usage_reservation {
                rollback_usage(reservation);
            }
            return Err(error);
        }
        return Err(format!(
            "{error}; persistence rollback incomplete and quota reservations retained"
        ));
    }
    Ok(pending.len())
}

fn verify_signed_parts<T: Serialize>(
    domain: &[u8],
    body: &T,
    payload_hex: &str,
    signature_hex: &str,
    key_hex: &str,
) -> Result<(), String> {
    let payload = hex::decode(payload_hex).map_err(|_| "invalid signed payload".to_owned())?;
    let deterministic =
        serde_json::to_vec(body).map_err(|_| "document serialization failed".to_owned())?;
    if payload != deterministic {
        return Err("signed payload is not the exact deterministic JSON body".into());
    }
    let raw_key: [u8; 32] = hex::decode(key_hex)
        .map_err(|_| "invalid provider key".to_owned())?
        .try_into()
        .map_err(|_| "invalid provider key".to_owned())?;
    let raw_signature: [u8; 64] = hex::decode(signature_hex)
        .map_err(|_| "invalid signature".to_owned())?
        .try_into()
        .map_err(|_| "invalid signature".to_owned())?;
    let key = VerifyingKey::from_bytes(&raw_key).map_err(|_| "invalid provider key".to_owned())?;
    let mut signed = Vec::with_capacity(domain.len() + 1 + payload.len());
    signed.extend_from_slice(domain);
    signed.push(0);
    signed.extend_from_slice(&payload);
    key.verify(&signed, &Signature::from_bytes(&raw_signature))
        .map_err(|_| "signature verification failed".to_owned())
}

fn bounded_manifest_text(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= 512
        && value
            .bytes()
            .all(|byte| byte == b' ' || byte.is_ascii_graphic())
}

fn bounded_manifest_set(values: &[String], minimum: usize) -> bool {
    (minimum..=32).contains(&values.len())
        && values.iter().all(|value| bounded_manifest_text(value))
        && strictly_sorted(values)
}

fn verify_source_manifest(value: &Value) -> Result<SourceManifestEnvelope, String> {
    let envelope: SourceManifestEnvelope = serde_json::from_value(value.clone())
        .map_err(|_| "source manifest violates the closed v0.2 envelope".to_owned())?;
    let body = &envelope.body;
    if body.manifest_schema != "ion.provider-manifest@0.2"
        || body.manifest_version == 0
        || body
            .previous_manifest_id
            .as_ref()
            .is_some_and(|id| !safe_digest(id))
        || body.protocol != "ion-reference-host-v0"
        || body.transport_status != "provisional"
        || !safe_digest(&body.provider_id)
        || body.provider_public_key_hex.len() != 64
        || !is_lower_hex(&body.provider_public_key_hex)
        || !bounded_manifest_text(&body.operator_label)
        || !bounded_manifest_text(&body.operator_identity)
        || !bounded_manifest_text(&body.endpoint)
        || !bounded_manifest_set(&body.endpoints, 1)
        || !body
            .endpoints
            .contains(&format!("ion.transport@0.1={}", body.endpoint))
        || !bounded_manifest_set(&body.capabilities, 1)
        || !["blob", "continuity", "indexing", "relay", "serving"]
            .iter()
            .all(|role| {
                body.capabilities
                    .iter()
                    .any(|capability| capability == role)
            })
        || !bounded_manifest_set(&body.supported_protocol_versions, 1)
        || !body
            .supported_protocol_versions
            .iter()
            .any(|version| version == "ion.transport@0.1")
        || !bounded_manifest_set(&body.supported_profiles, 1)
        || !bounded_manifest_set(&body.jurisdictions, 1)
        || !bounded_manifest_set(&body.content_policies, 1)
        || !bounded_manifest_text(&body.storage_implementation)
        || !bounded_manifest_text(&body.retention)
        || !bounded_manifest_text(&body.retention_limits)
        || !bounded_manifest_text(&body.quota_or_pricing)
        || !bounded_manifest_text(&body.sponsorship_terms)
        || !bounded_manifest_text(&body.billing_principal)
        || body.intermediary_fees.len() > 32
        || body.intermediary_fees.iter().any(|fee| {
            !bounded_manifest_text(&fee.intermediary_identity) || fee.fee_basis_points > 10_000
        })
        || !body
            .intermediary_fees
            .windows(2)
            .all(|pair| pair[0].intermediary_identity < pair[1].intermediary_identity)
        || !bounded_manifest_set(&body.moderation_policy_references, 0)
        || !bounded_manifest_set(&body.classifier_references, 0)
        || !bounded_manifest_set(&body.appeal_routes, 0)
        || !bounded_manifest_set(&body.custody_guarantees, 0)
        || !bounded_manifest_set(&body.availability_audit_references, 0)
        || !bounded_manifest_set(&body.operator_disclosures, 1)
        || !bounded_manifest_set(&body.dependencies, 1)
        || !bounded_manifest_set(&body.upstream_dependencies, 1)
        || !bounded_manifest_text(&body.exit_export_route)
        || !bounded_manifest_text(&body.exit_and_migration_process)
        || !bounded_manifest_text(&body.authored_event_boundary)
        || body.quotas.max_events == 0
        || body.quotas.max_events > MAX_EVENTS
        || body.quotas.max_blobs == 0
        || body.quotas.max_blobs > MAX_BLOBS
        || body.quotas.max_event_bytes == 0
        || body.quotas.max_event_bytes > MAX_EVENT_BYTES
        || body.quotas.max_blob_bytes == 0
        || body.quotas.max_blob_bytes > MAX_BLOB_BYTES
        || body.quotas.max_total_data_bytes == 0
        || body.quotas.max_total_data_bytes > MAX_DATA_BYTES
        || body.quotas.max_continuity_bundle_bytes == 0
        || body.quotas.max_continuity_bundle_bytes > MAX_BUNDLE_BYTES
        || body.quotas.max_sse_replay_records == 0
        || body.quotas.max_sse_replay_records > MAX_REPLAY
        || body.quotas.max_connections == 0
        || body.quotas.max_connections > 64
        || body.quotas.max_total_data_bytes < body.quotas.max_event_bytes as u64
        || body.quotas.max_total_data_bytes < body.quotas.max_blob_bytes as u64
    {
        return Err("source manifest violates the closed bounded v0.2 body".into());
    }
    let raw_key = hex::decode(&body.provider_public_key_hex)
        .map_err(|_| "source manifest provider key is invalid".to_owned())?;
    if hex::encode(Sha256::digest(
        [b"ion:provider-id:v0\0".as_slice(), raw_key.as_slice()].concat(),
    )) != body.provider_id
    {
        return Err("source manifest provider id mismatch".into());
    }
    verify_signed_parts(
        MANIFEST_DOMAIN,
        body,
        &envelope.signed_payload_hex,
        &envelope.signature_hex,
        &body.provider_public_key_hex,
    )?;
    Ok(envelope)
}

fn storable_reconstruction_disposition(disposition: Disposition) -> bool {
    matches!(
        disposition,
        Disposition::AcceptAuthorityWithinScope
            | Disposition::AcceptWithoutAuthority
            | Disposition::PreserveConflict
    )
}

fn classifiable_core_disposition(disposition: Disposition) -> bool {
    !matches!(
        disposition,
        Disposition::RejectUnsupported | Disposition::PreserveWithoutSemanticClaim
    )
}

fn storable_profile_disposition(disposition: Disposition) -> bool {
    matches!(
        disposition,
        Disposition::AcceptAuthorityWithinScope
            | Disposition::AcceptWithoutAuthority
            | Disposition::PreserveConflict
            | Disposition::PreservePendingEvidence
    )
}

fn reconstructed_event<'a>(
    reconstruction: &'a ion_core::Core01Reconstruction,
    event_id: &str,
    identity_id: &str,
) -> Option<&'a ion_core::Core01EventResult> {
    reconstruction.event_results.iter().find(|result| {
        result
            .event_id
            .as_ref()
            .is_some_and(|id| id.to_string() == event_id)
            && result
                .identity_id
                .as_ref()
                .is_some_and(|id| id.to_string() == identity_id)
    })
}

fn reconstruct_identity_history(
    app: &App,
    identity_id: &str,
    additions: &BTreeMap<String, Vec<u8>>,
) -> Result<ion_core::Core01Reconstruction, String> {
    let mut events = BTreeMap::new();
    for id in app
        .event_ids()
        .map_err(|_| "stored event index is unavailable".to_owned())?
    {
        let metadata: EventMetadata = serde_json::from_slice(
            &fs::read(app.metadata_path(&id))
                .map_err(|_| "stored event metadata is unavailable".to_owned())?,
        )
        .map_err(|_| "stored event metadata is malformed".to_owned())?;
        if !valid_event_metadata(&metadata) {
            return Err("stored event metadata violates the closed schema".into());
        }
        if is_core_metadata(&metadata) && metadata.identity_id == identity_id {
            let bytes = fs::read(app.event_path(&id))
                .map_err(|_| "stored event bytes are unavailable".to_owned())?;
            events.insert(id, bytes);
        }
    }
    for (id, bytes) in additions {
        events.insert(id.clone(), bytes.clone());
    }
    if events.len() > 1_024 {
        return Err("identity history exceeds the 1,024-event Core reconstruction bound".into());
    }
    let owned: Vec<_> = events.into_iter().collect();
    let evidence: Vec<_> = owned
        .iter()
        .map(|(id, bytes)| Core01Evidence { label: id, bytes })
        .collect();
    reconstruct_core_0_1(&evidence, &[], &[])
        .map_err(|error| format!("Core reconstruction failed: {error}"))
}

fn verify_moderation_event_for_storage(
    app: &App,
    event_id: &str,
    bytes: &[u8],
    predecessor: &Option<String>,
) -> Result<Option<VerifiedEvent>, String> {
    let Ok(candidate_inspection) = continuity_v1_inspection(event_id, bytes) else {
        return Ok(None);
    };
    if candidate_inspection.profile != MODERATION_0_2_PROFILE {
        return Ok(None);
    }
    let candidate_identity = candidate_inspection
        .issuer_identity_id
        .clone()
        .ok_or_else(|| "moderation evidence omits its issuer identity".to_owned())?;
    let mut metadata = BTreeMap::<String, ContinuityV1MetadataEntry>::new();
    for stored_id in app
        .event_ids()
        .map_err(|_| "stored event index is unavailable".to_owned())?
    {
        let value: EventMetadata = serde_json::from_slice(
            &fs::read(app.metadata_path(&stored_id))
                .map_err(|_| "stored event metadata is unavailable".to_owned())?,
        )
        .map_err(|_| "stored event metadata is malformed".to_owned())?;
        if !valid_event_metadata(&value) {
            return Err("stored event metadata violates the closed schema".into());
        }
        if is_dev_namespace_profile(&value.profile) {
            continue;
        }
        if value.schema.as_deref() != Some("ion.provider-event-metadata@3")
            || value.event_id.as_deref() != Some(&stored_id)
        {
            return Err("stored event metadata requires a v3 reference upgrade".into());
        }
        let inspection: ContinuityV1ReferenceIndex = serde_json::from_value(
            value
                .reference_index
                .ok_or_else(|| "stored event metadata lacks its reference index".to_owned())?,
        )
        .map_err(|_| "stored event reference metadata is malformed".to_owned())?;
        if inspection.event_id != stored_id {
            return Err("stored event reference metadata differs from its EventId".into());
        }
        metadata.insert(
            stored_id,
            ContinuityV1MetadataEntry {
                profile: value.profile,
                identity_id: value.identity_id,
                inspection,
            },
        );
    }
    let mut semantic = BTreeMap::from([(event_id.to_owned(), candidate_inspection)]);
    let mut processed = BTreeSet::new();
    loop {
        let Some(next) = semantic
            .keys()
            .find(|candidate| !processed.contains(*candidate))
            .cloned()
        else {
            break;
        };
        processed.insert(next.clone());
        let inspection = semantic[&next].clone();
        for reference in inspection.semantic_event_refs {
            if continuity_v1_leaf_relation(MODERATION_0_2_PROFILE, &reference.relation) {
                continue;
            }
            if !continuity_v1_recursive_relation(MODERATION_0_2_PROFILE, &reference.relation) {
                return Err("moderation evidence has an unknown semantic relation".into());
            }
            if semantic.contains_key(&reference.event_id) {
                continue;
            }
            let Some(dependency) = metadata.get(&reference.event_id) else {
                continue;
            };
            if dependency.profile != MODERATION_0_2_PROFILE {
                return Err("moderation semantic dependency has the wrong profile".into());
            }
            semantic.insert(reference.event_id, dependency.inspection.clone());
        }
    }
    let signer_pairs: BTreeSet<_> = semantic
        .values()
        .map(|inspection| {
            Ok((
                inspection
                    .issuer_identity_id
                    .clone()
                    .ok_or_else(|| "moderation evidence omits issuer identity".to_owned())?,
                inspection
                    .signing_key_id
                    .clone()
                    .ok_or_else(|| "moderation evidence omits signing key".to_owned())?,
            ))
        })
        .collect::<Result<_, String>>()?;
    let mut selected_ids: BTreeSet<_> = semantic.keys().cloned().collect();
    let mut relevant_identities = BTreeSet::from([candidate_identity.clone()]);
    for (stored_id, entry) in &metadata {
        if entry.profile == MODERATION_0_2_PROFILE
            && entry
                .inspection
                .issuer_identity_id
                .as_ref()
                .zip(entry.inspection.signing_key_id.as_ref())
                .is_some_and(|(identity, key)| {
                    signer_pairs.contains(&(identity.clone(), key.clone()))
                })
        {
            selected_ids.insert(stored_id.clone());
            relevant_identities.insert(entry.identity_id.clone());
        }
    }
    if selected_ids.len() > 256 {
        return Err("moderation evidence exceeds the 256-event reconstruction bound".into());
    }
    let mut profile_owned = BTreeMap::from([(event_id.to_owned(), bytes.to_vec())]);
    for selected_id in selected_ids {
        if selected_id == event_id {
            continue;
        }
        let exact = fs::read(app.event_path(&selected_id))
            .map_err(|_| "stored moderation bytes are unavailable".to_owned())?;
        let inspected = continuity_v1_inspection(&selected_id, &exact)
            .map_err(|_| "stored moderation reference inspection failed".to_owned())?;
        if serde_json::to_value(&inspected).ok()
            != serde_json::to_value(&metadata[&selected_id].inspection).ok()
        {
            return Err("stored moderation bytes differ from their reference metadata".into());
        }
        profile_owned.insert(selected_id, exact);
    }
    if profile_owned
        .values()
        .try_fold(0usize, |total, value| total.checked_add(value.len()))
        .is_none_or(|total| total > 2 * 1024 * 1024)
    {
        return Err("moderation evidence exceeds the 2 MiB reconstruction bound".into());
    }
    let core_ids: Vec<_> = metadata
        .iter()
        .filter(|(_, entry)| {
            matches!(entry.profile.as_str(), CORE_0_0_PROFILE | CORE_0_1_PROFILE)
                && relevant_identities.contains(&entry.identity_id)
        })
        .map(|(stored_id, _)| stored_id.clone())
        .collect();
    if core_ids.len() > 1_024 {
        return Err("Core authority exceeds the bounded moderation view".into());
    }
    let core_bytes = core_ids.iter().try_fold(0u64, |total, stored_id| {
        let length = fs::metadata(app.event_path(stored_id))
            .map_err(|_| "stored Core authority bytes are unavailable".to_owned())?
            .len();
        total
            .checked_add(length)
            .ok_or_else(|| "Core authority exceeds the bounded moderation view".to_owned())
    })?;
    if core_bytes > 16 * 1024 * 1024 {
        return Err("Core authority exceeds the bounded moderation view".into());
    }
    let mut core_owned = BTreeMap::new();
    for stored_id in core_ids {
        core_owned.insert(
            stored_id.clone(),
            fs::read(app.event_path(&stored_id))
                .map_err(|_| "stored Core authority bytes are unavailable".to_owned())?,
        );
    }
    let profile_evidence: Vec<_> = profile_owned
        .iter()
        .map(|(label, event_bytes)| Moderation02Evidence {
            label,
            bytes: event_bytes,
        })
        .collect();
    let core_evidence: Vec<_> = core_owned
        .iter()
        .map(|(label, event_bytes)| Core01Evidence {
            label,
            bytes: event_bytes,
        })
        .collect();
    let reconstruction = reconstruct_moderation_0_2(&profile_evidence, &core_evidence)
        .map_err(|error| format!("moderation reconstruction failed: {error}"))?;
    let subject = reconstruction
        .event_results
        .iter()
        .find(|result| {
            result.event_id.is_some_and(|id| id.to_string() == event_id)
                && result
                    .identity_id
                    .is_some_and(|id| id.to_string() == candidate_identity)
        })
        .filter(|result| storable_profile_disposition(result.disposition))
        .ok_or_else(|| "moderation reconstruction did not yield storable evidence".to_owned())?;
    if subject.signer_previous.map(|id| id.to_string()) != *predecessor {
        return Err("transport predecessor differs from the signed moderation predecessor".into());
    }
    Ok(Some(VerifiedEvent {
        identity_id: candidate_identity,
        profile: MODERATION_0_2_PROFILE.to_owned(),
        namespace_id: None,
        disposition: disposition_name(subject.disposition).to_owned(),
        authoritative: subject.profile_authoritative,
    }))
}

fn verify_event_for_storage(
    app: &App,
    event_id: &str,
    bytes: &[u8],
    predecessor: &Option<String>,
) -> Result<VerifiedEvent, String> {
    let candidate_evidence = [Core01Evidence {
        label: "transport/candidate",
        bytes,
    }];
    let core_candidate = reconstruct_core_0_1(&candidate_evidence, &[], &[])
        .map_err(|error| format!("Core reconstruction failed: {error}"))?;
    let core_selector = core_candidate.event_results.iter().find(|result| {
        result
            .event_id
            .as_ref()
            .is_some_and(|id| id.to_string() == event_id)
            && result.identity_id.is_some()
            && result.kind.is_some()
            && classifiable_core_disposition(result.disposition)
    });
    if let Some(candidate) = core_selector {
        if predecessor
            .as_ref()
            .is_some_and(|id| !app.event_path(id).exists())
        {
            return Err("predecessor bytes are not available for Core reconstruction".into());
        }
        let identity_id = candidate
            .identity_id
            .as_ref()
            .expect("selector checked")
            .to_string();
        let additions = BTreeMap::from([(event_id.to_owned(), bytes.to_vec())]);
        let reconstruction = reconstruct_identity_history(app, &identity_id, &additions)?;
        if let Some(subject) = reconstructed_event(&reconstruction, event_id, &identity_id) {
            if storable_reconstruction_disposition(subject.disposition)
                && subject.missing_dependencies.is_empty()
            {
                if subject.signer_previous.as_ref().map(ToString::to_string) != *predecessor {
                    return Err(
                        "transport predecessor differs from the signed Core predecessor".into(),
                    );
                }
                return Ok(VerifiedEvent {
                    identity_id,
                    profile: CORE_0_1_PROFILE.to_owned(),
                    namespace_id: None,
                    disposition: disposition_name(subject.disposition).to_owned(),
                    authoritative: subject.authoritative,
                });
            }
        }
    }

    if let Some(verified) = verify_moderation_event_for_storage(app, event_id, bytes, predecessor)?
    {
        return Ok(verified);
    }

    let Some(profile_candidate) = classify_dev_namespace_event(event_id, bytes)? else {
        return Err(
            "event is neither storable Core nor valid moderation/dev-namespace evidence".into(),
        );
    };
    let identity_id = profile_candidate.identity_id;
    let namespace_selector = profile_candidate.namespace_id;
    let mut profile_owned = BTreeMap::<String, Vec<u8>>::new();
    let mut core_owned = BTreeMap::<String, Vec<u8>>::new();
    let mut relevant_identities = BTreeSet::from([identity_id.clone()]);
    let mut metadata_by_id = BTreeMap::new();
    for id in app
        .event_ids()
        .map_err(|_| "stored event index is unavailable".to_owned())?
    {
        let metadata: EventMetadata = serde_json::from_slice(
            &fs::read(app.metadata_path(&id))
                .map_err(|_| "stored event metadata is unavailable".to_owned())?,
        )
        .map_err(|_| "stored event metadata is malformed".to_owned())?;
        if !valid_event_metadata(&metadata) {
            return Err("stored event metadata violates the closed schema".into());
        }
        if metadata.profile == profile_candidate.profile
            && metadata.namespace_id.as_ref() == Some(&namespace_selector)
        {
            profile_owned.insert(
                id.clone(),
                fs::read(app.event_path(&id))
                    .map_err(|_| "stored event bytes are unavailable".to_owned())?,
            );
            relevant_identities.insert(metadata.identity_id.clone());
        }
        metadata_by_id.insert(id, metadata);
    }
    profile_owned.insert(event_id.to_owned(), bytes.to_vec());
    for (id, metadata) in metadata_by_id {
        if is_core_metadata(&metadata) && relevant_identities.contains(&metadata.identity_id) {
            core_owned.insert(
                id.clone(),
                fs::read(app.event_path(&id))
                    .map_err(|_| "stored event bytes are unavailable".to_owned())?,
            );
        }
    }
    let core_evidence: Vec<_> = core_owned
        .iter()
        .map(|(label, bytes)| Core01Evidence { label, bytes })
        .collect();
    let mut verified = reconstruct_dev_namespace_for_storage(
        &profile_candidate.profile,
        event_id,
        &identity_id,
        predecessor,
        &profile_owned,
        &core_evidence,
    )?;
    if verified
        .namespace_id
        .as_ref()
        .is_some_and(|reconstructed| reconstructed != &namespace_selector)
    {
        return Err("classified and reconstructed namespace selectors differ".into());
    }
    // The closed classifier has already derived the routing selector from the
    // signed NamespaceId, or from the profile's exact genesis domain. A
    // pending/non-authoritative reconstruction must not erase that provider-
    // local selector or bypass its shared quota.
    verified.namespace_id = Some(namespace_selector);
    Ok(verified)
}

struct DevNamespaceCandidate {
    profile: String,
    identity_id: String,
    namespace_id: String,
}

fn classify_dev_namespace_event(
    event_id: &str,
    bytes: &[u8],
) -> Result<Option<DevNamespaceCandidate>, String> {
    let evidence_0_2 = [DevNamespace02Evidence {
        label: "transport/profile-candidate-0.2",
        bytes,
    }];
    let reconstruction_0_2 = reconstruct_dev_namespace_0_2(&evidence_0_2, &[])
        .map_err(|error| format!("profile 0.2 reconstruction failed: {error}"))?;
    if let Some(result) = reconstruction_0_2.event_results.iter().find(|result| {
        result.event_id.is_some_and(|id| id.to_string() == event_id)
            && result.identity_id.is_some()
            && result.kind.is_some()
            && result.disposition != Disposition::Reject
    }) {
        let namespace_id = result
            .namespace_id
            .map(|id| id.to_string())
            .or_else(|| {
                (result.kind.as_deref() == Some("namespace.genesis"))
                    .then(|| dev_namespace_id_from_genesis(DEV_NAMESPACE_0_2_PROFILE, event_id))
                    .flatten()
            })
            .ok_or_else(|| "profile event lacks a namespace selector".to_owned())?;
        return Ok(Some(DevNamespaceCandidate {
            profile: DEV_NAMESPACE_0_2_PROFILE.to_owned(),
            identity_id: result.identity_id.expect("selector checked").to_string(),
            namespace_id,
        }));
    }

    let evidence_0_3 = [DevNamespace03Evidence {
        label: "transport/profile-candidate-0.3",
        bytes,
    }];
    let reconstruction_0_3 = reconstruct_dev_namespace_0_3(&evidence_0_3, &[])
        .map_err(|error| format!("profile 0.3 reconstruction failed: {error}"))?;
    if let Some(result) = reconstruction_0_3.event_results.iter().find(|result| {
        result.event_id.is_some_and(|id| id.to_string() == event_id)
            && result.identity_id.is_some()
            && result.kind.is_some()
            && result.disposition != Disposition::Reject
    }) {
        let namespace_id = result
            .namespace_id
            .map(|id| id.to_string())
            .or_else(|| {
                (result.kind.as_deref() == Some("namespace.genesis"))
                    .then(|| dev_namespace_id_from_genesis(DEV_NAMESPACE_0_3_PROFILE, event_id))
                    .flatten()
            })
            .ok_or_else(|| "profile event lacks a namespace selector".to_owned())?;
        return Ok(Some(DevNamespaceCandidate {
            profile: DEV_NAMESPACE_0_3_PROFILE.to_owned(),
            identity_id: result.identity_id.expect("selector checked").to_string(),
            namespace_id,
        }));
    }
    Ok(None)
}

fn reconstruct_dev_namespace_for_storage(
    profile: &str,
    event_id: &str,
    identity_id: &str,
    predecessor: &Option<String>,
    profile_owned: &BTreeMap<String, Vec<u8>>,
    core_evidence: &[Core01Evidence<'_>],
) -> Result<VerifiedEvent, String> {
    let finish = |signer_previous: Option<String>,
                  missing_dependencies: Vec<String>,
                  namespace_id: Option<String>,
                  disposition: Disposition,
                  authoritative: bool|
     -> Result<VerifiedEvent, String> {
        if signer_previous != *predecessor {
            return Err("transport predecessor differs from the signed profile predecessor".into());
        }
        if predecessor
            .as_ref()
            .is_some_and(|parent| !profile_owned.contains_key(parent))
            && (disposition != Disposition::PreservePendingEvidence
                || !predecessor
                    .as_ref()
                    .is_some_and(|parent| missing_dependencies.contains(parent)))
        {
            return Err("absent profile predecessor is not exact pending evidence".into());
        }
        Ok(VerifiedEvent {
            identity_id: identity_id.to_owned(),
            profile: profile.to_owned(),
            namespace_id,
            disposition: disposition_name(disposition).to_owned(),
            authoritative,
        })
    };

    match profile {
        DEV_NAMESPACE_0_2_PROFILE => {
            let evidence: Vec<_> = profile_owned
                .iter()
                .map(|(label, bytes)| DevNamespace02Evidence { label, bytes })
                .collect();
            let reconstruction = reconstruct_dev_namespace_0_2(&evidence, core_evidence)
                .map_err(|error| format!("profile 0.2 reconstruction failed: {error}"))?;
            let subject = reconstruction.event_results.iter().find(|result| {
                result.event_id.is_some_and(|id| id.to_string() == event_id)
                    && result
                        .identity_id
                        .is_some_and(|id| id.to_string() == identity_id)
            });
            let Some(subject) =
                subject.filter(|result| storable_profile_disposition(result.disposition))
            else {
                return Err(
                    "event is not storable under full dev-namespace 0.2 reconstruction".into(),
                );
            };
            finish(
                subject.signer_previous.map(|id| id.to_string()),
                subject
                    .missing_dependencies
                    .iter()
                    .map(ToString::to_string)
                    .collect(),
                subject.namespace_id.map(|id| id.to_string()).or_else(|| {
                    (subject.kind.as_deref() == Some("namespace.genesis"))
                        .then(|| reconstruction.namespace_id.map(|id| id.to_string()))
                        .flatten()
                }),
                subject.disposition,
                subject.authoritative,
            )
        }
        DEV_NAMESPACE_0_3_PROFILE => {
            let evidence: Vec<_> = profile_owned
                .iter()
                .map(|(label, bytes)| DevNamespace03Evidence { label, bytes })
                .collect();
            let reconstruction = reconstruct_dev_namespace_0_3(&evidence, core_evidence)
                .map_err(|error| format!("profile 0.3 reconstruction failed: {error}"))?;
            let subject = reconstruction.event_results.iter().find(|result| {
                result.event_id.is_some_and(|id| id.to_string() == event_id)
                    && result
                        .identity_id
                        .is_some_and(|id| id.to_string() == identity_id)
            });
            let Some(subject) =
                subject.filter(|result| storable_profile_disposition(result.disposition))
            else {
                return Err(
                    "event is not storable under full dev-namespace 0.3 reconstruction".into(),
                );
            };
            finish(
                subject.signer_previous.map(|id| id.to_string()),
                subject
                    .missing_dependencies
                    .iter()
                    .map(ToString::to_string)
                    .collect(),
                subject.namespace_id.map(|id| id.to_string()).or_else(|| {
                    (subject.kind.as_deref() == Some("namespace.genesis"))
                        .then(|| reconstruction.namespace_id.map(|id| id.to_string()))
                        .flatten()
                }),
                subject.disposition,
                subject.authoritative,
            )
        }
        _ => Err("event is outside the closed dev-namespace registry".into()),
    }
}

fn verify_relay_receipt(
    value: &Value,
    key_hex: &str,
    provider_id: &str,
    event_id: &str,
    byte_length: usize,
) -> Result<(), String> {
    let envelope: RelayReceiptEnvelope = serde_json::from_value(value.clone())
        .map_err(|_| "relay receipt violates the closed envelope".to_owned())?;
    verify_relay_receipt_envelope(&envelope, key_hex, provider_id, event_id, byte_length)
}

fn verify_relay_receipt_envelope(
    envelope: &RelayReceiptEnvelope,
    key_hex: &str,
    provider_id: &str,
    event_id: &str,
    byte_length: usize,
) -> Result<(), String> {
    let payload = hex::decode(&envelope.signed_payload_hex)
        .map_err(|_| "relay receipt has invalid payload encoding".to_owned())?;
    let deterministic_body = serde_json::to_vec(&envelope.body)
        .map_err(|_| "relay receipt serialization failed".to_owned())?;
    if payload != deterministic_body {
        return Err("relay receipt payload is not deterministic JSON".into());
    }
    verify_signed_parts(
        RECEIPT_DOMAIN,
        &envelope.body,
        &envelope.signed_payload_hex,
        &envelope.signature_hex,
        key_hex,
    )?;
    if envelope.body.receipt_version != "ion-reference-receipt-v0"
        || envelope.body.transport_status != "provisional"
        || envelope.body.provider_id != provider_id
        || envelope.body.event_id != event_id
        || envelope.body.byte_length != byte_length
        || envelope.body.observed_at_ms > MAX_SAFE_JSON_INTEGER
        || envelope.body.statement != RECEIPT_STATEMENT
    {
        return Err("relay receipt does not exactly bind the source provider and event".into());
    }
    Ok(())
}
fn safe_digest(value: &str) -> bool {
    value.len() == 64
        && value
            .bytes()
            .all(|byte| byte.is_ascii_hexdigit() && !byte.is_ascii_uppercase())
}

fn dev_namespace_id_from_genesis(profile: &str, event_id: &str) -> Option<String> {
    let bytes: [u8; 32] = hex::decode(event_id).ok()?.try_into().ok()?;
    let event_id = Digest32::new(bytes);
    match profile {
        DEV_NAMESPACE_0_2_PROFILE => Some(dev_namespace_0_2_namespace_id(event_id).to_string()),
        DEV_NAMESPACE_0_3_PROFILE => Some(dev_namespace_0_3_namespace_id(event_id).to_string()),
        _ => None,
    }
}

fn is_lower_hex(value: &str) -> bool {
    value.len() % 2 == 0
        && value
            .bytes()
            .all(|byte| byte.is_ascii_hexdigit() && !byte.is_ascii_uppercase())
}

fn strictly_sorted(values: &[String]) -> bool {
    values.windows(2).all(|pair| pair[0] < pair[1])
}

fn bounded_sorted_routes(routes: &[String]) -> bool {
    !routes.is_empty()
        && routes.len() <= 16
        && routes.iter().all(|route| {
            matches!(
                route.as_str(),
                "blob.put" | "continuity.import" | "event.submit"
            )
        })
        && strictly_sorted(routes)
}

fn constant_time_equal(left: &[u8], right: &[u8]) -> bool {
    if left.len() != right.len() {
        return false;
    }
    left.iter()
        .zip(right)
        .fold(0_u8, |difference, (a, b)| difference | (a ^ b))
        == 0
}

fn decode_base64url(value: &str) -> Option<Vec<u8>> {
    if value.is_empty()
        || value.len() > 32_768
        || value
            .bytes()
            .any(|byte| !byte.is_ascii_alphanumeric() && byte != b'-' && byte != b'_')
    {
        return None;
    }
    let unpadded = value;
    if unpadded.len() % 4 == 1 {
        return None;
    }
    let mut output = Vec::with_capacity(unpadded.len() * 3 / 4 + 2);
    let mut accumulator = 0_u32;
    let mut bits = 0_u8;
    for byte in unpadded.bytes() {
        let digit = match byte {
            b'A'..=b'Z' => byte - b'A',
            b'a'..=b'z' => byte - b'a' + 26,
            b'0'..=b'9' => byte - b'0' + 52,
            b'-' => 62,
            b'_' => 63,
            _ => return None,
        };
        accumulator = (accumulator << 6) | u32::from(digit);
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            output.push((accumulator >> bits) as u8);
            accumulator &= (1_u32 << bits).saturating_sub(1);
        }
    }
    if bits > 0 && accumulator != 0 {
        return None;
    }
    Some(output)
}

fn load_usage(app: &App, credential: &AdmissionContext) -> Result<UsageRecord, String> {
    match fs::read(app.usage_path(&credential.admission_id)) {
        Ok(bytes) => {
            if bytes.is_empty() || bytes.len() > 16_384 {
                return Err("Ion admission usage record violates its byte bound".into());
            }
            let record: UsageRecord = serde_json::from_slice(&bytes)
                .map_err(|_| "Ion admission usage record is malformed".to_owned())?;
            if record.schema != "ion.provider-admission-usage/1"
                || record.admission_id != credential.admission_id
            {
                return Err("Ion admission usage record fails closed profile validation".into());
            }
            Ok(record)
        }
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(UsageRecord {
            schema: "ion.provider-admission-usage/1".into(),
            admission_id: credential.admission_id.clone(),
            events: 0,
            blobs: 0,
            imports: 0,
            write_bytes: 0,
            updated_at_ms: now_ms(),
        }),
        Err(_) => Err("Ion admission usage record unavailable".into()),
    }
}

fn usage_allows(
    usage: &UsageRecord,
    credential: &AdmissionContext,
    added_events: u64,
    added_blobs: u64,
    added_bytes: u64,
) -> bool {
    usage.events.saturating_add(added_events) <= credential.quota.max_events
        && usage.blobs.saturating_add(added_blobs) <= credential.quota.max_blobs
        && usage.write_bytes.saturating_add(added_bytes) <= credential.quota.max_write_bytes
}

fn persist_usage(app: &App, credential: &AdmissionContext, usage: &UsageRecord) -> io::Result<()> {
    atomic_write(
        &app.usage_path(&credential.admission_id),
        &serde_json::to_vec(usage).expect("usage serializable"),
    )
}

fn reserve_usage(
    app: &App,
    credential: &AdmissionContext,
    usage: &UsageRecord,
) -> io::Result<UsageReservation> {
    let path = app.usage_path(&credential.admission_id);
    let previous = match fs::read(&path) {
        Ok(bytes) => Some(bytes),
        Err(error) if error.kind() == io::ErrorKind::NotFound => None,
        Err(error) => return Err(error),
    };
    persist_usage(app, credential, usage)?;
    // Admission usage is an external reservation for later object/journal
    // writes. Its rename must be directory-durable first; a late failure
    // returns before object commit and conservatively leaves the reservation.
    File::open(
        path.parent()
            .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "usage has no parent"))?,
    )?
    .sync_all()?;
    Ok(UsageReservation { path, previous })
}

fn rollback_usage(reservation: UsageReservation) {
    match reservation.previous {
        Some(bytes) => {
            if atomic_write(&reservation.path, &bytes).is_ok() {
                if let Some(parent) = reservation.path.parent() {
                    let _ = File::open(parent).and_then(|directory| directory.sync_all());
                }
            }
        }
        None => {
            if fs::remove_file(&reservation.path).is_ok() {
                if let Some(parent) = reservation.path.parent() {
                    let _ = File::open(parent).and_then(|directory| directory.sync_all());
                }
            }
        }
    }
}

fn rollback_written(paths: &mut Vec<PathBuf>) -> bool {
    let mut complete = true;
    for path in paths.drain(..).rev() {
        if fs::remove_file(path).is_err() {
            complete = false;
        }
    }
    complete
}

fn rollback_replaced(paths: &mut Vec<(PathBuf, Vec<u8>)>) -> bool {
    let mut complete = true;
    for (path, previous) in paths.drain(..).rev() {
        if atomic_write(&path, &previous).is_err() {
            complete = false;
        }
    }
    complete
}

fn bounded_sorted_tokens(values: &[String], minimum: usize, maximum: usize) -> bool {
    (minimum..=maximum).contains(&values.len())
        && values.iter().all(|value| {
            !value.is_empty()
                && value.len() <= 96
                && value
                    .bytes()
                    .all(|byte| byte.is_ascii_graphic() && byte != b'"' && byte != b'\\')
        })
        && values.windows(2).all(|pair| pair[0] < pair[1])
}
fn now_ms() -> u128 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis()
}
fn atomic_write(path: &Path, bytes: &[u8]) -> io::Result<()> {
    let parent = path
        .parent()
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "no parent"))?;
    fs::create_dir_all(parent)?;
    let file_name = path
        .file_name()
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "no file name"))?
        .to_string_lossy();
    let nonce = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_nanos();
    let temporary = parent.join(format!(".{file_name}.{}.{}.tmp", std::process::id(), nonce));
    let result = (|| -> io::Result<()> {
        let mut options = OpenOptions::new();
        options.write(true).create_new(true);
        #[cfg(unix)]
        options
            .mode(0o600)
            .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC);
        let mut file = options.open(&temporary)?;
        file.write_all(bytes)?;
        file.sync_all()?;
        drop(file);
        fs::rename(&temporary, path)
    })();
    if result.is_err() {
        let _ = fs::remove_file(&temporary);
    }
    result
}

fn sync_directory(path: &Path) -> io::Result<()> {
    File::open(path)?.sync_all()
}
fn file_ids(dir: &Path, suffix: &str) -> io::Result<Vec<String>> {
    let mut ids = Vec::new();
    for entry in fs::read_dir(dir)? {
        let entry = entry?;
        if !entry.file_type()?.is_file() {
            continue;
        }
        let name = entry.file_name();
        let name = name.to_string_lossy();
        let Some(id) = name.strip_suffix(suffix) else {
            continue;
        };
        if safe_digest(id) {
            ids.push(id.to_owned());
        }
    }
    ids.sort();
    Ok(ids)
}
fn count_digest_files(dir: &Path) -> io::Result<usize> {
    let mut count = 0;
    for entry in fs::read_dir(dir)? {
        let entry = entry?;
        if !entry.file_type()?.is_file() {
            continue;
        }
        let name = entry.file_name();
        if name.to_str().is_some_and(safe_digest) {
            count += 1;
        }
    }
    Ok(count)
}
fn count_usage_files(dir: &Path) -> io::Result<usize> {
    let mut count = 0;
    for entry in fs::read_dir(dir)? {
        let entry = entry?;
        if entry.file_type()?.is_file()
            && entry
                .file_name()
                .to_str()
                .and_then(|name| name.strip_suffix(".json"))
                .is_some_and(safe_digest)
        {
            count += 1;
        }
    }
    Ok(count)
}
fn directory_bytes(path: &Path) -> io::Result<u64> {
    let mut total = 0_u64;
    for entry in fs::read_dir(path)? {
        let entry = entry?;
        let meta = entry.metadata()?;
        if meta.is_dir() {
            total = total.saturating_add(directory_bytes(&entry.path())?);
        } else if meta.is_file() {
            total = total.saturating_add(meta.len());
        }
    }
    Ok(total)
}

#[cfg(test)]
mod provider_instance_tests {
    use super::*;
    use ion_core::{
        Core00DelegationDraft, Core01Body, Core01Draft, Core01SignedEvent,
        create_core_0_0_delegation, sign_core_0_1_event,
    };

    fn temporary_root(label: &str) -> PathBuf {
        let unique = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .expect("test clock")
            .as_nanos();
        env::temp_dir().join(format!(
            "ion-reference-provider-{label}-{}-{unique}",
            std::process::id()
        ))
    }

    fn app(root: PathBuf, seed_byte: u8) -> App {
        App {
            root,
            data_root_lock_path: temporary_root("process-lock"),
            operator_label: "provider binding test".into(),
            public_endpoint: "http://127.0.0.1:8080".into(),
            signing_key: SigningKey::from_bytes(&[seed_byte; 32]),
            recent: Arc::new(Mutex::new(Vec::new())),
            subscribers: Arc::new(Mutex::new(Vec::new())),
            next_subscriber_id: Arc::new(AtomicUsize::new(0)),
            active_connections: Arc::new(AtomicUsize::new(0)),
            continuity_exports: Arc::new(AtomicUsize::new(0)),
            continuity_recovery_required: Arc::new(AtomicUsize::new(0)),
            namespace_transaction_recovery_required: Arc::new(AtomicUsize::new(0)),
            write_lock: Arc::new(Mutex::new(())),
            chronological_cache: Arc::new(Mutex::new(None)),
            chronological_generation: Arc::new(AtomicUsize::new(0)),
            active_chronological_reads: Arc::new(AtomicUsize::new(0)),
            chronological_rate_window: Arc::new(Mutex::new(None)),
            active_event_mutations: Arc::new(AtomicUsize::new(0)),
            lifecycle_write_blocked: Arc::new(AtomicBool::new(false)),
            admission_required: false,
            namespace_allocation_required: false,
            rate_windows: Arc::new(Mutex::new(BTreeMap::new())),
        }
    }

    #[test]
    fn queued_provider_state_access_rechecks_namespace_recovery_gate() {
        let provider = app(temporary_root("queued-namespace-gate"), 61);
        let held = provider.write_lock.lock().expect("hold provider boundary");
        let queued = provider.clone();
        let (started_tx, started_rx) = std::sync::mpsc::channel();
        let waiter = std::thread::spawn(move || {
            started_tx.send(()).expect("signal queued access");
            queued
                .lock_provider_state()
                .map(|_| ())
                .map_err(str::to_owned)
        });
        started_rx.recv().expect("queued access started");
        provider
            .namespace_transaction_recovery_required
            .store(1, Ordering::SeqCst);
        drop(held);
        assert_eq!(
            waiter.join().expect("queued access joined").unwrap_err(),
            "provider namespace transaction recovery is required"
        );
    }

    struct PublicationFixture {
        device_seed: [u8; 32],
        identity_id: Digest32,
        device_key_id: Digest32,
        delegation_event_id: Digest32,
        genesis: Core00SignedEvent,
    }

    fn publication_fixture(seed_byte: u8) -> PublicationFixture {
        let root_seed = [seed_byte; 32];
        let device_seed = [seed_byte.saturating_add(1); 32];
        let genesis = create_core_0_0_identity(&root_seed, &[seed_byte.saturating_add(2); 32])
            .expect("identity genesis");
        let identity_id = identity_id_from_genesis(genesis.event_id);
        let root_key_id = key_id(
            identity_id,
            &SigningKey::from_bytes(&root_seed)
                .verifying_key()
                .to_bytes(),
        );
        let device_public_key = SigningKey::from_bytes(&device_seed)
            .verifying_key()
            .to_bytes();
        let device_key_id = key_id(identity_id, &device_public_key);
        let delegation = create_core_0_0_delegation(
            &Core00DelegationDraft {
                issuer_identity: identity_id,
                root_key_ref: root_key_id,
                signer_sequence: 1,
                signer_previous: genesis.event_id,
                authored_at_ms: 1,
                device_public_key,
                permitted_event_kinds: vec!["content.text.publish".to_owned()],
                scope: None,
                expires_at_ms: None,
            },
            &root_seed,
        )
        .expect("device delegation");
        PublicationFixture {
            device_seed,
            identity_id,
            device_key_id,
            delegation_event_id: delegation.event_id,
            genesis,
        }
    }

    #[derive(Serialize)]
    struct TestNamespaceAllocation {
        profile_id: String,
        namespace_id: String,
        max_events: u64,
        max_retained_bytes: u64,
        partition_id: String,
    }

    #[derive(Serialize)]
    struct TestNamespacePolicyBody {
        schema: &'static str,
        provider_id: String,
        policy_nonce_hex: String,
        previous_policy_id: Option<String>,
        allocations: Vec<TestNamespaceAllocation>,
        statement: &'static str,
    }

    fn install_namespace_policy(provider: &App, allocations: Vec<(&str, &str, u64, u64)>) {
        fs::create_dir_all(provider.root.join("ops")).expect("namespace policy directory");
        let provider_id = provider.provider_id();
        let body = TestNamespacePolicyBody {
            schema: "ion.provider-namespace-allocation@0.1",
            provider_id: provider_id.clone(),
            policy_nonce_hex: "01".repeat(32),
            previous_policy_id: None,
            allocations: allocations
                .into_iter()
                .map(
                    |(profile_id, namespace_id, max_events, max_retained_bytes)| {
                        TestNamespaceAllocation {
                            profile_id: profile_id.to_owned(),
                            namespace_id: namespace_id.to_owned(),
                            max_events,
                            max_retained_bytes,
                            partition_id: namespace_allocation::test_partition_id(
                                &provider_id,
                                profile_id,
                                namespace_id,
                            ),
                        }
                    },
                )
                .collect(),
            statement: "provider-local namespace service allocation; no identity membership capability validity custody or authority",
        };
        let policy = provider.signed(b"ion:provider-namespace-allocation:v0", body);
        atomic_write(
            &provider.root.join("ops/namespace-allocation.json"),
            &serde_json::to_vec(&policy).expect("namespace policy JSON"),
        )
        .expect("namespace policy persistence");
    }

    #[test]
    fn namespace_allocation_is_shared_by_verified_selector_and_cross_refuses_atomically() {
        let root = temporary_root("namespace-allocation");
        let mut provider = app(root.clone(), 57);
        provider.namespace_allocation_required = true;
        let namespace_a = "aa".repeat(32);
        let namespace_b = "bb".repeat(32);
        install_namespace_policy(
            &provider,
            vec![
                ("ion.dev-namespace@0.2", &namespace_a, 1, 4_096),
                ("ion.dev-namespace@0.3", &namespace_b, 1, 4_096),
            ],
        );
        provider.prepare().expect("provider namespace preparation");
        let public_key = VerifyingKey::from(&provider.signing_key).to_bytes();
        let policy = namespace_allocation::load_policy(&provider.root, &public_key, true)
            .expect("valid namespace policy")
            .expect("required namespace policy");
        let first = namespace_allocation::prepare_usage(
            &provider.root,
            Some(&policy),
            &[namespace_allocation::Charge {
                profile_id: "ion.dev-namespace@0.2".into(),
                namespace_id: namespace_a.clone(),
                events: 1,
                retained_bytes: 512,
            }],
        )
        .expect("first namespace charge");
        let event_id = "12".repeat(32);
        commit_namespace_transaction(
            &provider,
            first,
            vec![
                namespace_transaction::Update::new(
                    provider.metadata_path(&event_id),
                    b"metadata".to_vec(),
                ),
                namespace_transaction::Update::new(
                    provider.receipt_path(&event_id),
                    b"receipt".to_vec(),
                ),
                namespace_transaction::Update::new(
                    provider.event_path(&event_id),
                    b"event".to_vec(),
                ),
            ],
        )
        .expect("namespace-accounted event transaction");
        assert_eq!(
            fs::read(provider.event_path(&event_id)).expect("committed event target"),
            b"event"
        );
        assert_eq!(
            namespace_allocation::audit_usage_state(&provider.root, &policy),
            Ok(1)
        );

        assert_eq!(
            namespace_allocation::prepare_usage(
                &provider.root,
                Some(&policy),
                &[
                    namespace_allocation::Charge {
                        profile_id: "ion.dev-namespace@0.2".into(),
                        namespace_id: namespace_a,
                        events: 1,
                        retained_bytes: 1,
                    },
                    namespace_allocation::Charge {
                        profile_id: "ion.dev-namespace@0.3".into(),
                        namespace_id: namespace_b.clone(),
                        events: 1,
                        retained_bytes: 1,
                    },
                ],
            )
            .expect_err("exhausted A must refuse A+B"),
            namespace_allocation::Failure::NamespaceQuotaExceeded
        );
        assert_eq!(
            namespace_allocation::audit_usage_state(&provider.root, &policy),
            Ok(1),
            "refused transaction created namespace B usage"
        );
        assert_eq!(
            namespace_allocation::prepare_usage(
                &provider.root,
                Some(&policy),
                &[namespace_allocation::Charge {
                    profile_id: "ion.dev-namespace@0.3".into(),
                    namespace_id: "cc".repeat(32),
                    events: 1,
                    retained_bytes: 1,
                }],
            )
            .expect_err("unallocated namespace must refuse"),
            namespace_allocation::Failure::NamespaceUnallocated
        );
        let usage_path = fs::read_dir(provider.root.join("ops/namespace-usage"))
            .expect("namespace usage directory")
            .next()
            .expect("namespace usage entry")
            .expect("valid namespace usage entry")
            .path();
        let usage_bytes = fs::read(&usage_path).expect("namespace usage bytes");
        let mut substituted_usage: Value =
            serde_json::from_slice(&usage_bytes).expect("namespace usage JSON");
        substituted_usage["policy_id"] = Value::String("45".repeat(32));
        atomic_write(
            &usage_path,
            &serde_json::to_vec(&substituted_usage).expect("substituted usage JSON"),
        )
        .expect("substituted usage persistence");
        assert_eq!(
            namespace_allocation::load_policy(&provider.root, &public_key, true)
                .expect_err("usage must bind the exact current policy"),
            namespace_allocation::Failure::UsageInvalid
        );
        atomic_write(&usage_path, &usage_bytes).expect("restore namespace usage");
        fs::remove_file(provider.root.join("ops/namespace-allocation.json"))
            .expect("remove namespace policy");
        assert_eq!(
            namespace_allocation::load_policy(&provider.root, &public_key, false)
                .expect_err("usage without policy must refuse downgrade"),
            namespace_allocation::Failure::PolicyInvalid
        );
        fs::remove_dir_all(&root).expect("remove namespace test root");
        let _ = fs::remove_file(provider.data_root_lock_path);
    }

    #[test]
    fn global_data_quota_counts_usage_record_growth_before_persistence() {
        let root = temporary_root("usage-growth-global-quota");
        let mut provider = app(root.clone(), 63);
        provider.namespace_allocation_required = true;
        let namespace_id = "ab".repeat(32);
        install_namespace_policy(
            &provider,
            vec![("ion.dev-namespace@0.2", &namespace_id, 4, 16_384)],
        );
        provider.prepare().expect("provider preparation");

        let public_key = VerifyingKey::from(&provider.signing_key).to_bytes();
        let policy = namespace_allocation::load_policy(&provider.root, &public_key, true)
            .expect("valid namespace policy")
            .expect("required namespace policy");
        let namespace_usage = namespace_allocation::prepare_usage(
            &provider.root,
            Some(&policy),
            &[namespace_allocation::Charge {
                profile_id: "ion.dev-namespace@0.2".to_owned(),
                namespace_id,
                events: 1,
                retained_bytes: 128,
            }],
        )
        .expect("prepared namespace usage");
        let namespace_growth =
            namespace_usage_net_growth(&namespace_usage).expect("namespace usage growth");
        assert!(namespace_growth > 0);

        let credential = AdmissionContext {
            admission_id: "cd".repeat(32),
            identity_id: "ef".repeat(32),
            allowed_routes: Vec::new(),
            quota: AdmissionQuota {
                max_requests_per_window: 1,
                window_seconds: 1,
                max_events: 4,
                max_blobs: 1,
                max_write_bytes: 16_384,
            },
        };
        let mut admission_usage = load_usage(&provider, &credential).expect("new admission usage");
        admission_usage.events = 1;
        admission_usage.write_bytes = 128;
        admission_usage.updated_at_ms = now_ms();
        let admission_growth = admission_usage_net_growth(&provider, &credential, &admission_usage)
            .expect("admission usage growth");
        assert!(admission_growth > 0);

        let content_growth = 128_u64;
        let current = provider.data_bytes().expect("current provider bytes");
        let padding = MAX_DATA_BYTES
            .checked_sub(current.saturating_add(content_growth))
            .expect("test provider starts below its global quota");
        let padding_path = provider.root.join("near-limit-padding.bin");
        File::create(&padding_path)
            .and_then(|file| file.set_len(padding))
            .expect("sparse near-limit padding");
        assert_eq!(
            provider
                .data_bytes()
                .expect("near-limit provider bytes")
                .saturating_add(content_growth),
            MAX_DATA_BYTES,
            "the content-only check would admit this write"
        );
        assert!(
            enforce_global_data_quota(&provider, content_growth, 0, 0).is_ok(),
            "content alone fits exactly"
        );
        assert_eq!(
            enforce_global_data_quota(&provider, content_growth, namespace_growth, 0)
                .expect_err("namespace usage growth must cross the global quota"),
            "data quota exceeded"
        );
        assert_eq!(
            enforce_global_data_quota(&provider, content_growth, 0, admission_growth)
                .expect_err("admission usage growth must cross the global quota"),
            "data quota exceeded"
        );
        assert!(
            !provider
                .root
                .join("ops/usage")
                .join(format!("{}.json", credential.admission_id))
                .exists(),
            "quota calculation must not reserve admission usage"
        );
        assert_eq!(
            fs::read_dir(provider.root.join("ops/namespace-usage"))
                .expect("namespace usage directory")
                .count(),
            0,
            "quota calculation must not persist prepared namespace usage"
        );

        fs::remove_dir_all(&root).expect("remove quota test root");
        let _ = fs::remove_file(provider.data_root_lock_path);
    }

    fn publication_event(
        fixture: &PublicationFixture,
        nonce: u8,
        sequence: u64,
        previous: Option<Digest32>,
    ) -> Core01SignedEvent {
        sign_core_0_1_event(
            &Core01Draft {
                issuer_identity: fixture.identity_id,
                signing_key_ref: fixture.device_key_id,
                signer_sequence: sequence,
                signer_previous: previous,
                authored_at_ms: sequence + 10,
                capability_proofs: vec![fixture.delegation_event_id],
                body: Core01Body::ContentTextPublish {
                    record_nonce: [nonce; 32],
                    text: format!("publication {nonce}"),
                    image_manifests: Vec::new(),
                },
            },
            &fixture.device_seed,
        )
        .expect("content publication")
    }

    fn persist_indexed_event(
        provider: &App,
        event_bytes: &[u8],
        identity_id: Digest32,
        profile: &str,
        predecessor: Option<Digest32>,
        disposition: &str,
        observed_at_ms: u128,
    ) -> String {
        fs::create_dir_all(provider.root.join("events")).expect("event directory");
        let event_id = event_id_from_complete_bytes(event_bytes)
            .expect("complete event")
            .to_string();
        let metadata = metadata_from_inspection(
            &event_id,
            event_bytes,
            identity_id.to_string(),
            profile,
            disposition.to_owned(),
            disposition == "accept_authority_within_scope",
            predecessor.map(|id| id.to_string()),
        )
        .expect("v3 metadata");
        let receipt = provider.signed(
            RECEIPT_DOMAIN,
            RelayReceiptBody {
                receipt_version: "ion-reference-receipt-v0",
                transport_status: "provisional",
                provider_id: provider.provider_id(),
                event_id: event_id.clone(),
                byte_length: event_bytes.len(),
                observed_at_ms,
                statement: RECEIPT_STATEMENT,
            },
        );
        atomic_write(
            &provider.metadata_path(&event_id),
            &serde_json::to_vec(&metadata).expect("metadata JSON"),
        )
        .expect("metadata persistence");
        atomic_write(
            &provider.receipt_path(&event_id),
            &serde_json::to_vec(&receipt).expect("receipt JSON"),
        )
        .expect("receipt persistence");
        atomic_write(&provider.event_path(&event_id), event_bytes).expect("event persistence");
        event_id
    }

    fn chronological_response(provider: &App, query: &str) -> Response {
        route(
            Request {
                method: "GET".to_owned(),
                path: format!("/v0/index/chronological?{query}"),
                headers: BTreeMap::new(),
                body: Vec::new(),
                write_access: None,
                early_error: None,
            },
            provider,
        )
    }

    fn response_value(response: &Response) -> Value {
        serde_json::from_slice(&response.body).expect("JSON response")
    }

    #[test]
    fn chronological_index_returns_closed_manifest_bound_candidate_page() {
        let root = temporary_root("chronological-valid");
        let provider = app(root.clone(), 31);
        let fixture = publication_fixture(41);
        let publication = publication_event(&fixture, 1, 0, None);
        let publication_id = persist_indexed_event(
            &provider,
            &publication.bytes,
            fixture.identity_id,
            CORE_0_1_PROFILE,
            None,
            "preserve_conflict",
            400,
        );
        persist_indexed_event(
            &provider,
            &fixture.genesis.bytes,
            fixture.identity_id,
            CORE_0_0_PROFILE,
            None,
            "accept_authority_within_scope",
            900,
        );

        let response = chronological_response(&provider, "limit=20");
        assert_eq!(response.status, 200);
        assert!(response.body.len() <= MAX_PROVIDER_SERVICE_DOCUMENT_BYTES);
        let value = response_value(&response);
        let keys: BTreeSet<_> = value
            .as_object()
            .expect("response object")
            .keys()
            .map(String::as_str)
            .collect();
        assert_eq!(
            keys,
            BTreeSet::from([
                "items",
                "limitations",
                "next_before",
                "order",
                "provider_id",
                "provider_manifest_id",
                "schema",
                "transport_status",
            ])
        );
        assert_eq!(value["schema"], "ion.provider-chronological-index@0.1");
        assert_eq!(value["provider_id"], provider.provider_id());
        assert_eq!(
            value["provider_manifest_id"],
            current_provider_manifest_id(&provider).expect("manifest ID")
        );
        assert_eq!(
            value["order"],
            "provider_receipt_observed_at_desc_event_id_desc"
        );
        assert_eq!(value["transport_status"], "provisional");
        assert_eq!(value["next_before"], Value::Null);
        assert_eq!(
            value["limitations"],
            serde_json::to_value(CHRONOLOGICAL_INDEX_LIMITATIONS).expect("limitations")
        );
        assert_eq!(value["items"].as_array().expect("items").len(), 1);
        assert_eq!(value["items"][0]["event_id"], publication_id);
        assert_eq!(value["items"][0]["receipt"]["body"]["observed_at_ms"], 400);
        fs::remove_dir_all(root).expect("test cleanup");
    }

    #[test]
    fn chronological_index_paginates_without_overlap_or_omission() {
        let root = temporary_root("chronological-pages");
        let provider = app(root.clone(), 32);
        let fixture = publication_fixture(42);
        let first = publication_event(&fixture, 1, 0, None);
        let second = publication_event(&fixture, 2, 1, Some(first.event_id));
        let third = publication_event(&fixture, 3, 2, Some(second.event_id));
        let first_id = persist_indexed_event(
            &provider,
            &first.bytes,
            fixture.identity_id,
            CORE_0_1_PROFILE,
            None,
            "accept_without_authority",
            300,
        );
        let second_id = persist_indexed_event(
            &provider,
            &second.bytes,
            fixture.identity_id,
            CORE_0_1_PROFILE,
            Some(first.event_id),
            "accept_without_authority",
            200,
        );
        let third_id = persist_indexed_event(
            &provider,
            &third.bytes,
            fixture.identity_id,
            CORE_0_1_PROFILE,
            Some(second.event_id),
            "accept_without_authority",
            100,
        );

        let first_page = response_value(&chronological_response(&provider, "limit=2"));
        assert_eq!(first_page["items"][0]["event_id"], first_id);
        assert_eq!(first_page["items"][1]["event_id"], second_id);
        assert_eq!(first_page["next_before"]["observed_at_ms"], 200);
        assert_eq!(first_page["next_before"]["event_id"], second_id);
        let second_page = response_value(&chronological_response(
            &provider,
            &format!("limit=2&before_observed_at_ms=200&before_event_id={second_id}"),
        ));
        assert_eq!(second_page["items"].as_array().expect("items").len(), 1);
        assert_eq!(second_page["items"][0]["event_id"], third_id);
        assert_eq!(second_page["next_before"], Value::Null);
        fs::remove_dir_all(root).expect("test cleanup");
    }

    #[test]
    fn chronological_index_uses_descending_event_id_as_exact_time_tie_break() {
        let root = temporary_root("chronological-tie");
        let provider = app(root.clone(), 33);
        let fixture = publication_fixture(43);
        let first = publication_event(&fixture, 1, 0, None);
        let second = publication_event(&fixture, 2, 1, Some(first.event_id));
        let first_id = persist_indexed_event(
            &provider,
            &first.bytes,
            fixture.identity_id,
            CORE_0_1_PROFILE,
            None,
            "accept_without_authority",
            500,
        );
        let second_id = persist_indexed_event(
            &provider,
            &second.bytes,
            fixture.identity_id,
            CORE_0_1_PROFILE,
            Some(first.event_id),
            "accept_without_authority",
            500,
        );
        let mut expected = [first_id, second_id];
        expected.sort_by(|left, right| right.cmp(left));
        let page = response_value(&chronological_response(&provider, "limit=20"));
        let actual: Vec<_> = page["items"]
            .as_array()
            .expect("items")
            .iter()
            .map(|item| item["event_id"].as_str().expect("EventId"))
            .collect();
        assert_eq!(
            actual,
            expected.iter().map(String::as_str).collect::<Vec<_>>()
        );
        fs::remove_dir_all(root).expect("test cleanup");
    }

    #[test]
    fn chronological_index_is_stable_across_same_provider_restart() {
        let root = temporary_root("chronological-restart");
        let original = app(root.clone(), 34);
        let fixture = publication_fixture(44);
        let publication = publication_event(&fixture, 1, 0, None);
        persist_indexed_event(
            &original,
            &publication.bytes,
            fixture.identity_id,
            CORE_0_1_PROFILE,
            None,
            "accept_without_authority",
            700,
        );
        let before = chronological_response(&original, "limit=20");
        let restarted = app(root.clone(), 34);
        let after = chronological_response(&restarted, "limit=20");
        assert_eq!(before.status, 200);
        assert_eq!(after.status, 200);
        assert_eq!(before.body, after.body);
        fs::remove_dir_all(root).expect("test cleanup");
    }

    #[test]
    fn prepare_preserves_orphan_event_evidence_and_fails_closed() {
        let root = temporary_root("chronological-orphan-restart");
        let original = app(root.clone(), 36);
        original.prepare().expect("initial preparation");
        let fixture = publication_fixture(46);
        let publication = publication_event(&fixture, 1, 0, None);
        let event_id = persist_indexed_event(
            &original,
            &publication.bytes,
            fixture.identity_id,
            CORE_0_1_PROFILE,
            None,
            "accept_without_authority",
            810,
        );
        let source_receipt = original.source_receipt_path(&event_id, &"ab".repeat(32));
        atomic_write(&source_receipt, b"preserved source receipt evidence")
            .expect("source receipt evidence");
        fs::remove_file(original.event_path(&event_id)).expect("remove exact event bytes");

        let restarted = app(root.clone(), 36);
        let error = restarted
            .prepare()
            .expect_err("orphan evidence must stop restart preparation");
        assert_eq!(error.kind(), io::ErrorKind::InvalidData);
        assert!(original.metadata_path(&event_id).exists());
        assert!(original.receipt_path(&event_id).exists());
        assert!(source_receipt.exists());
        assert_eq!(chronological_response(&restarted, "limit=20").status, 503);
        fs::remove_dir_all(root).expect("test cleanup");
    }

    #[test]
    fn chronological_index_fails_closed_on_missing_or_corrupt_persisted_evidence() {
        enum Damage {
            MissingEvent,
            MissingReceipt,
            CorruptEvent,
            WrongReceiptLength,
        }
        for (label, damage) in [
            ("missing-event", Damage::MissingEvent),
            ("missing-receipt", Damage::MissingReceipt),
            ("corrupt-event", Damage::CorruptEvent),
            ("wrong-receipt-length", Damage::WrongReceiptLength),
        ] {
            let root = temporary_root(label);
            let provider = app(root.clone(), 35);
            let fixture = publication_fixture(45);
            let publication = publication_event(&fixture, 1, 0, None);
            let event_id = persist_indexed_event(
                &provider,
                &publication.bytes,
                fixture.identity_id,
                CORE_0_1_PROFILE,
                None,
                "accept_without_authority",
                800,
            );
            match damage {
                Damage::MissingEvent => {
                    fs::remove_file(provider.event_path(&event_id)).expect("remove event")
                }
                Damage::MissingReceipt => {
                    fs::remove_file(provider.receipt_path(&event_id)).expect("remove receipt")
                }
                Damage::CorruptEvent => fs::write(provider.event_path(&event_id), b"substituted")
                    .expect("corrupt event"),
                Damage::WrongReceiptLength => {
                    let receipt = provider.signed(
                        RECEIPT_DOMAIN,
                        RelayReceiptBody {
                            receipt_version: "ion-reference-receipt-v0",
                            transport_status: "provisional",
                            provider_id: provider.provider_id(),
                            event_id: event_id.clone(),
                            byte_length: publication.bytes.len() + 1,
                            observed_at_ms: 800,
                            statement: RECEIPT_STATEMENT,
                        },
                    );
                    fs::write(
                        provider.receipt_path(&event_id),
                        serde_json::to_vec(&receipt).expect("receipt JSON"),
                    )
                    .expect("wrong receipt");
                }
            }
            assert_eq!(chronological_response(&provider, "limit=20").status, 503);
            fs::remove_dir_all(root).expect("test cleanup");
        }
    }

    #[test]
    fn warm_chronological_index_cache_rechecks_served_exact_evidence() {
        let root = temporary_root("chronological-warm-corruption");
        let provider = app(root.clone(), 37);
        let fixture = publication_fixture(47);
        let publication = publication_event(&fixture, 1, 0, None);
        let event_id = persist_indexed_event(
            &provider,
            &publication.bytes,
            fixture.identity_id,
            CORE_0_1_PROFILE,
            None,
            "accept_without_authority",
            820,
        );
        assert_eq!(chronological_response(&provider, "limit=20").status, 200);
        assert!(
            provider
                .chronological_cache
                .lock()
                .expect("cache")
                .is_some()
        );

        fs::write(provider.event_path(&event_id), b"substituted exact bytes")
            .expect("corrupt event after cache warmup");
        assert_eq!(chronological_response(&provider, "limit=20").status, 503);
        fs::remove_dir_all(root).expect("test cleanup");
    }

    #[test]
    fn chronological_index_cache_and_concurrency_are_bounded() {
        let root = temporary_root("chronological-cache-bounds");
        let provider = app(root.clone(), 38);
        let fixture = publication_fixture(48);
        let publication = publication_event(&fixture, 1, 0, None);
        persist_indexed_event(
            &provider,
            &publication.bytes,
            fixture.identity_id,
            CORE_0_1_PROFILE,
            None,
            "accept_without_authority",
            830,
        );
        assert_eq!(chronological_response(&provider, "limit=20").status, 200);
        let generation = provider.chronological_generation.load(Ordering::SeqCst);
        {
            let _mutation = provider.begin_chronological_mutation();
            assert!(
                provider
                    .chronological_cache
                    .lock()
                    .expect("cache")
                    .is_none()
            );
            assert_eq!(provider.active_event_mutations.load(Ordering::SeqCst), 1);
        }
        assert_eq!(
            provider.chronological_generation.load(Ordering::SeqCst),
            generation + 2
        );

        let first = provider
            .try_begin_chronological_read()
            .expect("first feed read");
        let second = provider
            .try_begin_chronological_read()
            .expect("second feed read");
        let refused = chronological_response(&provider, "limit=20");
        assert_eq!(refused.status, 429);
        assert_eq!(refused.extra, vec![("Retry-After", "1".to_owned())]);
        drop(first);
        assert_eq!(chronological_response(&provider, "limit=20").status, 200);
        drop(second);
        fs::remove_dir_all(root).expect("test cleanup");
    }

    #[test]
    fn chronological_index_global_fixed_window_limits_sequential_reads() {
        let root = temporary_root("chronological-global-rate");
        let provider = app(root.clone(), 39);
        provider.prepare().expect("provider preparation");
        for request in 0..MAX_CHRONOLOGICAL_REQUESTS_PER_MINUTE {
            assert_eq!(
                chronological_response(&provider, "limit=20").status,
                200,
                "accepted request {request}"
            );
        }
        let refused = chronological_response(&provider, "limit=20");
        assert_eq!(refused.status, 429);
        let retry_after = refused
            .extra
            .iter()
            .find_map(|(key, value)| (*key == "Retry-After").then_some(value))
            .expect("Retry-After")
            .parse::<u64>()
            .expect("numeric Retry-After");
        assert!((1..=CHRONOLOGICAL_RATE_WINDOW.as_secs()).contains(&retry_after));
        assert_eq!(
            provider.active_chronological_reads.load(Ordering::SeqCst),
            0
        );

        provider
            .chronological_rate_window
            .lock()
            .expect("rate window")
            .as_mut()
            .expect("started rate window")
            .started = Instant::now()
            .checked_sub(CHRONOLOGICAL_RATE_WINDOW)
            .expect("expired rate window");
        assert_eq!(chronological_response(&provider, "limit=20").status, 200);
        fs::remove_dir_all(root).expect("test cleanup");
    }

    #[test]
    fn chronological_index_query_grammar_rejects_noncanonical_raw_inputs() {
        let digest = "ab".repeat(32);
        assert_eq!(
            parse_chronological_index_query("/v0/index/chronological?limit=20")
                .expect("plain query")
                .limit,
            20
        );
        assert!(
            parse_chronological_index_query(&format!(
                "/v0/index/chronological?limit=1&before_observed_at_ms=0&before_event_id={digest}"
            ))
            .expect("cursor query")
            .before
            .is_some()
        );
        for raw in [
            "/v0/index/chronological",
            "/v0/index/chronological?",
            "/v0/index/chronological?limit=0",
            "/v0/index/chronological?limit=21",
            "/v0/index/chronological?limit=01",
            "/v0/index/chronological?limit=%31",
            "/v0/index/chronological?limit=1&limit=1",
            "/v0/index/chronological?unknown=1",
            "/v0/index/chronological?before_observed_at_ms=1&before_event_id=aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa&limit=1",
            "/v0/index/chronological?limit=1&before_observed_at_ms=1",
            "/v0/index/chronological?limit=1&before_event_id=aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
            "/v0/index/chronological?limit=1&before_observed_at_ms=01&before_event_id=aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
            "/v0/index/chronological?limit=1&before_observed_at_ms=9007199254740992&before_event_id=aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
            "/v0/index/chronological?limit=1&before_observed_at_ms=1&before_event_id=AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
            "/v0/index/chronological?limit=1&before_event_id=aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa&before_observed_at_ms=1",
        ] {
            assert!(
                parse_chronological_index_query(raw).is_err(),
                "accepted {raw}"
            );
        }
    }

    #[test]
    fn provider_binding_accepts_same_key_and_refuses_rotation() {
        let root = temporary_root("binding");
        let original = app(root.clone(), 7);
        original
            .ensure_provider_instance_binding()
            .expect("fresh binding");
        original
            .ensure_provider_instance_binding()
            .expect("same-key restart");

        let replacement = app(root.clone(), 8);
        let error = replacement
            .ensure_provider_instance_binding()
            .expect_err("wrong-key restart must fail");
        assert_eq!(error.kind(), io::ErrorKind::PermissionDenied);
        fs::remove_dir_all(root).expect("test cleanup");
    }

    #[test]
    fn data_root_lock_refuses_a_second_process_boundary() {
        let root = temporary_root("locked-root");
        fs::create_dir_all(&root).expect("lock parent");
        let provider = app(root.clone(), 6);
        let first = provider.acquire_data_root_lock().expect("first lock");
        assert_eq!(
            provider
                .acquire_data_root_lock()
                .expect_err("second lock must fail")
                .kind(),
            io::ErrorKind::WouldBlock
        );
        drop(first);
        provider
            .acquire_data_root_lock()
            .expect("lock releases with its file handle");
        fs::remove_dir_all(root).expect("test cleanup");
        fs::remove_file(&provider.data_root_lock_path).expect("lock cleanup");
    }

    #[test]
    fn nonempty_legacy_root_requires_exact_explicit_binding() {
        let root = temporary_root("legacy");
        fs::create_dir_all(root.join("events")).expect("legacy root");
        fs::write(root.join("events/legacy.cbor"), b"legacy").expect("legacy marker");
        let provider = app(root.clone(), 9);
        provider
            .ensure_provider_instance_binding()
            .expect_err("ordinary startup must refuse legacy state");
        provider
            .bind_legacy_provider_instance(&"00".repeat(32))
            .expect_err("wrong public confirmation must fail");
        provider
            .bind_legacy_provider_instance(&provider.provider_id())
            .expect("explicit legacy binding");
        provider
            .ensure_provider_instance_binding()
            .expect("bound legacy restart");
        fs::remove_dir_all(root).expect("test cleanup");
    }

    #[cfg(unix)]
    #[test]
    fn secret_file_is_bounded_private_and_not_a_symlink() {
        use std::os::unix::fs::symlink;

        let root = temporary_root("secret");
        fs::create_dir_all(&root).expect("secret root");
        let secret = root.join("provider.seed");
        fs::write(&secret, [3_u8; 32]).expect("secret bytes");
        fs::set_permissions(&secret, fs::Permissions::from_mode(0o600)).expect("secret mode");
        assert_eq!(
            read_bounded_regular_file(&secret, 32, true).expect("private secret"),
            [3_u8; 32]
        );

        fs::set_permissions(&secret, fs::Permissions::from_mode(0o640)).expect("weak secret mode");
        assert_eq!(
            read_bounded_regular_file(&secret, 32, true)
                .expect_err("group-readable secret must fail")
                .kind(),
            io::ErrorKind::PermissionDenied
        );
        fs::set_permissions(&secret, fs::Permissions::from_mode(0o600)).expect("restore mode");
        let hard_link = root.join("provider-hard-link.seed");
        fs::hard_link(&secret, &hard_link).expect("secret hard link");
        assert_eq!(
            read_bounded_regular_file(&secret, 32, true)
                .expect_err("multiply linked secret must fail")
                .kind(),
            io::ErrorKind::PermissionDenied
        );
        fs::remove_file(&hard_link).expect("hard-link cleanup");
        let link = root.join("provider-link.seed");
        symlink(&secret, &link).expect("secret symlink");
        assert!(read_bounded_regular_file(&link, 32, true).is_err());
        fs::remove_dir_all(root).expect("test cleanup");
    }

    #[cfg(unix)]
    #[test]
    fn stored_blob_reads_reject_links_and_atomic_writes_ignore_legacy_temp_symlinks() {
        use std::os::unix::fs::symlink;

        let root = temporary_root("blob-storage-boundary");
        fs::create_dir_all(&root).expect("blob root");
        let blob = root.join("blob");
        atomic_write(&blob, b"exact blob bytes").expect("atomic blob write");
        sync_directory(&root).expect("durable blob directory");
        assert_eq!(
            read_bounded_single_link_file(&blob, MAX_BLOB_BYTES, Some(16))
                .expect("bounded blob read"),
            b"exact blob bytes"
        );

        let hard_link = root.join("blob-hard-link");
        fs::hard_link(&blob, &hard_link).expect("blob hard link");
        assert!(read_bounded_single_link_file(&blob, MAX_BLOB_BYTES, None).is_err());
        fs::remove_file(hard_link).expect("hard-link cleanup");

        let symlink_path = root.join("blob-symlink");
        symlink(&blob, &symlink_path).expect("blob symlink");
        assert!(read_bounded_single_link_file(&symlink_path, MAX_BLOB_BYTES, None).is_err());

        let victim = root.join("victim");
        fs::write(&victim, b"must remain unchanged").expect("victim bytes");
        let legacy_temporary = blob.with_extension("tmp");
        symlink(&victim, &legacy_temporary).expect("legacy temporary symlink");
        atomic_write(&blob, b"replacement bytes").expect("safe replacement");
        assert_eq!(
            fs::read(victim).expect("victim read"),
            b"must remain unchanged"
        );
        assert_eq!(
            fs::read(blob).expect("replacement read"),
            b"replacement bytes"
        );

        fs::remove_dir_all(root).expect("test cleanup");
    }

    #[test]
    fn community_pilot_https_endpoint_is_closed() {
        assert!(valid_https_endpoint("https://provider.example.org"));
        assert!(valid_https_endpoint("https://localhost:8443"));
        for invalid in [
            "https://",
            "http://provider.example.org",
            "https://provider.example.org/path",
            "https://user@provider.example.org",
            "https://provider_example.org",
            "https://provider.example.org:0",
        ] {
            assert!(!valid_https_endpoint(invalid), "accepted {invalid}");
        }
    }
}
