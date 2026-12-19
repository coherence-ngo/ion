use ed25519_dalek::{Signature, VerifyingKey};
use getrandom::fill;
use ion_core::{
    Digest32, ProfileObjectReferenceKind, custody_0_2_manifest_id, custody_0_2_provider_id,
    event_id_from_complete_bytes, inspect_profile_references,
};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet};
use zeroize::{Zeroize, Zeroizing};

use super::{ClientError, ClientSession};

pub const MAX_PROVIDER_DOCUMENT_BYTES: usize = 65_536;
pub const MAX_PROVIDER_NEGOTIATION_REQUEST_BYTES: usize = 8 * 1024;
pub const PROVIDER_MANIFEST_SCHEMA: &str = "ion.provider-manifest@0.2";
pub const PROVIDER_NEGOTIATION_REQUEST_SCHEMA: &str = "ion.protocol-negotiation-request@0.1";
pub const PROVIDER_NEGOTIATION_RESPONSE_SCHEMA: &str = "ion.protocol-negotiation-response@0.1";
pub const PROVIDER_STATUS_SCHEMA: &str = "ion.provider-status@0.1";
pub const PROVIDER_ADMISSION_SCHEMA: &str = "ion.provider-admission@0.1";
pub const PROVIDER_ADMISSION_STATEMENT: &str =
    "provider-local/no identity membership capability validity authority";
pub const PROVIDER_RECEIPT_STATEMENT: &str =
    "non-authoritative provider observation; no durability or custody promise";
pub const PROVIDER_CHRONOLOGICAL_INDEX_SCHEMA: &str = "ion.provider-chronological-index@0.1";
pub const PROVIDER_CHRONOLOGICAL_INDEX_ORDER: &str =
    "provider_receipt_observed_at_desc_event_id_desc";
pub const PROVIDER_CHRONOLOGICAL_INDEX_LIMITATIONS: [&str; 5] = [
    "selected_provider_view_not_globally_complete",
    "receipt_observed_time_is_provider_claim_not_effective_time",
    "event_id_tie_break_is_pagination_only_not_chronology_or_authority",
    "page_membership_and_cursor_are_unsigned_service_metadata",
    "provider_index_does_not_prove_community_membership",
];
pub const PROVIDER_IDENTITY_INDEX_LIMITATION: &str = "selected-provider fetch selectors only; omitted identity events remain unknown; every absence-sensitive reconstruction state is relative to the exact events supplied by this provider; identity_id is the signed issuer/derived Core identity selector; only authoritative=true with accept_authority_within_scope may be applied as authority";
pub const MAX_PROVIDER_CHRONOLOGICAL_ITEMS: usize = 20;
pub const MAX_PROVIDER_IDENTITY_INDEX_BYTES: usize = 2 * 1024 * 1024;
pub const MAX_PROVIDER_IDENTITY_EVENTS: usize = 1_024;
/// Conservative common subset of the current Rust (4,096-byte parsed header
/// value) and Node (32,768-byte header) reference hosts. This is a client
/// compatibility bound, not an Ion protocol limit.
pub const MAX_PROVIDER_ADMISSION_AUTHORIZATION_BYTES: usize = 4_000;

const MANIFEST_DOMAIN: &[u8] = b"ion:provider-manifest:v0";
const NEGOTIATION_DOMAIN: &[u8] = b"ion:protocol-negotiation:v0";
const RECEIPT_DOMAIN: &[u8] = b"ion:relay-receipt:v0";
const STATUS_DOMAIN: &[u8] = b"ion:provider-status:v0";
const ADMISSION_DOMAIN: &[u8] = b"ion:provider-admission:v0";
const ADMISSION_ID_DOMAIN: &[u8] = b"ion:provider-admission:id:v0\0";
const MAX_SAFE_JSON_INTEGER: u64 = 9_007_199_254_740_991;
const MAX_STATUS_VALIDITY_MS: u64 = 5 * 60 * 1_000;
const MAX_ADMISSION_LIFETIME_MS: u64 = 30 * 24 * 60 * 60 * 1_000;
const ADMISSION_AUTHORIZATION_PREFIX: &str = "Ion-Admission ";
const ADMISSION_ROUTES: [&str; 3] = ["blob.put", "continuity.import", "event.submit"];
const MAX_EVENTS: usize = 10_000;
const MAX_BLOBS: usize = 10_000;
const MAX_EVENT_BYTES: usize = 65_536;
const MAX_BLOB_BYTES: usize = 10 * 1024 * 1024;
const MAX_DATA_BYTES: u64 = 1024 * 1024 * 1024;
const MAX_BUNDLE_BYTES: usize = 64 * 1024 * 1024;
const MAX_REPLAY: usize = 100;
const MAX_CONNECTIONS: usize = 64;

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ProviderManifestSnapshot {
    pub manifest_version: u16,
    pub previous_manifest_id: Option<String>,
    pub protocol: String,
    pub transport_status: String,
    pub provider_id: String,
    pub manifest_id: String,
    pub operator_label: String,
    pub operator_identity: String,
    pub endpoint: String,
    pub endpoints: Vec<String>,
    pub provider_public_key_hex: String,
    pub jurisdictions: Vec<String>,
    pub content_policies: Vec<String>,
    pub storage_implementation: String,
    pub retention: String,
    pub retention_limits: String,
    pub quota_or_pricing: String,
    pub sponsorship_terms: String,
    pub billing_principal: String,
    pub intermediary_fees: Vec<ProviderIntermediaryFeeSnapshot>,
    pub moderation_policy_references: Vec<String>,
    pub classifier_references: Vec<String>,
    pub appeal_routes: Vec<String>,
    pub custody_guarantees: Vec<String>,
    pub availability_audit_references: Vec<String>,
    pub operator_disclosures: Vec<String>,
    pub capabilities: Vec<String>,
    pub supported_protocol_versions: Vec<String>,
    pub supported_profiles: Vec<String>,
    pub dependencies: Vec<String>,
    pub upstream_dependencies: Vec<String>,
    pub exit_export_route: String,
    pub exit_and_migration_process: String,
    pub quotas: ProviderQuotasSnapshot,
    pub authored_event_boundary: String,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ProviderIntermediaryFeeSnapshot {
    pub intermediary_identity: String,
    pub fee_basis_points: u16,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ProviderQuotasSnapshot {
    pub max_events: usize,
    pub max_blobs: usize,
    pub max_event_bytes: usize,
    pub max_blob_bytes: usize,
    pub max_total_data_bytes: u64,
    pub max_continuity_bundle_bytes: usize,
    pub max_sse_replay_records: usize,
    pub max_connections: usize,
}

/// A verified provider claim. It remains attribution, never Ion authority,
/// durability, completeness, identity custody, or a production endorsement.
pub struct VerifiedProviderManifest {
    snapshot: ProviderManifestSnapshot,
    provider_id: Digest32,
    manifest_id: Digest32,
    public_key: [u8; 32],
    signed_payload_sha256: Digest32,
}

impl VerifiedProviderManifest {
    pub const fn snapshot(&self) -> &ProviderManifestSnapshot {
        &self.snapshot
    }

    pub const fn provider_id(&self) -> Digest32 {
        self.provider_id
    }

    pub const fn manifest_id(&self) -> Digest32 {
        self.manifest_id
    }

    pub const fn public_key(&self) -> &[u8; 32] {
        &self.public_key
    }

    pub const fn signed_payload_sha256(&self) -> Digest32 {
        self.signed_payload_sha256
    }

    pub fn supports_capabilities(&self, required: &[&str]) -> bool {
        required.iter().all(|required| {
            self.snapshot
                .capabilities
                .iter()
                .any(|available| available == required)
        })
    }
}

/// A currently verified, provider-attributed operational claim. It is not an
/// availability measurement, monitoring history, retention proof, or Ion
/// authority statement.
#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ProviderStatusSnapshot {
    pub schema: String,
    pub provider_id: String,
    pub provider_manifest_payload_sha256: String,
    pub mode: String,
    pub ready: bool,
    pub accepting_writes: bool,
    pub admission_required: bool,
    pub counts: ProviderStatusCountsSnapshot,
    pub capacity: ProviderStatusCapacitySnapshot,
    pub retention_enforcement: String,
    pub last_catastrophic_exit_drill: Option<String>,
    pub limitations: Vec<String>,
    pub observed_at_ms: u64,
    pub expires_at_ms: u64,
    /// Local platform time supplied for this verification, not provider-signed
    /// time and not durable monitoring evidence.
    pub checked_at_ms: u64,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ProviderStatusCountsSnapshot {
    pub events: u64,
    pub blobs: u64,
    pub admission_usage_records: u64,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ProviderStatusCapacitySnapshot {
    pub max_events: u64,
    pub max_blob_bytes: u64,
    pub max_total_data_bytes: u64,
    pub max_connections: u64,
}

/// Secret-free view of one provider-local admission. Admission never implies
/// identity validity, membership, invitation, capability, or Ion authority.
#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ProviderAdmissionSnapshot {
    pub admission_id: String,
    pub provider_id: String,
    pub identity_id: String,
    pub not_before_ms: u64,
    pub expires_at_ms: u64,
    pub allowed_routes: Vec<String>,
    pub quota: ProviderAdmissionQuotaSnapshot,
    pub statement: String,
    /// Local platform time supplied for this verification, not signed time.
    pub checked_at_ms: u64,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ProviderAdmissionQuotaSnapshot {
    pub max_requests_per_window: u64,
    pub window_seconds: u64,
    pub max_events: u64,
    pub max_blobs: u64,
    pub max_write_bytes: u64,
}

/// Verified provider-local bearer material. The type intentionally implements
/// neither `Debug`, `Clone`, nor `Serialize`; native transport may borrow the
/// exact header value while public/client snapshots remain secret-free.
pub struct VerifiedProviderAdmission {
    snapshot: ProviderAdmissionSnapshot,
    authorization_header_value: Zeroizing<String>,
}

impl VerifiedProviderAdmission {
    pub const fn snapshot(&self) -> &ProviderAdmissionSnapshot {
        &self.snapshot
    }

    pub fn authorization_header_value(&self) -> &str {
        self.authorization_header_value.as_str()
    }
}

pub struct PreparedProviderNegotiation {
    bytes: Vec<u8>,
    request_sha256: Digest32,
}

impl PreparedProviderNegotiation {
    pub fn bytes(&self) -> &[u8] {
        &self.bytes
    }

    pub const fn request_sha256(&self) -> Digest32 {
        self.request_sha256
    }
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct ProviderNegotiationSnapshot {
    pub provider_id: String,
    pub manifest_id: String,
    pub protocol_version: String,
    pub selected_profiles: Vec<String>,
    pub accepted_properties: Vec<String>,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct RelayReceiptSnapshot {
    provider_id: String,
    event_id: String,
    byte_length: usize,
    observed_at_ms: u64,
    signed_payload_hex: String,
    signature_hex: String,
}

impl RelayReceiptSnapshot {
    pub fn provider_id(&self) -> &str {
        &self.provider_id
    }

    pub fn event_id(&self) -> &str {
        &self.event_id
    }

    pub const fn byte_length(&self) -> usize {
        self.byte_length
    }

    pub const fn observed_at_ms(&self) -> u64 {
        self.observed_at_ms
    }

    pub fn signed_payload_hex(&self) -> &str {
        &self.signed_payload_hex
    }

    pub fn signature_hex(&self) -> &str {
        &self.signature_hex
    }
}

#[cfg(test)]
pub(crate) fn relay_receipt_test_fixture(
    provider_id: String,
    event_id: String,
    byte_length: usize,
    observed_at_ms: u64,
) -> RelayReceiptSnapshot {
    RelayReceiptSnapshot {
        provider_id,
        event_id,
        byte_length,
        observed_at_ms,
        signed_payload_hex: "test-only".to_owned(),
        signature_hex: "test-only".to_owned(),
    }
}

/// One cursor in a provider-local chronological projection. It is deliberately
/// unsigned service metadata and cannot establish chronology or authority.
#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct ProviderChronologicalCursorSnapshot {
    pub observed_at_ms: u64,
    pub event_id: String,
}

/// One exact signed receipt admitted from a provider-local chronological page.
#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct ProviderChronologicalItemSnapshot {
    pub event_id: String,
    pub receipt: RelayReceiptSnapshot,
}

/// Verified signed claims inside one unsigned provider page. Page membership,
/// ordering, and the cursor remain attributed service metadata.
#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct ProviderChronologicalPageSnapshot {
    pub schema: String,
    pub provider_id: String,
    pub provider_manifest_id: String,
    pub order: String,
    pub items: Vec<ProviderChronologicalItemSnapshot>,
    pub next_before: Option<ProviderChronologicalCursorSnapshot>,
    pub transport_status: String,
    pub limitations: Vec<String>,
}

/// A bounded provider-observed identity event list. Its identifiers are only
/// fetch selectors; callers must retrieve exact bytes and run Core themselves.
/// The provider does not prove this list complete, so every absence-sensitive
/// result remains relative to the exact bytes it supplied.
pub struct VerifiedProviderIdentityIndex {
    identity_id: Digest32,
    event_ids: Vec<Digest32>,
}

impl VerifiedProviderIdentityIndex {
    pub const fn identity_id(&self) -> Digest32 {
        self.identity_id
    }

    pub fn event_ids(&self) -> &[Digest32] {
        &self.event_ids
    }
}

/// Exact locally authenticated dependency order for one provider submission.
/// Provider selectors are derived from signed Core events and never supplied
/// by a WebView or provider response.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ProviderSubmissionEvent {
    pub event_id: Digest32,
    pub predecessor_event_id: Option<Digest32>,
    pub bytes: Vec<u8>,
}

impl ClientSession {
    pub fn provider_submission_chain(
        &self,
        target_event_id: Digest32,
    ) -> Result<Vec<ProviderSubmissionEvent>, ClientError> {
        let bytes_by_id: BTreeMap<_, _> = self
            .continuity_events
            .iter()
            .filter_map(|bytes| {
                event_id_from_complete_bytes(bytes).map(|event_id| (event_id, bytes.as_slice()))
            })
            .collect();
        let mut predecessor_by_id = BTreeMap::new();

        fn visit(
            event_id: Digest32,
            bytes_by_id: &BTreeMap<Digest32, &[u8]>,
            predecessor_by_id: &mut BTreeMap<Digest32, Option<Digest32>>,
            temporary: &mut BTreeSet<Digest32>,
            complete: &mut BTreeSet<Digest32>,
            ordered: &mut Vec<Digest32>,
        ) -> Result<(), ClientError> {
            if complete.contains(&event_id) {
                return Ok(());
            }
            if !temporary.insert(event_id) {
                return Err(ClientError::ProviderSubmissionRejected);
            }
            let bytes = bytes_by_id
                .get(&event_id)
                .ok_or(ClientError::ProviderSubmissionRejected)?;
            let inspection = inspect_profile_references("provider-submission", bytes)
                .map_err(|_| ClientError::ProviderSubmissionRejected)?;
            if inspection.event_id != event_id {
                return Err(ClientError::ProviderSubmissionRejected);
            }
            let predecessor_event_id = inspection.signer_predecessor_event_id;
            let mut dependencies = inspection.capability_proof_event_ids;
            dependencies.extend(predecessor_event_id);
            dependencies.extend(
                inspection
                    .semantic_event_refs
                    .into_iter()
                    .map(|reference| reference.event_id),
            );
            dependencies.extend(
                inspection
                    .object_refs
                    .into_iter()
                    .filter(|reference| reference.object_kind == ProfileObjectReferenceKind::Event)
                    .map(|reference| reference.object_id),
            );
            dependencies.sort();
            dependencies.dedup();
            for dependency in dependencies {
                visit(
                    dependency,
                    bytes_by_id,
                    predecessor_by_id,
                    temporary,
                    complete,
                    ordered,
                )?;
            }
            temporary.remove(&event_id);
            complete.insert(event_id);
            predecessor_by_id.insert(event_id, predecessor_event_id);
            ordered.push(event_id);
            Ok(())
        }

        let mut ordered = Vec::new();
        visit(
            target_event_id,
            &bytes_by_id,
            &mut predecessor_by_id,
            &mut BTreeSet::new(),
            &mut BTreeSet::new(),
            &mut ordered,
        )?;
        ordered
            .into_iter()
            .map(|event_id| {
                Ok(ProviderSubmissionEvent {
                    event_id,
                    predecessor_event_id: *predecessor_by_id
                        .get(&event_id)
                        .ok_or(ClientError::ProviderSubmissionRejected)?,
                    bytes: (*bytes_by_id
                        .get(&event_id)
                        .ok_or(ClientError::ProviderSubmissionRejected)?)
                    .to_vec(),
                })
            })
            .collect()
    }
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct SignedManifestEnvelope {
    body: ManifestBody,
    signed_payload_hex: String,
    signature_hex: String,
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct ManifestBody {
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
    intermediary_fees: Vec<IntermediaryFee>,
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
    quotas: ProviderQuotas,
    authored_event_boundary: String,
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct IntermediaryFee {
    intermediary_identity: String,
    fee_basis_points: u16,
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct ProviderQuotas {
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
struct SignedStatusEnvelope {
    body: ProviderStatusBody,
    signed_payload_hex: String,
    signature_hex: String,
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct ProviderStatusBody {
    schema: String,
    provider_id: String,
    provider_manifest_payload_sha256: String,
    mode: String,
    ready: bool,
    accepting_writes: bool,
    admission_required: bool,
    counts: ProviderStatusCounts,
    capacity: ProviderStatusCapacity,
    retention_enforcement: String,
    last_catastrophic_exit_drill: Option<String>,
    limitations: Vec<String>,
    observed_at_ms: u64,
    expires_at_ms: u64,
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct ProviderStatusCounts {
    events: u64,
    blobs: u64,
    admission_usage_records: u64,
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct ProviderStatusCapacity {
    max_events: u64,
    max_blob_bytes: u64,
    max_total_data_bytes: u64,
    max_connections: u64,
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct AdmissionToken {
    admission: SignedAdmissionEnvelope,
    bearer_secret_hex: String,
}

impl Drop for AdmissionToken {
    fn drop(&mut self) {
        self.bearer_secret_hex.zeroize();
    }
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct SignedAdmissionEnvelope {
    body: ProviderAdmissionBody,
    signed_payload_hex: String,
    signature_hex: String,
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct ProviderAdmissionBody {
    schema: String,
    provider_id: String,
    identity_id: String,
    bearer_secret_sha256: String,
    not_before_ms: u64,
    expires_at_ms: u64,
    allowed_routes: Vec<String>,
    quota: ProviderAdmissionQuota,
    statement: String,
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct ProviderAdmissionQuota {
    max_requests_per_window: u64,
    window_seconds: u64,
    max_events: u64,
    max_blobs: u64,
    max_write_bytes: u64,
}

#[derive(Serialize)]
struct NegotiationRequest {
    schema: &'static str,
    acceptable_protocol_versions: Vec<&'static str>,
    required_profiles: Vec<&'static str>,
    required_properties: Vec<&'static str>,
    nonce_hex: String,
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct SignedNegotiationEnvelope {
    body: NegotiationResponse,
    signed_payload_hex: String,
    signature_hex: String,
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct NegotiationResponse {
    schema: String,
    provider_id: String,
    provider_manifest_payload_sha256: String,
    request_sha256: String,
    selected_protocol_version: Option<String>,
    selected_profiles: Vec<String>,
    accepted_properties: Vec<String>,
    status: String,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
struct SignedReceiptEnvelope {
    body: RelayReceiptBody,
    signed_payload_hex: String,
    signature_hex: String,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
struct RelayReceiptBody {
    receipt_version: String,
    transport_status: String,
    provider_id: String,
    event_id: String,
    byte_length: usize,
    observed_at_ms: u64,
    statement: String,
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct EventSubmissionResponse {
    #[serde(rename = "event_id")]
    _event_id: String,
    #[serde(rename = "profile")]
    _profile: String,
    #[serde(rename = "namespace_id")]
    _namespace_id: Option<String>,
    #[serde(rename = "disposition")]
    _disposition: String,
    #[serde(rename = "authoritative")]
    _authoritative: bool,
    #[serde(rename = "verification")]
    _verification: String,
    receipt: SignedReceiptEnvelope,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ChronologicalIndexPage {
    schema: String,
    provider_id: String,
    provider_manifest_id: String,
    order: String,
    items: Vec<ChronologicalIndexItem>,
    next_before: RequiredNullableChronologicalCursor,
    transport_status: String,
    limitations: Vec<String>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ChronologicalIndexItem {
    event_id: String,
    receipt: SignedReceiptEnvelope,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ChronologicalIndexCursor {
    observed_at_ms: u64,
    event_id: String,
}

#[derive(Deserialize)]
#[serde(transparent)]
struct RequiredNullableChronologicalCursor(Option<ChronologicalIndexCursor>);

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ProviderIdentityEventIndex {
    identity_id: String,
    event_ids: Vec<String>,
    evidence: Vec<ProviderIdentityEventEvidence>,
    transport_status: String,
    limitation: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ProviderIdentityEventEvidence {
    event_id: String,
    profile: String,
    namespace_id: serde_json::Value,
    disposition: String,
    authoritative: bool,
}

pub fn verify_provider_manifest(
    bytes: &[u8],
    expected_endpoint: &str,
) -> Result<VerifiedProviderManifest, ClientError> {
    if !is_literal_loopback_http_origin(expected_endpoint) {
        return Err(ClientError::ProviderManifestRejected);
    }
    verify_provider_manifest_inner(bytes, expected_endpoint)
}

/// Verify a user-selected remote provider manifest using its signed endpoint
/// as the expected endpoint. The caller must still establish WebPKI origin
/// trust and compare the selected ManifestId/key/ProviderId with the live
/// manifest before accepting any remote result.
pub fn verify_remote_provider_manifest_selection(
    bytes: &[u8],
) -> Result<VerifiedProviderManifest, ClientError> {
    if bytes.is_empty() || bytes.len() > MAX_PROVIDER_DOCUMENT_BYTES {
        return Err(ClientError::ProviderManifestRejected);
    }
    let envelope: SignedManifestEnvelope =
        serde_json::from_slice(bytes).map_err(|_| ClientError::ProviderManifestRejected)?;
    let endpoint = envelope.body.endpoint;
    if remote_https_provider_hostname(&endpoint).is_none() {
        return Err(ClientError::ProviderManifestRejected);
    }
    verify_provider_manifest_inner(bytes, &endpoint)
}

/// Verify a live remote manifest against one exact canonical HTTPS origin.
/// This verifies provider attribution only; TLS origin authentication remains
/// the native transport's independent responsibility.
pub fn verify_remote_provider_manifest(
    bytes: &[u8],
    expected_endpoint: &str,
) -> Result<VerifiedProviderManifest, ClientError> {
    if remote_https_provider_hostname(expected_endpoint).is_none() {
        return Err(ClientError::ProviderManifestRejected);
    }
    verify_provider_manifest_inner(bytes, expected_endpoint)
}

fn verify_provider_manifest_inner(
    bytes: &[u8],
    expected_endpoint: &str,
) -> Result<VerifiedProviderManifest, ClientError> {
    if bytes.is_empty() || bytes.len() > MAX_PROVIDER_DOCUMENT_BYTES {
        return Err(ClientError::ProviderManifestRejected);
    }
    let envelope: SignedManifestEnvelope =
        serde_json::from_slice(bytes).map_err(|_| ClientError::ProviderManifestRejected)?;
    let body = &envelope.body;
    if body.manifest_schema != PROVIDER_MANIFEST_SCHEMA
        || body.manifest_version == 0
        || body
            .previous_manifest_id
            .as_ref()
            .is_some_and(|value| !is_lower_digest(value))
        || body.protocol != "ion-reference-host-v0"
        || body.transport_status != "provisional"
        || !is_lower_digest(&body.provider_id)
        || body.endpoint != expected_endpoint
        || !bounded_text(&body.operator_label)
        || !bounded_text(&body.operator_identity)
        || !bounded_text(&body.endpoint)
        || !bounded_set(&body.endpoints, 1)
        || !body
            .endpoints
            .contains(&format!("ion.transport@0.1={}", body.endpoint))
        || !bounded_set(&body.capabilities, 1)
        || !bounded_set(&body.supported_protocol_versions, 1)
        || !body
            .supported_protocol_versions
            .iter()
            .any(|value| value == "ion.transport@0.1")
        || !bounded_set(&body.supported_profiles, 1)
        || !body
            .supported_profiles
            .iter()
            .any(|value| value == "ion.core@0.1")
        || !bounded_set(&body.jurisdictions, 1)
        || !bounded_set(&body.content_policies, 1)
        || !bounded_text(&body.storage_implementation)
        || !bounded_text(&body.retention)
        || !bounded_text(&body.retention_limits)
        || !bounded_text(&body.quota_or_pricing)
        || !bounded_text(&body.sponsorship_terms)
        || !bounded_text(&body.billing_principal)
        || body.intermediary_fees.len() > 32
        || body
            .intermediary_fees
            .iter()
            .any(|fee| !bounded_text(&fee.intermediary_identity) || fee.fee_basis_points > 10_000)
        || !body
            .intermediary_fees
            .windows(2)
            .all(|pair| pair[0].intermediary_identity < pair[1].intermediary_identity)
        || !bounded_set(&body.moderation_policy_references, 0)
        || !bounded_set(&body.classifier_references, 0)
        || !bounded_set(&body.appeal_routes, 0)
        || !bounded_set(&body.custody_guarantees, 0)
        || !bounded_set(&body.availability_audit_references, 0)
        || !bounded_set(&body.operator_disclosures, 1)
        || !bounded_set(&body.dependencies, 1)
        || !bounded_set(&body.upstream_dependencies, 1)
        || !bounded_text(&body.exit_export_route)
        || !bounded_text(&body.exit_and_migration_process)
        || !bounded_text(&body.authored_event_boundary)
        || !valid_quotas(&body.quotas)
    {
        return Err(ClientError::ProviderManifestRejected);
    }
    let public_key = decode_lower_hex::<32>(&body.provider_public_key_hex)
        .ok_or(ClientError::ProviderManifestRejected)?;
    let provider_id = custody_0_2_provider_id(&public_key);
    if provider_id.to_string() != body.provider_id {
        return Err(ClientError::ProviderManifestRejected);
    }
    let payload = exact_signed_payload(
        MANIFEST_DOMAIN,
        body,
        &envelope.signed_payload_hex,
        &envelope.signature_hex,
        &public_key,
    )
    .ok_or(ClientError::ProviderManifestRejected)?;
    let signature = decode_lower_hex::<64>(&envelope.signature_hex)
        .ok_or(ClientError::ProviderManifestRejected)?;
    let manifest_id = custody_0_2_manifest_id(&payload, &signature);
    let snapshot = ProviderManifestSnapshot {
        manifest_version: body.manifest_version,
        previous_manifest_id: body.previous_manifest_id.clone(),
        protocol: body.protocol.clone(),
        transport_status: body.transport_status.clone(),
        provider_id: provider_id.to_string(),
        manifest_id: manifest_id.to_string(),
        operator_label: body.operator_label.clone(),
        operator_identity: body.operator_identity.clone(),
        endpoint: body.endpoint.clone(),
        endpoints: body.endpoints.clone(),
        provider_public_key_hex: body.provider_public_key_hex.clone(),
        jurisdictions: body.jurisdictions.clone(),
        content_policies: body.content_policies.clone(),
        storage_implementation: body.storage_implementation.clone(),
        retention: body.retention.clone(),
        retention_limits: body.retention_limits.clone(),
        quota_or_pricing: body.quota_or_pricing.clone(),
        sponsorship_terms: body.sponsorship_terms.clone(),
        billing_principal: body.billing_principal.clone(),
        intermediary_fees: body
            .intermediary_fees
            .iter()
            .map(|fee| ProviderIntermediaryFeeSnapshot {
                intermediary_identity: fee.intermediary_identity.clone(),
                fee_basis_points: fee.fee_basis_points,
            })
            .collect(),
        moderation_policy_references: body.moderation_policy_references.clone(),
        classifier_references: body.classifier_references.clone(),
        appeal_routes: body.appeal_routes.clone(),
        custody_guarantees: body.custody_guarantees.clone(),
        availability_audit_references: body.availability_audit_references.clone(),
        operator_disclosures: body.operator_disclosures.clone(),
        capabilities: body.capabilities.clone(),
        supported_protocol_versions: body.supported_protocol_versions.clone(),
        supported_profiles: body.supported_profiles.clone(),
        dependencies: body.dependencies.clone(),
        upstream_dependencies: body.upstream_dependencies.clone(),
        exit_export_route: body.exit_export_route.clone(),
        exit_and_migration_process: body.exit_and_migration_process.clone(),
        quotas: ProviderQuotasSnapshot {
            max_events: body.quotas.max_events,
            max_blobs: body.quotas.max_blobs,
            max_event_bytes: body.quotas.max_event_bytes,
            max_blob_bytes: body.quotas.max_blob_bytes,
            max_total_data_bytes: body.quotas.max_total_data_bytes,
            max_continuity_bundle_bytes: body.quotas.max_continuity_bundle_bytes,
            max_sse_replay_records: body.quotas.max_sse_replay_records,
            max_connections: body.quotas.max_connections,
        },
        authored_event_boundary: body.authored_event_boundary.clone(),
    };
    Ok(VerifiedProviderManifest {
        snapshot,
        provider_id,
        manifest_id,
        public_key,
        signed_payload_sha256: sha256(&payload),
    })
}

/// Checks persisted trust-on-first-loopback-use state without silently
/// accepting a signed rollback or manifest branch. An operator reset remains
/// an explicit platform workflow outside this bounded transport slice.
pub fn verify_provider_manifest_transition(
    previous: &ProviderManifestSnapshot,
    candidate: &VerifiedProviderManifest,
) -> Result<(), ClientError> {
    let candidate = candidate.snapshot();
    if candidate.provider_id != previous.provider_id {
        return Err(ClientError::ProviderManifestRejected);
    }
    if candidate.manifest_id == previous.manifest_id {
        return (candidate.manifest_version == previous.manifest_version)
            .then_some(())
            .ok_or(ClientError::ProviderManifestRejected);
    }
    if candidate.manifest_version <= previous.manifest_version
        || candidate.previous_manifest_id.as_deref() != Some(previous.manifest_id.as_str())
    {
        return Err(ClientError::ProviderManifestRejected);
    }
    Ok(())
}

pub fn verify_provider_status(
    bytes: &[u8],
    manifest: &VerifiedProviderManifest,
    now_ms: u64,
) -> Result<ProviderStatusSnapshot, ClientError> {
    if bytes.is_empty()
        || bytes.len() > MAX_PROVIDER_DOCUMENT_BYTES
        || now_ms > MAX_SAFE_JSON_INTEGER
    {
        return Err(ClientError::ProviderStatusRejected);
    }
    let envelope: SignedStatusEnvelope =
        serde_json::from_slice(bytes).map_err(|_| ClientError::ProviderStatusRejected)?;
    exact_signed_payload(
        STATUS_DOMAIN,
        &envelope.body,
        &envelope.signed_payload_hex,
        &envelope.signature_hex,
        manifest.public_key(),
    )
    .ok_or(ClientError::ProviderStatusRejected)?;
    let body = &envelope.body;
    let status_window = body
        .expires_at_ms
        .checked_sub(body.observed_at_ms)
        .filter(|window| *window > 0 && *window <= MAX_STATUS_VALIDITY_MS);
    let limitations_valid = body
        .limitations
        .iter()
        .all(|value| !value.is_empty() && value.len() <= 512)
        && body.limitations.windows(2).all(|pair| pair[0] < pair[1]);
    let counts_safe = [
        body.counts.events,
        body.counts.blobs,
        body.counts.admission_usage_records,
    ]
    .into_iter()
    .all(|value| value <= MAX_SAFE_JSON_INTEGER);
    let capacity_safe = [
        body.capacity.max_events,
        body.capacity.max_blob_bytes,
        body.capacity.max_total_data_bytes,
        body.capacity.max_connections,
    ]
    .into_iter()
    .all(|value| (1..=MAX_SAFE_JSON_INTEGER).contains(&value));
    let manifest_quotas = &manifest.snapshot().quotas;
    let capacity_within_manifest = body.capacity.max_events <= manifest_quotas.max_events as u64
        && body.capacity.max_blob_bytes <= manifest_quotas.max_blob_bytes as u64
        && body.capacity.max_total_data_bytes <= manifest_quotas.max_total_data_bytes
        && body.capacity.max_connections <= manifest_quotas.max_connections as u64;
    let counts_within_capacity = body.counts.events <= body.capacity.max_events
        && body.counts.events <= manifest_quotas.max_events as u64
        && body.counts.blobs <= manifest_quotas.max_blobs as u64;
    if body.schema != PROVIDER_STATUS_SCHEMA
        || body.provider_id != manifest.provider_id().to_string()
        || body.provider_manifest_payload_sha256
            != manifest.signed_payload_sha256().to_string()
        || !matches!(body.mode.as_str(), "normal" | "read_only" | "draining")
        || body.accepting_writes != (body.mode == "normal")
        || (body.mode == "normal" && !body.ready)
        || (body.mode == "draining" && body.ready)
        || !counts_safe
        || !capacity_safe
        || !capacity_within_manifest
        || !counts_within_capacity
        // The proposed prose leaves successor retention/drill values
        // unspecified. Accept only the closed @0.1 values emitted and checked
        // by both current reference hosts rather than granting future meaning.
        || body.retention_enforcement != "not_implemented"
        || body.last_catastrophic_exit_drill.is_some()
        || !limitations_valid
        || body.observed_at_ms > MAX_SAFE_JSON_INTEGER
        || body.expires_at_ms > MAX_SAFE_JSON_INTEGER
        || status_window.is_none()
        || body.observed_at_ms > now_ms.saturating_add(MAX_STATUS_VALIDITY_MS)
        || now_ms >= body.expires_at_ms
    {
        return Err(ClientError::ProviderStatusRejected);
    }
    Ok(ProviderStatusSnapshot {
        schema: body.schema.clone(),
        provider_id: body.provider_id.clone(),
        provider_manifest_payload_sha256: body.provider_manifest_payload_sha256.clone(),
        mode: body.mode.clone(),
        ready: body.ready,
        accepting_writes: body.accepting_writes,
        admission_required: body.admission_required,
        counts: ProviderStatusCountsSnapshot {
            events: body.counts.events,
            blobs: body.counts.blobs,
            admission_usage_records: body.counts.admission_usage_records,
        },
        capacity: ProviderStatusCapacitySnapshot {
            max_events: body.capacity.max_events,
            max_blob_bytes: body.capacity.max_blob_bytes,
            max_total_data_bytes: body.capacity.max_total_data_bytes,
            max_connections: body.capacity.max_connections,
        },
        retention_enforcement: body.retention_enforcement.clone(),
        last_catastrophic_exit_drill: None,
        limitations: body.limitations.clone(),
        observed_at_ms: body.observed_at_ms,
        expires_at_ms: body.expires_at_ms,
        checked_at_ms: now_ms,
    })
}

pub fn verify_provider_admission(
    token_bytes: &[u8],
    manifest: &VerifiedProviderManifest,
    expected_identity_id: Digest32,
    required_route: &str,
    now_ms: u64,
) -> Result<VerifiedProviderAdmission, ClientError> {
    if token_bytes.is_empty()
        || token_bytes.len() > MAX_PROVIDER_DOCUMENT_BYTES
        || now_ms > MAX_SAFE_JSON_INTEGER
        || !ADMISSION_ROUTES.contains(&required_route)
    {
        return Err(ClientError::ProviderAdmissionRejected);
    }
    let encoded_length = base64url_unpadded_length(token_bytes.len());
    if ADMISSION_AUTHORIZATION_PREFIX
        .len()
        .checked_add(encoded_length)
        .is_none_or(|length| length > MAX_PROVIDER_ADMISSION_AUTHORIZATION_BYTES)
    {
        return Err(ClientError::ProviderAdmissionRejected);
    }
    let token: AdmissionToken =
        serde_json::from_slice(token_bytes).map_err(|_| ClientError::ProviderAdmissionRejected)?;
    let deterministic_token = Zeroizing::new(
        serde_json::to_vec(&token).map_err(|_| ClientError::ProviderAdmissionRejected)?,
    );
    if deterministic_token.as_slice() != token_bytes {
        return Err(ClientError::ProviderAdmissionRejected);
    }
    let payload = exact_signed_payload(
        ADMISSION_DOMAIN,
        &token.admission.body,
        &token.admission.signed_payload_hex,
        &token.admission.signature_hex,
        manifest.public_key(),
    )
    .ok_or(ClientError::ProviderAdmissionRejected)?;
    let body = &token.admission.body;
    let route_set_valid = (1..=16).contains(&body.allowed_routes.len())
        && body
            .allowed_routes
            .iter()
            .all(|route| ADMISSION_ROUTES.contains(&route.as_str()))
        && body.allowed_routes.windows(2).all(|pair| pair[0] < pair[1]);
    let lifetime = body
        .expires_at_ms
        .checked_sub(body.not_before_ms)
        .filter(|lifetime| *lifetime > 0 && *lifetime <= MAX_ADMISSION_LIFETIME_MS);
    let manifest_quotas = &manifest.snapshot().quotas;
    if body.schema != PROVIDER_ADMISSION_SCHEMA
        || body.provider_id != manifest.provider_id().to_string()
        || body.identity_id != expected_identity_id.to_string()
        || !is_lower_digest(&body.bearer_secret_sha256)
        || body.not_before_ms > MAX_SAFE_JSON_INTEGER
        || body.expires_at_ms > MAX_SAFE_JSON_INTEGER
        || lifetime.is_none()
        || now_ms < body.not_before_ms
        || now_ms >= body.expires_at_ms
        || !route_set_valid
        || body
            .allowed_routes
            .binary_search_by(|route| route.as_str().cmp(required_route))
            .is_err()
        || !(1..=10_000).contains(&body.quota.max_requests_per_window)
        || !(1..=3_600).contains(&body.quota.window_seconds)
        || body.quota.max_events == 0
        || body.quota.max_events > manifest_quotas.max_events as u64
        || body.quota.max_blobs == 0
        || body.quota.max_blobs > manifest_quotas.max_blobs as u64
        || body.quota.max_write_bytes == 0
        || body.quota.max_write_bytes > manifest_quotas.max_total_data_bytes
        || body.statement != PROVIDER_ADMISSION_STATEMENT
    {
        return Err(ClientError::ProviderAdmissionRejected);
    }
    let bearer_secret = Zeroizing::new(
        decode_lower_hex::<32>(&token.bearer_secret_hex)
            .ok_or(ClientError::ProviderAdmissionRejected)?,
    );
    let expected_secret_sha256 = decode_lower_hex::<32>(&body.bearer_secret_sha256)
        .ok_or(ClientError::ProviderAdmissionRejected)?;
    let actual_secret_sha256: [u8; 32] = Sha256::digest(bearer_secret.as_slice()).into();
    if !constant_time_equal(&expected_secret_sha256, &actual_secret_sha256) {
        return Err(ClientError::ProviderAdmissionRejected);
    }
    let signature = decode_lower_hex::<64>(&token.admission.signature_hex)
        .ok_or(ClientError::ProviderAdmissionRejected)?;
    let mut admission_id_hasher = Sha256::new();
    admission_id_hasher.update(ADMISSION_ID_DOMAIN);
    admission_id_hasher.update(&payload);
    admission_id_hasher.update(signature);
    let admission_id = Digest32::new(admission_id_hasher.finalize().into());

    let encoded_token = base64url_unpadded(token_bytes);
    let mut authorization_header_value = Zeroizing::new(String::with_capacity(
        MAX_PROVIDER_ADMISSION_AUTHORIZATION_BYTES,
    ));
    authorization_header_value.push_str(ADMISSION_AUTHORIZATION_PREFIX);
    authorization_header_value.push_str(encoded_token.as_str());
    debug_assert!(authorization_header_value.len() <= MAX_PROVIDER_ADMISSION_AUTHORIZATION_BYTES);

    Ok(VerifiedProviderAdmission {
        snapshot: ProviderAdmissionSnapshot {
            admission_id: admission_id.to_string(),
            provider_id: body.provider_id.clone(),
            identity_id: body.identity_id.clone(),
            not_before_ms: body.not_before_ms,
            expires_at_ms: body.expires_at_ms,
            allowed_routes: body.allowed_routes.clone(),
            quota: ProviderAdmissionQuotaSnapshot {
                max_requests_per_window: body.quota.max_requests_per_window,
                window_seconds: body.quota.window_seconds,
                max_events: body.quota.max_events,
                max_blobs: body.quota.max_blobs,
                max_write_bytes: body.quota.max_write_bytes,
            },
            statement: body.statement.clone(),
            checked_at_ms: now_ms,
        },
        authorization_header_value,
    })
}

pub fn prepare_provider_negotiation() -> Result<PreparedProviderNegotiation, ClientError> {
    let mut nonce = [0_u8; 32];
    fill(&mut nonce).map_err(|_| ClientError::RandomnessUnavailable)?;
    let request = NegotiationRequest {
        schema: PROVIDER_NEGOTIATION_REQUEST_SCHEMA,
        acceptable_protocol_versions: vec!["ion.transport@0.1"],
        required_profiles: vec!["ion.core@0.1"],
        required_properties: vec![
            "exact-event-bytes",
            "signed-provider-manifest",
            "signed-relay-receipts",
        ],
        nonce_hex: lower_hex(&nonce),
    };
    let bytes =
        serde_json::to_vec(&request).map_err(|_| ClientError::ProviderNegotiationRejected)?;
    if bytes.is_empty() || bytes.len() > MAX_PROVIDER_NEGOTIATION_REQUEST_BYTES {
        return Err(ClientError::ProviderNegotiationRejected);
    }
    Ok(PreparedProviderNegotiation {
        request_sha256: sha256(&bytes),
        bytes,
    })
}

pub fn verify_provider_negotiation(
    bytes: &[u8],
    manifest: &VerifiedProviderManifest,
    prepared: &PreparedProviderNegotiation,
) -> Result<ProviderNegotiationSnapshot, ClientError> {
    if bytes.is_empty() || bytes.len() > MAX_PROVIDER_DOCUMENT_BYTES {
        return Err(ClientError::ProviderNegotiationRejected);
    }
    let envelope: SignedNegotiationEnvelope =
        serde_json::from_slice(bytes).map_err(|_| ClientError::ProviderNegotiationRejected)?;
    let body = &envelope.body;
    exact_signed_payload(
        NEGOTIATION_DOMAIN,
        body,
        &envelope.signed_payload_hex,
        &envelope.signature_hex,
        manifest.public_key(),
    )
    .ok_or(ClientError::ProviderNegotiationRejected)?;
    let required_profiles = vec!["ion.core@0.1".to_owned()];
    let required_properties = vec![
        "exact-event-bytes".to_owned(),
        "signed-provider-manifest".to_owned(),
        "signed-relay-receipts".to_owned(),
    ];
    if body.schema != PROVIDER_NEGOTIATION_RESPONSE_SCHEMA
        || body.provider_id != manifest.provider_id().to_string()
        || body.provider_manifest_payload_sha256 != manifest.signed_payload_sha256().to_string()
        || body.request_sha256 != prepared.request_sha256().to_string()
        || body.selected_protocol_version.as_deref() != Some("ion.transport@0.1")
        || body.selected_profiles != required_profiles
        || body.accepted_properties != required_properties
        || body.status != "accepted"
    {
        return Err(ClientError::ProviderNegotiationRejected);
    }
    Ok(ProviderNegotiationSnapshot {
        provider_id: body.provider_id.clone(),
        manifest_id: manifest.manifest_id().to_string(),
        protocol_version: "ion.transport@0.1".to_owned(),
        selected_profiles: body.selected_profiles.clone(),
        accepted_properties: body.accepted_properties.clone(),
    })
}

pub fn verify_relay_receipt(
    bytes: &[u8],
    manifest: &VerifiedProviderManifest,
    event_id: Digest32,
    byte_length: usize,
) -> Result<RelayReceiptSnapshot, ClientError> {
    if bytes.is_empty() || bytes.len() > MAX_PROVIDER_DOCUMENT_BYTES {
        return Err(ClientError::ProviderReceiptRejected);
    }
    let envelope: SignedReceiptEnvelope =
        serde_json::from_slice(bytes).map_err(|_| ClientError::ProviderReceiptRejected)?;
    verify_relay_receipt_envelope(&envelope, manifest, event_id, byte_length)
}

/// Verify every signed receipt inside one closed provider-local page while
/// retaining the explicit boundary that page membership and cursors are not
/// signed. `requested_limit` is part of the literal request contract and
/// prevents a provider from silently expanding the admitted page.
pub fn verify_provider_chronological_page(
    bytes: &[u8],
    manifest: &VerifiedProviderManifest,
    requested_limit: usize,
    requested_before: Option<(u64, Digest32)>,
) -> Result<ProviderChronologicalPageSnapshot, ClientError> {
    if bytes.is_empty()
        || bytes.len() > MAX_PROVIDER_DOCUMENT_BYTES
        || !(1..=MAX_PROVIDER_CHRONOLOGICAL_ITEMS).contains(&requested_limit)
    {
        return Err(ClientError::ProviderChronologicalIndexRejected);
    }
    let page: ChronologicalIndexPage = serde_json::from_slice(bytes)
        .map_err(|_| ClientError::ProviderChronologicalIndexRejected)?;
    let expected_limitations: Vec<String> = PROVIDER_CHRONOLOGICAL_INDEX_LIMITATIONS
        .iter()
        .map(|value| (*value).to_owned())
        .collect();
    if page.schema != PROVIDER_CHRONOLOGICAL_INDEX_SCHEMA
        || page.provider_id != manifest.provider_id().to_string()
        || page.provider_manifest_id != manifest.manifest_id().to_string()
        || page.order != PROVIDER_CHRONOLOGICAL_INDEX_ORDER
        || page.transport_status != "provisional"
        || page.limitations != expected_limitations
        || page.items.len() > requested_limit
    {
        return Err(ClientError::ProviderChronologicalIndexRejected);
    }

    let mut seen = BTreeSet::new();
    let mut previous: Option<(u64, String)> = None;
    let mut items = Vec::with_capacity(page.items.len());
    for item in page.items {
        let event_id = decode_lower_hex::<32>(&item.event_id)
            .map(Digest32::new)
            .ok_or(ClientError::ProviderChronologicalIndexRejected)?;
        if !seen.insert(event_id)
            || item.receipt.body.byte_length == 0
            || item.receipt.body.byte_length > MAX_EVENT_BYTES
        {
            return Err(ClientError::ProviderChronologicalIndexRejected);
        }
        let receipt = verify_relay_receipt_envelope(
            &item.receipt,
            manifest,
            event_id,
            item.receipt.body.byte_length,
        )
        .map_err(|_| ClientError::ProviderChronologicalIndexRejected)?;
        if requested_before.is_some_and(|(before_time, before_event_id)| {
            receipt.observed_at_ms > before_time
                || (receipt.observed_at_ms == before_time && event_id >= before_event_id)
        }) {
            return Err(ClientError::ProviderChronologicalIndexRejected);
        }
        let tuple = (receipt.observed_at_ms, item.event_id.clone());
        if previous.as_ref().is_some_and(|previous| tuple >= *previous) {
            return Err(ClientError::ProviderChronologicalIndexRejected);
        }
        previous = Some(tuple);
        items.push(ProviderChronologicalItemSnapshot {
            event_id: item.event_id,
            receipt,
        });
    }

    let next_before = match page.next_before.0 {
        None => None,
        Some(cursor) => {
            let cursor_event_id = decode_lower_hex::<32>(&cursor.event_id)
                .map(Digest32::new)
                .ok_or(ClientError::ProviderChronologicalIndexRejected)?;
            let Some(last) = items.last() else {
                return Err(ClientError::ProviderChronologicalIndexRejected);
            };
            if items.len() != requested_limit
                || cursor.observed_at_ms > MAX_SAFE_JSON_INTEGER
                || cursor.event_id != last.event_id
                || cursor.observed_at_ms != last.receipt.observed_at_ms
                || cursor_event_id.to_string() != cursor.event_id
            {
                return Err(ClientError::ProviderChronologicalIndexRejected);
            }
            Some(ProviderChronologicalCursorSnapshot {
                observed_at_ms: cursor.observed_at_ms,
                event_id: cursor.event_id,
            })
        }
    };

    Ok(ProviderChronologicalPageSnapshot {
        schema: page.schema,
        provider_id: page.provider_id,
        provider_manifest_id: page.provider_manifest_id,
        order: page.order,
        items,
        next_before,
        transport_status: page.transport_status,
        limitations: page.limitations,
    })
}

/// Parse a provider-observed identity index as bounded fetch selectors only.
/// The accompanying unsigned evidence fields are shape-checked but never used
/// for validity or authority; exact fetched bytes must still be reconstructed.
pub fn verify_provider_identity_event_index(
    bytes: &[u8],
    expected_identity_id: Digest32,
) -> Result<VerifiedProviderIdentityIndex, ClientError> {
    if bytes.is_empty() || bytes.len() > MAX_PROVIDER_IDENTITY_INDEX_BYTES {
        return Err(ClientError::ProviderIdentityIndexRejected);
    }
    let index: ProviderIdentityEventIndex =
        serde_json::from_slice(bytes).map_err(|_| ClientError::ProviderIdentityIndexRejected)?;
    if index.identity_id != expected_identity_id.to_string()
        || index.transport_status != "provisional"
        || index.limitation != PROVIDER_IDENTITY_INDEX_LIMITATION
        || index.event_ids.len() > MAX_PROVIDER_IDENTITY_EVENTS
        || index.evidence.len() != index.event_ids.len()
    {
        return Err(ClientError::ProviderIdentityIndexRejected);
    }

    let accepted_dispositions = [
        "reject",
        "reject_unsupported",
        "preserve_without_semantic_claim",
        "preserve_conflict",
        "preserve_pending_evidence",
        "accept_without_authority",
        "accept_authority_within_scope",
    ];
    let mut previous: Option<&str> = None;
    let mut event_ids = Vec::with_capacity(index.event_ids.len());
    for (event_id, evidence) in index.event_ids.iter().zip(&index.evidence) {
        let parsed = decode_lower_hex::<32>(event_id)
            .map(Digest32::new)
            .ok_or(ClientError::ProviderIdentityIndexRejected)?;
        let namespace_valid = evidence.namespace_id.is_null()
            || evidence.namespace_id.as_str().is_some_and(is_lower_digest);
        if previous.is_some_and(|previous| event_id.as_str() <= previous)
            || evidence.event_id != *event_id
            || evidence.profile.is_empty()
            || !namespace_valid
            || !accepted_dispositions.contains(&evidence.disposition.as_str())
        {
            return Err(ClientError::ProviderIdentityIndexRejected);
        }
        let _unsigned_authority_claim = evidence.authoritative;
        previous = Some(event_id);
        event_ids.push(parsed);
    }
    Ok(VerifiedProviderIdentityIndex {
        identity_id: expected_identity_id,
        event_ids,
    })
}

pub fn verify_event_submission_response(
    bytes: &[u8],
    manifest: &VerifiedProviderManifest,
    event_id: Digest32,
    byte_length: usize,
) -> Result<RelayReceiptSnapshot, ClientError> {
    if bytes.is_empty() || bytes.len() > MAX_PROVIDER_DOCUMENT_BYTES {
        return Err(ClientError::ProviderSubmissionRejected);
    }
    let response: EventSubmissionResponse =
        serde_json::from_slice(bytes).map_err(|_| ClientError::ProviderSubmissionRejected)?;
    // The outer host result is deliberately not authority evidence: it is not
    // signed and Core permits several storable dispositions. Success here is
    // the provider-signed exact-event receipt; fresh exact retrieval is a
    // separate required step before the client exposes its terminal state.
    verify_relay_receipt_envelope(&response.receipt, manifest, event_id, byte_length)
        .map_err(|_| ClientError::ProviderSubmissionRejected)
}

pub fn verify_exact_provider_retrieval(
    retrieved: &[u8],
    authored: &[u8],
    expected_event_id: Digest32,
) -> Result<(), ClientError> {
    if retrieved.is_empty()
        || retrieved.len() > MAX_EVENT_BYTES
        || authored.is_empty()
        || authored.len() > MAX_EVENT_BYTES
        || retrieved != authored
        || event_id_from_complete_bytes(retrieved) != Some(expected_event_id)
        || event_id_from_complete_bytes(authored) != Some(expected_event_id)
    {
        return Err(ClientError::ProviderRetrievalRejected);
    }
    Ok(())
}

/// Verify fresh provider retrieval of one exact content-addressed authored
/// blob. Provider metadata, media-type claims, and HTTP success do not enter
/// this decision: both byte copies must independently hash to the expected
/// digest and must be byte-for-byte identical within the current blob bound.
pub fn verify_exact_provider_blob_retrieval(
    retrieved: &[u8],
    authored: &[u8],
    expected_blob_digest: Digest32,
) -> Result<(), ClientError> {
    if retrieved.is_empty()
        || retrieved.len() > MAX_BLOB_BYTES
        || authored.is_empty()
        || authored.len() > MAX_BLOB_BYTES
        || retrieved != authored
        || Digest32::new(Sha256::digest(retrieved).into()) != expected_blob_digest
        || Digest32::new(Sha256::digest(authored).into()) != expected_blob_digest
    {
        return Err(ClientError::ProviderBlobRetrievalRejected);
    }
    Ok(())
}

fn verify_relay_receipt_envelope(
    envelope: &SignedReceiptEnvelope,
    manifest: &VerifiedProviderManifest,
    event_id: Digest32,
    byte_length: usize,
) -> Result<RelayReceiptSnapshot, ClientError> {
    exact_signed_payload(
        RECEIPT_DOMAIN,
        &envelope.body,
        &envelope.signed_payload_hex,
        &envelope.signature_hex,
        manifest.public_key(),
    )
    .ok_or(ClientError::ProviderReceiptRejected)?;
    if envelope.body.receipt_version != "ion-reference-receipt-v0"
        || envelope.body.transport_status != "provisional"
        || envelope.body.provider_id != manifest.provider_id().to_string()
        || envelope.body.event_id != event_id.to_string()
        || envelope.body.byte_length != byte_length
        || envelope.body.observed_at_ms > MAX_SAFE_JSON_INTEGER
        || envelope.body.statement != PROVIDER_RECEIPT_STATEMENT
    {
        return Err(ClientError::ProviderReceiptRejected);
    }
    Ok(RelayReceiptSnapshot {
        provider_id: envelope.body.provider_id.clone(),
        event_id: envelope.body.event_id.clone(),
        byte_length: envelope.body.byte_length,
        observed_at_ms: envelope.body.observed_at_ms,
        signed_payload_hex: envelope.signed_payload_hex.clone(),
        signature_hex: envelope.signature_hex.clone(),
    })
}

fn exact_signed_payload<T: Serialize>(
    domain: &[u8],
    body: &T,
    payload_hex: &str,
    signature_hex: &str,
    public_key: &[u8; 32],
) -> Option<Vec<u8>> {
    let payload = decode_lower_hex_vec(payload_hex, MAX_PROVIDER_DOCUMENT_BYTES)?;
    if serde_json::to_vec(body).ok()? != payload {
        return None;
    }
    let signature = decode_lower_hex::<64>(signature_hex)?;
    let key = VerifyingKey::from_bytes(public_key).ok()?;
    let mut signed = Vec::with_capacity(domain.len() + 1 + payload.len());
    signed.extend_from_slice(domain);
    signed.push(0);
    signed.extend_from_slice(&payload);
    key.verify_strict(&signed, &Signature::from_bytes(&signature))
        .ok()?;
    Some(payload)
}

fn bounded_text(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= 512
        && value
            .bytes()
            .all(|byte| byte == b' ' || byte.is_ascii_graphic())
}

fn bounded_set(values: &[String], minimum: usize) -> bool {
    (minimum..=32).contains(&values.len())
        && values.iter().all(|value| bounded_text(value))
        && values.windows(2).all(|pair| pair[0] < pair[1])
}

fn valid_quotas(quotas: &ProviderQuotas) -> bool {
    (1..=MAX_EVENTS).contains(&quotas.max_events)
        && (1..=MAX_BLOBS).contains(&quotas.max_blobs)
        && (1..=MAX_EVENT_BYTES).contains(&quotas.max_event_bytes)
        && (1..=MAX_BLOB_BYTES).contains(&quotas.max_blob_bytes)
        && (1..=MAX_DATA_BYTES).contains(&quotas.max_total_data_bytes)
        && (1..=MAX_BUNDLE_BYTES).contains(&quotas.max_continuity_bundle_bytes)
        && (1..=MAX_REPLAY).contains(&quotas.max_sse_replay_records)
        && (1..=MAX_CONNECTIONS).contains(&quotas.max_connections)
        && quotas.max_total_data_bytes >= quotas.max_event_bytes as u64
        && quotas.max_total_data_bytes >= quotas.max_blob_bytes as u64
}

fn is_literal_loopback_http_origin(value: &str) -> bool {
    let port = value
        .strip_prefix("http://127.0.0.1:")
        .or_else(|| value.strip_prefix("http://[::1]:"));
    let Some(port) = port else {
        return false;
    };
    !port.is_empty()
        && port.bytes().all(|byte| byte.is_ascii_digit())
        && port.parse::<u16>().is_ok_and(|port| port != 0)
}

/// Return the hostname from the closed remote-client origin grammar. The
/// value is deliberately stricter than a general URL: lowercase ASCII FQDN,
/// default HTTPS port, and no trailing slash or other URL components.
pub fn remote_https_provider_hostname(value: &str) -> Option<&str> {
    let hostname = value.strip_prefix("https://")?;
    if hostname.len() > 253
        || !hostname.is_ascii()
        || !hostname.contains('.')
        || hostname.starts_with('.')
        || hostname.ends_with('.')
    {
        return None;
    }
    let mut label_count = 0_usize;
    let mut final_label = "";
    for label in hostname.split('.') {
        if !valid_remote_hostname_label(label) {
            return None;
        }
        label_count += 1;
        final_label = label;
    }
    if label_count < 2 || !final_label.bytes().any(|byte| byte.is_ascii_lowercase()) {
        return None;
    }
    Some(hostname)
}

fn valid_remote_hostname_label(label: &str) -> bool {
    if label.is_empty() || label.len() > 63 {
        return false;
    }
    let mut bytes = label.bytes();
    let Some(first) = bytes.next() else {
        return false;
    };
    let last = label.as_bytes()[label.len() - 1];
    is_lower_ascii_alphanumeric(first)
        && is_lower_ascii_alphanumeric(last)
        && bytes.all(|byte| is_lower_ascii_alphanumeric(byte) || byte == b'-')
}

const fn is_lower_ascii_alphanumeric(byte: u8) -> bool {
    byte.is_ascii_lowercase() || byte.is_ascii_digit()
}

fn is_lower_digest(value: &str) -> bool {
    decode_lower_hex::<32>(value).is_some()
}

fn sha256(bytes: &[u8]) -> Digest32 {
    Digest32::new(Sha256::digest(bytes).into())
}

fn lower_hex(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut value = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        value.push(HEX[(byte >> 4) as usize] as char);
        value.push(HEX[(byte & 0x0f) as usize] as char);
    }
    value
}

const fn base64url_unpadded_length(byte_length: usize) -> usize {
    let complete = byte_length / 3 * 4;
    complete
        + match byte_length % 3 {
            0 => 0,
            1 => 2,
            _ => 3,
        }
}

fn base64url_unpadded(bytes: &[u8]) -> Zeroizing<String> {
    const ALPHABET: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
    let mut encoded = Zeroizing::new(String::with_capacity(base64url_unpadded_length(
        bytes.len(),
    )));
    let mut chunks = bytes.chunks_exact(3);
    for chunk in &mut chunks {
        encoded.push(ALPHABET[(chunk[0] >> 2) as usize] as char);
        encoded.push(ALPHABET[(((chunk[0] & 0x03) << 4) | (chunk[1] >> 4)) as usize] as char);
        encoded.push(ALPHABET[(((chunk[1] & 0x0f) << 2) | (chunk[2] >> 6)) as usize] as char);
        encoded.push(ALPHABET[(chunk[2] & 0x3f) as usize] as char);
    }
    let remainder = chunks.remainder();
    if !remainder.is_empty() {
        encoded.push(ALPHABET[(remainder[0] >> 2) as usize] as char);
        encoded.push(
            ALPHABET[(((remainder[0] & 0x03) << 4) | (remainder.get(1).copied().unwrap_or(0) >> 4))
                as usize] as char,
        );
        if remainder.len() == 2 {
            encoded.push(ALPHABET[((remainder[1] & 0x0f) << 2) as usize] as char);
        }
    }
    encoded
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

fn decode_lower_hex<const N: usize>(value: &str) -> Option<[u8; N]> {
    if value.len() != N * 2 {
        return None;
    }
    let mut output = [0_u8; N];
    for (index, pair) in value.as_bytes().chunks_exact(2).enumerate() {
        output[index] = (lower_hex_nibble(pair[0])? << 4) | lower_hex_nibble(pair[1])?;
    }
    Some(output)
}

fn decode_lower_hex_vec(value: &str, maximum: usize) -> Option<Vec<u8>> {
    if value.len() % 2 != 0 || value.len() > maximum.saturating_mul(2) {
        return None;
    }
    value
        .as_bytes()
        .chunks_exact(2)
        .map(|pair| Some((lower_hex_nibble(pair[0])? << 4) | lower_hex_nibble(pair[1])?))
        .collect()
}

const fn lower_hex_nibble(byte: u8) -> Option<u8> {
    match byte {
        b'0'..=b'9' => Some(byte - b'0'),
        b'a'..=b'f' => Some(byte - b'a' + 10),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use ed25519_dalek::{Signer, SigningKey};
    use serde::Serialize;

    use super::*;

    fn sign<T: Serialize>(domain: &[u8], body: &T, key: &SigningKey) -> (String, String) {
        let payload = serde_json::to_vec(body).expect("serialize body");
        let mut signed = Vec::with_capacity(domain.len() + 1 + payload.len());
        signed.extend_from_slice(domain);
        signed.push(0);
        signed.extend_from_slice(&payload);
        (
            lower_hex(&payload),
            lower_hex(&key.sign(&signed).to_bytes()),
        )
    }

    fn manifest_bytes(key: &SigningKey, endpoint: &str) -> Vec<u8> {
        let public_key = key.verifying_key().to_bytes();
        let provider_id = custody_0_2_provider_id(&public_key).to_string();
        let body = ManifestBody {
            manifest_schema: PROVIDER_MANIFEST_SCHEMA.to_owned(),
            manifest_version: 2,
            previous_manifest_id: None,
            protocol: "ion-reference-host-v0".to_owned(),
            transport_status: "provisional".to_owned(),
            provider_id,
            operator_label: "Synthetic operator".to_owned(),
            operator_identity: "synthetic-local-only".to_owned(),
            endpoint: endpoint.to_owned(),
            endpoints: vec![format!("ion.transport@0.1={endpoint}")],
            provider_public_key_hex: lower_hex(&public_key),
            capabilities: ["blob", "continuity", "indexing", "relay", "serving"]
                .into_iter()
                .map(str::to_owned)
                .collect(),
            supported_protocol_versions: vec!["ion.transport@0.1".to_owned()],
            supported_profiles: vec!["ion.core@0.1".to_owned()],
            jurisdictions: vec!["local-development-unspecified".to_owned()],
            content_policies: vec!["public-development-only".to_owned()],
            storage_implementation: "synthetic memory".to_owned(),
            retention: "not promised".to_owned(),
            retention_limits: "no elapsed proof".to_owned(),
            quota_or_pricing: "no charge".to_owned(),
            sponsorship_terms: "none".to_owned(),
            billing_principal: "direct provider".to_owned(),
            intermediary_fees: vec![],
            moderation_policy_references: vec![],
            classifier_references: vec![],
            appeal_routes: vec![],
            custody_guarantees: vec![],
            availability_audit_references: vec![],
            operator_disclosures: vec!["same-project synthetic provider".to_owned()],
            dependencies: vec!["ion-core".to_owned()],
            upstream_dependencies: vec!["local operating system".to_owned()],
            exit_export_route: "GET /v0/continuity/{identity_id}".to_owned(),
            exit_and_migration_process: "user-held exact bytes".to_owned(),
            quotas: ProviderQuotas {
                max_events: 100,
                max_blobs: 100,
                max_event_bytes: MAX_EVENT_BYTES,
                max_blob_bytes: MAX_BLOB_BYTES,
                max_total_data_bytes: MAX_BLOB_BYTES as u64,
                max_continuity_bundle_bytes: 1024 * 1024,
                max_sse_replay_records: 10,
                max_connections: 8,
            },
            authored_event_boundary: "provider metadata is excluded from authored bytes".to_owned(),
        };
        let (signed_payload_hex, signature_hex) = sign(MANIFEST_DOMAIN, &body, key);
        serde_json::to_vec(&SignedManifestEnvelope {
            body,
            signed_payload_hex,
            signature_hex,
        })
        .expect("serialize manifest")
    }

    fn status_envelope(
        key: &SigningKey,
        manifest: &VerifiedProviderManifest,
        now_ms: u64,
    ) -> SignedStatusEnvelope {
        let quotas = &manifest.snapshot().quotas;
        let body = ProviderStatusBody {
            schema: PROVIDER_STATUS_SCHEMA.to_owned(),
            provider_id: manifest.provider_id().to_string(),
            provider_manifest_payload_sha256: manifest.signed_payload_sha256().to_string(),
            mode: "normal".to_owned(),
            ready: true,
            accepting_writes: true,
            admission_required: true,
            counts: ProviderStatusCounts {
                events: 3,
                blobs: 2,
                admission_usage_records: 1,
            },
            capacity: ProviderStatusCapacity {
                max_events: quotas.max_events as u64,
                max_blob_bytes: quotas.max_blob_bytes as u64,
                max_total_data_bytes: quotas.max_total_data_bytes,
                max_connections: quotas.max_connections as u64,
            },
            retention_enforcement: "not_implemented".to_owned(),
            last_catastrophic_exit_drill: None,
            limitations: vec!["provider-signed claim; not availability proof".to_owned()],
            observed_at_ms: now_ms - 1_000,
            expires_at_ms: now_ms + 30_000,
        };
        let (signed_payload_hex, signature_hex) = sign(STATUS_DOMAIN, &body, key);
        SignedStatusEnvelope {
            body,
            signed_payload_hex,
            signature_hex,
        }
    }

    fn resign_status(envelope: &mut SignedStatusEnvelope, key: &SigningKey) {
        let (signed_payload_hex, signature_hex) = sign(STATUS_DOMAIN, &envelope.body, key);
        envelope.signed_payload_hex = signed_payload_hex;
        envelope.signature_hex = signature_hex;
    }

    fn admission_token(
        key: &SigningKey,
        manifest: &VerifiedProviderManifest,
        identity_id: Digest32,
        bearer_secret: &[u8; 32],
        now_ms: u64,
    ) -> AdmissionToken {
        let quotas = &manifest.snapshot().quotas;
        let body = ProviderAdmissionBody {
            schema: PROVIDER_ADMISSION_SCHEMA.to_owned(),
            provider_id: manifest.provider_id().to_string(),
            identity_id: identity_id.to_string(),
            bearer_secret_sha256: sha256(bearer_secret).to_string(),
            not_before_ms: now_ms - 1_000,
            expires_at_ms: now_ms + 60_000,
            allowed_routes: ADMISSION_ROUTES.iter().map(ToString::to_string).collect(),
            quota: ProviderAdmissionQuota {
                max_requests_per_window: 100,
                window_seconds: 60,
                max_events: quotas.max_events as u64,
                max_blobs: quotas.max_blobs as u64,
                max_write_bytes: quotas.max_total_data_bytes,
            },
            statement: PROVIDER_ADMISSION_STATEMENT.to_owned(),
        };
        let (signed_payload_hex, signature_hex) = sign(ADMISSION_DOMAIN, &body, key);
        AdmissionToken {
            admission: SignedAdmissionEnvelope {
                body,
                signed_payload_hex,
                signature_hex,
            },
            bearer_secret_hex: lower_hex(bearer_secret),
        }
    }

    fn resign_admission(token: &mut AdmissionToken, key: &SigningKey) {
        let (signed_payload_hex, signature_hex) =
            sign(ADMISSION_DOMAIN, &token.admission.body, key);
        token.admission.signed_payload_hex = signed_payload_hex;
        token.admission.signature_hex = signature_hex;
    }

    fn receipt_envelope(
        key: &SigningKey,
        manifest: &VerifiedProviderManifest,
        event_id: Digest32,
        byte_length: usize,
        observed_at_ms: u64,
    ) -> SignedReceiptEnvelope {
        let body = RelayReceiptBody {
            receipt_version: "ion-reference-receipt-v0".to_owned(),
            transport_status: "provisional".to_owned(),
            provider_id: manifest.provider_id().to_string(),
            event_id: event_id.to_string(),
            byte_length,
            observed_at_ms,
            statement: PROVIDER_RECEIPT_STATEMENT.to_owned(),
        };
        let (signed_payload_hex, signature_hex) = sign(RECEIPT_DOMAIN, &body, key);
        SignedReceiptEnvelope {
            body,
            signed_payload_hex,
            signature_hex,
        }
    }

    #[test]
    fn provider_documents_bind_manifest_negotiation_and_receipt() {
        let key = SigningKey::from_bytes(&[17_u8; 32]);
        let endpoint = "http://127.0.0.1:18482";
        let manifest = verify_provider_manifest(&manifest_bytes(&key, endpoint), endpoint)
            .expect("manifest verifies");
        let request = prepare_provider_negotiation().expect("prepare negotiation");
        assert!(!request.bytes().is_empty());
        assert!(request.bytes().len() <= MAX_PROVIDER_NEGOTIATION_REQUEST_BYTES);
        let negotiation_body = NegotiationResponse {
            schema: PROVIDER_NEGOTIATION_RESPONSE_SCHEMA.to_owned(),
            provider_id: manifest.provider_id().to_string(),
            provider_manifest_payload_sha256: manifest.signed_payload_sha256().to_string(),
            request_sha256: request.request_sha256().to_string(),
            selected_protocol_version: Some("ion.transport@0.1".to_owned()),
            selected_profiles: vec!["ion.core@0.1".to_owned()],
            accepted_properties: vec![
                "exact-event-bytes".to_owned(),
                "signed-provider-manifest".to_owned(),
                "signed-relay-receipts".to_owned(),
            ],
            status: "accepted".to_owned(),
        };
        let (signed_payload_hex, signature_hex) = sign(NEGOTIATION_DOMAIN, &negotiation_body, &key);
        let negotiation = serde_json::to_vec(&SignedNegotiationEnvelope {
            body: negotiation_body,
            signed_payload_hex,
            signature_hex,
        })
        .expect("serialize negotiation");
        verify_provider_negotiation(&negotiation, &manifest, &request)
            .expect("negotiation verifies");

        let event_id = Digest32::new([9_u8; 32]);
        let receipt_body = RelayReceiptBody {
            receipt_version: "ion-reference-receipt-v0".to_owned(),
            transport_status: "provisional".to_owned(),
            provider_id: manifest.provider_id().to_string(),
            event_id: event_id.to_string(),
            byte_length: 41,
            observed_at_ms: 123,
            statement: PROVIDER_RECEIPT_STATEMENT.to_owned(),
        };
        let (signed_payload_hex, signature_hex) = sign(RECEIPT_DOMAIN, &receipt_body, &key);
        let receipt_envelope = SignedReceiptEnvelope {
            body: receipt_body,
            signed_payload_hex,
            signature_hex,
        };
        let receipt = serde_json::to_vec(&receipt_envelope).expect("serialize receipt");
        let verified =
            verify_relay_receipt(&receipt, &manifest, event_id, 41).expect("receipt verifies");
        assert_eq!(verified.observed_at_ms, 123);
        let submission = serde_json::to_vec(&EventSubmissionResponse {
            _event_id: event_id.to_string(),
            _profile: "ion.core@0.1".to_owned(),
            _namespace_id: None,
            _disposition: "accept_without_authority".to_owned(),
            _authoritative: false,
            _verification: "untrusted-host-diagnostic".to_owned(),
            receipt: receipt_envelope,
        })
        .expect("serialize submission");
        verify_event_submission_response(&submission, &manifest, event_id, 41)
            .expect("submission verifies");
    }

    #[test]
    fn chronological_page_verifies_receipts_order_cursor_and_closed_shape() {
        let key = SigningKey::from_bytes(&[31_u8; 32]);
        let endpoint = "http://127.0.0.1:18482";
        let manifest = verify_provider_manifest(&manifest_bytes(&key, endpoint), endpoint)
            .expect("manifest verifies");
        let first_id = Digest32::new([0x22_u8; 32]);
        let second_id = Digest32::new([0x11_u8; 32]);
        let first = receipt_envelope(&key, &manifest, first_id, 41, 200);
        let second = receipt_envelope(&key, &manifest, second_id, 42, 100);
        let page = serde_json::json!({
            "schema": PROVIDER_CHRONOLOGICAL_INDEX_SCHEMA,
            "provider_id": manifest.provider_id().to_string(),
            "provider_manifest_id": manifest.manifest_id().to_string(),
            "order": PROVIDER_CHRONOLOGICAL_INDEX_ORDER,
            "items": [
                {"event_id": first_id.to_string(), "receipt": first},
                {"event_id": second_id.to_string(), "receipt": second},
            ],
            "next_before": {"observed_at_ms": 100, "event_id": second_id.to_string()},
            "transport_status": "provisional",
            "limitations": PROVIDER_CHRONOLOGICAL_INDEX_LIMITATIONS,
        });
        let bytes = serde_json::to_vec(&page).expect("page bytes");
        let verified =
            verify_provider_chronological_page(&bytes, &manifest, 2, None).expect("page verifies");
        assert_eq!(verified.items.len(), 2);
        assert_eq!(verified.items[0].receipt.observed_at_ms, 200);
        assert_eq!(
            verified
                .next_before
                .as_ref()
                .map(|cursor| cursor.event_id.as_str()),
            Some(second_id.to_string().as_str())
        );

        let mut reordered = page.clone();
        reordered["items"] =
            serde_json::json!([page["items"][1].clone(), page["items"][0].clone(),]);
        assert_eq!(
            verify_provider_chronological_page(
                &serde_json::to_vec(&reordered).expect("reordered bytes"),
                &manifest,
                2,
                None,
            ),
            Err(ClientError::ProviderChronologicalIndexRejected)
        );

        let mut expanded = page;
        expanded["unsigned_authority"] = serde_json::json!(true);
        assert_eq!(
            verify_provider_chronological_page(
                &serde_json::to_vec(&expanded).expect("expanded bytes"),
                &manifest,
                2,
                None,
            ),
            Err(ClientError::ProviderChronologicalIndexRejected)
        );

        let mut missing_cursor = reordered;
        missing_cursor
            .as_object_mut()
            .expect("page object")
            .remove("next_before");
        assert_eq!(
            verify_provider_chronological_page(
                &serde_json::to_vec(&missing_cursor).expect("missing cursor bytes"),
                &manifest,
                2,
                None,
            ),
            Err(ClientError::ProviderChronologicalIndexRejected)
        );

        assert_eq!(
            verify_provider_chronological_page(&bytes, &manifest, 2, Some((100, second_id)),),
            Err(ClientError::ProviderChronologicalIndexRejected)
        );
    }

    #[test]
    fn identity_index_is_only_a_strict_bounded_fetch_selector() {
        let identity_id = Digest32::new([0x44_u8; 32]);
        let event_id = Digest32::new([0x55_u8; 32]);
        let index = serde_json::json!({
            "identity_id": identity_id.to_string(),
            "event_ids": [event_id.to_string()],
            "evidence": [{
                "event_id": event_id.to_string(),
                "profile": "ion.core@0.1",
                "namespace_id": null,
                "disposition": "accept_authority_within_scope",
                "authoritative": true,
            }],
            "transport_status": "provisional",
            "limitation": PROVIDER_IDENTITY_INDEX_LIMITATION,
        });
        let verified = verify_provider_identity_event_index(
            &serde_json::to_vec(&index).expect("index bytes"),
            identity_id,
        )
        .expect("index verifies");
        assert_eq!(verified.identity_id(), identity_id);
        assert_eq!(verified.event_ids(), &[event_id]);

        let mut invented = index;
        invented["evidence"][0]["member"] = serde_json::json!(true);
        assert_eq!(
            verify_provider_identity_event_index(
                &serde_json::to_vec(&invented).expect("invented bytes"),
                identity_id,
            )
            .err(),
            Some(ClientError::ProviderIdentityIndexRejected)
        );
    }

    #[test]
    fn signed_status_and_admission_expose_only_bounded_attributed_snapshots() {
        let key = SigningKey::from_bytes(&[23_u8; 32]);
        let endpoint = "http://127.0.0.1:18482";
        let manifest = verify_provider_manifest(&manifest_bytes(&key, endpoint), endpoint)
            .expect("manifest verifies");
        let now_ms = 1_000_000;
        let status = status_envelope(&key, &manifest, now_ms);
        let verified_status = verify_provider_status(
            &serde_json::to_vec(&status).expect("serialize status"),
            &manifest,
            now_ms,
        )
        .expect("status verifies");
        assert_eq!(verified_status.schema, PROVIDER_STATUS_SCHEMA);
        assert_eq!(verified_status.mode, "normal");
        assert!(verified_status.ready && verified_status.accepting_writes);
        assert_eq!(verified_status.checked_at_ms, now_ms);

        // Read-only can still be read-ready. An HTTP adapter must retain its
        // separately observed 200/503 status rather than rewriting this signed
        // claim or equating every 503 with `ready=false`.
        let mut read_only = status_envelope(&key, &manifest, now_ms);
        read_only.body.mode = "read_only".to_owned();
        read_only.body.accepting_writes = false;
        resign_status(&mut read_only, &key);
        assert!(
            verify_provider_status(
                &serde_json::to_vec(&read_only).expect("serialize read-only status"),
                &manifest,
                now_ms,
            )
            .expect("read-only/read-ready status verifies")
            .ready
        );

        let identity_id = Digest32::new([9_u8; 32]);
        let bearer_secret = [7_u8; 32];
        let token = admission_token(&key, &manifest, identity_id, &bearer_secret, now_ms);
        let token_bytes = Zeroizing::new(serde_json::to_vec(&token).expect("serialize admission"));
        let verified_admission = verify_provider_admission(
            token_bytes.as_slice(),
            &manifest,
            identity_id,
            "event.submit",
            now_ms,
        )
        .expect("admission verifies");
        assert_eq!(
            verified_admission.snapshot().statement,
            PROVIDER_ADMISSION_STATEMENT
        );
        assert_eq!(verified_admission.snapshot().checked_at_ms, now_ms);
        assert!(
            verified_admission
                .authorization_header_value()
                .starts_with(ADMISSION_AUTHORIZATION_PREFIX)
        );
        assert!(
            verified_admission.authorization_header_value().len()
                <= MAX_PROVIDER_ADMISSION_AUTHORIZATION_BYTES
        );
        assert!(
            !verified_admission
                .authorization_header_value()
                .contains('=')
        );
        let public_snapshot =
            serde_json::to_string(verified_admission.snapshot()).expect("serialize safe snapshot");
        assert!(!public_snapshot.contains(&lower_hex(&bearer_secret)));
        assert_eq!(base64url_unpadded(b"f").as_str(), "Zg");
        assert_eq!(base64url_unpadded(b"fo").as_str(), "Zm8");
        assert_eq!(base64url_unpadded(b"foo").as_str(), "Zm9v");
    }

    #[test]
    fn signed_status_rejects_tampering_staleness_and_manifest_contradictions() {
        let key = SigningKey::from_bytes(&[24_u8; 32]);
        let endpoint = "http://127.0.0.1:18482";
        let manifest = verify_provider_manifest(&manifest_bytes(&key, endpoint), endpoint)
            .expect("manifest verifies");
        let now_ms = 2_000_000;

        let mut tampered = status_envelope(&key, &manifest, now_ms);
        tampered.body.ready = false;
        assert_eq!(
            verify_provider_status(
                &serde_json::to_vec(&tampered).expect("serialize tampered status"),
                &manifest,
                now_ms,
            )
            .err(),
            Some(ClientError::ProviderStatusRejected)
        );

        let mut stale = status_envelope(&key, &manifest, now_ms);
        stale.body.observed_at_ms = now_ms - 60_000;
        stale.body.expires_at_ms = now_ms;
        resign_status(&mut stale, &key);
        assert_eq!(
            verify_provider_status(
                &serde_json::to_vec(&stale).expect("serialize stale status"),
                &manifest,
                now_ms,
            )
            .err(),
            Some(ClientError::ProviderStatusRejected)
        );

        let mut over_manifest = status_envelope(&key, &manifest, now_ms);
        over_manifest.body.capacity.max_events += 1;
        resign_status(&mut over_manifest, &key);
        assert_eq!(
            verify_provider_status(
                &serde_json::to_vec(&over_manifest).expect("serialize contradictory status"),
                &manifest,
                now_ms,
            )
            .err(),
            Some(ClientError::ProviderStatusRejected)
        );

        let mut impossible_mode = status_envelope(&key, &manifest, now_ms);
        impossible_mode.body.mode = "draining".to_owned();
        impossible_mode.body.accepting_writes = false;
        resign_status(&mut impossible_mode, &key);
        assert_eq!(
            verify_provider_status(
                &serde_json::to_vec(&impossible_mode).expect("serialize impossible status"),
                &manifest,
                now_ms,
            )
            .err(),
            Some(ClientError::ProviderStatusRejected)
        );
    }

    #[test]
    fn provider_admission_rejects_substitution_scope_time_quota_and_encoding() {
        let key = SigningKey::from_bytes(&[25_u8; 32]);
        let endpoint = "http://127.0.0.1:18482";
        let manifest = verify_provider_manifest(&manifest_bytes(&key, endpoint), endpoint)
            .expect("manifest verifies");
        let identity_id = Digest32::new([9_u8; 32]);
        let bearer_secret = [7_u8; 32];
        let now_ms = 3_000_000;

        let token = admission_token(&key, &manifest, identity_id, &bearer_secret, now_ms);
        let token_bytes = Zeroizing::new(serde_json::to_vec(&token).expect("serialize admission"));
        assert_eq!(
            verify_provider_admission(
                token_bytes.as_slice(),
                &manifest,
                Digest32::new([8_u8; 32]),
                "event.submit",
                now_ms,
            )
            .err(),
            Some(ClientError::ProviderAdmissionRejected)
        );

        let mut wrong_secret =
            admission_token(&key, &manifest, identity_id, &bearer_secret, now_ms);
        wrong_secret.bearer_secret_hex = lower_hex(&[6_u8; 32]);
        assert_eq!(
            verify_provider_admission(
                &serde_json::to_vec(&wrong_secret).expect("serialize wrong secret"),
                &manifest,
                identity_id,
                "event.submit",
                now_ms,
            )
            .err(),
            Some(ClientError::ProviderAdmissionRejected)
        );

        let mut wrong_route = admission_token(&key, &manifest, identity_id, &bearer_secret, now_ms);
        wrong_route.admission.body.allowed_routes = vec!["event.submit".to_owned()];
        resign_admission(&mut wrong_route, &key);
        assert_eq!(
            verify_provider_admission(
                &serde_json::to_vec(&wrong_route).expect("serialize scoped admission"),
                &manifest,
                identity_id,
                "blob.put",
                now_ms,
            )
            .err(),
            Some(ClientError::ProviderAdmissionRejected)
        );

        let mut expired = admission_token(&key, &manifest, identity_id, &bearer_secret, now_ms);
        expired.admission.body.not_before_ms = now_ms - 2_000;
        expired.admission.body.expires_at_ms = now_ms;
        resign_admission(&mut expired, &key);
        assert_eq!(
            verify_provider_admission(
                &serde_json::to_vec(&expired).expect("serialize expired admission"),
                &manifest,
                identity_id,
                "event.submit",
                now_ms,
            )
            .err(),
            Some(ClientError::ProviderAdmissionRejected)
        );

        let mut over_quota = admission_token(&key, &manifest, identity_id, &bearer_secret, now_ms);
        over_quota.admission.body.quota.max_events =
            manifest.snapshot().quotas.max_events as u64 + 1;
        resign_admission(&mut over_quota, &key);
        assert_eq!(
            verify_provider_admission(
                &serde_json::to_vec(&over_quota).expect("serialize over-quota admission"),
                &manifest,
                identity_id,
                "event.submit",
                now_ms,
            )
            .err(),
            Some(ClientError::ProviderAdmissionRejected)
        );

        let mut noncanonical = token_bytes.to_vec();
        noncanonical.push(b'\n');
        assert_eq!(
            verify_provider_admission(
                &noncanonical,
                &manifest,
                identity_id,
                "event.submit",
                now_ms,
            )
            .err(),
            Some(ClientError::ProviderAdmissionRejected)
        );

        let mut over_header = admission_token(&key, &manifest, identity_id, &bearer_secret, now_ms);
        over_header.admission.body.statement = "x".repeat(4_000);
        resign_admission(&mut over_header, &key);
        assert_eq!(
            verify_provider_admission(
                &serde_json::to_vec(&over_header).expect("serialize oversized admission"),
                &manifest,
                identity_id,
                "event.submit",
                now_ms,
            )
            .err(),
            Some(ClientError::ProviderAdmissionRejected)
        );
    }

    #[test]
    fn provider_documents_reject_substitution() {
        let key = SigningKey::from_bytes(&[19_u8; 32]);
        let endpoint = "http://127.0.0.1:18482";
        let bytes = manifest_bytes(&key, endpoint);
        assert_eq!(
            verify_provider_manifest(&bytes, "http://127.0.0.1:18483").err(),
            Some(ClientError::ProviderManifestRejected)
        );
        let mut altered = bytes;
        let index = altered
            .iter()
            .position(|byte| *byte == b'S')
            .expect("fixture text");
        altered[index] = b'T';
        assert_eq!(
            verify_provider_manifest(&altered, endpoint).err(),
            Some(ClientError::ProviderManifestRejected)
        );
        assert_eq!(
            verify_provider_manifest(
                &manifest_bytes(&key, "https://provider.example"),
                "https://provider.example"
            )
            .err(),
            Some(ClientError::ProviderManifestRejected)
        );
    }

    #[test]
    fn remote_manifest_selection_accepts_only_the_closed_https_origin() {
        let key = SigningKey::from_bytes(&[20_u8; 32]);
        let endpoint = "https://provider.example";
        let selected = manifest_bytes(&key, endpoint);
        let verified = verify_remote_provider_manifest_selection(&selected)
            .expect("selected signed remote manifest verifies");
        assert_eq!(verified.snapshot().endpoint, endpoint);
        assert_eq!(
            remote_https_provider_hostname(endpoint),
            Some("provider.example")
        );
        assert!(
            verify_remote_provider_manifest(&selected, "https://other.example").is_err(),
            "live endpoint substitution must reject"
        );

        for rejected in [
            "http://provider.example",
            "https://provider.example/",
            "https://provider.example:443",
            "https://user@provider.example",
            "https://provider.example?query",
            "https://provider.example#fragment",
            "https://Provider.example",
            "https://provider.example.",
            "https://provider",
            "https://127.0.0.1",
            "https://127.1",
            "https://0177.0.0.1",
            "https://0x7f.0.0.1",
            "https://[2001:4860:4860::8888]",
            "https://-provider.example",
            "https://provider-.example",
            "https://provider..example",
        ] {
            assert_eq!(
                remote_https_provider_hostname(rejected),
                None,
                "closed remote origin must reject {rejected}"
            );
            assert!(
                verify_remote_provider_manifest_selection(&manifest_bytes(&key, rejected)).is_err(),
                "selected manifest must reject {rejected}"
            );
        }
    }

    #[test]
    fn specialized_manifest_is_valid_and_exposes_signed_choice_disclosures() {
        let key = SigningKey::from_bytes(&[21_u8; 32]);
        let endpoint = "http://127.0.0.1:18482";
        let mut envelope: SignedManifestEnvelope =
            serde_json::from_slice(&manifest_bytes(&key, endpoint)).expect("parse fixture");
        envelope.body.capabilities = vec!["relay".to_owned()];
        let (signed_payload_hex, signature_hex) = sign(MANIFEST_DOMAIN, &envelope.body, &key);
        envelope.signed_payload_hex = signed_payload_hex;
        envelope.signature_hex = signature_hex;
        let verified = verify_provider_manifest(
            &serde_json::to_vec(&envelope).expect("serialize fixture"),
            endpoint,
        )
        .expect("specialized signed manifest verifies");
        assert!(verified.supports_capabilities(&["relay"]));
        assert!(!verified.supports_capabilities(&["serving"]));
        assert_eq!(
            verified.snapshot().storage_implementation,
            "synthetic memory"
        );
        assert_eq!(
            verified.snapshot().quotas.max_total_data_bytes,
            MAX_BLOB_BYTES as u64
        );
        assert_eq!(
            verified.snapshot().authored_event_boundary,
            "provider metadata is excluded from authored bytes"
        );
    }

    #[test]
    fn persisted_manifest_state_rejects_rollback_and_branching() {
        let key = SigningKey::from_bytes(&[22_u8; 32]);
        let endpoint = "http://127.0.0.1:18482";
        let first = verify_provider_manifest(&manifest_bytes(&key, endpoint), endpoint)
            .expect("first manifest");
        let mut successor_envelope: SignedManifestEnvelope =
            serde_json::from_slice(&manifest_bytes(&key, endpoint)).expect("parse successor");
        successor_envelope.body.manifest_version = 3;
        successor_envelope.body.previous_manifest_id = Some(first.snapshot().manifest_id.clone());
        let (signed_payload_hex, signature_hex) =
            sign(MANIFEST_DOMAIN, &successor_envelope.body, &key);
        successor_envelope.signed_payload_hex = signed_payload_hex;
        successor_envelope.signature_hex = signature_hex;
        let successor = verify_provider_manifest(
            &serde_json::to_vec(&successor_envelope).expect("serialize successor"),
            endpoint,
        )
        .expect("verify successor");
        verify_provider_manifest_transition(first.snapshot(), &successor)
            .expect("linked successor accepted");

        successor_envelope.body.previous_manifest_id = Some("00".repeat(32));
        let (signed_payload_hex, signature_hex) =
            sign(MANIFEST_DOMAIN, &successor_envelope.body, &key);
        successor_envelope.signed_payload_hex = signed_payload_hex;
        successor_envelope.signature_hex = signature_hex;
        let branch = verify_provider_manifest(
            &serde_json::to_vec(&successor_envelope).expect("serialize branch"),
            endpoint,
        )
        .expect("branch is self-consistent");
        assert_eq!(
            verify_provider_manifest_transition(first.snapshot(), &branch).err(),
            Some(ClientError::ProviderManifestRejected)
        );
    }

    #[test]
    fn fresh_device_text_submission_includes_capability_closure() {
        let credential = b"provider-chain-test-credential".to_vec();
        let prepared_identity = crate::prepare_identity_creation(1).expect("prepare identity");
        let identity_summary = prepared_identity.review().summary_id;
        let created = crate::confirm_identity_creation(
            prepared_identity,
            identity_summary,
            credential.clone(),
        )
        .expect("confirm identity");
        let initial_vault = created.sealed_vault_bytes().to_vec();
        let initial = crate::open_session(&initial_vault, credential.clone(), &[])
            .expect("open initial identity");
        let prepared_text = initial
            .prepare_text_publication("Capability closure".to_owned(), 2)
            .expect("prepare text");
        let text_summary = prepared_text.review().summary_id;
        let commit = initial
            .confirm_text_publication(&prepared_text, text_summary)
            .expect("confirm text");
        let target_event_id = commit.signed_event_id();
        let replacement = commit
            .validate_for_application(&initial_vault)
            .expect("validate replacement");
        let mut updated =
            crate::open_session(replacement.replacement_vault_bytes(), credential, &[])
                .expect("open updated identity");
        let mut unrelated_future_profile = updated
            .continuity_events
            .iter()
            .find(|bytes| event_id_from_complete_bytes(bytes) == Some(target_event_id))
            .expect("target evidence")
            .clone();
        let supported_profile = b"ion.core";
        let unsupported_profile = b"ion.next";
        let profile_offset = unrelated_future_profile
            .windows(supported_profile.len())
            .position(|window| window == supported_profile)
            .expect("profile marker");
        unrelated_future_profile[profile_offset..profile_offset + supported_profile.len()]
            .copy_from_slice(unsupported_profile);
        assert!(event_id_from_complete_bytes(&unrelated_future_profile).is_some());
        assert!(
            inspect_profile_references("unrelated-future-profile", &unrelated_future_profile)
                .is_err()
        );
        updated.continuity_events.push(unrelated_future_profile);
        let chain = updated
            .provider_submission_chain(target_event_id)
            .expect("derive complete provider chain");

        assert_eq!(chain.len(), 3);
        assert_eq!(chain[2].event_id, target_event_id);
        assert_eq!(chain[2].predecessor_event_id, None);
        assert_eq!(chain[1].predecessor_event_id, Some(chain[0].event_id));

        let mut fresh_provider_evidence = Vec::new();
        for exact in &chain {
            fresh_provider_evidence.push(exact.bytes.clone());
            let reconstructed = crate::reconstruct(&fresh_provider_evidence)
                .expect("fresh provider prefix reconstructs");
            let result = reconstructed
                .event_results
                .iter()
                .find(|result| result.event_id == Some(exact.event_id))
                .expect("submitted event result");
            assert!(result.missing_dependencies.is_empty());
        }
        let final_reconstruction =
            crate::reconstruct(&fresh_provider_evidence).expect("complete fresh provider chain");
        let target_result = final_reconstruction
            .event_results
            .iter()
            .find(|result| result.event_id == Some(target_event_id))
            .expect("target result");
        assert!(target_result.authoritative);
    }
}
