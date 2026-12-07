#![forbid(unsafe_code)]

#[cfg(target_os = "android")]
mod android_document_plugin;
#[cfg(target_os = "android")]
mod android_pairing_commands;
#[cfg(any(target_os = "android", test))]
mod android_pairing_custody;
#[cfg(any(target_os = "android", test))]
mod android_pairing_engine;
#[cfg(any(target_os = "android", test))]
mod android_pairing_reconciliation;
#[cfg(any(target_os = "android", test))]
mod android_pairing_runtime;
#[cfg(any(target_os = "android", test))]
mod android_pairing_storage;
#[cfg(target_os = "android")]
mod android_vault_plugin;
mod community_disclosure;
#[cfg(not(mobile))]
mod receipt_handoff;
#[cfg(not(mobile))]
mod receipt_review;
#[cfg(not(mobile))]
mod receipt_transfer;
#[cfg(not(mobile))]
mod moderation_inspection;
mod provider_transport;

use base64::{Engine as _, engine::general_purpose::STANDARD as BASE64_STANDARD};
#[cfg(mobile)]
use ion_client_engine::CapabilityState;
use ion_client_engine::{
    CAPABILITY_SCHEMA, ClientCapability, ClientSession, ClientSigningClass, ClientSigningControl,
    ClientSigningOperation, ClientSnapshot, DevicePairingRequest, DevicePairingResponse,
    DevicePairingResponseMetadata, DeviceRevocationSemantics, DiagnosticState, EvidenceInput,
    MAX_IMAGE_SOURCE_BYTES, MAX_PAIRING_JSON_BYTES, MAX_PROVIDER_DOCUMENT_BYTES,
    MAX_PROVIDER_IDENTITY_INDEX_BYTES, PAIRING_REQUEST_SCHEMA, PAIRING_RESPONSE_SCHEMA,
    PAIRING_STATUS, PROVIDER_RECEIPT_STATEMENT,
    PreparedDeviceDelegation as EnginePreparedDeviceDelegation,
    PreparedDeviceRevocation as EnginePreparedDeviceRevocation,
    PreparedIdentityCreation as EnginePreparedIdentityCreation,
    PreparedImagePublication as EnginePreparedImagePublication,
    PreparedImageTextPublication as EnginePreparedImageTextPublication,
    PreparedProfileUpdate as EnginePreparedProfileUpdate,
    PreparedTextPublication as EnginePreparedTextPublication, ProviderAdmissionSnapshot,
    ProviderFeedItemSnapshot, ProviderFeedPublicationState, ProviderManifestSnapshot,
    ProviderNegotiationSnapshot, ProviderStatusSnapshot, ProviderSubmissionEvent,
    RelayReceiptSnapshot, VerifiedProviderAdmission, VerifiedProviderManifest, client_capabilities,
    client_signing_operation_descriptor, complete_device_pairing as engine_complete_device_pairing,
    confirm_identity_creation as engine_confirm_identity_creation,
    inspect_provider_feed_target_identity, open_session,
    parse_device_pairing_response as engine_parse_device_pairing_response,
    prepare_device_pairing as engine_prepare_device_pairing,
    prepare_identity_creation as engine_prepare_identity_creation, prepare_provider_negotiation,
    reconstruct_provider_feed_item, verify_event_submission_response,
    verify_exact_provider_blob_retrieval, verify_exact_provider_retrieval,
    verify_provider_admission, verify_provider_chronological_page,
    verify_provider_identity_event_index, verify_provider_manifest, verify_provider_negotiation,
    verify_provider_status, verify_relay_receipt,
};
#[cfg(not(mobile))]
use ion_client_engine::{
    DEVICE_PAIRING_RESPONSE_CAPSULE_SCHEMA, DEVICE_PAIRING_RESPONSE_CAPSULE_WARNING,
    MAX_PAIRING_CAPSULE_JSON_BYTES, PUBLIC_CONTINUITY_CAPSULE_SCHEMA,
    PUBLIC_CONTINUITY_CAPSULE_WARNING, decode_device_pairing_response_capsule,
    decode_public_continuity_capsule, encode_device_pairing_response_capsule,
    encode_public_continuity_capsule, enforce_android_initial_continuity_bounds,
};
use ion_core::{
    Core00DelegationSigningReview, Core01BlobEvidence, Core01BlobStatus, Core01Evidence,
    Core01SigningReview, Digest32, event_id_from_complete_bytes, reconstruct_core_0_1,
};
use ion_vault::{
    MAX_CONTAINER_BYTES, MAX_CREDENTIAL_BYTES, MAX_EVENT_BYTES, MAX_EVENTS, write_atomic,
};
use provider_transport::{
    RemoteProviderAnchor, RemoteProviderOperation, RemoteProviderOperationPermit,
    RemoteProviderState,
};
use serde::{Deserialize, Serialize};
use sha2::{Digest as _, Sha256};
use std::collections::{BTreeMap, BTreeSet};
use std::ffi::OsStr;
#[cfg(not(mobile))]
use std::ffi::OsString;
use std::fs::{self, File, Metadata, OpenOptions};
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Condvar, Mutex};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
#[cfg(target_os = "android")]
use tauri::Manager as _;
#[cfg(unix)]
use tauri_plugin_dialog::DialogExt;
use zeroize::Zeroizing;

#[cfg(all(not(mobile), unix))]
use rustix::fs::{Mode, OFlags, open as open_unix, openat};

const GENERATED_CREDENTIAL_BYTES: usize = 32;
const MAX_SAFE_UINT: u64 = 9_007_199_254_740_991;
const LOCAL_AUTHORSHIP_QUEUE_SCHEMA: &str = "ion-client-local-authorship-queue/1";
const LOCAL_AUTHORSHIP_QUEUE_STATE: &str = "queued_provider_unselected";
const LOCAL_AUTHORSHIP_QUEUE_WARNING: &str = "These exact signed public event bytes are held locally with no provider selected. Queued does not mean submitted, delivered, relayed, synchronised, durable, or published.";
const MAX_LOCAL_QUEUE_JSON_BYTES: usize = 65_536;
const LOCAL_MEDIA_SCHEMA: &str = "ion-client-local-media/1";
const LOCAL_MEDIA_STATE: &str = "queued_provider_unselected";
const LOCAL_MEDIA_WARNING: &str = "These exact normalized image bytes and their signed manifest are held in a local media sidecar for the referenced text event. Local media does not mean provider upload, retrieval, custody, durability, synchronisation, moderation acceptance, or publication.";
const MAX_LOCAL_MEDIA_JSON_BYTES: usize = 65_536;
const MAX_LOCAL_MEDIA_STORE_BYTES: usize = 64 * 1024 * 1024;
const PUBLICATION_BUNDLE_SCHEMA: &str = "ion-client-publication-bundle/1";
const PUBLICATION_BUNDLE_WARNING: &str = "This exit bundle contains exact public Ion events and locally held normalized blobs. It contains no secret, provider receipt, custody proof, durability promise, completeness proof, or guarantee that every referenced blob is held locally.";
const CONTINUITY_EXIT_BUNDLE_SCHEMA: &str = "ion-client-continuity-exit-bundle/1";
const CONTINUITY_EXIT_BUNDLE_WARNING: &str = "This private exit bundle carries one exact encrypted vault copy, every exact public event in that authenticated vault, every locally held normalized blob, and only the signed provider manifests and relay receipts present in validated local delivery journals. The separate recovery credential is deliberately excluded. Local inventory completeness is not global history, provider completeness, custody, durability, availability, or independent operation.";
const PROVIDER_SWITCH_WARNING: &str = "This bounded ceremony reviews one previously receipt-backed loopback provider target, re-verifies a distinct replacement provider and provider-local admission, submits the same exact dependency chain, requires checked-now exact retrieval, and preserves the same locally reconstructed IdentityId. It is not a provider continuity-import claim, remote TLS operation, custody proof, completeness proof, or formal Gate passage.";
const MAX_CONTINUITY_EXIT_MANIFEST_BYTES: usize = 2 * 1024 * 1024;
const MAX_CONTINUITY_EXIT_DELIVERY_TARGETS: usize = 256;
const MAX_CONTINUITY_EXIT_DELIVERY_INPUT_BYTES: usize = 32 * 1024 * 1024;
const MAX_CONTINUITY_EXIT_PROVIDER_FILES: usize = 4_096;
const MAX_CONTINUITY_EXIT_PROVIDER_EVIDENCE_BYTES: usize = 32 * 1024 * 1024;
const PROVIDER_DELIVERY_SCHEMA: &str = "ion-client-provider-delivery/1";
const PROVIDER_DELIVERY_WARNING: &str = "Provider delivery state is local evidence only. A valid signed manifest, status, or relay receipt is ProviderId-attributed; a fresh exact GET, PUT/POST response, or HTTP refusal is only an unsigned observation at the selected endpoint. Neither kind proves custody, durability, completeness, global publication, authority, or synchronisation with every provider.";
const PROVIDER_SELECTION_WARNING: &str = "This binding was created only after signed provider material was checked for this literal loopback endpoint. False checked-now fields mean this view reopened the local journal without manufacturing a fresh network or credential claim. Provider status and admission are attributed, short-lived local claims; neither proves operator identity, independence, availability, retention, custody, authority, or future service.";
const PROVIDER_INSPECTION_SCHEMA: &str = "ion.provider-inspection@0.1";
const PROVIDER_INSPECTION_WARNING: &str = "This is a fresh verification of signed claims from one literal loopback provider. It is not independent monitoring, authority, durability, custody, retention proof, or a remote-provider security claim.";
const REMOTE_PROVIDER_INSPECTION_WARNING: &str = "A version-pinned compiled Mozilla WebPKI root set authenticated this exact HTTPS hostname for this operation, while the exact user-selected signed manifest separately bound the live endpoint, ProviderId, provider key and ManifestId. These are origin and attribution checks only: they do not endorse the operator or community, prove independence, custody, retention, availability or authority, or enable remote writes.";
const PROVIDER_FEED_SCHEMA: &str = "ion.community-client-provider-feed@0.1";
const PROVIDER_FEED_PAGE_LIMIT: usize = 12;
const MAX_PROVIDER_FEED_EVIDENCE_EVENTS: usize = 1_024;
const MAX_PROVIDER_FEED_EVIDENCE_BYTES: usize = 16 * 1024 * 1024;
const MAX_PROVIDER_FEED_INDEX_BYTES: usize = 2 * 1024 * 1024;
const PROVIDER_FEED_WARNING: &str = "Every displayed Core state, including current, superseded, retracted and any absence-sensitive result, is relative only to the exact identity events this selected provider supplied. Omitted events remain unknown and may change reconstruction. Authored time is a signed human claim, observed time is that provider's signed receipt claim, and effective state is causal Core reconstruction with no invented clock. Page membership, cursor, retention, availability, community membership and global completeness remain unproved.";
const REMOTE_PROVIDER_FEED_WARNING: &str = "The selected signed manifest and a version-pinned compiled Mozilla WebPKI root set were both checked for this bounded HTTPS read. Every displayed Core state remains relative only to the exact events this provider supplied; omissions remain unknown. Provider attribution, TLS origin, page membership, cursor, retention, availability, community membership, independence and global completeness are separate facts, and no remote write or admission material was used.";
const MAX_DELIVERY_JOURNAL_BYTES: usize = 512 * 1024;
const MAX_DELIVERY_BINDINGS: usize = 1_024;
const MAX_PROVIDER_REFUSAL_HISTORY: usize = 256;
const MAX_PROVIDER_PROJECTION_HISTORY: usize = 8;
const MAX_OFFLINE_SYNC_HISTORY: usize = 256;
const OFFLINE_SYNC_JOURNAL_SCHEMA: &str = "ion-client-offline-sync-journal/1";
const OFFLINE_SYNC_SCHEMA: &str = "ion.community-client-offline-sync@0.1";
const OFFLINE_SYNC_MAX_SESSION_WRITE_ATTEMPTS: u64 = 8;
const OFFLINE_SYNC_BASE_BACKOFF: Duration = Duration::from_secs(5);
const OFFLINE_SYNC_MAX_BACKOFF: Duration = Duration::from_secs(300);
const OFFLINE_SYNC_WARNING: &str = "Offline synchronisation runs only when explicitly armed for this app lifetime and one exact local target. It preserves exact bytes and attributable evidence, but does not prove custody, durability, global publication, authority, membership, availability while the app is stopped, or future retries.";
const PROVIDER_CONNECT_TIMEOUT: Duration = Duration::from_secs(2);
const PROVIDER_REQUEST_TIMEOUT: Duration = Duration::from_secs(5);
const PROVIDER_FEED_TOTAL_TIMEOUT: Duration = Duration::from_secs(20);

#[derive(Serialize)]
struct CapabilitySnapshot {
    schema: &'static str,
    runtime_surface: &'static str,
    source: &'static str,
    warning: &'static str,
    connected_read_only: Vec<&'static str>,
    connected_local_mutations: Vec<&'static str>,
    capabilities: Vec<ClientCapability>,
}

#[derive(Default)]
struct OperationState {
    pending: Mutex<Option<PendingOperation>>,
}

enum PendingOperation {
    Identity(Box<PendingIdentityCreation>),
    ImageManifest(Box<PendingImageManifestPublication>),
    ImageText(Box<PendingImageTextPublication>),
    PairingApproval(Box<PendingPairingApproval>),
    Profile(Box<PendingProfileUpdate>),
    Revocation(Box<PendingDeviceRevocation>),
    TextPublication(Box<PendingTextPublication>),
}

struct PendingIdentityCreation {
    prepared: EnginePreparedIdentityCreation,
    vault_path: PathBuf,
    credential_path: PathBuf,
    credential_bytes: Zeroizing<Vec<u8>>,
}

struct PendingProfileUpdate {
    session: ClientSession,
    prepared: EnginePreparedProfileUpdate,
    vault_path: PathBuf,
    credential_path: PathBuf,
    original_vault: Zeroizing<Vec<u8>>,
    verification_credential: Zeroizing<Vec<u8>>,
}

struct PendingPairingApproval {
    session: ClientSession,
    prepared: EnginePreparedDeviceDelegation,
    vault_path: PathBuf,
    credential_path: PathBuf,
    request_path: PathBuf,
    response_directory: PathBuf,
    original_vault: Zeroizing<Vec<u8>>,
    original_request: Zeroizing<Vec<u8>>,
    verification_credential: Zeroizing<Vec<u8>>,
}

struct PendingDeviceRevocation {
    session: ClientSession,
    prepared: EnginePreparedDeviceRevocation,
    vault_path: PathBuf,
    credential_path: PathBuf,
    original_vault: Zeroizing<Vec<u8>>,
    verification_credential: Zeroizing<Vec<u8>>,
    target: DeviceRevocationTargetSnapshot,
}

struct PendingTextPublication {
    session: ClientSession,
    prepared: EnginePreparedTextPublication,
    vault_path: PathBuf,
    credential_path: PathBuf,
    queue_path: PathBuf,
    original_vault: Zeroizing<Vec<u8>>,
    verification_credential: Zeroizing<Vec<u8>>,
}

struct PendingImageManifestPublication {
    session: ClientSession,
    prepared: EnginePreparedImagePublication,
    vault_path: PathBuf,
    credential_path: PathBuf,
    queue_path: PathBuf,
    media_path: PathBuf,
    original_vault: Zeroizing<Vec<u8>>,
    verification_credential: Zeroizing<Vec<u8>>,
    text_authored_at_ms: u64,
}

struct PendingImageTextPublication {
    session: ClientSession,
    prepared: EnginePreparedImageTextPublication,
    vault_path: PathBuf,
    credential_path: PathBuf,
    queue_path: PathBuf,
    media_path: PathBuf,
    original_vault: Zeroizing<Vec<u8>>,
    verification_credential: Zeroizing<Vec<u8>>,
}

#[derive(Debug, Serialize)]
pub(crate) struct NativeOperationFailure {
    code: &'static str,
}

impl NativeOperationFailure {
    pub(crate) const fn new(code: &'static str) -> Self {
        Self { code }
    }
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
struct SigningReviewSnapshot {
    summary_id: String,
    kind: String,
    impact: u8,
    authored_at_ms: u64,
    payload_hex: String,
    payload_sha256: String,
    signature_structure_hex: String,
    signature_structure_sha256: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    issuer_identity: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    signing_key_ref: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    signer_sequence: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    signer_previous: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    device_key_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    device_public_key_hex: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    permitted_event_kinds: Option<Vec<String>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    scope: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    expires_at_ms: Option<u64>,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct IdentityPreparationSnapshot {
    operation: &'static str,
    signing_review: SigningReviewSnapshot,
    vault_path_label: String,
    credential_path_label: String,
    warning: &'static str,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct ProfileFieldsSnapshot {
    display_name: String,
    biography: Option<String>,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct ProfilePreparationSnapshot {
    operation: &'static str,
    signing_review: SigningReviewSnapshot,
    current_profile: ProfileFieldsSnapshot,
    proposed_profile: ProfileFieldsSnapshot,
    warning: &'static str,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
struct TextPublicationPreparationSnapshot {
    operation: &'static str,
    signing_review: SigningReviewSnapshot,
    record_key: String,
    text: String,
    queue_path_label: String,
    warning: &'static str,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
struct ImageManifestPreparationSnapshot {
    operation: &'static str,
    signing_review: SigningReviewSnapshot,
    preview_png_base64: String,
    media_type: String,
    width: u16,
    height: u16,
    byte_length: u64,
    sha256: String,
    alt_text: String,
    warning: &'static str,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
struct ImageTextPublicationPreparationSnapshot {
    operation: &'static str,
    signing_review: SigningReviewSnapshot,
    record_key: String,
    text: String,
    image_manifest_id: String,
    preview_png_base64: String,
    media_type: String,
    width: u16,
    height: u16,
    byte_length: u64,
    sha256: String,
    alt_text: String,
    queue_path_label: String,
    warning: &'static str,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
struct LocalAuthorshipQueueManifest {
    schema_version: String,
    identity_id: String,
    warning: String,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
struct LocalAuthorshipQueueEntryFile {
    schema_version: String,
    identity_id: String,
    event_id: String,
    record_key: String,
    kind: String,
    state: String,
    event_file: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    image_manifest_id: Option<String>,
    queued_at_ms: u64,
    warning: String,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
struct LocalAuthorshipQueueEntrySnapshot {
    event_id: String,
    record_key: String,
    kind: String,
    state: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    image_manifest_id: Option<String>,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
struct LocalAuthorshipQueueSnapshot {
    schema: &'static str,
    identity_id: String,
    location_label: String,
    initialized: bool,
    entries: Vec<LocalAuthorshipQueueEntrySnapshot>,
    media_entries: Vec<LocalMediaEntrySnapshot>,
    recovered_media_entries: usize,
    discarded_uncommitted_media_stages: usize,
    recovered_queue_entries: usize,
    warning: &'static str,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
struct ConfirmedTextPublicationSnapshot {
    snapshot: ClientSnapshot,
    queue_entry: LocalAuthorshipQueueEntrySnapshot,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
struct LocalMediaRootFile {
    schema_version: String,
    identity_id: String,
    warning: String,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
struct LocalMediaCommitFile {
    schema_version: String,
    identity_id: String,
    target_event_id: String,
    manifest_event_id: String,
    record_key: String,
    blob_digest: String,
    blob_length: u64,
    media_type: String,
    pixel_width: u16,
    pixel_height: u16,
    alt_text: String,
    manifest_event_file: String,
    blob_file: String,
    expected_original_vault_sha256: String,
    expected_replacement_vault_sha256: String,
    state: String,
    warning: String,
}

#[derive(Default)]
struct LocalMediaRecoveryOutcome {
    recovered_entries: usize,
    discarded_uncommitted_stages: usize,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
struct LocalMediaBlobSnapshot {
    sha256: String,
    byte_length: u64,
    media_type: String,
    width: u16,
    height: u16,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
struct LocalMediaEntrySnapshot {
    target_event_id: String,
    manifest_event_id: String,
    record_key: String,
    state: String,
    blob: LocalMediaBlobSnapshot,
    alt_text: String,
    media_store_label: String,
}

#[derive(Debug)]
struct LocalMediaEntry {
    snapshot: LocalMediaEntrySnapshot,
    blob_bytes: Vec<u8>,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
struct ConfirmedImagePublicationSnapshot {
    snapshot: ClientSnapshot,
    queue_entry: LocalAuthorshipQueueEntrySnapshot,
    media_entry: LocalMediaEntrySnapshot,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
struct PublicationBundleExportSnapshot {
    schema: &'static str,
    identity_id: String,
    event_count: usize,
    blob_count: usize,
    directory_label: String,
    warning: &'static str,
}

#[derive(Serialize)]
struct PublicationBundleEventFile<'a> {
    event_id: &'a str,
    file: String,
}

#[derive(Serialize)]
struct PublicationBundleBlobFile<'a> {
    blob_digest: &'a str,
    byte_length: u64,
    media_type: &'a str,
    pixel_width: u16,
    pixel_height: u16,
    file: String,
}

#[derive(Serialize)]
struct PublicationBundlePublicationFile<'a> {
    target_event_id: &'a str,
    manifest_event_id: &'a str,
    record_key: &'a str,
    blob_digest: &'a str,
    alt_text: &'a str,
}

#[derive(Serialize)]
struct PublicationBundleManifestFile<'a> {
    schema_version: &'static str,
    identity_id: &'a str,
    events: Vec<PublicationBundleEventFile<'a>>,
    blobs: Vec<PublicationBundleBlobFile<'a>>,
    publications: Vec<PublicationBundlePublicationFile<'a>>,
    warning: &'static str,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
struct ContinuityExitBundleExportSnapshot {
    schema: &'static str,
    identity_id: String,
    event_count: usize,
    blob_count: usize,
    provider_manifest_count: usize,
    relay_receipt_count: usize,
    recovery_vault_included: bool,
    root_recovery_available: bool,
    root_manifest_sha256: String,
    directory_label: String,
    warning: &'static str,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
struct ContinuityExitInventorySnapshot {
    event_count: usize,
    event_inventory_sha256: String,
    blob_count: usize,
    media_inventory_sha256: String,
    delivery_target_count: usize,
    provider_manifest_count: usize,
    relay_receipt_count: usize,
    provider_evidence_byte_length: usize,
    delivery_inventory_sha256: String,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
struct ProviderSwitchCustodySnapshot {
    encrypted_vault_will_be_copied: bool,
    separate_credential_will_be_copied: bool,
    root_recovery_available: bool,
    locally_held_key_count: usize,
    statement: &'static str,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
struct PreparedProviderSwitchSnapshot {
    operation: &'static str,
    review_id: String,
    identity_id: String,
    target_event_id: String,
    source: ProviderBindingSnapshot,
    replacement: ProviderBindingSnapshot,
    exact_event_count: usize,
    blob_count: usize,
    continuity_inventory: ContinuityExitInventorySnapshot,
    recovery_custody: ProviderSwitchCustodySnapshot,
    completeness_limitations: Vec<&'static str>,
    warning: &'static str,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
struct CompletedProviderSwitchSnapshot {
    schema: &'static str,
    same_identity: bool,
    identity_id: String,
    source_provider_id: String,
    replacement_provider_id: String,
    delivery: ProviderDeliverySnapshot,
    continuity_bundle: ContinuityExitBundleExportSnapshot,
    warning: &'static str,
}

#[derive(Clone, Serialize)]
struct ContinuityExitEventFile {
    event_id: String,
    file: String,
}

#[derive(Clone, Serialize)]
struct ContinuityExitBlobFile {
    blob_digest: String,
    byte_length: u64,
    media_type: String,
    pixel_width: u16,
    pixel_height: u16,
    file: String,
}

#[derive(Clone, Serialize)]
struct ContinuityExitProviderManifestFile {
    provider_id: String,
    manifest_id: String,
    file: String,
}

#[derive(Clone, Serialize)]
struct ContinuityExitRelayReceiptFile {
    provider_id: String,
    event_id: String,
    observed_at_ms: u64,
    file: String,
}

#[derive(Clone, Serialize)]
struct ContinuityExitProviderTargetFile {
    target_event_id: String,
    provider_id: String,
    manifest_id: String,
    endpoint_origin: String,
    receipt_event_ids: Vec<String>,
    limitation: &'static str,
}

#[derive(Clone, Serialize)]
struct ContinuityExitRecoveryFile {
    encrypted_vault_file: &'static str,
    encrypted_vault_sha256: String,
    encrypted_vault_byte_length: usize,
    root_recovery_available: bool,
    locally_held_key_count: usize,
    separate_credential_included: bool,
    statement: &'static str,
}

#[derive(Clone, Serialize)]
struct ContinuityExitCompletenessFile {
    authenticated_local_vault_inventory_complete: bool,
    locally_held_media_inventory_complete: bool,
    validated_delivery_journal_inventory_complete: bool,
    global_history_complete: bool,
    provider_history_complete: bool,
    limitations: Vec<&'static str>,
}

#[derive(Clone, Serialize)]
struct ProviderSwitchReceiptFile {
    schema: &'static str,
    review_id: String,
    identity_id_before: String,
    identity_id_after: String,
    target_event_id: String,
    source_provider_id: String,
    source_manifest_id: String,
    replacement_provider_id: String,
    replacement_manifest_id: String,
    completed_at_ms: u64,
    exact_event_retrievals_checked_now: usize,
    exact_blob_retrieval_checked_now: bool,
    reviewed_pre_switch_inventory: ContinuityExitInventorySnapshot,
    statement: &'static str,
}

#[derive(Serialize)]
struct ContinuityExitManifestFile {
    schema_version: &'static str,
    identity_id: String,
    inventory: ContinuityExitInventorySnapshot,
    recovery: ContinuityExitRecoveryFile,
    events: Vec<ContinuityExitEventFile>,
    blobs: Vec<ContinuityExitBlobFile>,
    provider_manifests: Vec<ContinuityExitProviderManifestFile>,
    relay_receipts: Vec<ContinuityExitRelayReceiptFile>,
    provider_targets: Vec<ContinuityExitProviderTargetFile>,
    provider_switch: Option<ProviderSwitchReceiptFile>,
    completeness: ContinuityExitCompletenessFile,
    warning: &'static str,
}

struct PreparedProviderSwitchContext {
    snapshot: PreparedProviderSwitchSnapshot,
    output_directory: PathBuf,
    vault_path: PathBuf,
    credential_path: PathBuf,
    admission_path: PathBuf,
    target_endpoint_origin: String,
}

const DELIVERY_STATE_QUEUED: &str = "queued_provider_selected";
const DELIVERY_STATE_IN_FLIGHT: &str = "submission_in_flight";
const DELIVERY_STATE_UNKNOWN: &str = "submission_outcome_unknown";
const DELIVERY_STATE_ENDPOINT_REFUSED: &str = "endpoint_response_refused";
const DELIVERY_STATE_RECEIPT_PENDING: &str = "receipt_verified_retrieval_pending";
const DELIVERY_STATE_VERIFIED: &str = "exact_retrieval_verified";
const DELIVERY_STATE_MISMATCH: &str = "provider_retrieval_mismatch";
const BLOB_STATE_LOCAL: &str = "provider_selected_not_submitted";
const BLOB_STATE_IN_FLIGHT: &str = "submission_in_flight";
const BLOB_STATE_UNKNOWN: &str = "submission_outcome_unknown";
const BLOB_STATE_REFUSED: &str = "endpoint_response_refused";
const BLOB_STATE_RETRIEVAL_PENDING: &str = "put_response_observed";
const BLOB_STATE_VERIFIED_NOW: &str = "exact_retrieval_verified";
const BLOB_STATE_MISMATCH: &str = "provider_retrieval_mismatch";

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
struct ProviderDeliveryRootFile {
    schema_version: String,
    identity_id: String,
    provider_manifest_history: Vec<ProviderManifestHistoryEntryFile>,
    warning: String,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
struct ProviderManifestHistoryEntryFile {
    provider_id: String,
    manifest_version: u16,
    manifest_id: String,
    previous_manifest_id: Option<String>,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
struct StoredRelayReceipt {
    provider_id: String,
    event_id: String,
    byte_length: usize,
    observed_at_ms: u64,
    signed_payload_hex: String,
    signature_hex: String,
}

impl From<RelayReceiptSnapshot> for StoredRelayReceipt {
    fn from(value: RelayReceiptSnapshot) -> Self {
        Self {
            provider_id: value.provider_id().to_owned(),
            event_id: value.event_id().to_owned(),
            byte_length: value.byte_length(),
            observed_at_ms: value.observed_at_ms(),
            signed_payload_hex: value.signed_payload_hex().to_owned(),
            signature_hex: value.signature_hex().to_owned(),
        }
    }
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
struct ProviderDeliveryEventFile {
    event_id: String,
    predecessor_event_id: Option<String>,
    byte_length: usize,
    state: String,
    attempt_count: u64,
    http_status: Option<u16>,
    refusal_code: Option<String>,
    retryable: bool,
    receipt: Option<StoredRelayReceipt>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    refusal_history: Vec<ProviderRefusalHistoryFile>,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
struct ProviderDeliveryTargetFile {
    schema_version: String,
    identity_id: String,
    target_event_id: String,
    endpoint_origin: String,
    provider_id: String,
    manifest_id: String,
    manifest_hex: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    blob: Option<ProviderDeliveryBlobFile>,
    events: Vec<ProviderDeliveryEventFile>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    provider_projection_history: Vec<ProviderProjectionHistoryFile>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    offline_sync: Option<ProviderOfflineSyncJournalFile>,
    warning: String,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
struct ProviderDeliveryBlobFile {
    blob_digest: String,
    byte_length: u64,
    state: String,
    attempt_count: u64,
    http_status: Option<u16>,
    refusal_code: Option<String>,
    retryable: bool,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    refusal_history: Vec<ProviderRefusalHistoryFile>,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
struct ProviderRefusalHistoryFile {
    attempt_count: u64,
    observed_at_ms: u64,
    http_status: u16,
    refusal_code: String,
    retryable: bool,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
struct ProviderProjectionHistoryFile {
    observed_at_ms: u64,
    target_event_id: String,
    exact_retrieval_digest: String,
    projection_digest: String,
    evidence_set_digest: String,
    publication_state: String,
    conflict_event_ids: Vec<String>,
    diagnostics: Vec<String>,
    omission_claim: String,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
struct ProviderOfflineSyncTransitionFile {
    sequence: u64,
    observed_at_ms: u64,
    state: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    reason_code: Option<String>,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
struct ProviderOfflineSyncJournalFile {
    schema_version: String,
    state: String,
    attempt_count_total: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    last_attempt_class: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    last_unsigned_http_status: Option<u16>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    last_refusal_code: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    last_exact_retrieval_digest: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    selected_provider_projection_digest: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    selected_provider_diagnostics: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    next_attempt_not_before_ms: Option<u64>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    supersession_history: Vec<ProviderOfflineSyncTransitionFile>,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
struct ProviderBindingSnapshot {
    provider_id: String,
    manifest_id: String,
    operator_label: String,
    operator_identity: String,
    endpoint_origin: String,
    signed_manifest: ProviderManifestSnapshot,
    negotiation_checked_now: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    protocol_version: Option<String>,
    selected_profiles: Vec<String>,
    accepted_properties: Vec<String>,
    status_checked_now: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    status: Option<ProviderStatusSnapshot>,
    admission_checked_now: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    admission: Option<ProviderAdmissionSnapshot>,
    warning: &'static str,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
struct ProviderInspectionSnapshot {
    schema: &'static str,
    binding: ProviderBindingSnapshot,
    #[serde(skip_serializing_if = "Option::is_none")]
    remote_trust: Option<RemoteProviderTrustSnapshot>,
    warning: &'static str,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
struct RemoteProviderTrustSnapshot {
    selected_manifest_sha256: String,
    selected_manifest_byte_length: usize,
    provider_public_key_sha256: String,
    endpoint_source: &'static str,
    tls_origin: &'static str,
    dns_binding: &'static str,
    redirects: &'static str,
    proxies: &'static str,
    authority: &'static str,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
struct ProviderFeedCursorSnapshot {
    observed_at_ms: u64,
    event_id: String,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
enum ProviderFeedState {
    Current,
    Empty,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
struct ProviderFeedSnapshot {
    schema: &'static str,
    provider_id: String,
    provider_manifest_id: String,
    operator_label: String,
    operator_identity: String,
    endpoint_origin: String,
    order: String,
    state: ProviderFeedState,
    items: Vec<ProviderFeedItemSnapshot>,
    next_before: Option<ProviderFeedCursorSnapshot>,
    limitations: Vec<String>,
    warning: &'static str,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
struct ProviderDeliveryEventSnapshot {
    event_id: String,
    predecessor_event_id: Option<String>,
    state: String,
    attempt_count: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    http_status: Option<u16>,
    #[serde(skip_serializing_if = "Option::is_none")]
    refusal_code: Option<String>,
    retryable: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    receipt_observed_at_ms: Option<String>,
    refusal_history: Vec<ProviderRefusalHistorySnapshot>,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
struct ProviderDeliveryBlobSnapshot {
    blob_digest: String,
    byte_length: u64,
    state: String,
    attempt_count: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    http_status: Option<u16>,
    #[serde(skip_serializing_if = "Option::is_none")]
    refusal_code: Option<String>,
    retryable: bool,
    status_checked_now: bool,
    admission_checked_now: bool,
    exact_retrieval_checked_now: bool,
    refusal_history: Vec<ProviderRefusalHistorySnapshot>,
    warning: &'static str,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
struct ProviderRefusalHistorySnapshot {
    attempt_count: u64,
    observed_at_ms: u64,
    http_status: u16,
    refusal_code: String,
    retryable: bool,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
struct ProviderProjectionHistorySnapshot {
    observed_at_ms: u64,
    target_event_id: String,
    exact_retrieval_digest: String,
    projection_digest: String,
    evidence_set_digest: String,
    publication_state: String,
    conflict_event_ids: Vec<String>,
    diagnostics: Vec<String>,
    omission_claim: String,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
struct ProviderDeliverySnapshot {
    schema: &'static str,
    identity_id: String,
    target_event_id: String,
    binding: ProviderBindingSnapshot,
    #[serde(skip_serializing_if = "Option::is_none")]
    blob: Option<ProviderDeliveryBlobSnapshot>,
    events: Vec<ProviderDeliveryEventSnapshot>,
    #[serde(skip_serializing_if = "Option::is_none")]
    provider_projection: Option<ProviderFeedItemSnapshot>,
    provider_projection_history: Vec<ProviderProjectionHistorySnapshot>,
    warning: &'static str,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
struct ProviderDeliveryQueueSnapshot {
    schema: &'static str,
    identity_id: String,
    initialized: bool,
    entries: Vec<ProviderDeliverySnapshot>,
    warning: &'static str,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
struct OfflineSyncTargetSnapshot {
    identity_id: String,
    target_event_id: String,
    provider_id: String,
    manifest_id: String,
    operator_label: String,
    endpoint_origin: String,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
struct OfflineSyncSnapshot {
    schema: &'static str,
    state: String,
    armed: bool,
    app_lifetime_only: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    target: Option<OfflineSyncTargetSnapshot>,
    session_write_attempts: u64,
    max_session_write_attempts: u64,
    next_attempt_at_ms: Option<u64>,
    last_transition_at_ms: u64,
    reason_code: Option<String>,
    last_http_status: Option<u16>,
    last_refusal_code: Option<String>,
    delivery: Option<ProviderDeliverySnapshot>,
    warning: &'static str,
}

impl OfflineSyncSnapshot {
    fn disarmed(reason_code: Option<&str>) -> Self {
        Self {
            schema: OFFLINE_SYNC_SCHEMA,
            state: "disarmed".to_owned(),
            armed: false,
            app_lifetime_only: true,
            target: None,
            session_write_attempts: 0,
            max_session_write_attempts: OFFLINE_SYNC_MAX_SESSION_WRITE_ATTEMPTS,
            next_attempt_at_ms: None,
            last_transition_at_ms: authored_now().unwrap_or(0),
            reason_code: reason_code.map(str::to_owned),
            last_http_status: None,
            last_refusal_code: None,
            delivery: None,
            warning: OFFLINE_SYNC_WARNING,
        }
    }
}

struct OfflineSyncRuntime {
    generation: u64,
    stop_requested: bool,
    lifecycle_busy: bool,
    worker: Option<JoinHandle<()>>,
    snapshot: OfflineSyncSnapshot,
}

struct OfflineSyncControl {
    runtime: Mutex<OfflineSyncRuntime>,
    wake: Condvar,
}

struct OfflineSyncState {
    control: Arc<OfflineSyncControl>,
}

impl Default for OfflineSyncState {
    fn default() -> Self {
        Self {
            control: Arc::new(OfflineSyncControl {
                runtime: Mutex::new(OfflineSyncRuntime {
                    generation: 0,
                    stop_requested: false,
                    lifecycle_busy: false,
                    worker: None,
                    snapshot: OfflineSyncSnapshot::disarmed(None),
                }),
                wake: Condvar::new(),
            }),
        }
    }
}

impl Drop for OfflineSyncState {
    fn drop(&mut self) {
        let _ = pause_offline_sync_state(self, "app_stopped");
    }
}

#[derive(Clone, Copy)]
struct OfflineSyncTiming {
    base_backoff: Duration,
    max_backoff: Duration,
}

impl Default for OfflineSyncTiming {
    fn default() -> Self {
        Self {
            base_backoff: OFFLINE_SYNC_BASE_BACKOFF,
            max_backoff: OFFLINE_SYNC_MAX_BACKOFF,
        }
    }
}

struct OfflineSyncConfig {
    vault_path: PathBuf,
    credential_path: PathBuf,
    admission_path: PathBuf,
    target_path: PathBuf,
    delivery_root_path: PathBuf,
    event_id: String,
    provider_id: String,
    manifest_id: String,
    vault_digest: String,
    credential_digest: String,
    admission_digest: String,
    target_journal_digest: String,
    delivery_root_digest: String,
    timing: OfflineSyncTiming,
}

#[derive(Default)]
struct FreshProviderObservations {
    event_ids: BTreeSet<String>,
    blob_digests: BTreeSet<String>,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
struct PublicEventExportSnapshot {
    schema: &'static str,
    identity_id: String,
    event_count: usize,
    directory_label: String,
    warning: &'static str,
}

#[cfg(not(mobile))]
#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
struct AndroidPairingCapsuleExportSnapshot {
    schema: &'static str,
    capsule_kind: &'static str,
    capsule_schema: &'static str,
    identity_id: String,
    request_id: Option<String>,
    delegation_event_id: Option<String>,
    event_count: usize,
    byte_length: usize,
    sha256: String,
    file_label: String,
    warning: &'static str,
}

#[cfg(not(mobile))]
struct PreparedPairingCapsuleDestination {
    path: PathBuf,
    #[cfg(unix)]
    parent: File,
    #[cfg(unix)]
    file_name: OsString,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct BegunDevicePairingSnapshot {
    operation: &'static str,
    request_id: String,
    identity_id: String,
    device_key_id: String,
    request_path_label: String,
    pending_path_label: String,
    credential_path_label: String,
    warning: &'static str,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
struct PairingApprovalPreparationSnapshot {
    operation: &'static str,
    request_id: String,
    signing_review: SigningReviewSnapshot,
    device_key_id: String,
    device_public_key_hex: String,
    permitted_event_kinds: Vec<String>,
    response_directory_label: String,
    warning: &'static str,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
struct ConfirmedDevicePairingApprovalSnapshot {
    snapshot: ClientSnapshot,
    request_id: String,
    response_created: bool,
}

#[derive(Clone, Debug, Serialize)]
#[serde(rename_all = "camelCase")]
struct DeviceRevocationTargetSnapshot {
    delegation_event_id: String,
    key_id: String,
    public_key_hex: String,
    secret_present_on_this_installation: bool,
    authoritative: bool,
    revoked: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    accepted_head: Option<String>,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
struct DeviceRevocationPreparationSnapshot {
    operation: &'static str,
    signing_review: SigningReviewSnapshot,
    target: DeviceRevocationTargetSnapshot,
    warning: &'static str,
}

#[derive(Serialize)]
struct CredentialCreationSnapshot {
    created: bool,
}

#[derive(Debug, Serialize)]
struct RecoveryInspectionFailure {
    code: &'static str,
}

impl RecoveryInspectionFailure {
    const fn selection() -> Self {
        Self {
            code: "recovery_selection_rejected",
        }
    }

    const fn input() -> Self {
        Self {
            code: "recovery_input_rejected",
        }
    }

    const fn material() -> Self {
        Self {
            code: "recovery_material_rejected",
        }
    }
}

#[derive(Serialize)]
struct DiagnosticReference {
    key: &'static str,
    label: &'static str,
    description: &'static str,
    tone: &'static str,
}

#[derive(Serialize)]
struct DiagnosticSnapshot {
    schema: &'static str,
    source: &'static str,
    warning: &'static str,
    states: Vec<DiagnosticReference>,
}

#[derive(Serialize)]
struct ProviderSnapshot {
    schema: &'static str,
    source: &'static str,
    local_reachability: &'static str,
    configured_endpoints: u8,
    signed_claims_checked: u8,
    warning: &'static str,
}

#[derive(Serialize)]
struct ClientSessionSnapshot {
    schema: &'static str,
    source: &'static str,
    identity_loaded: bool,
    vault_opened: bool,
    keys_created: bool,
    signatures_produced: bool,
    provider_requests_made: bool,
    warning: &'static str,
}

#[tauri::command]
#[cfg(not(mobile))]
fn capability_snapshot() -> CapabilitySnapshot {
    CapabilitySnapshot {
        schema: CAPABILITY_SCHEMA,
        runtime_surface: "desktop_connected",
        source: "shared ion-client-engine registry through bounded native commands",
        warning: "The desktop shell connects local identity creation, recovery/device inspection, exact-reviewed pairing, public-only Android pairing capsule export, revocation, profile, text and static-PNG image authorship, a provider-independent local queue and media store, exact public-event/publication/private-continuity export, explicit loopback development-provider delivery, and one reviewed distinct-provider switch with signed manifests, route-specific provider-local admission, signed event receipts and checked-now exact retrieval. It also provides explicitly user-armed app-lifetime-only loopback synchronisation. It exposes no generic signing, remote TLS provider, invitation, community administration, OS-daemon, or synchronisation-after-app-quit command.",
        connected_read_only: vec!["identity.recover", "device.list", "continuity.export"],
        connected_local_mutations: vec![
            "identity.create",
            "device.pair",
            "device.revoke",
            "profile.update",
            "content.publish",
            "provider.switch",
        ],
        capabilities: client_capabilities(),
    }
}

#[tauri::command]
#[cfg(mobile)]
fn capability_snapshot() -> CapabilitySnapshot {
    let android_pairing = cfg!(target_os = "android");
    CapabilitySnapshot {
        schema: CAPABILITY_SCHEMA,
        runtime_surface: if android_pairing {
            "android_root_free_pairing_remote_read"
        } else {
            "ios_read_only_truth_shell"
        },
        source: if android_pairing {
            "native Android root-free device-pairing and remote-read boundary; Rust-owned fixed no-backup custody, transient document descriptors, strong-biometric credential wrapping, selected-manifest verification and shared-engine reconstruction"
        } else {
            "native iOS read-only truth shell; shared engine registry mapped closed"
        },
        warning: if android_pairing {
            "Android exposes four truth snapshots, five parameter-free root-free pairing commands and exactly two read-only remote-provider commands. Native code owns every picker, descriptor, credential, selected manifest and network trust transition; the WebView receives no path, URI, filename, document bytes, device identifier, alias, wrapper, vault, seed, admission material or signing capability. Provider selection and feed loading are session-only verified public reads: no Ion authorship, root action, remote write, synchronisation, invitation, membership or community-participation command is exposed."
        } else {
            "This iOS WebView exposes only four parameter-free, secret-free snapshots. No custody lifecycle, signing, path, provider-network, write, synchronisation, invitation, or community-participation command is exposed."
        },
        connected_read_only: if android_pairing {
            vec!["community.feed"]
        } else {
            vec![]
        },
        connected_local_mutations: if android_pairing {
            vec!["device.pair"]
        } else {
            vec![]
        },
        capabilities: client_capabilities()
            .into_iter()
            .map(|capability| ClientCapability {
                state: match capability.state {
                    state if android_pairing && capability.id == "device.pair" => state,
                    state if android_pairing && capability.id == "community.feed" => state,
                    CapabilityState::SyntheticOnly { reason_code }
                        if capability.id == "community.invitation.accept" =>
                    {
                        CapabilityState::SyntheticOnly { reason_code }
                    }
                    _ => CapabilityState::Blocked {
                        reason_code: if android_pairing {
                            "android_capability_not_registered"
                        } else {
                            "mobile_custody_lifecycle_not_connected"
                        },
                    },
                },
                ..capability
            })
            .collect(),
    }
}

fn validate_recovery_input(
    path: &Path,
    require_vault_extension: bool,
) -> Result<Metadata, RecoveryInspectionFailure> {
    if !path.is_absolute()
        || (require_vault_extension && path.extension() != Some(OsStr::new("ionvault")))
    {
        return Err(RecoveryInspectionFailure::selection());
    }

    let metadata = fs::symlink_metadata(path).map_err(|_| RecoveryInspectionFailure::input())?;
    if metadata.file_type().is_symlink() || !metadata.is_file() {
        return Err(RecoveryInspectionFailure::input());
    }
    Ok(metadata)
}

#[cfg(unix)]
fn same_file(left: &Metadata, right: &Metadata) -> bool {
    use std::os::unix::fs::MetadataExt;
    left.dev() == right.dev() && left.ino() == right.ino()
}

#[cfg(not(unix))]
fn same_file(left: &Metadata, right: &Metadata) -> bool {
    left.len() == right.len()
        && left.modified().ok().is_some()
        && left.modified().ok() == right.modified().ok()
}

fn read_checked_input(
    path: &Path,
    maximum: usize,
    require_vault_extension: bool,
) -> Result<(Zeroizing<Vec<u8>>, Metadata), RecoveryInspectionFailure> {
    let before = validate_recovery_input(path, require_vault_extension)?;
    if before.len() > maximum as u64 {
        return Err(RecoveryInspectionFailure::input());
    }

    let mut options = OpenOptions::new();
    options.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.custom_flags(libc::O_NOFOLLOW);
    }
    let mut file = options
        .open(path)
        .map_err(|_| RecoveryInspectionFailure::input())?;
    let opened = file
        .metadata()
        .map_err(|_| RecoveryInspectionFailure::input())?;
    if !opened.is_file() || !same_file(&before, &opened) || before.len() != opened.len() {
        return Err(RecoveryInspectionFailure::input());
    }

    let capacity = usize::try_from(opened.len())
        .ok()
        .filter(|value| *value <= maximum)
        .ok_or_else(RecoveryInspectionFailure::input)?;
    let mut bytes = Zeroizing::new(Vec::with_capacity(capacity));
    (&mut file)
        .take((maximum as u64).saturating_add(1))
        .read_to_end(&mut bytes)
        .map_err(|_| RecoveryInspectionFailure::input())?;
    if bytes.len() > maximum {
        return Err(RecoveryInspectionFailure::input());
    }

    let opened_after = file
        .metadata()
        .map_err(|_| RecoveryInspectionFailure::input())?;
    let after = validate_recovery_input(path, require_vault_extension)?;
    if !same_file(&opened, &opened_after)
        || !same_file(&opened_after, &after)
        || opened_after.len() != bytes.len() as u64
        || after.len() != bytes.len() as u64
    {
        return Err(RecoveryInspectionFailure::input());
    }
    Ok((bytes, after))
}

struct PublicContinuity {
    labels: Vec<String>,
    events: Vec<Zeroizing<Vec<u8>>>,
}

impl PublicContinuity {
    fn evidence_inputs(&self) -> Vec<EvidenceInput<'_>> {
        self.labels
            .iter()
            .zip(&self.events)
            .map(|(label, bytes)| EvidenceInput {
                label,
                bytes: bytes.as_slice(),
            })
            .collect()
    }
}

fn read_public_continuity_directory(
    directory: &Path,
) -> Result<PublicContinuity, NativeOperationFailure> {
    if !directory.is_absolute() {
        return Err(NativeOperationFailure::new("pairing_selection_rejected"));
    }
    let before = fs::symlink_metadata(directory)
        .map_err(|_| NativeOperationFailure::new("pairing_input_rejected"))?;
    if before.file_type().is_symlink() || !before.is_dir() {
        return Err(NativeOperationFailure::new("pairing_input_rejected"));
    }
    let canonical = fs::canonicalize(directory)
        .map_err(|_| NativeOperationFailure::new("pairing_input_rejected"))?;
    let opened = fs::symlink_metadata(&canonical)
        .map_err(|_| NativeOperationFailure::new("pairing_input_rejected"))?;
    if !opened.is_dir() || opened.file_type().is_symlink() || !same_file(&before, &opened) {
        return Err(NativeOperationFailure::new("pairing_input_rejected"));
    }

    let mut paths = Vec::new();
    for entry in fs::read_dir(&canonical)
        .map_err(|_| NativeOperationFailure::new("pairing_input_rejected"))?
    {
        let entry = entry.map_err(|_| NativeOperationFailure::new("pairing_input_rejected"))?;
        if paths.len() >= MAX_EVENTS {
            return Err(NativeOperationFailure::new("pairing_input_rejected"));
        }
        let file_type = entry
            .file_type()
            .map_err(|_| NativeOperationFailure::new("pairing_input_rejected"))?;
        let path = entry.path();
        if !file_type.is_file()
            || file_type.is_symlink()
            || path.extension() != Some(OsStr::new("cbor"))
        {
            return Err(NativeOperationFailure::new("pairing_input_rejected"));
        }
        paths.push(path);
    }
    if paths.is_empty() {
        return Err(NativeOperationFailure::new("pairing_input_rejected"));
    }
    paths.sort();

    let mut labels = Vec::with_capacity(paths.len());
    let mut events = Vec::with_capacity(paths.len());
    for path in paths {
        let (bytes, _) = read_checked_input(&path, MAX_EVENT_BYTES, false)
            .map_err(|_| NativeOperationFailure::new("pairing_input_rejected"))?;
        let event_id = event_id_from_complete_bytes(&bytes)
            .ok_or_else(|| NativeOperationFailure::new("pairing_input_rejected"))?;
        let expected_name = format!("{event_id}.cbor");
        if path.file_name() != Some(OsStr::new(&expected_name)) {
            return Err(NativeOperationFailure::new("pairing_input_rejected"));
        }
        labels.push(expected_name);
        events.push(bytes);
    }

    let after = fs::symlink_metadata(&canonical)
        .map_err(|_| NativeOperationFailure::new("pairing_input_rejected"))?;
    if !after.is_dir() || after.file_type().is_symlink() || !same_file(&opened, &after) {
        return Err(NativeOperationFailure::new("pairing_input_rejected"));
    }
    Ok(PublicContinuity { labels, events })
}

struct PairingResponseInput {
    metadata: DevicePairingResponseMetadata,
    events: Vec<Vec<u8>>,
}

fn read_pairing_response_directory(
    directory: &Path,
) -> Result<PairingResponseInput, NativeOperationFailure> {
    if !directory.is_absolute() {
        return Err(NativeOperationFailure::new("pairing_selection_rejected"));
    }
    let before = fs::symlink_metadata(directory)
        .map_err(|_| NativeOperationFailure::new("pairing_input_rejected"))?;
    if before.file_type().is_symlink() || !before.is_dir() {
        return Err(NativeOperationFailure::new("pairing_input_rejected"));
    }
    let canonical = fs::canonicalize(directory)
        .map_err(|_| NativeOperationFailure::new("pairing_input_rejected"))?;
    let opened = fs::symlink_metadata(&canonical)
        .map_err(|_| NativeOperationFailure::new("pairing_input_rejected"))?;
    if opened.file_type().is_symlink() || !opened.is_dir() || !same_file(&before, &opened) {
        return Err(NativeOperationFailure::new("pairing_input_rejected"));
    }

    let mut response_bytes = None;
    let mut events_directory = None;
    let mut seen = BTreeSet::new();
    for entry in fs::read_dir(&canonical)
        .map_err(|_| NativeOperationFailure::new("pairing_input_rejected"))?
    {
        let entry = entry.map_err(|_| NativeOperationFailure::new("pairing_input_rejected"))?;
        let name = entry
            .file_name()
            .into_string()
            .map_err(|_| NativeOperationFailure::new("pairing_input_rejected"))?;
        if !seen.insert(name.clone()) || seen.len() > 5 {
            return Err(NativeOperationFailure::new("pairing_input_rejected"));
        }
        let path = entry.path();
        let file_type = entry
            .file_type()
            .map_err(|_| NativeOperationFailure::new("pairing_input_rejected"))?;
        if file_type.is_symlink() {
            return Err(NativeOperationFailure::new("pairing_input_rejected"));
        }
        match name.as_str() {
            "pairing-response.json" if file_type.is_file() => {
                let (bytes, _) = read_checked_input(&path, MAX_PAIRING_JSON_BYTES, false)
                    .map_err(|_| NativeOperationFailure::new("pairing_input_rejected"))?;
                response_bytes = Some(bytes);
            }
            "events" if file_type.is_dir() => events_directory = Some(path),
            // Full CLI response kits also contain these public, non-authority
            // diagnostics. They are admitted only as fixed regular names and
            // are not read or allocated because the semantic engine ignores
            // them; their CLI size therefore cannot amplify native work.
            "manifest.json" | "state.json" if file_type.is_file() => {
                let metadata = fs::symlink_metadata(&path)
                    .map_err(|_| NativeOperationFailure::new("pairing_input_rejected"))?;
                if metadata.file_type().is_symlink() || !metadata.is_file() {
                    return Err(NativeOperationFailure::new("pairing_input_rejected"));
                }
            }
            "blobs" if file_type.is_dir() => {
                if fs::read_dir(&path)
                    .map_err(|_| NativeOperationFailure::new("pairing_input_rejected"))?
                    .next()
                    .is_some()
                {
                    return Err(NativeOperationFailure::new("pairing_input_rejected"));
                }
            }
            _ => return Err(NativeOperationFailure::new("pairing_input_rejected")),
        }
    }
    let response_bytes =
        response_bytes.ok_or_else(|| NativeOperationFailure::new("pairing_input_rejected"))?;
    let events_directory =
        events_directory.ok_or_else(|| NativeOperationFailure::new("pairing_input_rejected"))?;
    let metadata: DevicePairingResponseMetadata = serde_json::from_slice(&response_bytes)
        .map_err(|_| NativeOperationFailure::new("pairing_input_rejected"))?;
    if metadata.schema_version != PAIRING_RESPONSE_SCHEMA || metadata.status != PAIRING_STATUS {
        return Err(NativeOperationFailure::new("pairing_input_rejected"));
    }
    let continuity = read_public_continuity_directory(&events_directory)?;
    let events = continuity
        .events
        .into_iter()
        .map(|mut bytes| std::mem::take(&mut *bytes))
        .collect();

    let after = fs::symlink_metadata(&canonical)
        .map_err(|_| NativeOperationFailure::new("pairing_input_rejected"))?;
    if after.file_type().is_symlink() || !after.is_dir() || !same_file(&opened, &after) {
        return Err(NativeOperationFailure::new("pairing_input_rejected"));
    }
    Ok(PairingResponseInput { metadata, events })
}

#[cfg(unix)]
fn credential_permissions_restrictive(metadata: &Metadata) -> bool {
    use std::os::unix::fs::MetadataExt;
    metadata.mode() & 0o077 == 0
}

#[cfg(not(unix))]
const fn credential_permissions_restrictive(_metadata: &Metadata) -> bool {
    true
}

fn parse_digest32(value: &str) -> Result<Digest32, NativeOperationFailure> {
    parse_digest32_with_code(value, "review_confirmation_mismatch")
}

fn parse_digest32_with_code(
    value: &str,
    code: &'static str,
) -> Result<Digest32, NativeOperationFailure> {
    if value.len() != 64 {
        return Err(NativeOperationFailure::new(code));
    }
    let mut bytes = [0_u8; 32];
    for (index, pair) in value.as_bytes().chunks_exact(2).enumerate() {
        let high = hex_nibble(pair[0]).ok_or_else(|| NativeOperationFailure::new(code))?;
        let low = hex_nibble(pair[1]).ok_or_else(|| NativeOperationFailure::new(code))?;
        bytes[index] = (high << 4) | low;
    }
    Ok(Digest32::new(bytes))
}

const fn hex_nibble(byte: u8) -> Option<u8> {
    match byte {
        b'0'..=b'9' => Some(byte - b'0'),
        b'a'..=b'f' => Some(byte - b'a' + 10),
        b'A'..=b'F' => Some(byte - b'A' + 10),
        _ => None,
    }
}

fn authored_now() -> Result<u64, NativeOperationFailure> {
    let millis = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(|_| NativeOperationFailure::new("local_time_rejected"))?
        .as_millis();
    u64::try_from(millis)
        .ok()
        .filter(|value| *value <= MAX_SAFE_UINT)
        .ok_or_else(|| NativeOperationFailure::new("local_time_rejected"))
}

fn path_label(path: &Path) -> String {
    path.file_name()
        .and_then(OsStr::to_str)
        .unwrap_or("selected local file")
        .chars()
        .take(128)
        .collect()
}

fn validate_new_destination(
    path: &Path,
    require_vault_extension: bool,
) -> Result<PathBuf, NativeOperationFailure> {
    if !path.is_absolute()
        || path.file_name().is_none()
        || (require_vault_extension && path.extension() != Some(OsStr::new("ionvault")))
    {
        return Err(NativeOperationFailure::new("identity_destination_rejected"));
    }
    match fs::symlink_metadata(path) {
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
        _ => {
            return Err(NativeOperationFailure::new("identity_destination_rejected"));
        }
    }
    let parent = path
        .parent()
        .filter(|value| !value.as_os_str().is_empty())
        .ok_or_else(|| NativeOperationFailure::new("identity_destination_rejected"))?;
    let parent_metadata = fs::symlink_metadata(parent)
        .map_err(|_| NativeOperationFailure::new("identity_destination_rejected"))?;
    if !parent_metadata.is_dir() {
        return Err(NativeOperationFailure::new("identity_destination_rejected"));
    }
    let canonical_parent = fs::canonicalize(parent)
        .map_err(|_| NativeOperationFailure::new("identity_destination_rejected"))?;
    Ok(canonical_parent.join(path.file_name().expect("checked file name")))
}

fn validate_new_pairing_file(
    path: &Path,
    extension: &str,
) -> Result<PathBuf, NativeOperationFailure> {
    if path.extension() != Some(OsStr::new(extension)) {
        return Err(NativeOperationFailure::new("pairing_selection_rejected"));
    }
    validate_new_destination(path, false)
        .map_err(|_| NativeOperationFailure::new("pairing_selection_rejected"))
}

fn validate_new_pairing_directory(path: &Path) -> Result<PathBuf, NativeOperationFailure> {
    if !path.is_absolute() || path.file_name().is_none() {
        return Err(NativeOperationFailure::new("pairing_selection_rejected"));
    }
    match fs::symlink_metadata(path) {
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
        _ => return Err(NativeOperationFailure::new("pairing_output_rejected")),
    }
    let parent = path
        .parent()
        .filter(|value| !value.as_os_str().is_empty())
        .ok_or_else(|| NativeOperationFailure::new("pairing_selection_rejected"))?;
    let parent_metadata = fs::symlink_metadata(parent)
        .map_err(|_| NativeOperationFailure::new("pairing_selection_rejected"))?;
    if parent_metadata.file_type().is_symlink() || !parent_metadata.is_dir() {
        return Err(NativeOperationFailure::new("pairing_selection_rejected"));
    }
    let canonical_parent = fs::canonicalize(parent)
        .map_err(|_| NativeOperationFailure::new("pairing_selection_rejected"))?;
    Ok(canonical_parent.join(path.file_name().expect("checked file name")))
}

fn validate_existing_pairing_file(
    path: &Path,
    extension: &str,
    maximum: usize,
) -> Result<(Zeroizing<Vec<u8>>, Metadata), NativeOperationFailure> {
    if path.extension() != Some(OsStr::new(extension)) {
        return Err(NativeOperationFailure::new("pairing_selection_rejected"));
    }
    read_checked_input(path, maximum, false)
        .map_err(|_| NativeOperationFailure::new("pairing_input_rejected"))
}

fn read_device_pairing_request(
    path: &Path,
) -> Result<(Zeroizing<Vec<u8>>, Metadata, DevicePairingRequest), NativeOperationFailure> {
    let (bytes, metadata) = validate_existing_pairing_file(path, "json", MAX_PAIRING_JSON_BYTES)?;
    let request: DevicePairingRequest = serde_json::from_slice(&bytes)
        .map_err(|_| NativeOperationFailure::new("pairing_input_rejected"))?;
    if request.schema_version != PAIRING_REQUEST_SCHEMA || request.status != PAIRING_STATUS {
        return Err(NativeOperationFailure::new("pairing_input_rejected"));
    }
    Ok((bytes, metadata, request))
}

fn ensure_distinct_new_paths(paths: &[&Path]) -> Result<(), NativeOperationFailure> {
    for (index, left) in paths.iter().enumerate() {
        if paths[index + 1..].iter().any(|right| left == right) {
            return Err(NativeOperationFailure::new("pairing_selection_rejected"));
        }
    }
    Ok(())
}

#[derive(Debug)]
enum NewFileWriteFailure {
    NotCreated,
    StateUncertain,
}

fn write_new_synced(path: &Path, bytes: &[u8]) -> Result<(), NewFileWriteFailure> {
    let parent = path.parent().ok_or(NewFileWriteFailure::NotCreated)?;
    let mut options = OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    let mut file = options
        .open(path)
        .map_err(|_| NewFileWriteFailure::NotCreated)?;
    file.write_all(bytes)
        .map_err(|_| NewFileWriteFailure::StateUncertain)?;
    file.sync_all()
        .map_err(|_| NewFileWriteFailure::StateUncertain)?;
    #[cfg(unix)]
    File::open(parent)
        .and_then(|directory| directory.sync_all())
        .map_err(|_| NewFileWriteFailure::StateUncertain)?;
    Ok(())
}

fn create_private_directory(path: &Path) -> std::io::Result<()> {
    let mut builder = fs::DirBuilder::new();
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt;
        builder.mode(0o700);
    }
    builder.create(path)
}

#[cfg(unix)]
fn directory_permissions_restrictive(metadata: &Metadata) -> bool {
    use std::os::unix::fs::MetadataExt;
    metadata.mode() & 0o077 == 0
}

#[cfg(not(unix))]
const fn directory_permissions_restrictive(_metadata: &Metadata) -> bool {
    true
}

fn local_authorship_queue_path(vault_path: &Path) -> Result<PathBuf, NativeOperationFailure> {
    let canonical_vault = fs::canonicalize(vault_path)
        .map_err(|_| NativeOperationFailure::new("local_queue_input_rejected"))?;
    Ok(canonical_vault.with_extension("ionqueue"))
}

fn validate_new_public_event_directory(path: &Path) -> Result<PathBuf, NativeOperationFailure> {
    if !path.is_absolute() || path.file_name().is_none() {
        return Err(NativeOperationFailure::new(
            "public_event_export_selection_rejected",
        ));
    }
    match fs::symlink_metadata(path) {
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
        _ => {
            return Err(NativeOperationFailure::new(
                "public_event_export_selection_rejected",
            ));
        }
    }
    let parent = path
        .parent()
        .filter(|value| !value.as_os_str().is_empty())
        .ok_or_else(|| NativeOperationFailure::new("public_event_export_selection_rejected"))?;
    let metadata = fs::symlink_metadata(parent)
        .map_err(|_| NativeOperationFailure::new("public_event_export_selection_rejected"))?;
    if metadata.file_type().is_symlink() || !metadata.is_dir() {
        return Err(NativeOperationFailure::new(
            "public_event_export_selection_rejected",
        ));
    }
    let canonical_parent = fs::canonicalize(parent)
        .map_err(|_| NativeOperationFailure::new("public_event_export_selection_rejected"))?;
    Ok(canonical_parent.join(path.file_name().expect("checked file name")))
}

fn queue_directory_metadata(path: &Path) -> Result<Metadata, NativeOperationFailure> {
    let metadata = fs::symlink_metadata(path)
        .map_err(|_| NativeOperationFailure::new("local_queue_recovery_required"))?;
    if metadata.file_type().is_symlink()
        || !metadata.is_dir()
        || !directory_permissions_restrictive(&metadata)
    {
        return Err(NativeOperationFailure::new("local_queue_recovery_required"));
    }
    Ok(metadata)
}

fn read_existing_local_authorship_queue(
    queue_path: &Path,
    session: &ClientSession,
) -> Result<Vec<LocalAuthorshipQueueEntrySnapshot>, NativeOperationFailure> {
    let root_metadata = queue_directory_metadata(queue_path)?;
    let canonical = fs::canonicalize(queue_path)
        .map_err(|_| NativeOperationFailure::new("local_queue_recovery_required"))?;
    let canonical_metadata = queue_directory_metadata(&canonical)?;
    if !same_file(&root_metadata, &canonical_metadata) {
        return Err(NativeOperationFailure::new("local_queue_recovery_required"));
    }

    let mut names = BTreeSet::new();
    for entry in fs::read_dir(&canonical)
        .map_err(|_| NativeOperationFailure::new("local_queue_recovery_required"))?
    {
        let entry =
            entry.map_err(|_| NativeOperationFailure::new("local_queue_recovery_required"))?;
        let name = entry
            .file_name()
            .into_string()
            .map_err(|_| NativeOperationFailure::new("local_queue_recovery_required"))?;
        if !names.insert(name) || names.len() > 3 {
            return Err(NativeOperationFailure::new("local_queue_recovery_required"));
        }
    }
    if names
        != BTreeSet::from([
            "events".to_owned(),
            "queue.json".to_owned(),
            "queued".to_owned(),
        ])
    {
        return Err(NativeOperationFailure::new("local_queue_recovery_required"));
    }

    let events_directory = canonical.join("events");
    let queued_directory = canonical.join("queued");
    queue_directory_metadata(&events_directory)?;
    queue_directory_metadata(&queued_directory)?;
    let (manifest_bytes, _) = read_checked_input(
        &canonical.join("queue.json"),
        MAX_LOCAL_QUEUE_JSON_BYTES,
        false,
    )
    .map_err(|_| NativeOperationFailure::new("local_queue_recovery_required"))?;
    let manifest: LocalAuthorshipQueueManifest = serde_json::from_slice(&manifest_bytes)
        .map_err(|_| NativeOperationFailure::new("local_queue_recovery_required"))?;
    if manifest.schema_version != LOCAL_AUTHORSHIP_QUEUE_SCHEMA
        || manifest.identity_id != session.snapshot().identity_id
        || manifest.warning != LOCAL_AUTHORSHIP_QUEUE_WARNING
    {
        return Err(NativeOperationFailure::new("local_queue_recovery_required"));
    }

    let continuity = session.export_public_continuity();
    let mut queue_entries = Vec::new();
    let mut referenced_event_files = BTreeSet::new();
    let mut entry_paths = Vec::new();
    for entry in fs::read_dir(&queued_directory)
        .map_err(|_| NativeOperationFailure::new("local_queue_recovery_required"))?
    {
        let entry =
            entry.map_err(|_| NativeOperationFailure::new("local_queue_recovery_required"))?;
        if entry_paths.len() >= MAX_EVENTS {
            return Err(NativeOperationFailure::new("local_queue_recovery_required"));
        }
        let file_type = entry
            .file_type()
            .map_err(|_| NativeOperationFailure::new("local_queue_recovery_required"))?;
        let path = entry.path();
        if file_type.is_symlink()
            || !file_type.is_file()
            || path.extension() != Some(OsStr::new("json"))
        {
            return Err(NativeOperationFailure::new("local_queue_recovery_required"));
        }
        entry_paths.push(path);
    }
    entry_paths.sort();

    for path in entry_paths {
        let (entry_bytes, _) = read_checked_input(&path, MAX_LOCAL_QUEUE_JSON_BYTES, false)
            .map_err(|_| NativeOperationFailure::new("local_queue_recovery_required"))?;
        let entry: LocalAuthorshipQueueEntryFile = serde_json::from_slice(&entry_bytes)
            .map_err(|_| NativeOperationFailure::new("local_queue_recovery_required"))?;
        let event_id = parse_digest32_with_code(&entry.event_id, "local_queue_recovery_required")?;
        parse_digest32_with_code(&entry.record_key, "local_queue_recovery_required")?;
        if let Some(manifest_id) = entry.image_manifest_id.as_deref() {
            let parsed = parse_digest32_with_code(manifest_id, "local_queue_recovery_required")?;
            if parsed.to_string() != manifest_id {
                return Err(NativeOperationFailure::new("local_queue_recovery_required"));
            }
        }
        let event_file = format!("events/{event_id}.cbor");
        let expected_entry_name = format!("{event_id}.json");
        if entry.schema_version != LOCAL_AUTHORSHIP_QUEUE_SCHEMA
            || entry.identity_id != session.snapshot().identity_id
            || entry.kind != "content.text.publish"
            || entry.state != LOCAL_AUTHORSHIP_QUEUE_STATE
            || entry.event_file != event_file
            || entry.warning != LOCAL_AUTHORSHIP_QUEUE_WARNING
            || entry.queued_at_ms > MAX_SAFE_UINT
            || path.file_name() != Some(OsStr::new(&expected_entry_name))
            || !referenced_event_files.insert(format!("{event_id}.cbor"))
        {
            return Err(NativeOperationFailure::new("local_queue_recovery_required"));
        }
        let event_path = events_directory.join(format!("{event_id}.cbor"));
        let (event_bytes, _) = read_checked_input(&event_path, MAX_EVENT_BYTES, false)
            .map_err(|_| NativeOperationFailure::new("local_queue_recovery_required"))?;
        let publication_matches = session.snapshot().records.iter().any(|record| {
            record.record_key == entry.record_key
                && record.publications.iter().any(|publication| {
                    publication.event_id == entry.event_id
                        && match entry.image_manifest_id.as_deref() {
                            Some(manifest_id) => {
                                publication.image_manifests.as_slice() == [manifest_id]
                            }
                            None => publication.image_manifests.is_empty(),
                        }
                })
        });
        if event_id_from_complete_bytes(&event_bytes) != Some(event_id)
            || !continuity
                .iter()
                .any(|bytes| bytes == event_bytes.as_slice())
            || !publication_matches
        {
            return Err(NativeOperationFailure::new("local_queue_recovery_required"));
        }
        queue_entries.push(LocalAuthorshipQueueEntrySnapshot {
            event_id: entry.event_id,
            record_key: entry.record_key,
            kind: entry.kind,
            state: entry.state,
            image_manifest_id: entry.image_manifest_id,
        });
    }

    let mut actual_event_files = BTreeSet::new();
    for entry in fs::read_dir(&events_directory)
        .map_err(|_| NativeOperationFailure::new("local_queue_recovery_required"))?
    {
        let entry =
            entry.map_err(|_| NativeOperationFailure::new("local_queue_recovery_required"))?;
        let file_type = entry
            .file_type()
            .map_err(|_| NativeOperationFailure::new("local_queue_recovery_required"))?;
        let name = entry
            .file_name()
            .into_string()
            .map_err(|_| NativeOperationFailure::new("local_queue_recovery_required"))?;
        if file_type.is_symlink()
            || !file_type.is_file()
            || !actual_event_files.insert(name)
            || actual_event_files.len() > MAX_EVENTS
        {
            return Err(NativeOperationFailure::new("local_queue_recovery_required"));
        }
    }
    if actual_event_files != referenced_event_files {
        return Err(NativeOperationFailure::new("local_queue_recovery_required"));
    }

    let after = queue_directory_metadata(&canonical)?;
    if !same_file(&canonical_metadata, &after) {
        return Err(NativeOperationFailure::new("local_queue_recovery_required"));
    }
    Ok(queue_entries)
}

fn queue_entry_matches_session(
    entry: &LocalAuthorshipQueueEntryFile,
    session: &ClientSession,
) -> bool {
    session.snapshot().records.iter().any(|record| {
        record.record_key == entry.record_key
            && record.publications.iter().any(|publication| {
                publication.event_id == entry.event_id
                    && match entry.image_manifest_id.as_deref() {
                        Some(manifest_id) => {
                            publication.image_manifests.as_slice() == [manifest_id]
                        }
                        None => publication.image_manifests.is_empty(),
                    }
            })
    })
}

fn recover_local_authorship_queue(
    queue_path: &Path,
    session: &ClientSession,
    media_entries: &[LocalMediaEntrySnapshot],
) -> Result<usize, NativeOperationFailure> {
    let rejected = || NativeOperationFailure::new("local_queue_recovery_required");
    match fs::symlink_metadata(queue_path) {
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(0),
        Err(_) => return Err(rejected()),
        Ok(_) => {}
    }
    let before = queue_directory_metadata(queue_path)?;
    let canonical = fs::canonicalize(queue_path).map_err(|_| rejected())?;
    let canonical_metadata = queue_directory_metadata(&canonical)?;
    if !same_file(&before, &canonical_metadata) {
        return Err(rejected());
    }
    let names = fs::read_dir(&canonical)
        .map_err(|_| rejected())?
        .map(|entry| {
            entry
                .map_err(|_| rejected())?
                .file_name()
                .into_string()
                .map_err(|_| rejected())
        })
        .collect::<Result<BTreeSet<_>, _>>()?;
    if names
        != BTreeSet::from([
            "events".to_owned(),
            "queue.json".to_owned(),
            "queued".to_owned(),
        ])
    {
        return Err(rejected());
    }
    let events_directory = canonical.join("events");
    let queued_directory = canonical.join("queued");
    queue_directory_metadata(&events_directory)?;
    queue_directory_metadata(&queued_directory)?;
    let (manifest_bytes, _) = read_checked_input(
        &canonical.join("queue.json"),
        MAX_LOCAL_QUEUE_JSON_BYTES,
        false,
    )
    .map_err(|_| rejected())?;
    let manifest: LocalAuthorshipQueueManifest =
        serde_json::from_slice(&manifest_bytes).map_err(|_| rejected())?;
    if manifest.schema_version != LOCAL_AUTHORSHIP_QUEUE_SCHEMA
        || manifest.identity_id != session.snapshot().identity_id
        || manifest.warning != LOCAL_AUTHORSHIP_QUEUE_WARNING
    {
        return Err(rejected());
    }

    let continuity = session.export_public_continuity();
    let mut recovered = 0_usize;
    let mut pending_paths = Vec::new();
    for entry in fs::read_dir(&queued_directory).map_err(|_| rejected())? {
        let entry = entry.map_err(|_| rejected())?;
        let file_type = entry.file_type().map_err(|_| rejected())?;
        let path = entry.path();
        if file_type.is_symlink() || !file_type.is_file() || pending_paths.len() >= MAX_EVENTS {
            return Err(rejected());
        }
        match path.extension().and_then(OsStr::to_str) {
            Some("json") => {}
            Some("pending") => pending_paths.push(path),
            _ => return Err(rejected()),
        }
    }
    pending_paths.sort();
    for pending_path in pending_paths {
        let (entry_bytes, _) = read_checked_input(&pending_path, MAX_LOCAL_QUEUE_JSON_BYTES, false)
            .map_err(|_| rejected())?;
        let entry: LocalAuthorshipQueueEntryFile =
            serde_json::from_slice(&entry_bytes).map_err(|_| rejected())?;
        let event_id = parse_digest32_with_code(&entry.event_id, "local_queue_recovery_required")?;
        parse_digest32_with_code(&entry.record_key, "local_queue_recovery_required")?;
        if let Some(manifest_id) = entry.image_manifest_id.as_deref() {
            let parsed = parse_digest32_with_code(manifest_id, "local_queue_recovery_required")?;
            if parsed.to_string() != manifest_id {
                return Err(rejected());
            }
        }
        let expected_pending_name = format!("{event_id}.pending");
        let event_name = format!("{event_id}.cbor");
        let final_path = queued_directory.join(format!("{event_id}.json"));
        if entry.schema_version != LOCAL_AUTHORSHIP_QUEUE_SCHEMA
            || entry.identity_id != session.snapshot().identity_id
            || entry.kind != "content.text.publish"
            || entry.state != LOCAL_AUTHORSHIP_QUEUE_STATE
            || entry.event_file != format!("events/{event_name}")
            || entry.warning != LOCAL_AUTHORSHIP_QUEUE_WARNING
            || entry.queued_at_ms > MAX_SAFE_UINT
            || pending_path.file_name() != Some(OsStr::new(&expected_pending_name))
            || local_queue_entry_bytes(&entry)?.as_slice() != entry_bytes.as_slice()
            || !queue_entry_matches_session(&entry, session)
            || fs::symlink_metadata(&final_path).is_ok()
        {
            return Err(rejected());
        }
        let exact_event = continuity
            .iter()
            .find(|bytes| event_id_from_complete_bytes(bytes) == Some(event_id))
            .ok_or_else(rejected)?;
        let event_path = events_directory.join(&event_name);
        match fs::symlink_metadata(&event_path) {
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                write_new_synced(&event_path, exact_event).map_err(|_| rejected())?;
                File::open(&events_directory)
                    .and_then(|directory| directory.sync_all())
                    .map_err(|_| rejected())?;
            }
            Ok(_) => {
                let (observed, _) = read_checked_input(&event_path, MAX_EVENT_BYTES, false)
                    .map_err(|_| rejected())?;
                if observed.as_slice() != exact_event.as_slice() {
                    return Err(rejected());
                }
            }
            Err(_) => return Err(rejected()),
        }
        fs::rename(&pending_path, &final_path).map_err(|_| rejected())?;
        File::open(&queued_directory)
            .and_then(|directory| directory.sync_all())
            .map_err(|_| rejected())?;
        recovered += 1;
    }

    // Recover the legacy event-first crash window. Only an exact vault event
    // that resolves to a text publication can receive a deterministic local
    // marker; image-backed targets must also join the authenticated media entry.
    let mut event_paths = Vec::new();
    for entry in fs::read_dir(&events_directory).map_err(|_| rejected())? {
        let entry = entry.map_err(|_| rejected())?;
        let path = entry.path();
        let file_type = entry.file_type().map_err(|_| rejected())?;
        if file_type.is_symlink()
            || !file_type.is_file()
            || path.extension() != Some(OsStr::new("cbor"))
            || event_paths.len() >= MAX_EVENTS
        {
            return Err(rejected());
        }
        event_paths.push(path);
    }
    event_paths.sort();
    for event_path in event_paths {
        let name = event_path
            .file_stem()
            .and_then(OsStr::to_str)
            .ok_or_else(rejected)?;
        let event_id = parse_digest32_with_code(name, "local_queue_recovery_required")?;
        if event_id.to_string() != name {
            return Err(rejected());
        }
        let final_path = queued_directory.join(format!("{event_id}.json"));
        if fs::symlink_metadata(&final_path).is_ok() {
            continue;
        }
        let (event_bytes, _) =
            read_checked_input(&event_path, MAX_EVENT_BYTES, false).map_err(|_| rejected())?;
        if event_id_from_complete_bytes(&event_bytes) != Some(event_id)
            || !continuity
                .iter()
                .any(|bytes| bytes.as_slice() == event_bytes.as_slice())
        {
            return Err(rejected());
        }
        let (record_key, image_manifest_id) = session
            .snapshot()
            .records
            .iter()
            .find_map(|record| {
                record
                    .publications
                    .iter()
                    .find(|publication| publication.event_id == event_id.to_string())
                    .map(|publication| {
                        (
                            record.record_key.clone(),
                            publication.image_manifests.clone(),
                        )
                    })
            })
            .ok_or_else(rejected)?;
        if image_manifest_id.len() > 1 {
            return Err(rejected());
        }
        let image_manifest_id = image_manifest_id.into_iter().next();
        let manifest_media_missing = image_manifest_id.as_deref().is_some_and(|manifest_id| {
            !media_entries.iter().any(|media| {
                media.target_event_id == event_id.to_string()
                    && media.manifest_event_id == manifest_id
                    && media.record_key == record_key
            })
        });
        if manifest_media_missing {
            return Err(rejected());
        }
        let entry = LocalAuthorshipQueueEntryFile {
            schema_version: LOCAL_AUTHORSHIP_QUEUE_SCHEMA.to_owned(),
            identity_id: session.snapshot().identity_id.clone(),
            event_id: event_id.to_string(),
            record_key,
            kind: "content.text.publish".to_owned(),
            state: LOCAL_AUTHORSHIP_QUEUE_STATE.to_owned(),
            event_file: format!("events/{event_id}.cbor"),
            image_manifest_id,
            queued_at_ms: 0,
            warning: LOCAL_AUTHORSHIP_QUEUE_WARNING.to_owned(),
        };
        let pending_path = queued_directory.join(format!("{event_id}.pending"));
        if fs::symlink_metadata(&pending_path).is_ok() {
            return Err(rejected());
        }
        write_new_synced(&pending_path, &local_queue_entry_bytes(&entry)?)
            .map_err(|_| rejected())?;
        File::open(&queued_directory)
            .and_then(|directory| directory.sync_all())
            .map_err(|_| rejected())?;
        fs::rename(&pending_path, &final_path).map_err(|_| rejected())?;
        File::open(&queued_directory)
            .and_then(|directory| directory.sync_all())
            .map_err(|_| rejected())?;
        recovered += 1;
    }
    read_existing_local_authorship_queue(&canonical, session)?;
    Ok(recovered)
}

fn validate_local_queue_before_signing(
    queue_path: &Path,
    session: &ClientSession,
) -> Result<(), NativeOperationFailure> {
    match fs::symlink_metadata(queue_path) {
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Ok(_) => read_existing_local_authorship_queue(queue_path, session).map(|_| ()),
        Err(_) => Err(NativeOperationFailure::new("local_queue_recovery_required")),
    }
}

fn sidecar_initializing_path(path: &Path) -> Result<PathBuf, NativeOperationFailure> {
    let file_name = path
        .file_name()
        .and_then(OsStr::to_str)
        .ok_or_else(|| NativeOperationFailure::new("storage_selection_rejected"))?;
    Ok(path.with_file_name(format!(".{file_name}.initializing")))
}

fn discard_partial_sidecar_initialization(
    path: &Path,
    allowed_files: &[&str],
    allowed_directories: &[&str],
    failure_code: &'static str,
) -> Result<(), NativeOperationFailure> {
    let rejected = || NativeOperationFailure::new(failure_code);
    match fs::symlink_metadata(path) {
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(()),
        Err(_) => return Err(rejected()),
        Ok(_) => {}
    }
    queue_directory_metadata(path).map_err(|_| rejected())?;
    let mut files = Vec::new();
    let mut directories = Vec::new();
    for entry in fs::read_dir(path).map_err(|_| rejected())? {
        let entry = entry.map_err(|_| rejected())?;
        let name = entry.file_name().into_string().map_err(|_| rejected())?;
        let file_type = entry.file_type().map_err(|_| rejected())?;
        if file_type.is_symlink() {
            return Err(rejected());
        }
        if allowed_files.contains(&name.as_str()) && file_type.is_file() {
            files.push(entry.path());
        } else if allowed_directories.contains(&name.as_str()) && file_type.is_dir() {
            if fs::read_dir(entry.path())
                .map_err(|_| rejected())?
                .next()
                .is_some()
            {
                return Err(rejected());
            }
            directories.push(entry.path());
        } else {
            return Err(rejected());
        }
    }
    for file in files {
        fs::remove_file(file).map_err(|_| rejected())?;
    }
    for directory in directories {
        fs::remove_dir(directory).map_err(|_| rejected())?;
    }
    fs::remove_dir(path).map_err(|_| rejected())?;
    File::open(path.parent().ok_or_else(rejected)?)
        .and_then(|directory| directory.sync_all())
        .map_err(|_| rejected())
}

fn initialize_local_authorship_queue(
    queue_path: &Path,
    identity_id: &str,
) -> Result<(), NativeOperationFailure> {
    let uncertain = || NativeOperationFailure::new("local_queue_recovery_required");
    let initializing_path = sidecar_initializing_path(queue_path).map_err(|_| uncertain())?;
    discard_partial_sidecar_initialization(
        &initializing_path,
        &["queue.json"],
        &["events", "queued"],
        "local_queue_recovery_required",
    )?;
    create_private_directory(&initializing_path).map_err(|_| uncertain())?;
    let initialize_result = (|| {
        create_private_directory(&initializing_path.join("events")).map_err(|_| uncertain())?;
        create_private_directory(&initializing_path.join("queued")).map_err(|_| uncertain())?;
        let manifest = LocalAuthorshipQueueManifest {
            schema_version: LOCAL_AUTHORSHIP_QUEUE_SCHEMA.to_owned(),
            identity_id: identity_id.to_owned(),
            warning: LOCAL_AUTHORSHIP_QUEUE_WARNING.to_owned(),
        };
        let mut bytes = serde_json::to_vec_pretty(&manifest).map_err(|_| uncertain())?;
        bytes.push(b'\n');
        write_new_synced(&initializing_path.join("queue.json"), &bytes).map_err(|_| uncertain())?;
        File::open(&initializing_path)
            .and_then(|directory| directory.sync_all())
            .map_err(|_| uncertain())
    })();
    if let Err(error) = initialize_result {
        discard_partial_sidecar_initialization(
            &initializing_path,
            &["queue.json"],
            &["events", "queued"],
            "local_queue_recovery_required",
        )?;
        return Err(error);
    }
    if fs::symlink_metadata(queue_path).is_ok() {
        return Err(uncertain());
    }
    fs::rename(&initializing_path, queue_path).map_err(|_| uncertain())?;
    File::open(queue_path.parent().expect("derived queue has a parent"))
        .and_then(|directory| directory.sync_all())
        .map_err(|_| uncertain())?;
    Ok(())
}

fn local_queue_entry_bytes(
    entry: &LocalAuthorshipQueueEntryFile,
) -> Result<Vec<u8>, NativeOperationFailure> {
    let mut bytes = serde_json::to_vec_pretty(entry)
        .map_err(|_| NativeOperationFailure::new("local_queue_recovery_required"))?;
    bytes.push(b'\n');
    if bytes.len() > MAX_LOCAL_QUEUE_JSON_BYTES {
        return Err(NativeOperationFailure::new("local_queue_recovery_required"));
    }
    Ok(bytes)
}

fn append_local_authorship_queue(
    queue_path: &Path,
    session: &ClientSession,
    event_id: Digest32,
    event_bytes: &[u8],
    record_key: Digest32,
    image_manifest_id: Option<Digest32>,
) -> Result<LocalAuthorshipQueueEntrySnapshot, NativeOperationFailure> {
    // This provisional adapter is cooperative-filesystem evidence only. It
    // uses create-only public files and validates exact directory/file state,
    // but does not descriptor-root every descendant operation; an
    // uncooperative ancestor/subdirectory swap can redirect a public write and
    // force recovery. Supported desktop/mobile adapters need platform-native
    // descriptor/handle-relative writes before claiming hostile-FS safety.
    if event_id_from_complete_bytes(event_bytes) != Some(event_id)
        || !session
            .export_public_continuity()
            .iter()
            .any(|bytes| bytes == event_bytes)
    {
        return Err(NativeOperationFailure::new("local_queue_recovery_required"));
    }
    match fs::symlink_metadata(queue_path) {
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            initialize_local_authorship_queue(queue_path, &session.snapshot().identity_id)?;
        }
        Ok(_) => {
            read_existing_local_authorship_queue(queue_path, session)?;
        }
        Err(_) => return Err(NativeOperationFailure::new("local_queue_recovery_required")),
    }

    let event_name = format!("{event_id}.cbor");
    let entry_name = format!("{event_id}.json");
    let pending_entry_name = format!("{event_id}.pending");
    let event_path = queue_path.join("events").join(&event_name);
    let entry_path = queue_path.join("queued").join(&entry_name);
    let pending_entry_path = queue_path.join("queued").join(&pending_entry_name);
    if fs::symlink_metadata(&event_path).is_ok()
        || fs::symlink_metadata(&entry_path).is_ok()
        || fs::symlink_metadata(&pending_entry_path).is_ok()
    {
        return Err(NativeOperationFailure::new("local_queue_recovery_required"));
    }
    let entry = LocalAuthorshipQueueEntryFile {
        schema_version: LOCAL_AUTHORSHIP_QUEUE_SCHEMA.to_owned(),
        identity_id: session.snapshot().identity_id.clone(),
        event_id: event_id.to_string(),
        record_key: record_key.to_string(),
        kind: "content.text.publish".to_owned(),
        state: LOCAL_AUTHORSHIP_QUEUE_STATE.to_owned(),
        event_file: format!("events/{event_name}"),
        image_manifest_id: image_manifest_id.map(|value| value.to_string()),
        queued_at_ms: authored_now()?,
        warning: LOCAL_AUTHORSHIP_QUEUE_WARNING.to_owned(),
    };
    let entry_bytes = local_queue_entry_bytes(&entry)?;
    // Keep exact recovery metadata before the event write. The .pending suffix
    // is not a queued claim; only its final create-only rename to .json makes
    // the entry visible after the exact event is durable.
    write_new_synced(&pending_entry_path, &entry_bytes)
        .map_err(|_| NativeOperationFailure::new("local_queue_recovery_required"))?;
    File::open(queue_path.join("queued"))
        .and_then(|directory| directory.sync_all())
        .map_err(|_| NativeOperationFailure::new("local_queue_recovery_required"))?;
    write_new_synced(&event_path, event_bytes)
        .map_err(|_| NativeOperationFailure::new("local_queue_recovery_required"))?;
    File::open(queue_path.join("events"))
        .and_then(|directory| directory.sync_all())
        .map_err(|_| NativeOperationFailure::new("local_queue_recovery_required"))?;
    if take_queue_entry_install_failure() {
        return Err(NativeOperationFailure::new("local_queue_recovery_required"));
    }
    fs::rename(&pending_entry_path, &entry_path)
        .map_err(|_| NativeOperationFailure::new("local_queue_recovery_required"))?;
    File::open(queue_path.join("queued"))
        .and_then(|directory| directory.sync_all())
        .map_err(|_| NativeOperationFailure::new("local_queue_recovery_required"))?;
    let entries = read_existing_local_authorship_queue(queue_path, session)?;
    entries
        .into_iter()
        .find(|candidate| candidate.event_id == entry.event_id)
        .ok_or_else(|| NativeOperationFailure::new("local_queue_recovery_required"))
}

fn local_media_path(vault_path: &Path) -> Result<PathBuf, NativeOperationFailure> {
    let canonical_vault = fs::canonicalize(vault_path)
        .map_err(|_| NativeOperationFailure::new("local_media_input_rejected"))?;
    Ok(canonical_vault.with_extension("ionmedia"))
}

fn media_json_bytes<T: Serialize>(value: &T) -> Result<Vec<u8>, NativeOperationFailure> {
    let mut bytes = serde_json::to_vec(value)
        .map_err(|_| NativeOperationFailure::new("committed_media_recovery_required"))?;
    bytes.push(b'\n');
    if bytes.len() > MAX_LOCAL_MEDIA_JSON_BYTES {
        return Err(NativeOperationFailure::new(
            "committed_media_recovery_required",
        ));
    }
    Ok(bytes)
}

fn initialize_local_media_store(
    media_path: &Path,
    identity_id: &str,
) -> Result<(), NativeOperationFailure> {
    let uncertain = || NativeOperationFailure::new("committed_media_recovery_required");
    let initializing_path = sidecar_initializing_path(media_path).map_err(|_| uncertain())?;
    discard_partial_sidecar_initialization(
        &initializing_path,
        &["media.json"],
        &["publications", "staging"],
        "committed_media_recovery_required",
    )?;
    create_private_directory(&initializing_path).map_err(|_| uncertain())?;
    create_private_directory(&initializing_path.join("publications")).map_err(|_| uncertain())?;
    if take_media_initialization_failure() {
        // Test-only process-loss boundary. The private sibling remains partial,
        // while the canonical media root is still absent and therefore cannot
        // be mistaken for a committed custody store.
        return Err(uncertain());
    }
    let initialize_result = (|| {
        create_private_directory(&initializing_path.join("staging")).map_err(|_| uncertain())?;
        let root = LocalMediaRootFile {
            schema_version: LOCAL_MEDIA_SCHEMA.to_owned(),
            identity_id: identity_id.to_owned(),
            warning: LOCAL_MEDIA_WARNING.to_owned(),
        };
        write_new_synced(
            &initializing_path.join("media.json"),
            &media_json_bytes(&root)?,
        )
        .map_err(|_| uncertain())?;
        File::open(&initializing_path)
            .and_then(|directory| directory.sync_all())
            .map_err(|_| uncertain())
    })();
    if let Err(error) = initialize_result {
        discard_partial_sidecar_initialization(
            &initializing_path,
            &["media.json"],
            &["publications", "staging"],
            "committed_media_recovery_required",
        )?;
        return Err(error);
    }
    if fs::symlink_metadata(media_path).is_ok() {
        return Err(uncertain());
    }
    fs::rename(&initializing_path, media_path).map_err(|_| uncertain())?;
    File::open(media_path.parent().expect("derived media path has parent"))
        .and_then(|directory| directory.sync_all())
        .map_err(|_| uncertain())
}

fn validate_media_commit_relation(commit: &LocalMediaCommitFile, session: &ClientSession) -> bool {
    session.snapshot().records.iter().any(|record| {
        record.record_key == commit.record_key
            && record.publications.iter().any(|publication| {
                publication.event_id == commit.target_event_id
                    && publication.image_manifests.as_slice() == [commit.manifest_event_id.as_str()]
            })
    })
}

#[cfg(test)]
thread_local! {
    static FAIL_MEDIA_INSTALL_ONCE: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
    static FAIL_BEFORE_MEDIA_VAULT_WRITE_ONCE: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
    static FAIL_QUEUE_ENTRY_INSTALL_ONCE: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
    static FAIL_MEDIA_INITIALIZATION_ONCE: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
}

#[cfg(test)]
fn inject_media_install_failure_once() {
    FAIL_MEDIA_INSTALL_ONCE.with(|value| value.set(true));
}

#[cfg(test)]
fn inject_before_media_vault_write_failure_once() {
    FAIL_BEFORE_MEDIA_VAULT_WRITE_ONCE.with(|value| value.set(true));
}

#[cfg(test)]
fn inject_queue_entry_install_failure_once() {
    FAIL_QUEUE_ENTRY_INSTALL_ONCE.with(|value| value.set(true));
}

#[cfg(test)]
fn inject_media_initialization_failure_once() {
    FAIL_MEDIA_INITIALIZATION_ONCE.with(|value| value.set(true));
}

#[cfg(test)]
fn take_media_install_failure() -> bool {
    FAIL_MEDIA_INSTALL_ONCE.with(|value| value.replace(false))
}

#[cfg(not(test))]
const fn take_media_install_failure() -> bool {
    false
}

#[cfg(test)]
fn take_before_media_vault_write_failure() -> bool {
    FAIL_BEFORE_MEDIA_VAULT_WRITE_ONCE.with(|value| value.replace(false))
}

#[cfg(not(test))]
const fn take_before_media_vault_write_failure() -> bool {
    false
}

#[cfg(test)]
fn take_queue_entry_install_failure() -> bool {
    FAIL_QUEUE_ENTRY_INSTALL_ONCE.with(|value| value.replace(false))
}

#[cfg(not(test))]
const fn take_queue_entry_install_failure() -> bool {
    false
}

#[cfg(test)]
fn take_media_initialization_failure() -> bool {
    FAIL_MEDIA_INITIALIZATION_ONCE.with(|value| value.replace(false))
}

#[cfg(not(test))]
const fn take_media_initialization_failure() -> bool {
    false
}

fn vault_sha256(bytes: &[u8]) -> String {
    Digest32::new(Sha256::digest(bytes).into()).to_string()
}

fn read_staged_media_entry(path: &Path) -> Result<LocalMediaCommitFile, NativeOperationFailure> {
    let rejected = || NativeOperationFailure::new("committed_media_recovery_required");
    queue_directory_metadata(path).map_err(|_| rejected())?;
    let names = fs::read_dir(path)
        .map_err(|_| rejected())?
        .map(|entry| {
            entry
                .map_err(|_| rejected())?
                .file_name()
                .into_string()
                .map_err(|_| rejected())
        })
        .collect::<Result<BTreeSet<_>, _>>()?;
    if names
        != BTreeSet::from([
            "blob".to_owned(),
            "manifest.cbor".to_owned(),
            "staged.json".to_owned(),
        ])
    {
        return Err(rejected());
    }
    let (commit_bytes, _) =
        read_checked_input(&path.join("staged.json"), MAX_LOCAL_MEDIA_JSON_BYTES, false)
            .map_err(|_| rejected())?;
    let commit: LocalMediaCommitFile =
        serde_json::from_slice(&commit_bytes).map_err(|_| rejected())?;
    let target_id =
        parse_digest32_with_code(&commit.target_event_id, "committed_media_recovery_required")?;
    let manifest_id = parse_digest32_with_code(
        &commit.manifest_event_id,
        "committed_media_recovery_required",
    )?;
    let blob_digest =
        parse_digest32_with_code(&commit.blob_digest, "committed_media_recovery_required")?;
    parse_digest32_with_code(&commit.record_key, "committed_media_recovery_required")?;
    let original_vault_digest = parse_digest32_with_code(
        &commit.expected_original_vault_sha256,
        "committed_media_recovery_required",
    )?;
    let replacement_vault_digest = parse_digest32_with_code(
        &commit.expected_replacement_vault_sha256,
        "committed_media_recovery_required",
    )?;
    if commit.schema_version != LOCAL_MEDIA_SCHEMA
        || commit.identity_id.is_empty()
        || commit.target_event_id != target_id.to_string()
        || commit.manifest_event_id != manifest_id.to_string()
        || commit.blob_digest != blob_digest.to_string()
        || commit.expected_original_vault_sha256 != original_vault_digest.to_string()
        || commit.expected_replacement_vault_sha256 != replacement_vault_digest.to_string()
        || original_vault_digest == replacement_vault_digest
        || path.file_name() != Some(OsStr::new(&commit.target_event_id))
        || commit.manifest_event_file != "manifest.cbor"
        || commit.blob_file != "blob"
        || commit.state != LOCAL_MEDIA_STATE
        || commit.warning != LOCAL_MEDIA_WARNING
        || media_json_bytes(&commit)?.as_slice() != commit_bytes.as_slice()
    {
        return Err(rejected());
    }
    let (manifest_bytes, _) =
        read_checked_input(&path.join("manifest.cbor"), MAX_EVENT_BYTES, false)
            .map_err(|_| rejected())?;
    let (blob_bytes, _) = read_checked_input(&path.join("blob"), MAX_IMAGE_SOURCE_BYTES, false)
        .map_err(|_| rejected())?;
    if event_id_from_complete_bytes(&manifest_bytes) != Some(manifest_id)
        || blob_bytes.len() as u64 != commit.blob_length
        || Digest32::new(Sha256::digest(blob_bytes.as_slice()).into()) != blob_digest
    {
        return Err(rejected());
    }
    Ok(commit)
}

fn validate_staged_media_entry(
    path: &Path,
    session: &ClientSession,
    current_vault_sha256: &str,
) -> Result<LocalMediaCommitFile, NativeOperationFailure> {
    let rejected = || NativeOperationFailure::new("committed_media_recovery_required");
    let commit = read_staged_media_entry(path)?;
    let (manifest_bytes, _) =
        read_checked_input(&path.join("manifest.cbor"), MAX_EVENT_BYTES, false)
            .map_err(|_| rejected())?;
    if commit.identity_id != session.snapshot().identity_id
        || commit.expected_replacement_vault_sha256 != current_vault_sha256
        || !validate_media_commit_relation(&commit, session)
        || !session
            .export_public_continuity()
            .iter()
            .any(|event| event.as_slice() == manifest_bytes.as_slice())
    {
        return Err(rejected());
    }
    Ok(commit)
}

fn discard_staged_media_directory(path: &Path) -> Result<(), NativeOperationFailure> {
    let rejected = || NativeOperationFailure::new("committed_media_recovery_required");
    queue_directory_metadata(path).map_err(|_| rejected())?;
    let mut names = Vec::new();
    for entry in fs::read_dir(path).map_err(|_| rejected())? {
        let entry = entry.map_err(|_| rejected())?;
        let name = entry.file_name().into_string().map_err(|_| rejected())?;
        let file_type = entry.file_type().map_err(|_| rejected())?;
        if file_type.is_symlink()
            || !file_type.is_file()
            || !matches!(name.as_str(), "blob" | "manifest.cbor" | "staged.json")
            || names.len() >= 3
        {
            return Err(rejected());
        }
        names.push(name);
    }
    for name in ["staged.json", "manifest.cbor", "blob"] {
        if names.iter().any(|candidate| candidate == name) {
            fs::remove_file(path.join(name)).map_err(|_| rejected())?;
        }
    }
    fs::remove_dir(path).map_err(|_| rejected())
}

fn finalize_staged_marker(path: &Path) -> Result<(), NativeOperationFailure> {
    let rejected = || NativeOperationFailure::new("committed_media_recovery_required");
    let staged = path.join("staged.json");
    let committed = path.join("committed.json");
    if fs::symlink_metadata(&committed).is_ok() {
        return Err(rejected());
    }
    fs::rename(&staged, &committed).map_err(|_| rejected())?;
    File::open(path)
        .and_then(|directory| directory.sync_all())
        .map_err(|_| rejected())
}

fn install_staged_media_entry(
    media_path: &Path,
    target_event_id: &str,
    allow_fault_injection: bool,
) -> Result<(), NativeOperationFailure> {
    let rejected = || NativeOperationFailure::new("committed_media_recovery_required");
    let staging_path = media_path.join("staging").join(target_event_id);
    let publication_path = media_path.join("publications").join(target_event_id);
    if allow_fault_injection && take_media_install_failure() {
        return Err(rejected());
    }
    if fs::symlink_metadata(&publication_path).is_ok() {
        return Err(rejected());
    }
    fs::rename(&staging_path, &publication_path).map_err(|_| rejected())?;
    File::open(media_path.join("staging"))
        .and_then(|directory| directory.sync_all())
        .and_then(|_| File::open(media_path.join("publications")))
        .and_then(|directory| directory.sync_all())
        .map_err(|_| rejected())?;
    // The committed marker name is installed last, after the pre-staged exact
    // blob and manifest directory has moved atomically into publications.
    finalize_staged_marker(&publication_path)
}

fn recover_staged_media(
    media_path: &Path,
    session: &ClientSession,
    current_vault_bytes: &[u8],
) -> Result<LocalMediaRecoveryOutcome, NativeOperationFailure> {
    let rejected = || NativeOperationFailure::new("committed_media_recovery_required");
    let current_vault_sha256 = vault_sha256(current_vault_bytes);
    let staging_path = media_path.join("staging");
    queue_directory_metadata(&staging_path).map_err(|_| rejected())?;
    let mut staged_paths = Vec::new();
    for entry in fs::read_dir(&staging_path).map_err(|_| rejected())? {
        let entry = entry.map_err(|_| rejected())?;
        let file_type = entry.file_type().map_err(|_| rejected())?;
        let name = entry.file_name().into_string().map_err(|_| rejected())?;
        let target_id = parse_digest32_with_code(&name, "committed_media_recovery_required")?;
        if target_id.to_string() != name
            || file_type.is_symlink()
            || !file_type.is_dir()
            || staged_paths.len() >= MAX_EVENTS
        {
            return Err(rejected());
        }
        staged_paths.push(entry.path());
    }
    staged_paths.sort();
    let mut outcome = LocalMediaRecoveryOutcome::default();
    for path in staged_paths {
        let target_event_id = path
            .file_name()
            .and_then(OsStr::to_str)
            .ok_or_else(rejected)?;
        let target_is_committed = session.snapshot().records.iter().any(|record| {
            record
                .publications
                .iter()
                .any(|publication| publication.event_id == target_event_id)
        });
        match fs::symlink_metadata(path.join("staged.json")) {
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                // No marker means staging never completed, so this operation
                // could not have advanced the vault. Never discard it if the
                // target nevertheless appears committed in the current vault.
                if target_is_committed {
                    return Err(rejected());
                }
                discard_staged_media_directory(&path)?;
                outcome.discarded_uncommitted_stages += 1;
            }
            Err(_) => return Err(rejected()),
            Ok(metadata) => {
                if !metadata.is_file() {
                    return Err(rejected());
                }
                let commit = read_staged_media_entry(&path)?;
                if commit.expected_original_vault_sha256 == current_vault_sha256 {
                    if target_is_committed {
                        return Err(rejected());
                    }
                    discard_staged_media_directory(&path)?;
                    outcome.discarded_uncommitted_stages += 1;
                } else if commit.expected_replacement_vault_sha256 == current_vault_sha256 {
                    validate_staged_media_entry(&path, session, &current_vault_sha256)?;
                    install_staged_media_entry(media_path, &commit.target_event_id, false)?;
                    outcome.recovered_entries += 1;
                } else {
                    return Err(rejected());
                }
            }
        }
    }
    File::open(&staging_path)
        .and_then(|directory| directory.sync_all())
        .map_err(|_| rejected())?;

    // A crash can occur after the atomic directory move but before the marker
    // rename. Finish that exact, already-validated transaction on restart.
    let publications_path = media_path.join("publications");
    for entry in fs::read_dir(&publications_path).map_err(|_| rejected())? {
        let entry = entry.map_err(|_| rejected())?;
        if !entry.file_type().map_err(|_| rejected())?.is_dir() {
            return Err(rejected());
        }
        let path = entry.path();
        match fs::symlink_metadata(path.join("staged.json")) {
            Ok(metadata) if metadata.is_file() => {
                validate_staged_media_entry(&path, session, &current_vault_sha256)?;
                finalize_staged_marker(&path)?;
                outcome.recovered_entries += 1;
            }
            Ok(_) => return Err(rejected()),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
            Err(_) => return Err(rejected()),
        }
    }
    Ok(outcome)
}

fn read_local_media_store(
    media_path: &Path,
    session: &ClientSession,
) -> Result<Vec<LocalMediaEntry>, NativeOperationFailure> {
    let rejected = || NativeOperationFailure::new("committed_media_recovery_required");
    match fs::symlink_metadata(media_path) {
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(_) => return Err(rejected()),
        Ok(_) => {}
    }
    let before = queue_directory_metadata(media_path).map_err(|_| rejected())?;
    let canonical = fs::canonicalize(media_path).map_err(|_| rejected())?;
    let canonical_metadata = queue_directory_metadata(&canonical).map_err(|_| rejected())?;
    if !same_file(&before, &canonical_metadata) {
        return Err(rejected());
    }
    let root_names = fs::read_dir(&canonical)
        .map_err(|_| rejected())?
        .map(|entry| {
            entry
                .map_err(|_| rejected())?
                .file_name()
                .into_string()
                .map_err(|_| rejected())
        })
        .collect::<Result<BTreeSet<_>, _>>()?;
    if root_names
        != BTreeSet::from([
            "media.json".to_owned(),
            "publications".to_owned(),
            "staging".to_owned(),
        ])
    {
        return Err(rejected());
    }
    let (root_bytes, _) = read_checked_input(
        &canonical.join("media.json"),
        MAX_LOCAL_MEDIA_JSON_BYTES,
        false,
    )
    .map_err(|_| rejected())?;
    let root: LocalMediaRootFile = serde_json::from_slice(&root_bytes).map_err(|_| rejected())?;
    if root.schema_version != LOCAL_MEDIA_SCHEMA
        || root.identity_id != session.snapshot().identity_id
        || root.warning != LOCAL_MEDIA_WARNING
        || media_json_bytes(&root)?.as_slice() != root_bytes.as_slice()
    {
        return Err(rejected());
    }
    let staging_path = canonical.join("staging");
    queue_directory_metadata(&staging_path).map_err(|_| rejected())?;
    if fs::read_dir(&staging_path)
        .map_err(|_| rejected())?
        .next()
        .is_some()
    {
        return Err(rejected());
    }

    let publications_path = canonical.join("publications");
    queue_directory_metadata(&publications_path).map_err(|_| rejected())?;
    let mut publication_paths = Vec::new();
    for entry in fs::read_dir(&publications_path).map_err(|_| rejected())? {
        let entry = entry.map_err(|_| rejected())?;
        let file_type = entry.file_type().map_err(|_| rejected())?;
        let name = entry.file_name().into_string().map_err(|_| rejected())?;
        let digest = parse_digest32_with_code(&name, "committed_media_recovery_required")?;
        if digest.to_string() != name
            || file_type.is_symlink()
            || !file_type.is_dir()
            || publication_paths.len() >= MAX_EVENTS
        {
            return Err(rejected());
        }
        publication_paths.push(entry.path());
    }
    publication_paths.sort();

    let continuity = session.export_public_continuity();
    let mut total_blob_bytes = 0_usize;
    let mut entries = Vec::with_capacity(publication_paths.len());
    for publication_path in publication_paths {
        queue_directory_metadata(&publication_path).map_err(|_| rejected())?;
        let names = fs::read_dir(&publication_path)
            .map_err(|_| rejected())?
            .map(|entry| {
                entry
                    .map_err(|_| rejected())?
                    .file_name()
                    .into_string()
                    .map_err(|_| rejected())
            })
            .collect::<Result<BTreeSet<_>, _>>()?;
        if names
            != BTreeSet::from([
                "blob".to_owned(),
                "committed.json".to_owned(),
                "manifest.cbor".to_owned(),
            ])
        {
            return Err(rejected());
        }
        let (commit_bytes, _) = read_checked_input(
            &publication_path.join("committed.json"),
            MAX_LOCAL_MEDIA_JSON_BYTES,
            false,
        )
        .map_err(|_| rejected())?;
        let commit: LocalMediaCommitFile =
            serde_json::from_slice(&commit_bytes).map_err(|_| rejected())?;
        let target_id =
            parse_digest32_with_code(&commit.target_event_id, "committed_media_recovery_required")?;
        let manifest_id = parse_digest32_with_code(
            &commit.manifest_event_id,
            "committed_media_recovery_required",
        )?;
        let blob_digest =
            parse_digest32_with_code(&commit.blob_digest, "committed_media_recovery_required")?;
        let original_vault_digest = parse_digest32_with_code(
            &commit.expected_original_vault_sha256,
            "committed_media_recovery_required",
        )?;
        let replacement_vault_digest = parse_digest32_with_code(
            &commit.expected_replacement_vault_sha256,
            "committed_media_recovery_required",
        )?;
        parse_digest32_with_code(&commit.record_key, "committed_media_recovery_required")?;
        if commit.schema_version != LOCAL_MEDIA_SCHEMA
            || commit.identity_id != session.snapshot().identity_id
            || commit.target_event_id != target_id.to_string()
            || commit.manifest_event_id != manifest_id.to_string()
            || commit.blob_digest != blob_digest.to_string()
            || commit.expected_original_vault_sha256 != original_vault_digest.to_string()
            || commit.expected_replacement_vault_sha256 != replacement_vault_digest.to_string()
            || original_vault_digest == replacement_vault_digest
            || publication_path.file_name() != Some(OsStr::new(&commit.target_event_id))
            || commit.manifest_event_file != "manifest.cbor"
            || commit.blob_file != "blob"
            || commit.state != LOCAL_MEDIA_STATE
            || commit.warning != LOCAL_MEDIA_WARNING
            || commit.blob_length == 0
            || usize::try_from(commit.blob_length)
                .ok()
                .is_none_or(|value| value > MAX_IMAGE_SOURCE_BYTES)
            || media_json_bytes(&commit)?.as_slice() != commit_bytes.as_slice()
            || !validate_media_commit_relation(&commit, session)
        {
            return Err(rejected());
        }
        let (manifest_event_bytes, _) = read_checked_input(
            &publication_path.join("manifest.cbor"),
            MAX_EVENT_BYTES,
            false,
        )
        .map_err(|_| rejected())?;
        let (blob_bytes, _) = read_checked_input(
            &publication_path.join("blob"),
            MAX_IMAGE_SOURCE_BYTES,
            false,
        )
        .map_err(|_| rejected())?;
        total_blob_bytes = total_blob_bytes
            .checked_add(blob_bytes.len())
            .filter(|value| *value <= MAX_LOCAL_MEDIA_STORE_BYTES)
            .ok_or_else(rejected)?;
        let computed_blob_digest = Digest32::new(Sha256::digest(blob_bytes.as_slice()).into());
        if event_id_from_complete_bytes(&manifest_event_bytes) != Some(manifest_id)
            || !continuity
                .iter()
                .any(|event| event.as_slice() == manifest_event_bytes.as_slice())
            || blob_bytes.len() as u64 != commit.blob_length
            || computed_blob_digest != blob_digest
        {
            return Err(rejected());
        }
        entries.push(LocalMediaEntry {
            snapshot: LocalMediaEntrySnapshot {
                target_event_id: commit.target_event_id,
                manifest_event_id: commit.manifest_event_id,
                record_key: commit.record_key,
                state: commit.state,
                blob: LocalMediaBlobSnapshot {
                    sha256: commit.blob_digest,
                    byte_length: commit.blob_length,
                    media_type: commit.media_type,
                    width: commit.pixel_width,
                    height: commit.pixel_height,
                },
                alt_text: commit.alt_text,
                media_store_label: path_label(&canonical),
            },
            blob_bytes: blob_bytes.to_vec(),
        });
    }

    let labels: Vec<String> = continuity
        .iter()
        .enumerate()
        .map(|(index, _)| format!("local-media-{index}"))
        .collect();
    let evidence: Vec<_> = labels
        .iter()
        .zip(&continuity)
        .map(|(label, bytes)| Core01Evidence { label, bytes })
        .collect();
    let blobs: Vec<_> = entries
        .iter()
        .map(|entry| Core01BlobEvidence {
            claimed_digest: parse_digest32_with_code(
                &entry.snapshot.blob.sha256,
                "committed_media_recovery_required",
            )
            .expect("validated media digest"),
            bytes: entry.blob_bytes.as_slice(),
            media_type: &entry.snapshot.blob.media_type,
            pixel_width: entry.snapshot.blob.width,
            pixel_height: entry.snapshot.blob.height,
        })
        .collect();
    let reconstruction = reconstruct_core_0_1(&evidence, &blobs, &[]).map_err(|_| rejected())?;
    let identity = reconstruction
        .identities
        .iter()
        .find(|identity| identity.identity_id.to_string() == session.snapshot().identity_id)
        .ok_or_else(rejected)?;
    for entry in &entries {
        let image = identity
            .images
            .iter()
            .find(|image| image.event_id.to_string() == entry.snapshot.manifest_event_id)
            .ok_or_else(rejected)?;
        if image.blob_digest.to_string() != entry.snapshot.blob.sha256
            || image.blob_length != entry.snapshot.blob.byte_length
            || image.media_type != entry.snapshot.blob.media_type
            || image.pixel_width != entry.snapshot.blob.width
            || image.pixel_height != entry.snapshot.blob.height
            || image.alt_text != entry.snapshot.alt_text
            || image.blob_status != Core01BlobStatus::Available
        {
            return Err(rejected());
        }
    }
    let after = queue_directory_metadata(&canonical).map_err(|_| rejected())?;
    if !same_file(&canonical_metadata, &after) {
        return Err(rejected());
    }
    Ok(entries)
}

struct StagedMediaTransaction {
    commit: LocalMediaCommitFile,
}

#[allow(clippy::too_many_arguments)]
fn stage_local_media_store(
    media_path: &Path,
    session: &ClientSession,
    original_vault_bytes: &[u8],
    replacement_vault_bytes: &[u8],
    target_event_id: Digest32,
    manifest_event_id: Digest32,
    manifest_event_bytes: &[u8],
    record_key: Digest32,
    blob_digest: Digest32,
    blob_bytes: &[u8],
    media_type: &str,
    pixel_width: u16,
    pixel_height: u16,
    alt_text: &str,
) -> Result<StagedMediaTransaction, NativeOperationFailure> {
    let rejected = || NativeOperationFailure::new("committed_media_recovery_required");
    let expected_original_vault_sha256 = vault_sha256(original_vault_bytes);
    let expected_replacement_vault_sha256 = vault_sha256(replacement_vault_bytes);
    if event_id_from_complete_bytes(manifest_event_bytes) != Some(manifest_event_id)
        || Digest32::new(Sha256::digest(blob_bytes).into()) != blob_digest
        || blob_bytes.is_empty()
        || blob_bytes.len() > MAX_IMAGE_SOURCE_BYTES
        || expected_original_vault_sha256 == expected_replacement_vault_sha256
    {
        return Err(rejected());
    }
    let existing = match fs::symlink_metadata(media_path) {
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            initialize_local_media_store(media_path, &session.snapshot().identity_id)?;
            Vec::new()
        }
        Ok(_) => read_local_media_store(media_path, session)?,
        Err(_) => return Err(rejected()),
    };
    let existing_bytes = existing.iter().try_fold(0_usize, |total, entry| {
        total.checked_add(entry.blob_bytes.len())
    });
    if existing_bytes
        .and_then(|total| total.checked_add(blob_bytes.len()))
        .is_none_or(|total| total > MAX_LOCAL_MEDIA_STORE_BYTES)
    {
        return Err(rejected());
    }
    let staging_path = media_path.join("staging").join(target_event_id.to_string());
    if fs::symlink_metadata(
        media_path
            .join("publications")
            .join(target_event_id.to_string()),
    )
    .is_ok()
    {
        return Err(rejected());
    }
    let commit = LocalMediaCommitFile {
        schema_version: LOCAL_MEDIA_SCHEMA.to_owned(),
        identity_id: session.snapshot().identity_id.clone(),
        target_event_id: target_event_id.to_string(),
        manifest_event_id: manifest_event_id.to_string(),
        record_key: record_key.to_string(),
        blob_digest: blob_digest.to_string(),
        blob_length: blob_bytes.len() as u64,
        media_type: media_type.to_owned(),
        pixel_width,
        pixel_height,
        alt_text: alt_text.to_owned(),
        manifest_event_file: "manifest.cbor".to_owned(),
        blob_file: "blob".to_owned(),
        expected_original_vault_sha256,
        expected_replacement_vault_sha256,
        state: LOCAL_MEDIA_STATE.to_owned(),
        warning: LOCAL_MEDIA_WARNING.to_owned(),
    };
    create_private_directory(&staging_path).map_err(|_| rejected())?;
    let stage_result = (|| {
        write_new_synced(&staging_path.join("blob"), blob_bytes).map_err(|_| rejected())?;
        write_new_synced(&staging_path.join("manifest.cbor"), manifest_event_bytes)
            .map_err(|_| rejected())?;
        // Staging marker last: before the vault moves, the exact normalized
        // blob, signed manifest, and both expected vault digests are durable on
        // the same filesystem. This is not yet a committed media claim.
        write_new_synced(
            &staging_path.join("staged.json"),
            &media_json_bytes(&commit)?,
        )
        .map_err(|_| rejected())?;
        File::open(&staging_path)
            .and_then(|directory| directory.sync_all())
            .and_then(|_| File::open(media_path.join("staging")))
            .and_then(|directory| directory.sync_all())
            .map_err(|_| rejected())?;
        let (staged_blob, _) =
            read_checked_input(&staging_path.join("blob"), MAX_IMAGE_SOURCE_BYTES, false)
                .map_err(|_| rejected())?;
        let (staged_manifest, _) =
            read_checked_input(&staging_path.join("manifest.cbor"), MAX_EVENT_BYTES, false)
                .map_err(|_| rejected())?;
        let (staged_marker, _) = read_checked_input(
            &staging_path.join("staged.json"),
            MAX_LOCAL_MEDIA_JSON_BYTES,
            false,
        )
        .map_err(|_| rejected())?;
        if staged_blob.as_slice() != blob_bytes
            || staged_manifest.as_slice() != manifest_event_bytes
            || staged_marker.as_slice() != media_json_bytes(&commit)?.as_slice()
        {
            return Err(rejected());
        }
        Ok(())
    })();
    if let Err(error) = stage_result {
        // A failed pre-vault stage is not a committed object. Remove only the
        // known, private transaction files; if that bounded cleanup cannot be
        // proven, retain the explicit recovery error instead of advancing.
        discard_staged_media_directory(&staging_path)?;
        File::open(media_path.join("staging"))
            .and_then(|directory| directory.sync_all())
            .map_err(|_| rejected())?;
        return Err(error);
    }
    Ok(StagedMediaTransaction { commit })
}

fn commit_staged_local_media(
    media_path: &Path,
    session: &ClientSession,
    staged: &StagedMediaTransaction,
) -> Result<LocalMediaEntrySnapshot, NativeOperationFailure> {
    let rejected = || NativeOperationFailure::new("committed_media_recovery_required");
    let observed = validate_staged_media_entry(
        &media_path
            .join("staging")
            .join(&staged.commit.target_event_id),
        session,
        &staged.commit.expected_replacement_vault_sha256,
    )?;
    if observed != staged.commit {
        return Err(rejected());
    }
    install_staged_media_entry(media_path, &staged.commit.target_event_id, true)?;
    read_local_media_store(media_path, session)?
        .into_iter()
        .find(|entry| entry.snapshot.target_event_id == staged.commit.target_event_id)
        .map(|entry| entry.snapshot)
        .ok_or_else(rejected)
}

fn rollback_staged_local_media(
    media_path: &Path,
    staged: &StagedMediaTransaction,
) -> Result<(), NativeOperationFailure> {
    let rejected = || NativeOperationFailure::new("committed_media_recovery_required");
    let path = media_path
        .join("staging")
        .join(&staged.commit.target_event_id);
    let (marker, _) =
        read_checked_input(&path.join("staged.json"), MAX_LOCAL_MEDIA_JSON_BYTES, false)
            .map_err(|_| rejected())?;
    if marker.as_slice() != media_json_bytes(&staged.commit)?.as_slice() {
        return Err(rejected());
    }
    for name in ["staged.json", "manifest.cbor", "blob"] {
        fs::remove_file(path.join(name)).map_err(|_| rejected())?;
    }
    fs::remove_dir(&path).map_err(|_| rejected())?;
    File::open(media_path.join("staging"))
        .and_then(|directory| directory.sync_all())
        .map_err(|_| rejected())
}

fn provider_delivery_path(vault_path: &Path) -> Result<PathBuf, NativeOperationFailure> {
    let canonical_vault = fs::canonicalize(vault_path)
        .map_err(|_| NativeOperationFailure::new("provider_delivery_input_rejected"))?;
    Ok(canonical_vault.with_extension("iondelivery"))
}

fn delivery_json_bytes<T: Serialize>(value: &T) -> Result<Vec<u8>, NativeOperationFailure> {
    let mut bytes = serde_json::to_vec(value)
        .map_err(|_| NativeOperationFailure::new("provider_delivery_recovery_required"))?;
    bytes.push(b'\n');
    if bytes.len() > MAX_DELIVERY_JOURNAL_BYTES {
        return Err(NativeOperationFailure::new(
            "provider_delivery_recovery_required",
        ));
    }
    Ok(bytes)
}

fn delivery_lower_hex(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut output = String::with_capacity(bytes.len().saturating_mul(2));
    for byte in bytes {
        output.push(HEX[usize::from(byte >> 4)] as char);
        output.push(HEX[usize::from(byte & 0x0f)] as char);
    }
    output
}

fn decode_delivery_hex(value: &str, maximum: usize) -> Result<Vec<u8>, NativeOperationFailure> {
    if value.is_empty() || !value.len().is_multiple_of(2) || value.len() > maximum.saturating_mul(2)
    {
        return Err(NativeOperationFailure::new(
            "provider_delivery_recovery_required",
        ));
    }
    value
        .as_bytes()
        .chunks_exact(2)
        .map(|pair| {
            let high = match pair[0] {
                b'0'..=b'9' => Some(pair[0] - b'0'),
                b'a'..=b'f' => Some(pair[0] - b'a' + 10),
                _ => None,
            }
            .ok_or_else(|| NativeOperationFailure::new("provider_delivery_recovery_required"))?;
            let low = match pair[1] {
                b'0'..=b'9' => Some(pair[1] - b'0'),
                b'a'..=b'f' => Some(pair[1] - b'a' + 10),
                _ => None,
            }
            .ok_or_else(|| NativeOperationFailure::new("provider_delivery_recovery_required"))?;
            Ok((high << 4) | low)
        })
        .collect()
}

fn validate_loopback_provider_origin(value: &str) -> Result<String, NativeOperationFailure> {
    let port_text = value
        .strip_prefix("http://127.0.0.1:")
        .or_else(|| value.strip_prefix("http://[::1]:"))
        .ok_or_else(|| NativeOperationFailure::new("provider_endpoint_rejected"))?;
    let explicit_port = port_text
        .parse::<u16>()
        .ok()
        .filter(|port| *port != 0 && port.to_string() == port_text)
        .ok_or_else(|| NativeOperationFailure::new("provider_endpoint_rejected"))?;
    let url = reqwest::Url::parse(value)
        .map_err(|_| NativeOperationFailure::new("provider_endpoint_rejected"))?;
    if url.scheme() != "http"
        || !url.username().is_empty()
        || url.password().is_some()
        || url.path() != "/"
        || url.query().is_some()
        || url.fragment().is_some()
        || url.port_or_known_default() != Some(explicit_port)
        || !matches!(url.host_str(), Some("127.0.0.1" | "[::1]" | "::1"))
    {
        return Err(NativeOperationFailure::new("provider_endpoint_rejected"));
    }
    Ok(value.to_owned())
}

fn provider_target_file_name(
    target_event_id: &str,
    provider_id: &str,
    manifest_id: &str,
) -> Result<String, NativeOperationFailure> {
    for value in [target_event_id, provider_id, manifest_id] {
        let digest = parse_digest32_with_code(value, "provider_delivery_recovery_required")?;
        if digest.to_string() != value {
            return Err(NativeOperationFailure::new(
                "provider_delivery_recovery_required",
            ));
        }
    }
    Ok(format!(
        "{target_event_id}-{provider_id}-{manifest_id}.json"
    ))
}

fn provider_delivery_event_snapshot(
    event: &ProviderDeliveryEventFile,
    exact_retrievals_observed_now: Option<&BTreeSet<String>>,
) -> ProviderDeliveryEventSnapshot {
    let exact_retrieval_observed_now =
        exact_retrievals_observed_now.is_some_and(|observed| observed.contains(&event.event_id));
    ProviderDeliveryEventSnapshot {
        event_id: event.event_id.clone(),
        predecessor_event_id: event.predecessor_event_id.clone(),
        state: if exact_retrieval_observed_now {
            DELIVERY_STATE_VERIFIED.to_owned()
        } else {
            match event.state.as_str() {
                DELIVERY_STATE_IN_FLIGHT => DELIVERY_STATE_UNKNOWN.to_owned(),
                // A signed receipt survives restart. Exact byte retrieval is a
                // network observation and must be observed again before the UI
                // may make that terminal claim.
                DELIVERY_STATE_VERIFIED => DELIVERY_STATE_RECEIPT_PENDING.to_owned(),
                _ => event.state.clone(),
            }
        },
        attempt_count: event.attempt_count,
        http_status: event.http_status,
        refusal_code: event.refusal_code.clone(),
        retryable: event.retryable,
        receipt_observed_at_ms: event
            .receipt
            .as_ref()
            .map(|receipt| receipt.observed_at_ms.to_string()),
        refusal_history: event
            .refusal_history
            .iter()
            .map(provider_refusal_history_snapshot)
            .collect(),
    }
}

fn provider_refusal_history_snapshot(
    entry: &ProviderRefusalHistoryFile,
) -> ProviderRefusalHistorySnapshot {
    ProviderRefusalHistorySnapshot {
        attempt_count: entry.attempt_count,
        observed_at_ms: entry.observed_at_ms,
        http_status: entry.http_status,
        refusal_code: entry.refusal_code.clone(),
        retryable: entry.retryable,
    }
}

fn provider_projection_history_snapshot(
    entry: &ProviderProjectionHistoryFile,
) -> ProviderProjectionHistorySnapshot {
    ProviderProjectionHistorySnapshot {
        observed_at_ms: entry.observed_at_ms,
        target_event_id: entry.target_event_id.clone(),
        exact_retrieval_digest: entry.exact_retrieval_digest.clone(),
        projection_digest: entry.projection_digest.clone(),
        evidence_set_digest: entry.evidence_set_digest.clone(),
        publication_state: entry.publication_state.clone(),
        conflict_event_ids: entry.conflict_event_ids.clone(),
        diagnostics: entry.diagnostics.clone(),
        omission_claim: entry.omission_claim.clone(),
    }
}

#[derive(Serialize)]
struct StoredReceiptBody<'a> {
    receipt_version: &'static str,
    transport_status: &'static str,
    provider_id: &'a str,
    event_id: &'a str,
    byte_length: usize,
    observed_at_ms: u64,
    statement: &'static str,
}

#[derive(Serialize)]
struct StoredReceiptEnvelope<'a> {
    body: StoredReceiptBody<'a>,
    signed_payload_hex: &'a str,
    signature_hex: &'a str,
}

fn stored_receipt_bytes(receipt: &StoredRelayReceipt) -> Result<Vec<u8>, NativeOperationFailure> {
    serde_json::to_vec(&StoredReceiptEnvelope {
        body: StoredReceiptBody {
            receipt_version: "ion-reference-receipt-v0",
            transport_status: "provisional",
            provider_id: &receipt.provider_id,
            event_id: &receipt.event_id,
            byte_length: receipt.byte_length,
            observed_at_ms: receipt.observed_at_ms,
            statement: PROVIDER_RECEIPT_STATEMENT,
        },
        signed_payload_hex: &receipt.signed_payload_hex,
        signature_hex: &receipt.signature_hex,
    })
    .map_err(|_| NativeOperationFailure::new("provider_delivery_recovery_required"))
}

fn endpoint_refusal_code(status: u16) -> Option<&'static str> {
    match status {
        400 => Some("endpoint_request_refused"),
        401 => Some("endpoint_admission_required_or_invalid"),
        403 => Some("endpoint_admission_or_identity_refused"),
        409 => Some("endpoint_event_conflict"),
        413 => Some("endpoint_size_refused"),
        422 => Some("endpoint_semantic_refusal"),
        429 => Some("endpoint_quota_refused"),
        status if (400..=499).contains(&status) => Some("endpoint_refused_other"),
        _ => None,
    }
}

fn valid_endpoint_refusal_code(value: &str) -> bool {
    [
        "endpoint_request_refused",
        "endpoint_admission_required_or_invalid",
        "endpoint_admission_or_identity_refused",
        "endpoint_event_conflict",
        "endpoint_size_refused",
        "endpoint_semantic_refusal",
        "endpoint_quota_refused",
        "endpoint_refused_other",
    ]
    .contains(&value)
}

fn valid_offline_sync_state(value: &str) -> bool {
    [
        "disarmed",
        "armed_idle",
        "waiting_for_connectivity",
        "waiting_backoff",
        "reconciling_exact_evidence",
        "submitting_exact_bytes",
        "blocked_delivery_lock",
        "blocked_refusal",
        "blocked_unsupported",
        "blocked_admission_expired",
        "retry_budget_exhausted",
        "conflict_observed",
        "exact_retrieval_verified",
    ]
    .contains(&value)
}

fn valid_diagnostic_name(value: &str) -> bool {
    [
        "invalid",
        "conflicting",
        "unsupported",
        "unobserved",
        "unverified",
        "valid_non_authoritative",
        "authoritative_within_scope",
    ]
    .contains(&value)
}

fn valid_provider_publication_state(value: &str) -> bool {
    [
        "current",
        "superseded",
        "retracted",
        "conflicting",
        "unverified",
        "unsupported",
        "valid_non_authoritative",
    ]
    .contains(&value)
}

fn valid_canonical_digest(value: &str) -> bool {
    parse_digest32_with_code(value, "provider_delivery_recovery_required")
        .is_ok_and(|digest| digest.to_string() == value)
}

fn validate_refusal_history(history: &[ProviderRefusalHistoryFile], attempt_count: u64) -> bool {
    if history.len() > MAX_PROVIDER_REFUSAL_HISTORY {
        return false;
    }
    let mut previous = None;
    for entry in history {
        let order = (entry.attempt_count, entry.observed_at_ms);
        if entry.attempt_count == 0
            || entry.attempt_count > attempt_count
            || entry.observed_at_ms > MAX_SAFE_UINT
            || !(400..=499).contains(&entry.http_status)
            || !valid_endpoint_refusal_code(&entry.refusal_code)
            || entry.retryable != (entry.http_status == 429)
            || previous.is_some_and(|value| value >= order)
        {
            return false;
        }
        previous = Some(order);
    }
    true
}

fn validate_projection_history(
    target_event_id: &str,
    history: &[ProviderProjectionHistoryFile],
) -> bool {
    if history.len() > MAX_PROVIDER_PROJECTION_HISTORY {
        return false;
    }
    let mut previous_observed_at_ms = None;
    let mut previous_projection_digest = None;
    for entry in history {
        if entry.observed_at_ms > MAX_SAFE_UINT
            || entry.target_event_id != target_event_id
            || !valid_canonical_digest(&entry.target_event_id)
            || !valid_canonical_digest(&entry.exact_retrieval_digest)
            || !valid_canonical_digest(&entry.projection_digest)
            || !valid_canonical_digest(&entry.evidence_set_digest)
            || !valid_provider_publication_state(&entry.publication_state)
            || entry.conflict_event_ids.len() > MAX_PROVIDER_FEED_EVIDENCE_EVENTS
            || entry.diagnostics.len() > 64
            || entry
                .diagnostics
                .iter()
                .any(|value| !valid_diagnostic_name(value))
            || entry.omission_claim
                != "selected_provider_supplied_events_only_omitted_events_unknown"
            || previous_observed_at_ms.is_some_and(|value| value > entry.observed_at_ms)
            || previous_projection_digest
                .is_some_and(|value: &str| value == entry.projection_digest)
        {
            return false;
        }
        let conflicts: BTreeSet<_> = entry.conflict_event_ids.iter().collect();
        if conflicts.len() != entry.conflict_event_ids.len()
            || entry
                .conflict_event_ids
                .iter()
                .any(|value| !valid_canonical_digest(value))
        {
            return false;
        }
        previous_observed_at_ms = Some(entry.observed_at_ms);
        previous_projection_digest = Some(entry.projection_digest.as_str());
    }
    true
}

fn validate_offline_sync_journal(journal: &ProviderOfflineSyncJournalFile) -> bool {
    if journal.schema_version != OFFLINE_SYNC_JOURNAL_SCHEMA
        || !valid_offline_sync_state(&journal.state)
        || journal.attempt_count_total > MAX_SAFE_UINT
        || journal
            .last_unsigned_http_status
            .is_some_and(|status| !(100..=599).contains(&status))
        || journal
            .last_refusal_code
            .as_deref()
            .is_some_and(|code| !valid_endpoint_refusal_code(code))
        || journal
            .last_exact_retrieval_digest
            .as_deref()
            .is_some_and(|digest| !valid_canonical_digest(digest))
        || journal
            .selected_provider_projection_digest
            .as_deref()
            .is_some_and(|digest| !valid_canonical_digest(digest))
        || journal
            .selected_provider_diagnostics
            .iter()
            .any(|value| !valid_diagnostic_name(value))
        || journal
            .next_attempt_not_before_ms
            .is_some_and(|value| value > MAX_SAFE_UINT)
        || journal.supersession_history.len() > MAX_OFFLINE_SYNC_HISTORY
    {
        return false;
    }
    let mut previous_observed_at_ms = None;
    for (expected_sequence, transition) in (1_u64..).zip(journal.supersession_history.iter()) {
        if transition.sequence != expected_sequence
            || transition.observed_at_ms > MAX_SAFE_UINT
            || previous_observed_at_ms.is_some_and(|value| value > transition.observed_at_ms)
            || !valid_offline_sync_state(&transition.state)
        {
            return false;
        }
        previous_observed_at_ms = Some(transition.observed_at_ms);
    }
    journal
        .supersession_history
        .last()
        .is_none_or(|transition| transition.state == journal.state)
}

fn validate_offline_sync_target_consistency(target: &ProviderDeliveryTargetFile) -> bool {
    let Some(journal) = target.offline_sync.as_ref() else {
        return true;
    };
    let Ok(actual_attempts) = delivery_attempt_count_total(target) else {
        return false;
    };
    if journal.attempt_count_total != actual_attempts {
        return false;
    }
    let latest_projection = target.provider_projection_history.last();
    if journal.last_exact_retrieval_digest.as_deref()
        != latest_projection.map(|entry| entry.exact_retrieval_digest.as_str())
        || journal.selected_provider_projection_digest.as_deref()
            != latest_projection.map(|entry| entry.projection_digest.as_str())
        || journal.selected_provider_diagnostics
            != latest_projection
                .map(|entry| entry.diagnostics.clone())
                .unwrap_or_default()
    {
        return false;
    }
    match journal.state.as_str() {
        "waiting_backoff" => journal.next_attempt_not_before_ms.is_some(),
        "exact_retrieval_verified" => {
            journal.next_attempt_not_before_ms.is_none()
                && latest_projection.is_some_and(|entry| {
                    entry.publication_state != "conflicting"
                        && entry.conflict_event_ids.is_empty()
                        && !entry.diagnostics.iter().any(|value| value == "conflicting")
                })
        }
        "conflict_observed" => {
            journal.next_attempt_not_before_ms.is_none()
                && latest_projection.is_some_and(|entry| {
                    entry.publication_state == "conflicting"
                        || !entry.conflict_event_ids.is_empty()
                        || entry.diagnostics.iter().any(|value| value == "conflicting")
                })
        }
        "blocked_delivery_lock"
        | "blocked_refusal"
        | "blocked_unsupported"
        | "blocked_admission_expired"
        | "retry_budget_exhausted" => journal.next_attempt_not_before_ms.is_none(),
        "reconciling_exact_evidence" | "submitting_exact_bytes" => {
            journal.next_attempt_not_before_ms.is_none()
        }
        "waiting_for_connectivity" => true,
        _ => false,
    }
}

fn validate_delivery_event_file(event: &ProviderDeliveryEventFile) -> bool {
    let state_known = [
        DELIVERY_STATE_QUEUED,
        DELIVERY_STATE_IN_FLIGHT,
        DELIVERY_STATE_UNKNOWN,
        DELIVERY_STATE_ENDPOINT_REFUSED,
        DELIVERY_STATE_RECEIPT_PENDING,
        DELIVERY_STATE_VERIFIED,
        DELIVERY_STATE_MISMATCH,
    ]
    .contains(&event.state.as_str());
    let digest_valid =
        parse_digest32_with_code(&event.event_id, "provider_delivery_recovery_required")
            .is_ok_and(|value| value.to_string() == event.event_id)
            && event.predecessor_event_id.as_ref().is_none_or(|value| {
                parse_digest32_with_code(value, "provider_delivery_recovery_required")
                    .is_ok_and(|digest| digest.to_string() == *value)
            });
    if !state_known
        || !digest_valid
        || event.byte_length == 0
        || event.byte_length > MAX_EVENT_BYTES
        || event.attempt_count > MAX_SAFE_UINT
        || event
            .http_status
            .is_some_and(|status| !(100..=599).contains(&status))
        || event
            .refusal_code
            .as_deref()
            .is_some_and(|value| !valid_endpoint_refusal_code(value))
        || !validate_refusal_history(&event.refusal_history, event.attempt_count)
    {
        return false;
    }
    match event.state.as_str() {
        DELIVERY_STATE_QUEUED => {
            event.attempt_count == 0
                && event.http_status.is_none()
                && event.refusal_code.is_none()
                && !event.retryable
                && event.receipt.is_none()
        }
        DELIVERY_STATE_IN_FLIGHT => {
            event.attempt_count > 0
                && event.http_status.is_none()
                && event.refusal_code.is_none()
                && !event.retryable
                && event.receipt.is_none()
        }
        DELIVERY_STATE_ENDPOINT_REFUSED => {
            event.attempt_count > 0
                && event
                    .http_status
                    .is_some_and(|status| (400..=499).contains(&status))
                && event.refusal_code.is_some()
                && event.retryable == (event.http_status == Some(429))
                && event.receipt.is_none()
        }
        DELIVERY_STATE_RECEIPT_PENDING | DELIVERY_STATE_VERIFIED => {
            event.attempt_count > 0
                && event.http_status.is_some()
                && event.refusal_code.is_none()
                && !event.retryable
                && event.receipt.is_some()
        }
        DELIVERY_STATE_UNKNOWN | DELIVERY_STATE_MISMATCH => {
            event.refusal_code.is_none() && !event.retryable
        }
        _ => false,
    }
}

fn validate_delivery_blob_file(blob: &ProviderDeliveryBlobFile) -> bool {
    let digest_valid =
        parse_digest32_with_code(&blob.blob_digest, "provider_delivery_recovery_required")
            .is_ok_and(|digest| digest.to_string() == blob.blob_digest);
    if !digest_valid
        || blob.byte_length == 0
        || usize::try_from(blob.byte_length)
            .ok()
            .is_none_or(|length| length > MAX_IMAGE_SOURCE_BYTES)
        || blob.attempt_count > MAX_SAFE_UINT
        || blob
            .http_status
            .is_some_and(|status| !(100..=599).contains(&status))
        || blob
            .refusal_code
            .as_deref()
            .is_some_and(|value| !valid_endpoint_refusal_code(value))
        || !validate_refusal_history(&blob.refusal_history, blob.attempt_count)
    {
        return false;
    }
    match blob.state.as_str() {
        BLOB_STATE_LOCAL => {
            blob.attempt_count == 0
                && blob.http_status.is_none()
                && blob.refusal_code.is_none()
                && !blob.retryable
        }
        BLOB_STATE_IN_FLIGHT => {
            blob.attempt_count > 0
                && blob.http_status.is_none()
                && blob.refusal_code.is_none()
                && !blob.retryable
        }
        BLOB_STATE_REFUSED => {
            blob.attempt_count > 0
                && blob
                    .http_status
                    .is_some_and(|status| (400..=499).contains(&status))
                && blob.refusal_code.is_some()
                && blob.retryable == (blob.http_status == Some(429))
        }
        BLOB_STATE_RETRIEVAL_PENDING => {
            blob.attempt_count > 0
                && blob.http_status == Some(201)
                && blob.refusal_code.is_none()
                && !blob.retryable
        }
        BLOB_STATE_UNKNOWN | BLOB_STATE_MISMATCH => blob.refusal_code.is_none() && !blob.retryable,
        _ => false,
    }
}

fn open_delivery_context(
    vault_path: &Path,
    credential_path: &Path,
) -> Result<
    (
        ClientSession,
        PathBuf,
        Vec<LocalAuthorshipQueueEntrySnapshot>,
    ),
    NativeOperationFailure,
> {
    let (vault_bytes, vault_metadata) =
        read_checked_input(vault_path, MAX_CONTAINER_BYTES, true)
            .map_err(|_| NativeOperationFailure::new("provider_delivery_input_rejected"))?;
    let (mut credential_bytes, credential_metadata) =
        read_checked_input(credential_path, MAX_CREDENTIAL_BYTES, false)
            .map_err(|_| NativeOperationFailure::new("provider_delivery_input_rejected"))?;
    if same_file(&vault_metadata, &credential_metadata)
        || !credential_permissions_restrictive(&credential_metadata)
    {
        return Err(NativeOperationFailure::new(
            "provider_delivery_input_rejected",
        ));
    }
    let session = open_session(&vault_bytes, std::mem::take(&mut *credential_bytes), &[])
        .map_err(|_| NativeOperationFailure::new("provider_delivery_input_rejected"))?;
    let queue_path = local_authorship_queue_path(vault_path)
        .map_err(|_| NativeOperationFailure::new("provider_delivery_input_rejected"))?;
    let queue = read_existing_local_authorship_queue(&queue_path, &session)
        .map_err(|_| NativeOperationFailure::new("provider_delivery_input_rejected"))?;
    let delivery_path = provider_delivery_path(vault_path)?;
    Ok((session, delivery_path, queue))
}

fn submission_chain_for_queued_target(
    session: &ClientSession,
    queue: &[LocalAuthorshipQueueEntrySnapshot],
    target_event_id: &str,
) -> Result<Vec<ProviderSubmissionEvent>, NativeOperationFailure> {
    let target = parse_digest32_with_code(target_event_id, "provider_delivery_target_rejected")?;
    if target.to_string() != target_event_id
        || !queue.iter().any(|entry| entry.event_id == target_event_id)
    {
        return Err(NativeOperationFailure::new(
            "provider_delivery_target_rejected",
        ));
    }
    let chain = session
        .provider_submission_chain(target)
        .map_err(|_| NativeOperationFailure::new("provider_delivery_target_rejected"))?;
    if chain.is_empty()
        || chain.len() > MAX_EVENTS
        || chain.last().map(|event| event.event_id) != Some(target)
        || chain
            .iter()
            .any(|event| event.bytes.is_empty() || event.bytes.len() > MAX_EVENT_BYTES)
    {
        return Err(NativeOperationFailure::new(
            "provider_delivery_target_rejected",
        ));
    }
    Ok(chain)
}

fn require_chain_within_provider_event_limit(
    chain: &[ProviderSubmissionEvent],
    manifest: &ProviderManifestSnapshot,
) -> Result<(), NativeOperationFailure> {
    if chain
        .iter()
        .any(|event| event.bytes.len() > manifest.quotas.max_event_bytes)
    {
        return Err(NativeOperationFailure::new(
            "provider_manifest_event_limit_exceeded",
        ));
    }
    Ok(())
}

fn provider_manifest_history_entry(
    manifest: &ProviderManifestSnapshot,
) -> ProviderManifestHistoryEntryFile {
    ProviderManifestHistoryEntryFile {
        provider_id: manifest.provider_id.clone(),
        manifest_version: manifest.manifest_version,
        manifest_id: manifest.manifest_id.clone(),
        previous_manifest_id: manifest.previous_manifest_id.clone(),
    }
}

fn valid_provider_manifest_history(history: &[ProviderManifestHistoryEntryFile]) -> bool {
    if history.len() > MAX_DELIVERY_BINDINGS {
        return false;
    }
    let canonical_digest = |value: &str| {
        parse_digest32_with_code(value, "provider_delivery_recovery_required")
            .is_ok_and(|digest| digest.to_string() == value)
    };
    let mut latest_by_provider: BTreeMap<&str, (u16, &str)> = BTreeMap::new();
    let mut previous_sort_key: Option<(&str, u16)> = None;
    for entry in history {
        if entry.manifest_version == 0
            || !canonical_digest(&entry.provider_id)
            || !canonical_digest(&entry.manifest_id)
            || entry
                .previous_manifest_id
                .as_deref()
                .is_some_and(|value| !canonical_digest(value))
        {
            return false;
        }
        let sort_key = (entry.provider_id.as_str(), entry.manifest_version);
        if previous_sort_key.is_some_and(|previous| previous >= sort_key) {
            return false;
        }
        let invalid_successor = latest_by_provider
            .get(entry.provider_id.as_str())
            .is_some_and(|(prior_version, prior_manifest_id)| {
                entry.manifest_version <= *prior_version
                    || entry.previous_manifest_id.as_deref() != Some(*prior_manifest_id)
            });
        if invalid_successor {
            return false;
        }
        latest_by_provider.insert(
            entry.provider_id.as_str(),
            (entry.manifest_version, entry.manifest_id.as_str()),
        );
        previous_sort_key = Some(sort_key);
    }
    true
}

fn advance_provider_manifest_history(
    root: &mut ProviderDeliveryRootFile,
    candidate: &ProviderManifestHistoryEntryFile,
) -> Result<bool, NativeOperationFailure> {
    if !valid_provider_manifest_history(&root.provider_manifest_history)
        || !valid_provider_manifest_history(std::slice::from_ref(candidate))
    {
        return Err(NativeOperationFailure::new(
            "provider_delivery_recovery_required",
        ));
    }
    let latest = root
        .provider_manifest_history
        .iter()
        .rev()
        .find(|entry| entry.provider_id == candidate.provider_id);
    if let Some(prior) = latest {
        if candidate.manifest_version == prior.manifest_version
            && candidate.manifest_id == prior.manifest_id
        {
            return Ok(false);
        }
        if candidate.manifest_version <= prior.manifest_version
            || candidate.previous_manifest_id.as_deref() != Some(prior.manifest_id.as_str())
        {
            return Err(NativeOperationFailure::new(
                "provider_manifest_rollback_rejected",
            ));
        }
    }
    if root.provider_manifest_history.len() >= MAX_DELIVERY_BINDINGS {
        return Err(NativeOperationFailure::new(
            "provider_delivery_recovery_required",
        ));
    }
    root.provider_manifest_history.push(candidate.clone());
    root.provider_manifest_history.sort_by(|left, right| {
        (&left.provider_id, left.manifest_version)
            .cmp(&(&right.provider_id, right.manifest_version))
    });
    if !valid_provider_manifest_history(&root.provider_manifest_history) {
        return Err(NativeOperationFailure::new(
            "provider_delivery_recovery_required",
        ));
    }
    Ok(true)
}

fn initialize_delivery_root(
    delivery_path: &Path,
    identity_id: &str,
) -> Result<(), NativeOperationFailure> {
    let uncertain = || NativeOperationFailure::new("provider_delivery_recovery_required");
    create_private_directory(delivery_path).map_err(|_| uncertain())?;
    create_private_directory(&delivery_path.join("targets")).map_err(|_| uncertain())?;
    let root = ProviderDeliveryRootFile {
        schema_version: PROVIDER_DELIVERY_SCHEMA.to_owned(),
        identity_id: identity_id.to_owned(),
        provider_manifest_history: Vec::new(),
        warning: PROVIDER_DELIVERY_WARNING.to_owned(),
    };
    write_new_synced(
        &delivery_path.join("delivery.json"),
        &delivery_json_bytes(&root)?,
    )
    .map_err(|_| uncertain())?;
    File::open(delivery_path)
        .and_then(|directory| directory.sync_all())
        .and_then(|_| File::open(delivery_path.parent().expect("derived sidecar parent")))
        .and_then(|directory| directory.sync_all())
        .map_err(|_| uncertain())
}

fn read_delivery_root_file(
    path: &Path,
    expected_identity_id: &str,
) -> Result<ProviderDeliveryRootFile, NativeOperationFailure> {
    let (bytes, _) = read_checked_input(path, MAX_DELIVERY_JOURNAL_BYTES, false)
        .map_err(|_| NativeOperationFailure::new("provider_delivery_recovery_required"))?;
    let root: ProviderDeliveryRootFile = serde_json::from_slice(&bytes)
        .map_err(|_| NativeOperationFailure::new("provider_delivery_recovery_required"))?;
    if root.schema_version != PROVIDER_DELIVERY_SCHEMA
        || root.identity_id != expected_identity_id
        || root.warning != PROVIDER_DELIVERY_WARNING
        || !valid_provider_manifest_history(&root.provider_manifest_history)
        || delivery_json_bytes(&root)?.as_slice() != bytes.as_slice()
    {
        return Err(NativeOperationFailure::new(
            "provider_delivery_recovery_required",
        ));
    }
    Ok(root)
}

fn persist_delivery_root(
    path: &Path,
    root: &ProviderDeliveryRootFile,
) -> Result<(), NativeOperationFailure> {
    let bytes = delivery_json_bytes(root)?;
    write_atomic(path, &bytes)
        .map_err(|_| NativeOperationFailure::new("provider_delivery_state_uncertain"))?;
    let observed = read_delivery_root_file(path, &root.identity_id)
        .map_err(|_| NativeOperationFailure::new("provider_delivery_state_uncertain"))?;
    if observed != *root {
        return Err(NativeOperationFailure::new(
            "provider_delivery_state_uncertain",
        ));
    }
    Ok(())
}

fn read_delivery_target_file(
    path: &Path,
) -> Result<ProviderDeliveryTargetFile, NativeOperationFailure> {
    let (bytes, _) = read_checked_input(path, MAX_DELIVERY_JOURNAL_BYTES, false)
        .map_err(|_| NativeOperationFailure::new("provider_delivery_recovery_required"))?;
    let target: ProviderDeliveryTargetFile = serde_json::from_slice(&bytes)
        .map_err(|_| NativeOperationFailure::new("provider_delivery_recovery_required"))?;
    if delivery_json_bytes(&target)?.as_slice() != bytes.as_slice() {
        return Err(NativeOperationFailure::new(
            "provider_delivery_recovery_required",
        ));
    }
    Ok(target)
}

fn read_delivery_targets(
    delivery_path: &Path,
    session: &ClientSession,
    queue: &[LocalAuthorshipQueueEntrySnapshot],
) -> Result<Vec<(PathBuf, ProviderDeliveryTargetFile)>, NativeOperationFailure> {
    let root_metadata = queue_directory_metadata(delivery_path)
        .map_err(|_| NativeOperationFailure::new("provider_delivery_recovery_required"))?;
    let canonical = fs::canonicalize(delivery_path)
        .map_err(|_| NativeOperationFailure::new("provider_delivery_recovery_required"))?;
    let canonical_metadata = queue_directory_metadata(&canonical)
        .map_err(|_| NativeOperationFailure::new("provider_delivery_recovery_required"))?;
    if !same_file(&root_metadata, &canonical_metadata) {
        return Err(NativeOperationFailure::new(
            "provider_delivery_recovery_required",
        ));
    }
    let mut root_names = BTreeSet::new();
    for entry in fs::read_dir(&canonical)
        .map_err(|_| NativeOperationFailure::new("provider_delivery_recovery_required"))?
    {
        let entry = entry
            .map_err(|_| NativeOperationFailure::new("provider_delivery_recovery_required"))?;
        let name = entry
            .file_name()
            .into_string()
            .map_err(|_| NativeOperationFailure::new("provider_delivery_recovery_required"))?;
        root_names.insert(name);
    }
    if root_names != BTreeSet::from(["delivery.json".to_owned(), "targets".to_owned()]) {
        return Err(NativeOperationFailure::new(
            "provider_delivery_recovery_required",
        ));
    }
    let targets_path = canonical.join("targets");
    queue_directory_metadata(&targets_path)
        .map_err(|_| NativeOperationFailure::new("provider_delivery_recovery_required"))?;
    let root = read_delivery_root_file(
        &canonical.join("delivery.json"),
        &session.snapshot().identity_id,
    )?;
    let media_entries = read_local_media_store(&canonical.with_extension("ionmedia"), session)?;

    let mut paths = Vec::new();
    for entry in fs::read_dir(&targets_path)
        .map_err(|_| NativeOperationFailure::new("provider_delivery_recovery_required"))?
    {
        let entry = entry
            .map_err(|_| NativeOperationFailure::new("provider_delivery_recovery_required"))?;
        let file_type = entry
            .file_type()
            .map_err(|_| NativeOperationFailure::new("provider_delivery_recovery_required"))?;
        if file_type.is_symlink() || !file_type.is_file() || paths.len() >= MAX_DELIVERY_BINDINGS {
            return Err(NativeOperationFailure::new(
                "provider_delivery_recovery_required",
            ));
        }
        paths.push(entry.path());
    }
    paths.sort();
    let mut targets = Vec::with_capacity(paths.len());
    let mut manifests = Vec::with_capacity(paths.len());
    for path in paths {
        let target = read_delivery_target_file(&path)?;
        manifests.push(validate_delivery_target(
            &target,
            &path,
            session,
            queue,
            &media_entries,
        )?);
        targets.push((path, target));
    }
    validate_provider_manifest_history(&manifests)?;
    if manifests.iter().any(|manifest| {
        let expected = provider_manifest_history_entry(manifest);
        !root.provider_manifest_history.contains(&expected)
    }) {
        return Err(NativeOperationFailure::new(
            "provider_delivery_recovery_required",
        ));
    }
    let after = queue_directory_metadata(&canonical)
        .map_err(|_| NativeOperationFailure::new("provider_delivery_recovery_required"))?;
    if !same_file(&canonical_metadata, &after) {
        return Err(NativeOperationFailure::new(
            "provider_delivery_recovery_required",
        ));
    }
    Ok(targets)
}

fn validate_delivery_target(
    target: &ProviderDeliveryTargetFile,
    path: &Path,
    session: &ClientSession,
    queue: &[LocalAuthorshipQueueEntrySnapshot],
    media_entries: &[LocalMediaEntry],
) -> Result<ProviderManifestSnapshot, NativeOperationFailure> {
    let endpoint_is_canonical = validate_loopback_provider_origin(&target.endpoint_origin)
        .is_ok_and(|value| value == target.endpoint_origin);
    if target.schema_version != PROVIDER_DELIVERY_SCHEMA
        || target.identity_id != session.snapshot().identity_id
        || target.warning != PROVIDER_DELIVERY_WARNING
        || !validate_projection_history(
            &target.target_event_id,
            &target.provider_projection_history,
        )
        || target
            .offline_sync
            .as_ref()
            .is_some_and(|journal| !validate_offline_sync_journal(journal))
        || !validate_offline_sync_target_consistency(target)
        || !endpoint_is_canonical
        || path.file_name()
            != Some(OsStr::new(&provider_target_file_name(
                &target.target_event_id,
                &target.provider_id,
                &target.manifest_id,
            )?))
    {
        return Err(NativeOperationFailure::new(
            "provider_delivery_recovery_required",
        ));
    }
    let manifest_bytes = decode_delivery_hex(&target.manifest_hex, MAX_PROVIDER_DOCUMENT_BYTES)?;
    let manifest = verify_provider_manifest(&manifest_bytes, &target.endpoint_origin)
        .map_err(|_| NativeOperationFailure::new("provider_delivery_recovery_required"))?;
    if manifest.provider_id().to_string() != target.provider_id
        || manifest.manifest_id().to_string() != target.manifest_id
        || !manifest.supports_capabilities(&["relay", "serving"])
    {
        return Err(NativeOperationFailure::new(
            "provider_delivery_recovery_required",
        ));
    }
    let chain = submission_chain_for_queued_target(session, queue, &target.target_event_id)?;
    require_chain_within_provider_event_limit(&chain, manifest.snapshot())
        .map_err(|_| NativeOperationFailure::new("provider_delivery_recovery_required"))?;
    if target.events.len() != chain.len() {
        return Err(NativeOperationFailure::new(
            "provider_delivery_recovery_required",
        ));
    }
    let queued_manifest = queue
        .iter()
        .find(|entry| entry.event_id == target.target_event_id)
        .and_then(|entry| entry.image_manifest_id.as_deref());
    match (queued_manifest, target.blob.as_ref()) {
        (None, None) => {}
        (Some(manifest_id), Some(blob)) => {
            let Some(media) = media_entries.iter().find(|entry| {
                entry.snapshot.target_event_id == target.target_event_id
                    && entry.snapshot.manifest_event_id == manifest_id
            }) else {
                return Err(NativeOperationFailure::new(
                    "provider_delivery_recovery_required",
                ));
            };
            if !validate_delivery_blob_file(blob)
                || blob.blob_digest != media.snapshot.blob.sha256
                || blob.byte_length != media.snapshot.blob.byte_length
                || !manifest.supports_capabilities(&["blob"])
                || usize::try_from(blob.byte_length)
                    .ok()
                    .is_none_or(|length| length > manifest.snapshot().quotas.max_blob_bytes)
            {
                return Err(NativeOperationFailure::new(
                    "provider_delivery_recovery_required",
                ));
            }
        }
        _ => {
            return Err(NativeOperationFailure::new(
                "provider_delivery_recovery_required",
            ));
        }
    }
    for (stored, exact) in target.events.iter().zip(chain) {
        if !validate_delivery_event_file(stored)
            || stored.event_id != exact.event_id.to_string()
            || stored.predecessor_event_id
                != exact.predecessor_event_id.map(|value| value.to_string())
            || stored.byte_length != exact.bytes.len()
        {
            return Err(NativeOperationFailure::new(
                "provider_delivery_recovery_required",
            ));
        }
        if let Some(receipt) = &stored.receipt {
            let verified = verify_relay_receipt(
                &stored_receipt_bytes(receipt)?,
                &manifest,
                exact.event_id,
                exact.bytes.len(),
            )
            .map_err(|_| NativeOperationFailure::new("provider_delivery_recovery_required"))?;
            if StoredRelayReceipt::from(verified) != *receipt {
                return Err(NativeOperationFailure::new(
                    "provider_delivery_recovery_required",
                ));
            }
        }
    }
    Ok(manifest.snapshot().clone())
}

fn validate_provider_manifest_history(
    manifests: &[ProviderManifestSnapshot],
) -> Result<(), NativeOperationFailure> {
    let rejected = || NativeOperationFailure::new("provider_delivery_recovery_required");
    let mut providers: BTreeMap<String, BTreeMap<u16, (&str, Option<&str>)>> = BTreeMap::new();
    for manifest in manifests {
        let versions = providers.entry(manifest.provider_id.clone()).or_default();
        let current = (
            manifest.manifest_id.as_str(),
            manifest.previous_manifest_id.as_deref(),
        );
        if versions
            .insert(manifest.manifest_version, current)
            .is_some_and(|existing| existing != current)
        {
            return Err(rejected());
        }
    }
    for versions in providers.values() {
        let mut prior_manifest_id = None;
        for (manifest_id, previous_manifest_id) in versions.values() {
            if prior_manifest_id.is_some_and(|prior| *previous_manifest_id != Some(prior)) {
                return Err(rejected());
            }
            prior_manifest_id = Some(*manifest_id);
        }
    }
    Ok(())
}

fn binding_snapshot(
    manifest: &ProviderManifestSnapshot,
    endpoint_origin: &str,
    negotiation: Option<&ProviderNegotiationSnapshot>,
    status: Option<&ProviderStatusSnapshot>,
    admission: Option<&ProviderAdmissionSnapshot>,
) -> ProviderBindingSnapshot {
    ProviderBindingSnapshot {
        provider_id: manifest.provider_id.clone(),
        manifest_id: manifest.manifest_id.clone(),
        operator_label: manifest.operator_label.clone(),
        operator_identity: manifest.operator_identity.clone(),
        endpoint_origin: endpoint_origin.to_owned(),
        signed_manifest: manifest.clone(),
        negotiation_checked_now: negotiation.is_some(),
        protocol_version: negotiation.map(|value| value.protocol_version.clone()),
        selected_profiles: negotiation
            .map(|value| value.selected_profiles.clone())
            .unwrap_or_default(),
        accepted_properties: negotiation
            .map(|value| value.accepted_properties.clone())
            .unwrap_or_default(),
        status_checked_now: status.is_some(),
        status: status.cloned(),
        admission_checked_now: admission.is_some(),
        admission: admission.cloned(),
        warning: PROVIDER_SELECTION_WARNING,
    }
}

fn delivery_snapshot_with_projection(
    target: &ProviderDeliveryTargetFile,
    manifest: &ProviderManifestSnapshot,
    negotiation: Option<&ProviderNegotiationSnapshot>,
    status: Option<&ProviderStatusSnapshot>,
    admission: Option<&ProviderAdmissionSnapshot>,
    exact_retrievals_observed_now: Option<&FreshProviderObservations>,
    provider_projection: Option<ProviderFeedItemSnapshot>,
) -> ProviderDeliverySnapshot {
    let blob = target.blob.as_ref().map(|blob| {
        let checked_now = exact_retrievals_observed_now
            .is_some_and(|observed| observed.blob_digests.contains(&blob.blob_digest));
        ProviderDeliveryBlobSnapshot {
            blob_digest: blob.blob_digest.clone(),
            byte_length: blob.byte_length,
            state: if checked_now {
                BLOB_STATE_VERIFIED_NOW.to_owned()
            } else if blob.state == BLOB_STATE_IN_FLIGHT {
                BLOB_STATE_UNKNOWN.to_owned()
            } else {
                blob.state.clone()
            },
            attempt_count: blob.attempt_count,
            http_status: blob.http_status,
            refusal_code: blob.refusal_code.clone(),
            retryable: blob.retryable,
            status_checked_now: status.is_some(),
            admission_checked_now: admission.is_some(),
            exact_retrieval_checked_now: checked_now,
            refusal_history: blob
                .refusal_history
                .iter()
                .map(provider_refusal_history_snapshot)
                .collect(),
            warning: "A blob PUT response is unsigned transport output. Only a fresh exact GET can show that these bytes were observed now; neither fact is a signed receipt, custody, durability, retention, or future availability.",
        }
    });
    ProviderDeliverySnapshot {
        schema: PROVIDER_DELIVERY_SCHEMA,
        identity_id: target.identity_id.clone(),
        target_event_id: target.target_event_id.clone(),
        binding: binding_snapshot(
            manifest,
            &target.endpoint_origin,
            negotiation,
            status,
            admission,
        ),
        blob,
        events: target
            .events
            .iter()
            .map(|event| {
                provider_delivery_event_snapshot(
                    event,
                    exact_retrievals_observed_now.map(|observed| &observed.event_ids),
                )
            })
            .collect(),
        provider_projection,
        provider_projection_history: target
            .provider_projection_history
            .iter()
            .map(provider_projection_history_snapshot)
            .collect(),
        warning: PROVIDER_DELIVERY_WARNING,
    }
}

fn delivery_snapshot(
    target: &ProviderDeliveryTargetFile,
    manifest: &ProviderManifestSnapshot,
    negotiation: Option<&ProviderNegotiationSnapshot>,
    status: Option<&ProviderStatusSnapshot>,
    admission: Option<&ProviderAdmissionSnapshot>,
    exact_retrievals_observed_now: Option<&FreshProviderObservations>,
) -> ProviderDeliverySnapshot {
    delivery_snapshot_with_projection(
        target,
        manifest,
        negotiation,
        status,
        admission,
        exact_retrievals_observed_now,
        None,
    )
}

fn historical_offline_delivery_snapshot(
    snapshot: ProviderDeliverySnapshot,
) -> ProviderDeliverySnapshot {
    downgrade_offline_delivery_snapshot(snapshot, false)
}

fn armed_offline_delivery_snapshot(snapshot: ProviderDeliverySnapshot) -> ProviderDeliverySnapshot {
    downgrade_offline_delivery_snapshot(snapshot, true)
}

fn downgrade_offline_delivery_snapshot(
    mut snapshot: ProviderDeliverySnapshot,
    preserve_session_projection: bool,
) -> ProviderDeliverySnapshot {
    snapshot.binding.negotiation_checked_now = false;
    snapshot.binding.protocol_version = None;
    snapshot.binding.selected_profiles.clear();
    snapshot.binding.accepted_properties.clear();
    snapshot.binding.status_checked_now = false;
    snapshot.binding.status = None;
    snapshot.binding.admission_checked_now = false;
    snapshot.binding.admission = None;
    if let Some(blob) = snapshot.blob.as_mut() {
        blob.status_checked_now = false;
        blob.admission_checked_now = false;
        if !preserve_session_projection {
            blob.exact_retrieval_checked_now = false;
            if blob.state == BLOB_STATE_VERIFIED_NOW {
                blob.state = if blob.attempt_count > 0 {
                    BLOB_STATE_RETRIEVAL_PENDING.to_owned()
                } else {
                    BLOB_STATE_LOCAL.to_owned()
                };
            }
        }
    }
    if !preserve_session_projection {
        for event in &mut snapshot.events {
            if event.state == DELIVERY_STATE_VERIFIED {
                event.state = DELIVERY_STATE_RECEIPT_PENDING.to_owned();
            }
        }
    }
    // A live armed session retains its latest exact projection and three
    // labelled clocks as an observation made at lastTransitionAtMs. Polling
    // does not refresh it. Reopened/pre-arm journal views retain only the
    // bounded projection history because the full item is not durable.
    if !preserve_session_projection {
        snapshot.provider_projection = None;
    }
    snapshot
}

fn persist_delivery_target(
    path: &Path,
    target: &ProviderDeliveryTargetFile,
    create_only: bool,
) -> Result<(), NativeOperationFailure> {
    let mut persisted = target.clone();
    refresh_offline_sync_derived_fields(&mut persisted)?;
    let bytes = delivery_json_bytes(&persisted)?;
    if create_only {
        write_new_synced(path, &bytes)
            .map_err(|_| NativeOperationFailure::new("provider_delivery_state_uncertain"))?;
    } else {
        write_atomic(path, &bytes)
            .map_err(|_| NativeOperationFailure::new("provider_delivery_state_uncertain"))?;
    }
    let observed = read_delivery_target_file(path)
        .map_err(|_| NativeOperationFailure::new("provider_delivery_state_uncertain"))?;
    if observed != persisted {
        return Err(NativeOperationFailure::new(
            "provider_delivery_state_uncertain",
        ));
    }
    Ok(())
}

fn refresh_offline_sync_derived_fields(
    target: &mut ProviderDeliveryTargetFile,
) -> Result<(), NativeOperationFailure> {
    if target.offline_sync.is_none() {
        return Ok(());
    }
    let attempt_count_total = delivery_attempt_count_total(target)?;
    let latest_event = target
        .events
        .iter()
        .filter(|event| event.http_status.is_some() || event.refusal_code.is_some())
        .max_by_key(|event| event.attempt_count);
    let last_unsigned_http_status = latest_event
        .and_then(|event| event.http_status)
        .or_else(|| target.blob.as_ref().and_then(|blob| blob.http_status));
    let last_refusal_code = latest_event
        .and_then(|event| event.refusal_code.clone())
        .or_else(|| {
            target
                .blob
                .as_ref()
                .and_then(|blob| blob.refusal_code.clone())
        });
    let latest_projection = target.provider_projection_history.last().cloned();
    let journal = target
        .offline_sync
        .as_mut()
        .expect("offline-sync journal presence checked");
    journal.attempt_count_total = attempt_count_total;
    journal.last_unsigned_http_status = last_unsigned_http_status;
    journal.last_refusal_code = last_refusal_code;
    journal.last_exact_retrieval_digest = latest_projection
        .as_ref()
        .map(|entry| entry.exact_retrieval_digest.clone());
    journal.selected_provider_projection_digest = latest_projection
        .as_ref()
        .map(|entry| entry.projection_digest.clone());
    journal.selected_provider_diagnostics = latest_projection
        .map(|entry| entry.diagnostics)
        .unwrap_or_default();
    Ok(())
}

fn offline_sync_file_digest(
    path: &Path,
    max_bytes: usize,
    allow_empty: bool,
) -> Result<String, NativeOperationFailure> {
    let (bytes, _) = read_checked_input(path, max_bytes, allow_empty)
        .map_err(|_| NativeOperationFailure::new("offline_sync_binding_changed"))?;
    Ok(vault_sha256(bytes.as_slice()))
}

fn validate_offline_sync_binding(config: &OfflineSyncConfig) -> Result<(), NativeOperationFailure> {
    if offline_sync_file_digest(&config.vault_path, MAX_CONTAINER_BYTES, true)?
        != config.vault_digest
        || offline_sync_file_digest(&config.credential_path, MAX_CREDENTIAL_BYTES, false)?
            != config.credential_digest
        || offline_sync_file_digest(&config.target_path, MAX_DELIVERY_JOURNAL_BYTES, false)?
            != config.target_journal_digest
        || offline_sync_file_digest(
            &config.delivery_root_path,
            MAX_DELIVERY_JOURNAL_BYTES,
            false,
        )? != config.delivery_root_digest
    {
        return Err(NativeOperationFailure::new("offline_sync_binding_changed"));
    }
    let admission_digest =
        offline_sync_file_digest(&config.admission_path, MAX_PROVIDER_DOCUMENT_BYTES, false)
            .map_err(|_| NativeOperationFailure::new("provider_admission_replaced"))?;
    if admission_digest != config.admission_digest {
        return Err(NativeOperationFailure::new("provider_admission_replaced"));
    }
    Ok(())
}

fn refresh_offline_sync_journal_binding(
    config: &mut OfflineSyncConfig,
) -> Result<(), NativeOperationFailure> {
    config.target_journal_digest =
        offline_sync_file_digest(&config.target_path, MAX_DELIVERY_JOURNAL_BYTES, false)?;
    config.delivery_root_digest = offline_sync_file_digest(
        &config.delivery_root_path,
        MAX_DELIVERY_JOURNAL_BYTES,
        false,
    )?;
    Ok(())
}

fn delivery_attempt_count_total(
    target: &ProviderDeliveryTargetFile,
) -> Result<u64, NativeOperationFailure> {
    let blob_attempts = target.blob.as_ref().map_or(0, |blob| blob.attempt_count);
    target
        .events
        .iter()
        .try_fold(blob_attempts, |total, event| {
            total
                .checked_add(event.attempt_count)
                .filter(|value| *value <= MAX_SAFE_UINT)
                .ok_or_else(|| NativeOperationFailure::new("provider_delivery_recovery_required"))
        })
}

fn persist_offline_sync_transition(
    target_path: &Path,
    target: &mut ProviderDeliveryTargetFile,
    state: &str,
    reason_code: Option<&str>,
    next_attempt_not_before_ms: Option<u64>,
) -> Result<(), NativeOperationFailure> {
    if !valid_offline_sync_state(state) || state == "disarmed" || state == "armed_idle" {
        return Err(NativeOperationFailure::new("offline_sync_state_rejected"));
    }
    let observed_at_ms = authored_now()?;
    let attempt_count_total = delivery_attempt_count_total(target)?;
    let latest_event = target
        .events
        .iter()
        .filter(|event| event.http_status.is_some() || event.refusal_code.is_some())
        .max_by_key(|event| event.attempt_count);
    let last_http_status = latest_event
        .and_then(|event| event.http_status)
        .or_else(|| target.blob.as_ref().and_then(|blob| blob.http_status));
    let last_refusal_code = latest_event
        .and_then(|event| event.refusal_code.clone())
        .or_else(|| {
            target
                .blob
                .as_ref()
                .and_then(|blob| blob.refusal_code.clone())
        });
    let latest_projection = target.provider_projection_history.last();
    let journal = target
        .offline_sync
        .get_or_insert_with(|| ProviderOfflineSyncJournalFile {
            schema_version: OFFLINE_SYNC_JOURNAL_SCHEMA.to_owned(),
            state: state.to_owned(),
            attempt_count_total,
            last_attempt_class: None,
            last_unsigned_http_status: None,
            last_refusal_code: None,
            last_exact_retrieval_digest: None,
            selected_provider_projection_digest: None,
            selected_provider_diagnostics: Vec::new(),
            next_attempt_not_before_ms: None,
            supersession_history: Vec::new(),
        });
    if !validate_offline_sync_journal(journal) {
        return Err(NativeOperationFailure::new("offline_sync_state_rejected"));
    }
    if journal
        .supersession_history
        .last()
        .is_none_or(|transition| transition.state != state)
    {
        if journal.supersession_history.len() >= MAX_OFFLINE_SYNC_HISTORY {
            return Err(NativeOperationFailure::new(
                "provider_delivery_history_exhausted",
            ));
        }
        journal
            .supersession_history
            .push(ProviderOfflineSyncTransitionFile {
                sequence: journal.supersession_history.len() as u64 + 1,
                observed_at_ms,
                state: state.to_owned(),
                reason_code: reason_code.map(str::to_owned),
            });
    }
    journal.state = state.to_owned();
    journal.attempt_count_total = attempt_count_total;
    journal.last_attempt_class = reason_code.map(str::to_owned);
    journal.last_unsigned_http_status = last_http_status;
    journal.last_refusal_code = last_refusal_code;
    journal.last_exact_retrieval_digest =
        latest_projection.map(|entry| entry.exact_retrieval_digest.clone());
    journal.selected_provider_projection_digest =
        latest_projection.map(|entry| entry.projection_digest.clone());
    journal.selected_provider_diagnostics = latest_projection
        .map(|entry| entry.diagnostics.clone())
        .unwrap_or_default();
    journal.next_attempt_not_before_ms = next_attempt_not_before_ms;
    if !validate_offline_sync_journal(journal) || !validate_offline_sync_target_consistency(target)
    {
        return Err(NativeOperationFailure::new("offline_sync_state_rejected"));
    }
    persist_delivery_target(target_path, target, false)
}

struct BoundedProviderResponse {
    status: u16,
    media_type: Option<String>,
    body: Vec<u8>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ProviderBlobPutResponse {
    blob_digest: String,
    byte_length: u64,
    transport_status: String,
}

#[derive(Clone, Copy)]
struct ProviderRequestMedia {
    accept: &'static str,
    content_type: Option<&'static str>,
}

fn provider_http_client() -> Result<reqwest::blocking::Client, NativeOperationFailure> {
    reqwest::blocking::Client::builder()
        .no_proxy()
        .redirect(reqwest::redirect::Policy::none())
        .connect_timeout(PROVIDER_CONNECT_TIMEOUT)
        .timeout(PROVIDER_REQUEST_TIMEOUT)
        .build()
        .map_err(|_| NativeOperationFailure::new("provider_transport_unavailable"))
}

fn response_media_type(response: &reqwest::blocking::Response) -> Option<String> {
    response
        .headers()
        .get(reqwest::header::CONTENT_TYPE)
        .and_then(|value| value.to_str().ok())
        .and_then(|value| value.split(';').next())
        .map(str::trim)
        .map(str::to_ascii_lowercase)
}

fn bounded_provider_request(
    client: &reqwest::blocking::Client,
    endpoint_origin: &str,
    method: reqwest::Method,
    route: &str,
    body: Option<&[u8]>,
    media: ProviderRequestMedia,
    maximum: usize,
) -> Result<BoundedProviderResponse, ()> {
    bounded_provider_request_with_timeout(
        client,
        endpoint_origin,
        method,
        route,
        body,
        media,
        maximum,
        None,
    )
}

#[allow(clippy::too_many_arguments)]
fn bounded_provider_request_with_timeout(
    client: &reqwest::blocking::Client,
    endpoint_origin: &str,
    method: reqwest::Method,
    route: &str,
    body: Option<&[u8]>,
    media: ProviderRequestMedia,
    maximum: usize,
    request_timeout: Option<Duration>,
) -> Result<BoundedProviderResponse, ()> {
    let url = format!("{endpoint_origin}{route}");
    let mut request = client
        .request(method, url)
        .header(reqwest::header::ACCEPT, media.accept);
    if let Some(content_type) = media.content_type {
        request = request.header(reqwest::header::CONTENT_TYPE, content_type);
    }
    if let Some(body) = body {
        request = request.body(body.to_vec());
    }
    if let Some(request_timeout) = request_timeout {
        if request_timeout.is_zero() {
            return Err(());
        }
        request = request.timeout(request_timeout);
    }
    let mut response = request.send().map_err(|_| ())?;
    let status = response.status().as_u16();
    let media_type = response_media_type(&response);
    if !(200..=299).contains(&status) {
        return Ok(BoundedProviderResponse {
            status,
            media_type,
            body: Vec::new(),
        });
    }
    if response
        .content_length()
        .is_some_and(|length| length > maximum as u64)
    {
        return Err(());
    }
    let mut bytes = Vec::new();
    (&mut response)
        .take((maximum as u64).saturating_add(1))
        .read_to_end(&mut bytes)
        .map_err(|_| ())?;
    if bytes.len() > maximum {
        return Err(());
    }
    Ok(BoundedProviderResponse {
        status,
        media_type,
        body: bytes,
    })
}

/// `/v0/status` is the one provider route whose signed body is meaningful for
/// both HTTP 200 and 503. Do not infer readiness from the unsigned HTTP code;
/// the verified signed fields govern after this bounded transport read.
fn bounded_provider_status_request(
    client: &reqwest::blocking::Client,
    endpoint_origin: &str,
    request_timeout: Option<Duration>,
) -> Result<BoundedProviderResponse, ()> {
    let url = format!("{endpoint_origin}/v0/status");
    let mut request = client
        .get(url)
        .header(reqwest::header::ACCEPT, "application/json");
    if let Some(request_timeout) = request_timeout {
        if request_timeout.is_zero() {
            return Err(());
        }
        request = request.timeout(request_timeout);
    }
    let mut response = request.send().map_err(|_| ())?;
    let status = response.status().as_u16();
    let media_type = response_media_type(&response);
    if !matches!(status, 200 | 503) {
        return Ok(BoundedProviderResponse {
            status,
            media_type,
            body: Vec::new(),
        });
    }
    if response
        .content_length()
        .is_some_and(|length| length > MAX_PROVIDER_DOCUMENT_BYTES as u64)
    {
        return Err(());
    }
    let mut body = Vec::new();
    (&mut response)
        .take((MAX_PROVIDER_DOCUMENT_BYTES as u64).saturating_add(1))
        .read_to_end(&mut body)
        .map_err(|_| ())?;
    if body.len() > MAX_PROVIDER_DOCUMENT_BYTES {
        return Err(());
    }
    Ok(BoundedProviderResponse {
        status,
        media_type,
        body,
    })
}

fn verified_provider_handshake(
    endpoint_origin: &str,
    expected_binding: Option<(&str, &str)>,
) -> Result<
    (
        ion_client_engine::VerifiedProviderManifest,
        Vec<u8>,
        ProviderStatusSnapshot,
        ProviderNegotiationSnapshot,
    ),
    NativeOperationFailure,
> {
    let client = provider_http_client()?;
    verified_provider_handshake_with_client(
        &client,
        endpoint_origin,
        expected_binding,
        None,
        |bytes| {
            verify_provider_manifest(bytes, endpoint_origin)
                .map_err(|_| NativeOperationFailure::new("provider_manifest_rejected"))
        },
    )
}

fn verified_provider_handshake_with_client<F>(
    client: &reqwest::blocking::Client,
    endpoint_origin: &str,
    expected_binding: Option<(&str, &str)>,
    deadline: Option<ProviderFeedDeadline>,
    verify_manifest: F,
) -> Result<
    (
        VerifiedProviderManifest,
        Vec<u8>,
        ProviderStatusSnapshot,
        ProviderNegotiationSnapshot,
    ),
    NativeOperationFailure,
>
where
    F: FnOnce(&[u8]) -> Result<VerifiedProviderManifest, NativeOperationFailure>,
{
    let manifest_response = bounded_provider_request_with_timeout(
        client,
        endpoint_origin,
        reqwest::Method::GET,
        "/v0/manifest",
        None,
        ProviderRequestMedia {
            accept: "application/json",
            content_type: None,
        },
        MAX_PROVIDER_DOCUMENT_BYTES,
        remote_handshake_timeout(deadline)?,
    )
    .map_err(|_| remote_handshake_failure(deadline, "provider_manifest_unavailable"))?;
    if manifest_response.status != 200
        || manifest_response.media_type.as_deref() != Some("application/json")
    {
        return Err(NativeOperationFailure::new("provider_manifest_unavailable"));
    }
    let manifest = verify_manifest(&manifest_response.body)?;
    if !manifest.supports_capabilities(&["relay", "serving"]) {
        return Err(NativeOperationFailure::new("provider_manifest_rejected"));
    }
    if expected_binding.is_some_and(|(provider_id, manifest_id)| {
        manifest.provider_id().to_string() != provider_id
            || manifest.manifest_id().to_string() != manifest_id
    }) {
        return Err(NativeOperationFailure::new("provider_binding_stale"));
    }

    let status_response = bounded_provider_status_request(
        client,
        endpoint_origin,
        remote_handshake_timeout(deadline)?,
    )
    .map_err(|_| remote_handshake_failure(deadline, "provider_status_unavailable"))?;
    if !matches!(status_response.status, 200 | 503)
        || status_response.media_type.as_deref() != Some("application/json")
    {
        return Err(NativeOperationFailure::new("provider_status_unavailable"));
    }
    let status = verify_provider_status(&status_response.body, &manifest, authored_now()?)
        .map_err(|_| NativeOperationFailure::new("provider_status_rejected"))?;

    let prepared = prepare_provider_negotiation()
        .map_err(|_| NativeOperationFailure::new("provider_negotiation_rejected"))?;
    let negotiation_response = bounded_provider_request_with_timeout(
        client,
        endpoint_origin,
        reqwest::Method::POST,
        "/v0/negotiate",
        Some(prepared.bytes()),
        ProviderRequestMedia {
            accept: "application/json",
            content_type: Some("application/json"),
        },
        MAX_PROVIDER_DOCUMENT_BYTES,
        remote_handshake_timeout(deadline)?,
    )
    .map_err(|_| remote_handshake_failure(deadline, "provider_negotiation_unavailable"))?;
    if negotiation_response.status != 200
        || negotiation_response.media_type.as_deref() != Some("application/json")
    {
        return Err(NativeOperationFailure::new(
            "provider_negotiation_unavailable",
        ));
    }
    let negotiation = verify_provider_negotiation(&negotiation_response.body, &manifest, &prepared)
        .map_err(|_| NativeOperationFailure::new("provider_negotiation_rejected"))?;
    require_provider_status_current(&status)?;
    Ok((manifest, manifest_response.body, status, negotiation))
}

fn verified_remote_provider_handshake(
    operation: &RemoteProviderOperation,
    deadline: ProviderFeedDeadline,
) -> Result<
    (
        VerifiedProviderManifest,
        Vec<u8>,
        ProviderStatusSnapshot,
        ProviderNegotiationSnapshot,
    ),
    NativeOperationFailure,
> {
    let anchor = operation.anchor();
    verified_provider_handshake_with_client(
        operation.client(),
        anchor.endpoint_origin(),
        None,
        Some(deadline),
        |bytes| anchor.verify_live_manifest(bytes),
    )
}

fn remote_handshake_timeout(
    deadline: Option<ProviderFeedDeadline>,
) -> Result<Option<Duration>, NativeOperationFailure> {
    deadline
        .map(|deadline| {
            deadline
                .remaining()
                .map_err(|_| NativeOperationFailure::new("remote_provider_deadline_exceeded"))
        })
        .transpose()
}

fn remote_handshake_failure(
    deadline: Option<ProviderFeedDeadline>,
    fallback_code: &'static str,
) -> NativeOperationFailure {
    if deadline.is_some_and(|deadline| deadline.remaining().is_err()) {
        NativeOperationFailure::new("remote_provider_deadline_exceeded")
    } else {
        NativeOperationFailure::new(fallback_code)
    }
}

fn inspect_provider_status_inner(
    endpoint_origin: String,
) -> Result<ProviderInspectionSnapshot, NativeOperationFailure> {
    let endpoint_origin = validate_loopback_provider_origin(&endpoint_origin)?;
    let (manifest, _, status, negotiation) = verified_provider_handshake(&endpoint_origin, None)?;
    Ok(ProviderInspectionSnapshot {
        schema: PROVIDER_INSPECTION_SCHEMA,
        binding: binding_snapshot(
            manifest.snapshot(),
            &endpoint_origin,
            Some(&negotiation),
            Some(&status),
            None,
        ),
        remote_trust: None,
        warning: PROVIDER_INSPECTION_WARNING,
    })
}

#[tauri::command]
fn inspect_provider_status(
    endpoint_origin: String,
) -> Result<ProviderInspectionSnapshot, NativeOperationFailure> {
    inspect_provider_status_inner(endpoint_origin)
}

fn remote_provider_trust_snapshot(anchor: &RemoteProviderAnchor) -> RemoteProviderTrustSnapshot {
    RemoteProviderTrustSnapshot {
        selected_manifest_sha256: anchor.selected_manifest_sha256().to_owned(),
        selected_manifest_byte_length: anchor.selected_manifest_byte_length(),
        provider_public_key_sha256: anchor.provider_public_key_sha256().to_owned(),
        endpoint_source: "native_selected_signed_manifest_file",
        tls_origin: "compiled_mozilla_webpki_rustls_tls_1_2_or_later_checked_now",
        dns_binding: "bounded_public_answers_pinned_for_operation",
        redirects: "disabled",
        proxies: "disabled",
        authority: "none_provider_claims_only",
    }
}

#[tauri::command]
async fn select_remote_provider(
    app: tauri::AppHandle,
    state: tauri::State<'_, RemoteProviderState>,
) -> Result<Option<ProviderInspectionSnapshot>, NativeOperationFailure> {
    state.clear()?;
    let permit = state.begin_operation()?;

    #[cfg(target_os = "android")]
    let selected_bytes = {
        use android_document_plugin::{AndroidDocumentImportOutcome, AndroidDocumentStatus};

        match android_document_plugin::managed(&app)
            .pick_provider_manifest()
            .await
            .map_err(|_| NativeOperationFailure::new("remote_provider_manifest_input_rejected"))?
        {
            AndroidDocumentImportOutcome::Imported(bytes) => bytes,
            AndroidDocumentImportOutcome::NotCompleted(response)
                if response.status() == AndroidDocumentStatus::Cancelled =>
            {
                return Ok(None);
            }
            AndroidDocumentImportOutcome::NotCompleted(_) => {
                return Err(NativeOperationFailure::new(
                    "remote_provider_manifest_input_rejected",
                ));
            }
        }
    };

    #[cfg(all(not(target_os = "android"), not(unix)))]
    {
        let _ = (app, permit);
        Err(NativeOperationFailure::new(
            "remote_provider_platform_unsupported",
        ))
    }

    #[cfg(all(unix, not(target_os = "android")))]
    let selected_bytes = {
        let Some(selection) = app
            .dialog()
            .file()
            .set_title("Choose one exact signed remote provider manifest")
            .add_filter("Signed provider manifest", &["json"])
            .blocking_pick_file()
        else {
            return Ok(None);
        };
        let path = selection
            .into_path()
            .map_err(|_| NativeOperationFailure::new("remote_provider_manifest_input_rejected"))?;
        let (selected_bytes, _) = read_checked_input(&path, MAX_PROVIDER_DOCUMENT_BYTES, false)
            .map_err(|_| NativeOperationFailure::new("remote_provider_manifest_input_rejected"))?;
        selected_bytes
    };

    #[cfg(any(target_os = "android", unix))]
    let anchor = RemoteProviderAnchor::from_selected_manifest(selected_bytes.as_slice())?;
    #[cfg(any(target_os = "android", unix))]
    let deadline = ProviderFeedDeadline::after(PROVIDER_FEED_TOTAL_TIMEOUT);
    #[cfg(any(target_os = "android", unix))]
    let operation_permit = permit.clone();
    #[cfg(any(target_os = "android", unix))]
    let network_anchor = anchor.clone();
    #[cfg(any(target_os = "android", unix))]
    let inspection = tauri::async_runtime::spawn_blocking(move || {
        let operation = RemoteProviderOperation::begin(
            network_anchor.clone(),
            deadline.remaining()?,
            &operation_permit,
        )?;
        let (manifest, _, status, negotiation) =
            verified_remote_provider_handshake(&operation, deadline)?;
        Ok::<_, NativeOperationFailure>(ProviderInspectionSnapshot {
            schema: PROVIDER_INSPECTION_SCHEMA,
            binding: binding_snapshot(
                manifest.snapshot(),
                network_anchor.endpoint_origin(),
                Some(&negotiation),
                Some(&status),
                None,
            ),
            remote_trust: Some(remote_provider_trust_snapshot(&network_anchor)),
            warning: REMOTE_PROVIDER_INSPECTION_WARNING,
        })
    })
    .await
    .map_err(|_| NativeOperationFailure::new("remote_provider_transport_unavailable"))??;
    #[cfg(any(target_os = "android", unix))]
    state.replace(anchor)?;
    #[cfg(any(target_os = "android", unix))]
    Ok(Some(inspection))
}

#[tauri::command]
async fn inspect_provider_comparison(
    app: tauri::AppHandle,
) -> Result<Option<community_disclosure::ProviderComparisonSnapshot>, NativeOperationFailure> {
    #[cfg(not(unix))]
    {
        let _ = app;
        Err(NativeOperationFailure::new(
            "provider_comparison_input_rejected",
        ))
    }
    #[cfg(unix)]
    {
        let Some(left_selection) = app
            .dialog()
            .file()
            .set_title("Choose the first signed provider manifest")
            .add_filter("Signed provider manifest", &["json"])
            .blocking_pick_file()
        else {
            return Ok(None);
        };
        let Some(right_selection) = app
            .dialog()
            .file()
            .set_title("Choose the second signed provider manifest")
            .add_filter("Signed provider manifest", &["json"])
            .blocking_pick_file()
        else {
            return Ok(None);
        };
        let left_manifest_path = left_selection
            .into_path()
            .map_err(|_| NativeOperationFailure::new("provider_comparison_input_rejected"))?;
        let right_manifest_path = right_selection
            .into_path()
            .map_err(|_| NativeOperationFailure::new("provider_comparison_input_rejected"))?;
        community_disclosure::inspect_provider_comparison_inner(
            &left_manifest_path,
            &right_manifest_path,
        )
        .map(Some)
    }
}

#[tauri::command]
async fn inspect_community_disclosure(
    app: tauri::AppHandle,
) -> Result<Option<community_disclosure::CommunityDisclosureSnapshot>, NativeOperationFailure> {
    #[cfg(not(unix))]
    {
        let _ = app;
        Err(NativeOperationFailure::new(
            "community_disclosure_input_rejected",
        ))
    }
    #[cfg(unix)]
    {
        let Some(rules_selection) = app
            .dialog()
            .file()
            .set_title("Choose the public draft community rules")
            .add_filter("Public rules text", &["md", "txt"])
            .blocking_pick_file()
        else {
            return Ok(None);
        };
        let Some(primary_selection) = app
            .dialog()
            .file()
            .set_title("Choose the primary provider's signed manifest")
            .add_filter("Signed provider manifest", &["json"])
            .blocking_pick_file()
        else {
            return Ok(None);
        };
        let Some(secondary_selection) = app
            .dialog()
            .file()
            .set_title("Choose the secondary provider's signed manifest")
            .add_filter("Signed provider manifest", &["json"])
            .blocking_pick_file()
        else {
            return Ok(None);
        };
        let rules_path = rules_selection
            .into_path()
            .map_err(|_| NativeOperationFailure::new("community_disclosure_input_rejected"))?;
        let primary_manifest_path = primary_selection
            .into_path()
            .map_err(|_| NativeOperationFailure::new("community_disclosure_input_rejected"))?;
        let secondary_manifest_path = secondary_selection
            .into_path()
            .map_err(|_| NativeOperationFailure::new("community_disclosure_input_rejected"))?;
        community_disclosure::inspect_community_disclosure_inner(
            &rules_path,
            &primary_manifest_path,
            &secondary_manifest_path,
        )
        .map(Some)
    }
}

#[derive(Clone, Copy)]
struct ProviderFeedDeadline {
    expires_at: Instant,
}

impl ProviderFeedDeadline {
    fn after(duration: Duration) -> Self {
        Self {
            expires_at: Instant::now() + duration,
        }
    }

    fn remaining(self) -> Result<Duration, NativeOperationFailure> {
        self.expires_at
            .checked_duration_since(Instant::now())
            .filter(|remaining| !remaining.is_zero())
            .ok_or_else(|| NativeOperationFailure::new("provider_feed_deadline_exceeded"))
    }
}

fn provider_feed_request_failure(
    deadline: ProviderFeedDeadline,
    fallback_code: &'static str,
) -> NativeOperationFailure {
    deadline
        .remaining()
        .err()
        .unwrap_or_else(|| NativeOperationFailure::new(fallback_code))
}

fn fetch_provider_feed_event(
    client: &reqwest::blocking::Client,
    endpoint_origin: &str,
    event_id: Digest32,
    deadline: ProviderFeedDeadline,
) -> Result<Vec<u8>, NativeOperationFailure> {
    let route = format!("/v0/events/{event_id}");
    let response = bounded_provider_request_with_timeout(
        client,
        endpoint_origin,
        reqwest::Method::GET,
        &route,
        None,
        ProviderRequestMedia {
            accept: "application/ion-event+cbor",
            content_type: None,
        },
        MAX_EVENT_BYTES,
        Some(deadline.remaining()?),
    )
    .map_err(|_| provider_feed_request_failure(deadline, "provider_feed_event_unavailable"))?;
    if response.status != 200
        || response.media_type.as_deref() != Some("application/ion-event+cbor")
        || response.body.is_empty()
        || event_id_from_complete_bytes(&response.body) != Some(event_id)
    {
        return Err(NativeOperationFailure::new("provider_feed_event_rejected"));
    }
    Ok(response.body)
}

fn fetch_provider_feed_receipt(
    client: &reqwest::blocking::Client,
    endpoint_origin: &str,
    event_id: Digest32,
    byte_length: usize,
    manifest: &VerifiedProviderManifest,
    deadline: ProviderFeedDeadline,
) -> Result<RelayReceiptSnapshot, NativeOperationFailure> {
    let route = format!("/v0/events/{event_id}/receipt");
    let response = bounded_provider_request_with_timeout(
        client,
        endpoint_origin,
        reqwest::Method::GET,
        &route,
        None,
        ProviderRequestMedia {
            accept: "application/json",
            content_type: None,
        },
        MAX_PROVIDER_DOCUMENT_BYTES,
        Some(deadline.remaining()?),
    )
    .map_err(|_| provider_feed_request_failure(deadline, "provider_feed_receipt_unavailable"))?;
    if response.status != 200 || response.media_type.as_deref() != Some("application/json") {
        return Err(NativeOperationFailure::new(
            "provider_feed_receipt_unavailable",
        ));
    }
    verify_relay_receipt(&response.body, manifest, event_id, byte_length)
        .map_err(|_| NativeOperationFailure::new("provider_feed_receipt_rejected"))
}

fn admit_provider_feed_event(
    exact_events: &mut BTreeMap<Digest32, Vec<u8>>,
    total_event_bytes: &mut usize,
    event_id: Digest32,
    bytes: Vec<u8>,
) -> Result<(), NativeOperationFailure> {
    if let Some(existing) = exact_events.get(&event_id) {
        if existing != &bytes {
            return Err(NativeOperationFailure::new("provider_feed_event_rejected"));
        }
        return Ok(());
    }
    if exact_events.len() >= MAX_PROVIDER_FEED_EVIDENCE_EVENTS {
        return Err(NativeOperationFailure::new(
            "provider_feed_evidence_bound_exceeded",
        ));
    }
    *total_event_bytes = total_event_bytes
        .checked_add(bytes.len())
        .filter(|total| *total <= MAX_PROVIDER_FEED_EVIDENCE_BYTES)
        .ok_or_else(|| NativeOperationFailure::new("provider_feed_evidence_bound_exceeded"))?;
    exact_events.insert(event_id, bytes);
    Ok(())
}

fn load_provider_feed_inner(
    endpoint_origin: String,
    before_observed_at_ms: Option<u64>,
    before_event_id: Option<String>,
) -> Result<ProviderFeedSnapshot, NativeOperationFailure> {
    load_provider_feed_inner_with_timeout(
        endpoint_origin,
        before_observed_at_ms,
        before_event_id,
        PROVIDER_FEED_TOTAL_TIMEOUT,
    )
}

fn load_provider_feed_inner_with_timeout(
    endpoint_origin: String,
    before_observed_at_ms: Option<u64>,
    before_event_id: Option<String>,
    total_timeout: Duration,
) -> Result<ProviderFeedSnapshot, NativeOperationFailure> {
    let deadline = ProviderFeedDeadline::after(total_timeout);
    let endpoint_origin = validate_loopback_provider_origin(&endpoint_origin)?;
    let cursor = parse_provider_feed_cursor(before_observed_at_ms, before_event_id)?;
    let client = provider_http_client()?;
    let (manifest, _, _, _) =
        verified_provider_handshake_with_client(&client, &endpoint_origin, None, None, |bytes| {
            verify_provider_manifest(bytes, &endpoint_origin)
                .map_err(|_| NativeOperationFailure::new("provider_manifest_rejected"))
        })?;
    load_provider_feed_with_verified_session(
        endpoint_origin,
        cursor,
        deadline,
        &client,
        manifest,
        PROVIDER_FEED_WARNING,
    )
}

fn parse_provider_feed_cursor(
    before_observed_at_ms: Option<u64>,
    before_event_id: Option<String>,
) -> Result<Option<(u64, String, Digest32)>, NativeOperationFailure> {
    Ok(match (before_observed_at_ms, before_event_id) {
        (None, None) => None,
        (Some(observed_at_ms), Some(event_id)) if observed_at_ms <= MAX_SAFE_UINT => {
            let parsed = parse_digest32_with_code(&event_id, "provider_feed_cursor_rejected")?;
            if parsed.to_string() != event_id {
                return Err(NativeOperationFailure::new("provider_feed_cursor_rejected"));
            }
            Some((observed_at_ms, event_id, parsed))
        }
        _ => {
            return Err(NativeOperationFailure::new("provider_feed_cursor_rejected"));
        }
    })
}

fn load_provider_feed_with_verified_session(
    endpoint_origin: String,
    cursor: Option<(u64, String, Digest32)>,
    deadline: ProviderFeedDeadline,
    client: &reqwest::blocking::Client,
    manifest: VerifiedProviderManifest,
    warning: &'static str,
) -> Result<ProviderFeedSnapshot, NativeOperationFailure> {
    deadline.remaining()?;
    if !manifest.supports_capabilities(&["indexing", "serving"]) {
        return Err(NativeOperationFailure::new(
            "provider_feed_capability_unavailable",
        ));
    }
    let page_route = cursor.as_ref().map_or_else(
        || format!("/v0/index/chronological?limit={PROVIDER_FEED_PAGE_LIMIT}"),
        |(observed_at_ms, event_id, _)| {
            format!(
                "/v0/index/chronological?limit={PROVIDER_FEED_PAGE_LIMIT}&before_observed_at_ms={observed_at_ms}&before_event_id={event_id}"
            )
        },
    );
    let page_response = bounded_provider_request_with_timeout(
        client,
        &endpoint_origin,
        reqwest::Method::GET,
        &page_route,
        None,
        ProviderRequestMedia {
            accept: "application/json",
            content_type: None,
        },
        MAX_PROVIDER_DOCUMENT_BYTES,
        Some(deadline.remaining()?),
    )
    .map_err(|_| provider_feed_request_failure(deadline, "provider_feed_unavailable"))?;
    if page_response.status != 200
        || page_response.media_type.as_deref() != Some("application/json")
    {
        return Err(NativeOperationFailure::new("provider_feed_unavailable"));
    }
    let page = verify_provider_chronological_page(
        &page_response.body,
        &manifest,
        PROVIDER_FEED_PAGE_LIMIT,
        cursor
            .as_ref()
            .map(|(observed_at_ms, _, event_id)| (*observed_at_ms, *event_id)),
    )
    .map_err(|_| NativeOperationFailure::new("provider_feed_page_rejected"))?;

    let mut exact_events: BTreeMap<Digest32, Vec<u8>> = BTreeMap::new();
    let mut identity_event_ids: BTreeMap<Digest32, Vec<Digest32>> = BTreeMap::new();
    let mut total_event_bytes = 0_usize;
    let mut total_index_bytes = 0_usize;
    let mut items = Vec::with_capacity(page.items.len());

    for indexed in &page.items {
        deadline.remaining()?;
        let event_id = parse_digest32_with_code(&indexed.event_id, "provider_feed_page_rejected")?;
        if !exact_events.contains_key(&event_id) {
            let bytes = fetch_provider_feed_event(client, &endpoint_origin, event_id, deadline)?;
            admit_provider_feed_event(&mut exact_events, &mut total_event_bytes, event_id, bytes)?;
        }
        let target_bytes = exact_events
            .get(&event_id)
            .ok_or_else(|| NativeOperationFailure::new("provider_feed_event_rejected"))?;
        if target_bytes.len() != indexed.receipt.byte_length() {
            return Err(NativeOperationFailure::new(
                "provider_feed_receipt_event_mismatch",
            ));
        }
        let receipt = fetch_provider_feed_receipt(
            client,
            &endpoint_origin,
            event_id,
            target_bytes.len(),
            &manifest,
            deadline,
        )?;
        if receipt != indexed.receipt {
            return Err(NativeOperationFailure::new(
                "provider_feed_receipt_rejected",
            ));
        }
        let identity_id = inspect_provider_feed_target_identity(target_bytes, event_id)
            .map_err(|_| NativeOperationFailure::new("provider_feed_event_rejected"))?;

        if let std::collections::btree_map::Entry::Vacant(entry) =
            identity_event_ids.entry(identity_id)
        {
            let identity_route = format!("/v0/identities/{identity_id}/events");
            let response = bounded_provider_request_with_timeout(
                client,
                &endpoint_origin,
                reqwest::Method::GET,
                &identity_route,
                None,
                ProviderRequestMedia {
                    accept: "application/json",
                    content_type: None,
                },
                MAX_PROVIDER_IDENTITY_INDEX_BYTES,
                Some(deadline.remaining()?),
            )
            .map_err(|_| {
                provider_feed_request_failure(deadline, "provider_feed_identity_index_unavailable")
            })?;
            if response.status != 200 || response.media_type.as_deref() != Some("application/json")
            {
                return Err(NativeOperationFailure::new(
                    "provider_feed_identity_index_unavailable",
                ));
            }
            total_index_bytes = total_index_bytes
                .checked_add(response.body.len())
                .filter(|total| *total <= MAX_PROVIDER_FEED_INDEX_BYTES)
                .ok_or_else(|| {
                    NativeOperationFailure::new("provider_feed_evidence_bound_exceeded")
                })?;
            let index = verify_provider_identity_event_index(&response.body, identity_id).map_err(
                |_| NativeOperationFailure::new("provider_feed_identity_index_rejected"),
            )?;
            let ids = index.event_ids().to_vec();
            if !ids.contains(&event_id) {
                return Err(NativeOperationFailure::new(
                    "provider_feed_identity_index_rejected",
                ));
            }
            for identity_event_id in &ids {
                deadline.remaining()?;
                if exact_events.contains_key(identity_event_id) {
                    continue;
                }
                let bytes = fetch_provider_feed_event(
                    client,
                    &endpoint_origin,
                    *identity_event_id,
                    deadline,
                )?;
                admit_provider_feed_event(
                    &mut exact_events,
                    &mut total_event_bytes,
                    *identity_event_id,
                    bytes,
                )?;
            }
            entry.insert(ids);
        }
        let identity_evidence = identity_event_ids
            .get(&identity_id)
            .ok_or_else(|| NativeOperationFailure::new("provider_feed_evidence_rejected"))?
            .iter()
            .map(|identity_event_id| {
                exact_events
                    .get(identity_event_id)
                    .cloned()
                    .ok_or_else(|| NativeOperationFailure::new("provider_feed_evidence_rejected"))
            })
            .collect::<Result<Vec<_>, _>>()?;
        let target_bytes = exact_events
            .get(&event_id)
            .ok_or_else(|| NativeOperationFailure::new("provider_feed_evidence_rejected"))?;
        deadline.remaining()?;
        items.push(
            reconstruct_provider_feed_item(target_bytes, &identity_evidence, &receipt)
                .map_err(|_| NativeOperationFailure::new("provider_feed_evidence_rejected"))?,
        );
    }

    deadline.remaining()?;
    let manifest_snapshot = manifest.snapshot();
    Ok(ProviderFeedSnapshot {
        schema: PROVIDER_FEED_SCHEMA,
        provider_id: page.provider_id,
        provider_manifest_id: page.provider_manifest_id,
        operator_label: manifest_snapshot.operator_label.clone(),
        operator_identity: manifest_snapshot.operator_identity.clone(),
        endpoint_origin,
        order: page.order,
        state: if items.is_empty() {
            ProviderFeedState::Empty
        } else {
            ProviderFeedState::Current
        },
        items,
        next_before: page.next_before.map(|cursor| ProviderFeedCursorSnapshot {
            observed_at_ms: cursor.observed_at_ms,
            event_id: cursor.event_id,
        }),
        limitations: page.limitations,
        warning,
    })
}

fn diagnostic_name(value: DiagnosticState) -> &'static str {
    match value {
        DiagnosticState::Invalid => "invalid",
        DiagnosticState::Conflicting => "conflicting",
        DiagnosticState::Unsupported => "unsupported",
        DiagnosticState::Unobserved => "unobserved",
        DiagnosticState::Unverified => "unverified",
        DiagnosticState::ValidNonAuthoritative => "valid_non_authoritative",
        DiagnosticState::AuthoritativeWithinScope => "authoritative_within_scope",
    }
}

fn provider_publication_state_name(value: ProviderFeedPublicationState) -> &'static str {
    match value {
        ProviderFeedPublicationState::Current => "current",
        ProviderFeedPublicationState::Superseded => "superseded",
        ProviderFeedPublicationState::Retracted => "retracted",
        ProviderFeedPublicationState::Conflicting => "conflicting",
        ProviderFeedPublicationState::Unverified => "unverified",
        ProviderFeedPublicationState::Unsupported => "unsupported",
        ProviderFeedPublicationState::ValidNonAuthoritative => "valid_non_authoritative",
    }
}

fn digest_provider_projection(
    projection: &ProviderFeedItemSnapshot,
) -> Result<String, NativeOperationFailure> {
    let canonical = serde_json::to_vec(projection)
        .map_err(|_| NativeOperationFailure::new("provider_feed_evidence_rejected"))?;
    let mut hasher = Sha256::new();
    hasher.update(b"ion:community-client:provider-projection:v0\0");
    hasher.update(canonical);
    Ok(Digest32::new(hasher.finalize().into()).to_string())
}

fn project_fresh_selected_provider_target(
    client: &reqwest::blocking::Client,
    target: &ProviderDeliveryTargetFile,
    manifest: &ion_client_engine::VerifiedProviderManifest,
    exact: &ProviderSubmissionEvent,
    receipt: &StoredRelayReceipt,
    deadline: ProviderFeedDeadline,
    cancellation: Option<&dyn Fn() -> bool>,
) -> Result<ProviderFeedItemSnapshot, NativeOperationFailure> {
    ensure_offline_sync_not_cancelled(cancellation)?;
    if !manifest.supports_capabilities(&["indexing", "serving"])
        || exact.event_id.to_string() != target.target_event_id
    {
        return Err(NativeOperationFailure::new(
            "provider_feed_capability_unavailable",
        ));
    }
    let verified_receipt = verify_relay_receipt(
        &stored_receipt_bytes(receipt)?,
        manifest,
        exact.event_id,
        exact.bytes.len(),
    )
    .map_err(|_| NativeOperationFailure::new("provider_feed_receipt_event_mismatch"))?;
    let identity_id = inspect_provider_feed_target_identity(&exact.bytes, exact.event_id)
        .map_err(|_| NativeOperationFailure::new("provider_feed_event_rejected"))?;
    if identity_id.to_string() != target.identity_id {
        return Err(NativeOperationFailure::new(
            "provider_feed_evidence_rejected",
        ));
    }

    let mut exact_events = BTreeMap::new();
    let mut total_event_bytes = 0_usize;
    admit_provider_feed_event(
        &mut exact_events,
        &mut total_event_bytes,
        exact.event_id,
        exact.bytes.clone(),
    )?;
    let identity_route = format!("/v0/identities/{identity_id}/events");
    let response = bounded_provider_request_with_timeout(
        client,
        &target.endpoint_origin,
        reqwest::Method::GET,
        &identity_route,
        None,
        ProviderRequestMedia {
            accept: "application/json",
            content_type: None,
        },
        MAX_PROVIDER_IDENTITY_INDEX_BYTES,
        Some(deadline.remaining()?),
    )
    .map_err(|_| {
        provider_feed_request_failure(deadline, "provider_feed_identity_index_unavailable")
    })?;
    if response.status != 200
        || response.media_type.as_deref() != Some("application/json")
        || response.body.len() > MAX_PROVIDER_FEED_INDEX_BYTES
    {
        return Err(NativeOperationFailure::new(
            "provider_feed_identity_index_unavailable",
        ));
    }
    let index = verify_provider_identity_event_index(&response.body, identity_id)
        .map_err(|_| NativeOperationFailure::new("provider_feed_identity_index_rejected"))?;
    let identity_event_ids = index.event_ids();
    if identity_event_ids.len() > MAX_PROVIDER_FEED_EVIDENCE_EVENTS
        || !identity_event_ids.contains(&exact.event_id)
    {
        return Err(NativeOperationFailure::new(
            "provider_feed_identity_index_rejected",
        ));
    }
    for identity_event_id in identity_event_ids {
        ensure_offline_sync_not_cancelled(cancellation)?;
        deadline.remaining()?;
        if exact_events.contains_key(identity_event_id) {
            continue;
        }
        let bytes = fetch_provider_feed_event(
            client,
            &target.endpoint_origin,
            *identity_event_id,
            deadline,
        )?;
        admit_provider_feed_event(
            &mut exact_events,
            &mut total_event_bytes,
            *identity_event_id,
            bytes,
        )?;
    }
    let identity_evidence = identity_event_ids
        .iter()
        .map(|event_id| {
            exact_events
                .get(event_id)
                .cloned()
                .ok_or_else(|| NativeOperationFailure::new("provider_feed_evidence_rejected"))
        })
        .collect::<Result<Vec<_>, _>>()?;
    ensure_offline_sync_not_cancelled(cancellation)?;
    let projection =
        reconstruct_provider_feed_item(&exact.bytes, &identity_evidence, &verified_receipt)
            .map_err(|_| NativeOperationFailure::new("provider_feed_evidence_rejected"))?;
    if projection.event_id != target.target_event_id
        || projection.identity_id != target.identity_id
        || projection.observed.provider_id != target.provider_id
    {
        return Err(NativeOperationFailure::new(
            "provider_feed_evidence_rejected",
        ));
    }
    Ok(projection)
}

fn append_provider_projection(
    target_path: &Path,
    target: &mut ProviderDeliveryTargetFile,
    exact: &ProviderSubmissionEvent,
    projection: &ProviderFeedItemSnapshot,
) -> Result<(), NativeOperationFailure> {
    let projection_digest = digest_provider_projection(projection)?;
    if target
        .provider_projection_history
        .last()
        .is_some_and(|entry| entry.projection_digest == projection_digest)
    {
        return Ok(());
    }
    if target.provider_projection_history.len() >= MAX_PROVIDER_PROJECTION_HISTORY {
        return Err(NativeOperationFailure::new(
            "provider_delivery_history_exhausted",
        ));
    }
    target
        .provider_projection_history
        .push(ProviderProjectionHistoryFile {
            observed_at_ms: authored_now()?,
            target_event_id: target.target_event_id.clone(),
            exact_retrieval_digest: vault_sha256(&exact.bytes),
            projection_digest,
            evidence_set_digest: projection.evidence.evidence_set_digest.clone(),
            publication_state: provider_publication_state_name(projection.publication_state)
                .to_owned(),
            conflict_event_ids: projection.evidence.conflict_event_ids.clone(),
            diagnostics: projection
                .diagnostics
                .iter()
                .copied()
                .map(diagnostic_name)
                .map(str::to_owned)
                .collect(),
            omission_claim: projection.evidence.omission_claim.to_owned(),
        });
    persist_delivery_target(target_path, target, false)
}

fn projection_is_conflicting(projection: &ProviderFeedItemSnapshot) -> bool {
    projection.publication_state == ProviderFeedPublicationState::Conflicting
        || projection
            .diagnostics
            .contains(&DiagnosticState::Conflicting)
        || !projection.evidence.conflict_event_ids.is_empty()
}

fn provider_projection_temporarily_unavailable(code: &str) -> bool {
    matches!(
        code,
        "provider_feed_capability_unavailable"
            | "provider_feed_identity_index_unavailable"
            | "provider_feed_event_unavailable"
            | "provider_feed_deadline_exceeded"
    )
}

fn project_fresh_target_if_observed(
    client: &reqwest::blocking::Client,
    target_path: &Path,
    target: &mut ProviderDeliveryTargetFile,
    manifest: &ion_client_engine::VerifiedProviderManifest,
    chain: &[ProviderSubmissionEvent],
    observations: &FreshProviderObservations,
    cancellation: Option<&dyn Fn() -> bool>,
) -> Result<Option<ProviderFeedItemSnapshot>, NativeOperationFailure> {
    if !observations.event_ids.contains(&target.target_event_id) {
        return Ok(None);
    }
    if !manifest.supports_capabilities(&["indexing", "serving"]) {
        return Ok(None);
    }
    let exact = chain
        .iter()
        .find(|event| event.event_id.to_string() == target.target_event_id)
        .ok_or_else(|| NativeOperationFailure::new("provider_delivery_recovery_required"))?;
    let receipt = target
        .events
        .iter()
        .find(|event| event.event_id == target.target_event_id)
        .and_then(|event| event.receipt.as_ref())
        .ok_or_else(|| NativeOperationFailure::new("provider_delivery_recovery_required"))?;
    let projection = match project_fresh_selected_provider_target(
        client,
        target,
        manifest,
        exact,
        receipt,
        ProviderFeedDeadline::after(PROVIDER_FEED_TOTAL_TIMEOUT),
        cancellation,
    ) {
        Ok(projection) => projection,
        Err(error) if provider_projection_temporarily_unavailable(error.code) => {
            return Ok(None);
        }
        Err(error) => return Err(error),
    };
    append_provider_projection(target_path, target, exact, &projection)?;
    Ok(Some(projection))
}

fn ensure_offline_sync_not_cancelled(
    cancellation: Option<&dyn Fn() -> bool>,
) -> Result<(), NativeOperationFailure> {
    if cancellation.is_some_and(|cancelled| cancelled()) {
        return Err(NativeOperationFailure::new("offline_sync_paused"));
    }
    Ok(())
}

#[tauri::command]
fn load_provider_feed(
    endpoint_origin: String,
    before_observed_at_ms: Option<u64>,
    before_event_id: Option<String>,
) -> Result<ProviderFeedSnapshot, NativeOperationFailure> {
    load_provider_feed_inner(endpoint_origin, before_observed_at_ms, before_event_id)
}

fn load_remote_provider_feed_inner(
    anchor: RemoteProviderAnchor,
    permit: RemoteProviderOperationPermit,
    before_observed_at_ms: Option<u64>,
    before_event_id: Option<String>,
    deadline: ProviderFeedDeadline,
) -> Result<ProviderFeedSnapshot, NativeOperationFailure> {
    let cursor = parse_provider_feed_cursor(before_observed_at_ms, before_event_id)?;
    let endpoint_origin = anchor.endpoint_origin().to_owned();
    let operation = RemoteProviderOperation::begin(anchor, deadline.remaining()?, &permit)?;
    let (manifest, _, _, _) = verified_remote_provider_handshake(&operation, deadline)?;
    load_provider_feed_with_verified_session(
        endpoint_origin,
        cursor,
        deadline,
        operation.client(),
        manifest,
        REMOTE_PROVIDER_FEED_WARNING,
    )
}

#[tauri::command]
async fn load_remote_provider_feed(
    state: tauri::State<'_, RemoteProviderState>,
    before_observed_at_ms: Option<u64>,
    before_event_id: Option<String>,
) -> Result<ProviderFeedSnapshot, NativeOperationFailure> {
    let permit = state.begin_operation()?;
    let anchor = state.selected()?;
    let deadline = ProviderFeedDeadline::after(PROVIDER_FEED_TOTAL_TIMEOUT);
    tauri::async_runtime::spawn_blocking(move || {
        load_remote_provider_feed_inner(
            anchor,
            permit,
            before_observed_at_ms,
            before_event_id,
            deadline,
        )
    })
    .await
    .map_err(|_| NativeOperationFailure::new("remote_provider_transport_unavailable"))?
}

fn require_provider_write_status(
    status: &ProviderStatusSnapshot,
) -> Result<(), NativeOperationFailure> {
    if !status.ready || !status.accepting_writes {
        return Err(NativeOperationFailure::new("provider_status_not_writable"));
    }
    // The Preview client only exercises the explicit admission-bearing write
    // contract. It will not send bearer material to a route whose signed
    // status says that material is unnecessary.
    if !status.admission_required {
        return Err(NativeOperationFailure::new(
            "provider_admission_not_required",
        ));
    }
    Ok(())
}

#[cfg(unix)]
fn provider_admission_permissions_restrictive(metadata: &Metadata) -> bool {
    credential_permissions_restrictive(metadata)
}

// This slice has no reviewed Windows ACL/keychain equivalent yet. Failing
// closed is more honest than treating an ordinary readable file as private.
#[cfg(not(unix))]
const fn provider_admission_permissions_restrictive(_metadata: &Metadata) -> bool {
    false
}

fn verified_provider_admission_file(
    path: &Path,
    manifest: &ion_client_engine::VerifiedProviderManifest,
    identity_id: &str,
    required_route: &'static str,
) -> Result<VerifiedProviderAdmission, NativeOperationFailure> {
    let (bytes, metadata) = read_checked_input(path, MAX_PROVIDER_DOCUMENT_BYTES, false)
        .map_err(|_| NativeOperationFailure::new("provider_admission_input_rejected"))?;
    if !provider_admission_permissions_restrictive(&metadata) {
        return Err(NativeOperationFailure::new(
            "provider_admission_input_rejected",
        ));
    }
    let identity_id = parse_digest32_with_code(identity_id, "provider_admission_rejected")?;
    verify_provider_admission(
        &bytes,
        manifest,
        identity_id,
        required_route,
        authored_now()?,
    )
    .map_err(|_| NativeOperationFailure::new("provider_admission_rejected"))
}

fn provider_admission_header(
    admission: &VerifiedProviderAdmission,
) -> Result<reqwest::header::HeaderValue, NativeOperationFailure> {
    let mut value =
        reqwest::header::HeaderValue::from_bytes(admission.authorization_header_value().as_bytes())
            .map_err(|_| NativeOperationFailure::new("provider_admission_rejected"))?;
    value.set_sensitive(true);
    Ok(value)
}

fn require_provider_status_current(
    status: &ProviderStatusSnapshot,
) -> Result<(), NativeOperationFailure> {
    if authored_now()? >= status.expires_at_ms {
        return Err(NativeOperationFailure::new("provider_status_rejected"));
    }
    Ok(())
}

fn require_provider_write_evidence_current(
    status: &ProviderStatusSnapshot,
    admission: &ProviderAdmissionSnapshot,
) -> Result<(), NativeOperationFailure> {
    let now_ms = authored_now()?;
    require_provider_status_current(status)?;
    if now_ms < admission.not_before_ms || now_ms >= admission.expires_at_ms {
        return Err(NativeOperationFailure::new("provider_admission_rejected"));
    }
    Ok(())
}

fn verify_and_select_provider_inner(
    vault_path: String,
    credential_path: String,
    event_id: String,
    endpoint_origin: String,
) -> Result<ProviderDeliverySnapshot, NativeOperationFailure> {
    let vault_path = PathBuf::from(vault_path);
    let credential_path = PathBuf::from(credential_path);
    let _write_lock = VaultWriteLock::acquire(&vault_path)?;
    verify_and_select_provider_locked(
        &vault_path,
        &credential_path,
        event_id,
        endpoint_origin,
        None,
    )
}

fn verify_and_select_provider_locked(
    vault_path: &Path,
    credential_path: &Path,
    event_id: String,
    endpoint_origin: String,
    expected_binding: Option<(&str, &str)>,
) -> Result<ProviderDeliverySnapshot, NativeOperationFailure> {
    let endpoint_origin = validate_loopback_provider_origin(&endpoint_origin)?;
    let (session, delivery_path, queue) = open_delivery_context(vault_path, credential_path)?;
    let chain = submission_chain_for_queued_target(&session, &queue, &event_id)?;
    let media_entries = read_local_media_store(&local_media_path(vault_path)?, &session)?;
    let queued_manifest = queue
        .iter()
        .find(|entry| entry.event_id == event_id)
        .and_then(|entry| entry.image_manifest_id.as_deref());
    let media = match queued_manifest {
        Some(manifest_id) => Some(
            media_entries
                .iter()
                .find(|entry| {
                    entry.snapshot.target_event_id == event_id
                        && entry.snapshot.manifest_event_id == manifest_id
                })
                .ok_or_else(|| NativeOperationFailure::new("committed_media_recovery_required"))?,
        ),
        None => None,
    };
    let (manifest, manifest_bytes, status, negotiation) =
        verified_provider_handshake(&endpoint_origin, expected_binding)?;
    require_chain_within_provider_event_limit(&chain, manifest.snapshot())?;
    let media_exceeds_manifest = media.is_some_and(|media| {
        !manifest.supports_capabilities(&["blob"])
            || usize::try_from(media.snapshot.blob.byte_length)
                .ok()
                .is_none_or(|length| length > manifest.snapshot().quotas.max_blob_bytes)
    });
    if media_exceeds_manifest {
        return Err(NativeOperationFailure::new(
            "provider_manifest_blob_limit_exceeded",
        ));
    }
    let provider_id = manifest.provider_id().to_string();
    let manifest_id = manifest.manifest_id().to_string();

    let existing_targets = match fs::symlink_metadata(&delivery_path) {
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            initialize_delivery_root(&delivery_path, &session.snapshot().identity_id)?;
            Vec::new()
        }
        Ok(_) => read_delivery_targets(&delivery_path, &session, &queue)?,
        Err(_) => {
            return Err(NativeOperationFailure::new(
                "provider_delivery_recovery_required",
            ));
        }
    };
    let root_path = delivery_path.join("delivery.json");
    let mut delivery_root = read_delivery_root_file(&root_path, &session.snapshot().identity_id)?;
    let history_changed = advance_provider_manifest_history(
        &mut delivery_root,
        &provider_manifest_history_entry(manifest.snapshot()),
    )?;
    let target_name = provider_target_file_name(&event_id, &provider_id, &manifest_id)?;
    let target_path = delivery_path.join("targets").join(target_name);
    if let Some((_, target)) = existing_targets
        .iter()
        .find(|(path, _)| path == &target_path)
    {
        return Ok(delivery_snapshot(
            target,
            manifest.snapshot(),
            Some(&negotiation),
            Some(&status),
            None,
            None,
        ));
    }
    if fs::symlink_metadata(&target_path).is_ok() {
        return Err(NativeOperationFailure::new(
            "provider_delivery_recovery_required",
        ));
    }
    // Persist the signed-manifest high-water history before the per-target
    // binding. A crash may leave a harmless history entry without a target,
    // but never a newer target whose removal permits an older manifest.
    if history_changed {
        persist_delivery_root(&root_path, &delivery_root)?;
    }
    let target = ProviderDeliveryTargetFile {
        schema_version: PROVIDER_DELIVERY_SCHEMA.to_owned(),
        identity_id: session.snapshot().identity_id.clone(),
        target_event_id: event_id,
        endpoint_origin,
        provider_id,
        manifest_id,
        manifest_hex: delivery_lower_hex(&manifest_bytes),
        blob: media.map(|entry| ProviderDeliveryBlobFile {
            blob_digest: entry.snapshot.blob.sha256.clone(),
            byte_length: entry.snapshot.blob.byte_length,
            state: BLOB_STATE_LOCAL.to_owned(),
            attempt_count: 0,
            http_status: None,
            refusal_code: None,
            retryable: false,
            refusal_history: Vec::new(),
        }),
        events: chain
            .iter()
            .map(|event| ProviderDeliveryEventFile {
                event_id: event.event_id.to_string(),
                predecessor_event_id: event.predecessor_event_id.map(|value| value.to_string()),
                byte_length: event.bytes.len(),
                state: DELIVERY_STATE_QUEUED.to_owned(),
                attempt_count: 0,
                http_status: None,
                refusal_code: None,
                retryable: false,
                receipt: None,
                refusal_history: Vec::new(),
            })
            .collect(),
        provider_projection_history: Vec::new(),
        offline_sync: None,
        warning: PROVIDER_DELIVERY_WARNING.to_owned(),
    };
    persist_delivery_target(&target_path, &target, true)?;
    let reopened = read_delivery_targets(&delivery_path, &session, &queue)?;
    let (_, stored) = reopened
        .iter()
        .find(|(path, _)| path == &target_path)
        .ok_or_else(|| NativeOperationFailure::new("provider_delivery_state_uncertain"))?;
    Ok(delivery_snapshot(
        stored,
        manifest.snapshot(),
        Some(&negotiation),
        Some(&status),
        None,
        None,
    ))
}

#[tauri::command]
fn verify_and_select_provider(
    vault_path: String,
    credential_path: String,
    event_id: String,
    endpoint_origin: String,
) -> Result<ProviderDeliverySnapshot, NativeOperationFailure> {
    verify_and_select_provider_inner(vault_path, credential_path, event_id, endpoint_origin)
}

fn inspect_provider_deliveries_inner(
    vault_path: String,
    credential_path: String,
) -> Result<ProviderDeliveryQueueSnapshot, NativeOperationFailure> {
    let vault_path = PathBuf::from(vault_path);
    let credential_path = PathBuf::from(credential_path);
    let _write_lock = VaultWriteLock::acquire(&vault_path)?;
    let (session, delivery_path, queue) = open_delivery_context(&vault_path, &credential_path)?;
    let targets = match fs::symlink_metadata(&delivery_path) {
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Vec::new(),
        Ok(_) => read_delivery_targets(&delivery_path, &session, &queue)?,
        Err(_) => {
            return Err(NativeOperationFailure::new(
                "provider_delivery_recovery_required",
            ));
        }
    };
    let media_entries = read_local_media_store(&local_media_path(&vault_path)?, &session)?;
    let mut entries = Vec::with_capacity(targets.len());
    for (path, target) in targets {
        let manifest = validate_delivery_target(&target, &path, &session, &queue, &media_entries)?;
        entries.push(delivery_snapshot(
            &target, &manifest, None, None, None, None,
        ));
    }
    Ok(ProviderDeliveryQueueSnapshot {
        schema: PROVIDER_DELIVERY_SCHEMA,
        identity_id: session.snapshot().identity_id.clone(),
        initialized: delivery_path.exists(),
        entries,
        warning: PROVIDER_DELIVERY_WARNING,
    })
}

#[tauri::command]
fn inspect_provider_deliveries(
    vault_path: String,
    credential_path: String,
) -> Result<ProviderDeliveryQueueSnapshot, NativeOperationFailure> {
    inspect_provider_deliveries_inner(vault_path, credential_path)
}

enum ProviderObservation {
    Verified(StoredRelayReceipt),
    Absent,
    Mismatch,
    Unknown(Option<u16>),
}

enum ProviderBlobObservation {
    Verified,
    Absent,
    Mismatch,
    Unknown(Option<u16>),
}

fn observe_provider_blob(
    client: &reqwest::blocking::Client,
    target: &ProviderDeliveryTargetFile,
    media: &LocalMediaEntry,
) -> ProviderBlobObservation {
    let route = format!("/v0/blobs/{}", media.snapshot.blob.sha256);
    let response = bounded_provider_request(
        client,
        &target.endpoint_origin,
        reqwest::Method::GET,
        &route,
        None,
        ProviderRequestMedia {
            accept: "application/octet-stream",
            content_type: None,
        },
        media.blob_bytes.len(),
    );
    let Ok(response) = response else {
        return ProviderBlobObservation::Unknown(None);
    };
    if response.status == 404 {
        return ProviderBlobObservation::Absent;
    }
    if response.status != 200 {
        return ProviderBlobObservation::Unknown(Some(response.status));
    }
    if response.media_type.as_deref() != Some("application/octet-stream")
        || verify_exact_provider_blob_retrieval(
            &response.body,
            &media.blob_bytes,
            parse_digest32_with_code(
                &media.snapshot.blob.sha256,
                "provider_delivery_recovery_required",
            )
            .expect("validated media digest"),
        )
        .is_err()
    {
        return ProviderBlobObservation::Mismatch;
    }
    ProviderBlobObservation::Verified
}

fn persist_blob_observation(
    target_path: &Path,
    target: &mut ProviderDeliveryTargetFile,
    observation: &ProviderBlobObservation,
) -> Result<bool, NativeOperationFailure> {
    let blob = target
        .blob
        .as_mut()
        .ok_or_else(|| NativeOperationFailure::new("provider_delivery_recovery_required"))?;
    let continue_submission = match observation {
        ProviderBlobObservation::Verified => {
            if blob.attempt_count > 0 {
                // Exact retrieval is intentionally response-only. The journal
                // retains only that an unsigned PUT response still requires a
                // fresh GET before any future event submission.
                blob.state = BLOB_STATE_RETRIEVAL_PENDING.to_owned();
                blob.http_status = Some(201);
                blob.refusal_code = None;
                blob.retryable = false;
                persist_delivery_target(target_path, target, false)?;
            }
            true
        }
        ProviderBlobObservation::Absent => true,
        ProviderBlobObservation::Mismatch => {
            blob.state = BLOB_STATE_MISMATCH.to_owned();
            blob.http_status = Some(200);
            blob.refusal_code = None;
            blob.retryable = false;
            persist_delivery_target(target_path, target, false)?;
            false
        }
        ProviderBlobObservation::Unknown(status) => {
            if blob.attempt_count > 0 {
                blob.state = BLOB_STATE_UNKNOWN.to_owned();
                blob.http_status = *status;
                blob.refusal_code = None;
                blob.retryable = false;
                persist_delivery_target(target_path, target, false)?;
            }
            false
        }
    };
    Ok(continue_submission)
}

fn append_provider_refusal(
    history: &mut Vec<ProviderRefusalHistoryFile>,
    attempt_count: u64,
    http_status: u16,
    refusal_code: &str,
) -> Result<(), NativeOperationFailure> {
    let observed_at_ms = authored_now()?;
    let next = ProviderRefusalHistoryFile {
        attempt_count,
        observed_at_ms,
        http_status,
        refusal_code: refusal_code.to_owned(),
        retryable: http_status == 429,
    };
    if history.len() >= MAX_PROVIDER_REFUSAL_HISTORY
        || history.last().is_some_and(|previous| {
            (previous.attempt_count, previous.observed_at_ms)
                >= (next.attempt_count, next.observed_at_ms)
        })
    {
        return Err(NativeOperationFailure::new(
            "provider_delivery_history_exhausted",
        ));
    }
    history.push(next);
    Ok(())
}

enum DeliveryWriteBudget<'a> {
    Unbounded,
    Session {
        attempts: &'a mut u64,
        cancelled: &'a dyn Fn() -> bool,
    },
}

impl DeliveryWriteBudget<'_> {
    fn checkpoint(&self) -> Result<(), NativeOperationFailure> {
        if matches!(self, Self::Session { cancelled, .. } if cancelled()) {
            return Err(NativeOperationFailure::new("offline_sync_paused"));
        }
        Ok(())
    }

    fn cancellation(&self) -> Option<&dyn Fn() -> bool> {
        match self {
            Self::Unbounded => None,
            Self::Session { cancelled, .. } => Some(*cancelled),
        }
    }

    fn reserve(&mut self) -> Result<(), NativeOperationFailure> {
        self.checkpoint()?;
        let Self::Session { attempts, .. } = self else {
            return Ok(());
        };
        if **attempts >= OFFLINE_SYNC_MAX_SESSION_WRITE_ATTEMPTS {
            return Err(NativeOperationFailure::new(
                "offline_sync_retry_budget_exhausted",
            ));
        }
        **attempts = attempts
            .checked_add(1)
            .ok_or_else(|| NativeOperationFailure::new("offline_sync_retry_budget_exhausted"))?;
        Ok(())
    }
}

fn submit_and_verify_provider_blob(
    client: &reqwest::blocking::Client,
    target_path: &Path,
    target: &mut ProviderDeliveryTargetFile,
    media: &LocalMediaEntry,
    status: &ProviderStatusSnapshot,
    admission: &VerifiedProviderAdmission,
    write_budget: &mut DeliveryWriteBudget<'_>,
) -> Result<bool, NativeOperationFailure> {
    write_budget.checkpoint()?;
    let observation = observe_provider_blob(client, target, media);
    match observation {
        ProviderBlobObservation::Verified => {
            persist_blob_observation(target_path, target, &observation)?;
            return Ok(true);
        }
        ProviderBlobObservation::Absent => {}
        ProviderBlobObservation::Mismatch | ProviderBlobObservation::Unknown(_) => {
            persist_blob_observation(target_path, target, &observation)?;
            return Ok(false);
        }
    }

    require_provider_write_evidence_current(status, admission.snapshot())?;
    write_budget.reserve()?;
    let previous = target
        .blob
        .clone()
        .ok_or_else(|| NativeOperationFailure::new("provider_delivery_recovery_required"))?;
    {
        let blob = target
            .blob
            .as_mut()
            .ok_or_else(|| NativeOperationFailure::new("provider_delivery_recovery_required"))?;
        blob.state = BLOB_STATE_IN_FLIGHT.to_owned();
        blob.attempt_count = blob
            .attempt_count
            .checked_add(1)
            .filter(|value| *value <= MAX_SAFE_UINT)
            .ok_or_else(|| NativeOperationFailure::new("provider_delivery_recovery_required"))?;
        blob.http_status = None;
        blob.refusal_code = None;
        blob.retryable = false;
    }
    persist_delivery_target(target_path, target, false)?;
    if let Err(error) = require_provider_write_evidence_current(status, admission.snapshot()) {
        target.blob = Some(previous);
        persist_delivery_target(target_path, target, false)?;
        return Err(error);
    }

    let digest = &media.snapshot.blob.sha256;
    let url = format!("{}/v0/blobs/{digest}", target.endpoint_origin);
    let response = client
        .put(url)
        .header(reqwest::header::ACCEPT, "application/json")
        .header(reqwest::header::CONTENT_TYPE, "application/octet-stream")
        .header(
            reqwest::header::AUTHORIZATION,
            provider_admission_header(admission)?,
        )
        .body(media.blob_bytes.clone())
        .send();
    let bounded = match response {
        Ok(mut response) => {
            let status_code = response.status().as_u16();
            let media_type = response_media_type(&response);
            if status_code == 201 {
                if response
                    .content_length()
                    .is_some_and(|length| length > MAX_PROVIDER_DOCUMENT_BYTES as u64)
                {
                    None
                } else {
                    let mut body = Vec::new();
                    let read = (&mut response)
                        .take((MAX_PROVIDER_DOCUMENT_BYTES as u64).saturating_add(1))
                        .read_to_end(&mut body);
                    (read.is_ok() && body.len() <= MAX_PROVIDER_DOCUMENT_BYTES).then_some(
                        BoundedProviderResponse {
                            status: status_code,
                            media_type,
                            body,
                        },
                    )
                }
            } else {
                Some(BoundedProviderResponse {
                    status: status_code,
                    media_type,
                    body: Vec::new(),
                })
            }
        }
        Err(_) => None,
    };
    let Some(response) = bounded else {
        let blob = target
            .blob
            .as_mut()
            .ok_or_else(|| NativeOperationFailure::new("provider_delivery_recovery_required"))?;
        blob.state = BLOB_STATE_UNKNOWN.to_owned();
        blob.http_status = None;
        blob.refusal_code = None;
        blob.retryable = false;
        persist_delivery_target(target_path, target, false)?;
        return Ok(false);
    };
    if let Some(code) = endpoint_refusal_code(response.status) {
        let blob = target
            .blob
            .as_mut()
            .ok_or_else(|| NativeOperationFailure::new("provider_delivery_recovery_required"))?;
        append_provider_refusal(
            &mut blob.refusal_history,
            blob.attempt_count,
            response.status,
            code,
        )?;
        blob.state = BLOB_STATE_REFUSED.to_owned();
        blob.http_status = Some(response.status);
        blob.refusal_code = Some(code.to_owned());
        blob.retryable = response.status == 429;
        persist_delivery_target(target_path, target, false)?;
        return Ok(false);
    }
    let response_claim: Option<ProviderBlobPutResponse> =
        serde_json::from_slice(&response.body).ok();
    if response.status != 201
        || response.media_type.as_deref() != Some("application/json")
        || !response_claim.is_some_and(|claim| {
            claim.blob_digest == *digest
                && claim.byte_length == media.snapshot.blob.byte_length
                && claim.transport_status == "provisional"
        })
    {
        let blob = target
            .blob
            .as_mut()
            .ok_or_else(|| NativeOperationFailure::new("provider_delivery_recovery_required"))?;
        blob.state = BLOB_STATE_UNKNOWN.to_owned();
        blob.http_status = Some(response.status);
        blob.refusal_code = None;
        blob.retryable = false;
        persist_delivery_target(target_path, target, false)?;
        return Ok(false);
    }
    {
        let blob = target
            .blob
            .as_mut()
            .ok_or_else(|| NativeOperationFailure::new("provider_delivery_recovery_required"))?;
        blob.state = BLOB_STATE_RETRIEVAL_PENDING.to_owned();
        blob.http_status = Some(201);
        blob.refusal_code = None;
        blob.retryable = false;
    }
    persist_delivery_target(target_path, target, false)?;
    let observation = observe_provider_blob(client, target, media);
    let verified = matches!(observation, ProviderBlobObservation::Verified);
    persist_blob_observation(target_path, target, &observation)?;
    Ok(verified)
}

fn observe_provider_event(
    client: &reqwest::blocking::Client,
    target: &ProviderDeliveryTargetFile,
    manifest: &ion_client_engine::VerifiedProviderManifest,
    exact: &ProviderSubmissionEvent,
) -> ProviderObservation {
    let event_route = format!("/v0/events/{}", exact.event_id);
    let receipt_route = format!("{event_route}/receipt");
    let event_response = bounded_provider_request(
        client,
        &target.endpoint_origin,
        reqwest::Method::GET,
        &event_route,
        None,
        ProviderRequestMedia {
            accept: "application/ion-event+cbor",
            content_type: None,
        },
        exact.bytes.len(),
    );
    let receipt_response = bounded_provider_request(
        client,
        &target.endpoint_origin,
        reqwest::Method::GET,
        &receipt_route,
        None,
        ProviderRequestMedia {
            accept: "application/json",
            content_type: None,
        },
        MAX_PROVIDER_DOCUMENT_BYTES,
    );
    let (Ok(event_response), Ok(receipt_response)) = (event_response, receipt_response) else {
        return ProviderObservation::Unknown(None);
    };
    if event_response.status == 404 && receipt_response.status == 404 {
        return ProviderObservation::Absent;
    }
    if event_response.status != 200 || receipt_response.status != 200 {
        let status = if event_response.status != 200 {
            event_response.status
        } else {
            receipt_response.status
        };
        return if (500..=599).contains(&status) || (300..=499).contains(&status) {
            ProviderObservation::Unknown(Some(status))
        } else {
            ProviderObservation::Mismatch
        };
    }
    if event_response.media_type.as_deref() != Some("application/ion-event+cbor")
        || receipt_response.media_type.as_deref() != Some("application/json")
        || verify_exact_provider_retrieval(&event_response.body, &exact.bytes, exact.event_id)
            .is_err()
    {
        return ProviderObservation::Mismatch;
    }
    match verify_relay_receipt(
        &receipt_response.body,
        manifest,
        exact.event_id,
        exact.bytes.len(),
    ) {
        Ok(receipt) => ProviderObservation::Verified(receipt.into()),
        Err(_) => ProviderObservation::Mismatch,
    }
}

struct LoadedDeliveryTarget {
    path: PathBuf,
    target: ProviderDeliveryTargetFile,
    chain: Vec<ProviderSubmissionEvent>,
    media: Option<LocalMediaEntry>,
}

fn load_delivery_target(
    delivery_path: &Path,
    session: &ClientSession,
    queue: &[LocalAuthorshipQueueEntrySnapshot],
    event_id: &str,
    provider_id: &str,
    manifest_id: &str,
) -> Result<LoadedDeliveryTarget, NativeOperationFailure> {
    let target_name = provider_target_file_name(event_id, provider_id, manifest_id)?;
    let target_path = delivery_path.join("targets").join(target_name);
    let targets = read_delivery_targets(delivery_path, session, queue)?;
    let (_, target) = targets
        .into_iter()
        .find(|(path, _)| path == &target_path)
        .ok_or_else(|| NativeOperationFailure::new("provider_delivery_target_rejected"))?;
    let chain = submission_chain_for_queued_target(session, queue, event_id)?;
    let media = read_local_media_store(&delivery_path.with_extension("ionmedia"), session)?
        .into_iter()
        .find(|entry| entry.snapshot.target_event_id == event_id);
    Ok(LoadedDeliveryTarget {
        path: target_path,
        target,
        chain,
        media,
    })
}

fn persist_observation(
    target_path: &Path,
    target: &mut ProviderDeliveryTargetFile,
    index: usize,
    observation: ProviderObservation,
) -> Result<bool, NativeOperationFailure> {
    let event = target
        .events
        .get_mut(index)
        .ok_or_else(|| NativeOperationFailure::new("provider_delivery_recovery_required"))?;
    let continue_submission = match observation {
        ProviderObservation::Verified(receipt) => {
            if event
                .receipt
                .as_ref()
                .is_some_and(|stored| stored != &receipt)
            {
                event.state = DELIVERY_STATE_MISMATCH.to_owned();
                event.http_status = Some(200);
                event.retryable = false;
                false
            } else {
                // Persist only the signed receipt. Exact retrieval is a fresh
                // network observation carried in the command response, not a
                // terminal property manufactured by this unsigned journal.
                event.state = DELIVERY_STATE_RECEIPT_PENDING.to_owned();
                event.http_status = Some(200);
                event.refusal_code = None;
                event.retryable = false;
                event.receipt = Some(receipt);
                true
            }
        }
        ProviderObservation::Absent => return Ok(true),
        ProviderObservation::Mismatch => {
            event.state = DELIVERY_STATE_MISMATCH.to_owned();
            event.http_status = None;
            event.refusal_code = None;
            event.retryable = false;
            false
        }
        ProviderObservation::Unknown(status) => {
            event.state = DELIVERY_STATE_UNKNOWN.to_owned();
            event.http_status = status;
            event.refusal_code = None;
            event.retryable = false;
            false
        }
    };
    persist_delivery_target(target_path, target, false)?;
    Ok(continue_submission)
}

fn submit_queued_event_locked(
    vault_path: &Path,
    credential_path: &Path,
    event_id: &str,
    provider_id: &str,
    manifest_id: &str,
    admission_path: &Path,
    write_budget: &mut DeliveryWriteBudget<'_>,
) -> Result<ProviderDeliverySnapshot, NativeOperationFailure> {
    let (session, delivery_path, queue) = open_delivery_context(vault_path, credential_path)?;
    let LoadedDeliveryTarget {
        path: target_path,
        mut target,
        chain,
        media,
    } = load_delivery_target(
        &delivery_path,
        &session,
        &queue,
        event_id,
        provider_id,
        manifest_id,
    )?;
    let (manifest, _, status, negotiation) = verified_provider_handshake(
        &target.endpoint_origin,
        Some((&target.provider_id, &target.manifest_id)),
    )?;
    require_chain_within_provider_event_limit(&chain, manifest.snapshot())?;
    require_provider_write_status(&status)?;
    let admission = verified_provider_admission_file(
        admission_path,
        &manifest,
        &session.snapshot().identity_id,
        "event.submit",
    )?;
    let blob_admission = media
        .as_ref()
        .map(|_| {
            verified_provider_admission_file(
                admission_path,
                &manifest,
                &session.snapshot().identity_id,
                "blob.put",
            )
        })
        .transpose()?;
    let client = provider_http_client()?;
    let mut exact_retrievals_observed_now = FreshProviderObservations::default();

    if let (Some(media), Some(blob_admission)) = (media.as_ref(), blob_admission.as_ref()) {
        write_budget.checkpoint()?;
        let verified = submit_and_verify_provider_blob(
            &client,
            &target_path,
            &mut target,
            media,
            &status,
            blob_admission,
            write_budget,
        )?;
        if verified {
            exact_retrievals_observed_now
                .blob_digests
                .insert(media.snapshot.blob.sha256.clone());
        } else {
            return Ok(delivery_snapshot(
                &target,
                manifest.snapshot(),
                Some(&negotiation),
                Some(&status),
                Some(admission.snapshot()),
                Some(&exact_retrievals_observed_now),
            ));
        }
    }

    for (index, exact) in chain.iter().enumerate() {
        write_budget.checkpoint()?;
        if target.events[index].state == DELIVERY_STATE_ENDPOINT_REFUSED
            && !target.events[index].retryable
        {
            return Ok(delivery_snapshot(
                &target,
                manifest.snapshot(),
                Some(&negotiation),
                Some(&status),
                Some(admission.snapshot()),
                Some(&exact_retrievals_observed_now),
            ));
        }
        if target.events[index].attempt_count > 0 {
            let observation = observe_provider_event(&client, &target, &manifest, exact);
            let absent = matches!(observation, ProviderObservation::Absent);
            let verified = matches!(&observation, ProviderObservation::Verified(_));
            let continue_submission =
                persist_observation(&target_path, &mut target, index, observation)?;
            if verified && continue_submission {
                exact_retrievals_observed_now
                    .event_ids
                    .insert(exact.event_id.to_string());
            }
            if !continue_submission {
                return Ok(delivery_snapshot(
                    &target,
                    manifest.snapshot(),
                    Some(&negotiation),
                    Some(&status),
                    Some(admission.snapshot()),
                    Some(&exact_retrievals_observed_now),
                ));
            }
            if !absent {
                continue;
            }
        }

        require_provider_write_evidence_current(&status, admission.snapshot())?;
        write_budget.reserve()?;
        let event_before_attempt = target.events[index].clone();
        {
            let event = &mut target.events[index];
            event.state = DELIVERY_STATE_IN_FLIGHT.to_owned();
            event.attempt_count = event
                .attempt_count
                .checked_add(1)
                .filter(|value| *value <= MAX_SAFE_UINT)
                .ok_or_else(|| {
                    NativeOperationFailure::new("provider_delivery_recovery_required")
                })?;
            event.http_status = None;
            event.refusal_code = None;
            event.retryable = false;
            event.receipt = None;
        }
        persist_delivery_target(&target_path, &target, false)?;
        if let Err(error) = require_provider_write_evidence_current(&status, admission.snapshot()) {
            target.events[index] = event_before_attempt;
            persist_delivery_target(&target_path, &target, false)?;
            return Err(error);
        }

        let route = "/v0/events";
        let url = format!("{}{}", target.endpoint_origin, route);
        let mut request = client
            .post(url)
            .header(reqwest::header::ACCEPT, "application/json")
            .header(reqwest::header::CONTENT_TYPE, "application/ion-event+cbor")
            .header(
                reqwest::header::AUTHORIZATION,
                provider_admission_header(&admission)?,
            );
        if let Some(predecessor) = exact.predecessor_event_id {
            request = request.header("Ion-Predecessor-Event-Id", predecessor.to_string());
        }
        let response = request.body(exact.bytes.clone()).send();
        let bounded = match response {
            Ok(mut response) => {
                let http_status = response.status().as_u16();
                let media_type = response_media_type(&response);
                if http_status == 201 {
                    if response
                        .content_length()
                        .is_some_and(|length| length > MAX_PROVIDER_DOCUMENT_BYTES as u64)
                    {
                        target.events[index].state = DELIVERY_STATE_UNKNOWN.to_owned();
                        target.events[index].retryable = false;
                        persist_delivery_target(&target_path, &target, false)?;
                        return Ok(delivery_snapshot(
                            &target,
                            manifest.snapshot(),
                            Some(&negotiation),
                            Some(&status),
                            Some(admission.snapshot()),
                            Some(&exact_retrievals_observed_now),
                        ));
                    }
                    let mut body = Vec::new();
                    let read = (&mut response)
                        .take((MAX_PROVIDER_DOCUMENT_BYTES as u64).saturating_add(1))
                        .read_to_end(&mut body);
                    if read.is_err() || body.len() > MAX_PROVIDER_DOCUMENT_BYTES {
                        None
                    } else {
                        Some(BoundedProviderResponse {
                            status: http_status,
                            media_type,
                            body,
                        })
                    }
                } else {
                    Some(BoundedProviderResponse {
                        status: http_status,
                        media_type,
                        body: Vec::new(),
                    })
                }
            }
            Err(_) => None,
        };
        let Some(response) = bounded else {
            target.events[index].state = DELIVERY_STATE_UNKNOWN.to_owned();
            target.events[index].retryable = false;
            persist_delivery_target(&target_path, &target, false)?;
            return Ok(delivery_snapshot(
                &target,
                manifest.snapshot(),
                Some(&negotiation),
                Some(&status),
                Some(admission.snapshot()),
                Some(&exact_retrievals_observed_now),
            ));
        };
        if let Some(code) = endpoint_refusal_code(response.status) {
            let event = &mut target.events[index];
            append_provider_refusal(
                &mut event.refusal_history,
                event.attempt_count,
                response.status,
                code,
            )?;
            event.state = DELIVERY_STATE_ENDPOINT_REFUSED.to_owned();
            event.http_status = Some(response.status);
            event.refusal_code = Some(code.to_owned());
            event.retryable = response.status == 429;
            event.receipt = None;
            persist_delivery_target(&target_path, &target, false)?;
            return Ok(delivery_snapshot(
                &target,
                manifest.snapshot(),
                Some(&negotiation),
                Some(&status),
                Some(admission.snapshot()),
                Some(&exact_retrievals_observed_now),
            ));
        }
        if response.status != 201 || response.media_type.as_deref() != Some("application/json") {
            let event = &mut target.events[index];
            event.state = DELIVERY_STATE_UNKNOWN.to_owned();
            event.http_status = Some(response.status);
            event.retryable = false;
            persist_delivery_target(&target_path, &target, false)?;
            return Ok(delivery_snapshot(
                &target,
                manifest.snapshot(),
                Some(&negotiation),
                Some(&status),
                Some(admission.snapshot()),
                Some(&exact_retrievals_observed_now),
            ));
        }
        let receipt = match verify_event_submission_response(
            &response.body,
            &manifest,
            exact.event_id,
            exact.bytes.len(),
        ) {
            Ok(receipt) => StoredRelayReceipt::from(receipt),
            Err(_) => {
                let event = &mut target.events[index];
                event.state = DELIVERY_STATE_UNKNOWN.to_owned();
                event.http_status = Some(201);
                event.retryable = false;
                persist_delivery_target(&target_path, &target, false)?;
                return Ok(delivery_snapshot(
                    &target,
                    manifest.snapshot(),
                    Some(&negotiation),
                    Some(&status),
                    Some(admission.snapshot()),
                    Some(&exact_retrievals_observed_now),
                ));
            }
        };
        {
            let event = &mut target.events[index];
            event.state = DELIVERY_STATE_RECEIPT_PENDING.to_owned();
            event.http_status = Some(201);
            event.retryable = false;
            event.receipt = Some(receipt);
        }
        persist_delivery_target(&target_path, &target, false)?;
        let observation = observe_provider_event(&client, &target, &manifest, exact);
        let verified = matches!(&observation, ProviderObservation::Verified(_));
        let continue_submission =
            persist_observation(&target_path, &mut target, index, observation)?;
        if verified && continue_submission {
            exact_retrievals_observed_now
                .event_ids
                .insert(exact.event_id.to_string());
        }
        if !continue_submission {
            return Ok(delivery_snapshot(
                &target,
                manifest.snapshot(),
                Some(&negotiation),
                Some(&status),
                Some(admission.snapshot()),
                Some(&exact_retrievals_observed_now),
            ));
        }
    }
    let provider_projection = project_fresh_target_if_observed(
        &client,
        &target_path,
        &mut target,
        &manifest,
        &chain,
        &exact_retrievals_observed_now,
        write_budget.cancellation(),
    )?;
    Ok(delivery_snapshot_with_projection(
        &target,
        manifest.snapshot(),
        Some(&negotiation),
        Some(&status),
        Some(admission.snapshot()),
        Some(&exact_retrievals_observed_now),
        provider_projection,
    ))
}

fn submit_queued_event_inner(
    vault_path: String,
    credential_path: String,
    event_id: String,
    provider_id: String,
    manifest_id: String,
    admission_path: String,
) -> Result<ProviderDeliverySnapshot, NativeOperationFailure> {
    let vault_path = PathBuf::from(vault_path);
    let credential_path = PathBuf::from(credential_path);
    let admission_path = PathBuf::from(admission_path);
    let _write_lock = VaultWriteLock::acquire(&vault_path)?;
    let mut write_budget = DeliveryWriteBudget::Unbounded;
    submit_queued_event_locked(
        &vault_path,
        &credential_path,
        &event_id,
        &provider_id,
        &manifest_id,
        &admission_path,
        &mut write_budget,
    )
}

#[tauri::command]
fn submit_queued_event(
    vault_path: String,
    credential_path: String,
    event_id: String,
    provider_id: String,
    manifest_id: String,
    admission_path: String,
) -> Result<ProviderDeliverySnapshot, NativeOperationFailure> {
    submit_queued_event_inner(
        vault_path,
        credential_path,
        event_id,
        provider_id,
        manifest_id,
        admission_path,
    )
}

fn reconcile_queued_event_locked(
    vault_path: &Path,
    credential_path: &Path,
    event_id: &str,
    provider_id: &str,
    manifest_id: &str,
    cancellation: Option<&dyn Fn() -> bool>,
) -> Result<ProviderDeliverySnapshot, NativeOperationFailure> {
    let (session, delivery_path, queue) = open_delivery_context(vault_path, credential_path)?;
    let LoadedDeliveryTarget {
        path: target_path,
        mut target,
        chain,
        media,
    } = load_delivery_target(
        &delivery_path,
        &session,
        &queue,
        event_id,
        provider_id,
        manifest_id,
    )?;
    let (manifest, _, status, negotiation) = verified_provider_handshake(
        &target.endpoint_origin,
        Some((&target.provider_id, &target.manifest_id)),
    )?;
    require_chain_within_provider_event_limit(&chain, manifest.snapshot())?;
    let client = provider_http_client()?;
    let mut exact_retrievals_observed_now = FreshProviderObservations::default();
    if let Some(media) = media.as_ref() {
        ensure_offline_sync_not_cancelled(cancellation)?;
        let observation = observe_provider_blob(&client, &target, media);
        let verified = matches!(observation, ProviderBlobObservation::Verified);
        if matches!(observation, ProviderBlobObservation::Absent) {
            if target
                .blob
                .as_ref()
                .is_some_and(|blob| blob.attempt_count > 0)
            {
                let blob = target.blob.as_mut().ok_or_else(|| {
                    NativeOperationFailure::new("provider_delivery_recovery_required")
                })?;
                blob.state = BLOB_STATE_UNKNOWN.to_owned();
                blob.http_status = Some(404);
                blob.refusal_code = None;
                blob.retryable = false;
                persist_delivery_target(&target_path, &target, false)?;
            }
            return Ok(delivery_snapshot(
                &target,
                manifest.snapshot(),
                Some(&negotiation),
                Some(&status),
                None,
                Some(&exact_retrievals_observed_now),
            ));
        }
        let continue_reconciliation =
            persist_blob_observation(&target_path, &mut target, &observation)?;
        if verified && continue_reconciliation {
            exact_retrievals_observed_now
                .blob_digests
                .insert(media.snapshot.blob.sha256.clone());
        } else {
            return Ok(delivery_snapshot(
                &target,
                manifest.snapshot(),
                Some(&negotiation),
                Some(&status),
                None,
                Some(&exact_retrievals_observed_now),
            ));
        }
    }
    for (index, exact) in chain.iter().enumerate() {
        ensure_offline_sync_not_cancelled(cancellation)?;
        let observation = observe_provider_event(&client, &target, &manifest, exact);
        let verified = matches!(&observation, ProviderObservation::Verified(_));
        if matches!(observation, ProviderObservation::Absent) {
            // A fresh unsigned 404 does not erase a previously observed
            // nonretryable unsigned submission refusal. Mismatch and transport
            // uncertainty below do replace it because they are the newer
            // checked-now endpoint observation the caller explicitly requested.
            if target.events[index].state == DELIVERY_STATE_ENDPOINT_REFUSED
                && !target.events[index].retryable
            {
                break;
            }
            if target.events[index].attempt_count > 0 {
                target.events[index].state = DELIVERY_STATE_UNKNOWN.to_owned();
                target.events[index].http_status = Some(404);
                target.events[index].refusal_code = None;
                target.events[index].retryable = false;
                persist_delivery_target(&target_path, &target, false)?;
            }
            break;
        }
        let continue_reconciliation =
            persist_observation(&target_path, &mut target, index, observation)?;
        if verified && continue_reconciliation {
            exact_retrievals_observed_now
                .event_ids
                .insert(exact.event_id.to_string());
        }
        if !continue_reconciliation {
            break;
        }
    }
    let provider_projection = project_fresh_target_if_observed(
        &client,
        &target_path,
        &mut target,
        &manifest,
        &chain,
        &exact_retrievals_observed_now,
        cancellation,
    )?;
    Ok(delivery_snapshot_with_projection(
        &target,
        manifest.snapshot(),
        Some(&negotiation),
        Some(&status),
        None,
        Some(&exact_retrievals_observed_now),
        provider_projection,
    ))
}

fn reconcile_queued_event_inner(
    vault_path: String,
    credential_path: String,
    event_id: String,
    provider_id: String,
    manifest_id: String,
) -> Result<ProviderDeliverySnapshot, NativeOperationFailure> {
    let vault_path = PathBuf::from(vault_path);
    let credential_path = PathBuf::from(credential_path);
    let _write_lock = VaultWriteLock::acquire(&vault_path)?;
    reconcile_queued_event_locked(
        &vault_path,
        &credential_path,
        &event_id,
        &provider_id,
        &manifest_id,
        None,
    )
}

#[tauri::command]
fn reconcile_queued_event(
    vault_path: String,
    credential_path: String,
    event_id: String,
    provider_id: String,
    manifest_id: String,
) -> Result<ProviderDeliverySnapshot, NativeOperationFailure> {
    reconcile_queued_event_inner(
        vault_path,
        credential_path,
        event_id,
        provider_id,
        manifest_id,
    )
}

fn offline_sync_target_has_prior_attempt(target: &ProviderDeliveryTargetFile) -> bool {
    target
        .blob
        .as_ref()
        .is_some_and(|blob| blob.attempt_count > 0)
        || target.events.iter().any(|event| event.attempt_count > 0)
}

fn prepare_offline_sync_config(
    vault_path: String,
    credential_path: String,
    event_id: String,
    provider_id: String,
    manifest_id: String,
    admission_path: String,
    timing: OfflineSyncTiming,
) -> Result<
    (
        OfflineSyncConfig,
        OfflineSyncTargetSnapshot,
        ProviderDeliverySnapshot,
    ),
    NativeOperationFailure,
> {
    let vault_path = PathBuf::from(vault_path);
    let credential_path = PathBuf::from(credential_path);
    let admission_path = PathBuf::from(admission_path);
    let _write_lock = VaultWriteLock::acquire(&vault_path)
        .map_err(|_| NativeOperationFailure::new("blocked_delivery_lock"))?;
    let (session, delivery_path, queue) = open_delivery_context(&vault_path, &credential_path)?;
    let LoadedDeliveryTarget {
        path: target_path,
        target,
        ..
    } = load_delivery_target(
        &delivery_path,
        &session,
        &queue,
        &event_id,
        &provider_id,
        &manifest_id,
    )?;
    let manifest_bytes = decode_delivery_hex(&target.manifest_hex, MAX_PROVIDER_DOCUMENT_BYTES)?;
    let manifest = verify_provider_manifest(&manifest_bytes, &target.endpoint_origin)
        .map_err(|_| NativeOperationFailure::new("provider_delivery_recovery_required"))?;
    if manifest.provider_id().to_string() != target.provider_id
        || manifest.manifest_id().to_string() != target.manifest_id
    {
        return Err(NativeOperationFailure::new(
            "provider_delivery_recovery_required",
        ));
    }
    let (vault_bytes, _) = read_checked_input(&vault_path, MAX_CONTAINER_BYTES, true)
        .map_err(|_| NativeOperationFailure::new("provider_delivery_input_rejected"))?;
    let (credential_bytes, _) =
        read_checked_input(&credential_path, MAX_CREDENTIAL_BYTES, false)
            .map_err(|_| NativeOperationFailure::new("provider_delivery_input_rejected"))?;
    let admission_digest =
        offline_sync_file_digest(&admission_path, MAX_PROVIDER_DOCUMENT_BYTES, false)
            .map_err(|_| NativeOperationFailure::new("provider_admission_input_rejected"))?;
    let delivery_root_path = delivery_path.join("delivery.json");
    let config = OfflineSyncConfig {
        vault_path,
        credential_path,
        admission_path,
        target_path: target_path.clone(),
        delivery_root_path: delivery_root_path.clone(),
        event_id: event_id.clone(),
        provider_id: provider_id.clone(),
        manifest_id: manifest_id.clone(),
        vault_digest: vault_sha256(vault_bytes.as_slice()),
        credential_digest: vault_sha256(credential_bytes.as_slice()),
        admission_digest,
        target_journal_digest: offline_sync_file_digest(
            &target_path,
            MAX_DELIVERY_JOURNAL_BYTES,
            false,
        )?,
        delivery_root_digest: offline_sync_file_digest(
            &delivery_root_path,
            MAX_DELIVERY_JOURNAL_BYTES,
            false,
        )?,
        timing,
    };
    let target_snapshot = OfflineSyncTargetSnapshot {
        identity_id: target.identity_id.clone(),
        target_event_id: event_id,
        provider_id,
        manifest_id,
        operator_label: manifest.snapshot().operator_label.clone(),
        endpoint_origin: target.endpoint_origin.clone(),
    };
    let delivery = historical_offline_delivery_snapshot(delivery_snapshot(
        &target,
        manifest.snapshot(),
        None,
        None,
        None,
        None,
    ));
    Ok((config, target_snapshot, delivery))
}

fn offline_sync_stop_requested(control: &OfflineSyncControl, generation: u64) -> bool {
    let runtime = control
        .runtime
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    runtime.generation != generation || runtime.stop_requested
}

fn offline_sync_publish_transition(
    control: &OfflineSyncControl,
    generation: u64,
    state: &str,
    reason_code: Option<&str>,
    next_attempt_at_ms: Option<u64>,
    session_write_attempts: u64,
    delivery: Option<ProviderDeliverySnapshot>,
) {
    let mut runtime = control
        .runtime
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    if runtime.generation != generation || runtime.stop_requested {
        return;
    }
    runtime.snapshot.state = state.to_owned();
    runtime.snapshot.armed = true;
    runtime.snapshot.session_write_attempts = session_write_attempts;
    runtime.snapshot.next_attempt_at_ms = next_attempt_at_ms;
    runtime.snapshot.last_transition_at_ms = authored_now().unwrap_or(0);
    runtime.snapshot.reason_code = reason_code.map(str::to_owned);
    if let Some(delivery) = delivery {
        let delivery = armed_offline_delivery_snapshot(delivery);
        let latest_event = delivery
            .events
            .iter()
            .filter(|event| event.http_status.is_some() || event.refusal_code.is_some())
            .max_by_key(|event| event.attempt_count);
        runtime.snapshot.last_http_status = latest_event
            .and_then(|event| event.http_status)
            .or_else(|| delivery.blob.as_ref().and_then(|blob| blob.http_status));
        runtime.snapshot.last_refusal_code = latest_event
            .and_then(|event| event.refusal_code.clone())
            .or_else(|| {
                delivery
                    .blob
                    .as_ref()
                    .and_then(|blob| blob.refusal_code.clone())
            });
        runtime.snapshot.delivery = Some(delivery);
    }
}

fn offline_sync_backoff(timing: OfflineSyncTiming, retry_ordinal: u32) -> Duration {
    let exponent = retry_ordinal.saturating_sub(1).min(16);
    let multiplier = 1_u32.checked_shl(exponent).unwrap_or(u32::MAX);
    timing
        .base_backoff
        .saturating_mul(multiplier)
        .min(timing.max_backoff)
}

fn offline_sync_next_attempt_at(delay: Duration) -> Result<u64, NativeOperationFailure> {
    let delay_ms = u64::try_from(delay.as_millis())
        .ok()
        .filter(|value| *value <= MAX_SAFE_UINT)
        .ok_or_else(|| NativeOperationFailure::new("local_time_rejected"))?;
    authored_now()?
        .checked_add(delay_ms)
        .filter(|value| *value <= MAX_SAFE_UINT)
        .ok_or_else(|| NativeOperationFailure::new("local_time_rejected"))
}

fn offline_sync_wait(control: &OfflineSyncControl, generation: u64, delay: Duration) -> bool {
    let runtime = control
        .runtime
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let (runtime, _) = control
        .wake
        .wait_timeout_while(runtime, delay, |runtime| {
            runtime.generation == generation && !runtime.stop_requested
        })
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    runtime.generation != generation || runtime.stop_requested
}

fn offline_sync_load_target(
    config: &OfflineSyncConfig,
) -> Result<LoadedDeliveryTarget, NativeOperationFailure> {
    let (session, delivery_path, queue) =
        open_delivery_context(&config.vault_path, &config.credential_path)?;
    load_delivery_target(
        &delivery_path,
        &session,
        &queue,
        &config.event_id,
        &config.provider_id,
        &config.manifest_id,
    )
}

fn offline_sync_persist_state(
    config: &mut OfflineSyncConfig,
    state: &str,
    reason_code: Option<&str>,
    next_attempt_at_ms: Option<u64>,
) -> Result<(), NativeOperationFailure> {
    let LoadedDeliveryTarget {
        path, mut target, ..
    } = offline_sync_load_target(config)?;
    persist_offline_sync_transition(&path, &mut target, state, reason_code, next_attempt_at_ms)?;
    refresh_offline_sync_journal_binding(config)
}

fn offline_sync_terminal_from_error(code: &str) -> Option<(&'static str, &str)> {
    if code == "offline_sync_retry_budget_exhausted" {
        Some(("retry_budget_exhausted", "session_write_budget_exhausted"))
    } else if matches!(
        code,
        "provider_admission_input_rejected"
            | "provider_admission_rejected"
            | "provider_admission_replaced"
    ) {
        Some(("blocked_admission_expired", code))
    } else if matches!(
        code,
        "provider_feed_capability_unavailable"
            | "provider_feed_identity_index_rejected"
            | "provider_feed_event_rejected"
            | "provider_feed_evidence_rejected"
            | "provider_feed_receipt_event_mismatch"
            | "provider_delivery_recovery_required"
            | "provider_delivery_history_exhausted"
            | "offline_sync_state_rejected"
            | "provider_status_rejected"
            | "provider_admission_not_required"
    ) {
        Some(("blocked_unsupported", code))
    } else {
        None
    }
}

fn offline_sync_delivery_outcome(
    delivery: &ProviderDeliverySnapshot,
) -> (&'static str, Option<&'static str>) {
    let target_event = delivery
        .events
        .iter()
        .find(|event| event.event_id == delivery.target_event_id);
    if delivery
        .blob
        .as_ref()
        .is_some_and(|blob| blob.state == BLOB_STATE_MISMATCH)
        || delivery
            .events
            .iter()
            .any(|event| event.state == DELIVERY_STATE_MISMATCH)
    {
        return ("blocked_unsupported", Some("provider_retrieval_mismatch"));
    }
    if delivery
        .events
        .iter()
        .any(|event| event.state == DELIVERY_STATE_ENDPOINT_REFUSED && !event.retryable)
        || delivery
            .blob
            .as_ref()
            .is_some_and(|blob| blob.state == BLOB_STATE_REFUSED && !blob.retryable)
    {
        return ("blocked_refusal", Some("endpoint_nonretryable_refusal"));
    }
    if delivery
        .events
        .iter()
        .any(|event| event.state == DELIVERY_STATE_ENDPOINT_REFUSED && event.retryable)
        || delivery
            .blob
            .as_ref()
            .is_some_and(|blob| blob.state == BLOB_STATE_REFUSED && blob.retryable)
    {
        return ("waiting_backoff", Some("endpoint_quota_refused"));
    }
    if target_event.is_some_and(|event| event.state == DELIVERY_STATE_VERIFIED) {
        if let Some(projection) = delivery.provider_projection.as_ref() {
            return if projection_is_conflicting(projection) {
                ("conflict_observed", Some("selected_provider_conflict"))
            } else {
                ("exact_retrieval_verified", None)
            };
        }
        return if ["indexing", "serving"].iter().all(|required| {
            delivery
                .binding
                .signed_manifest
                .capabilities
                .iter()
                .any(|capability| capability == required)
        }) {
            (
                "waiting_for_connectivity",
                Some("selected_provider_projection_temporarily_unavailable"),
            )
        } else {
            (
                "blocked_unsupported",
                Some("selected_provider_projection_unsupported"),
            )
        };
    }
    if delivery
        .events
        .iter()
        .any(|event| event.state == DELIVERY_STATE_UNKNOWN && event.http_status == Some(404))
        || delivery
            .blob
            .as_ref()
            .is_some_and(|blob| blob.state == BLOB_STATE_UNKNOWN && blob.http_status == Some(404))
    {
        return ("waiting_backoff", Some("exact_evidence_absent"));
    }
    if target_event.is_some_and(|event| event.state == DELIVERY_STATE_UNKNOWN)
        || delivery
            .blob
            .as_ref()
            .is_some_and(|blob| blob.state == BLOB_STATE_UNKNOWN)
    {
        return (
            "waiting_for_connectivity",
            Some("provider_transport_outcome_unknown"),
        );
    }
    ("waiting_backoff", Some("exact_evidence_absent"))
}

fn offline_sync_force_disarmed(control: &OfflineSyncControl, generation: u64, reason_code: &str) {
    let mut runtime = control
        .runtime
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    if runtime.generation == generation {
        runtime.snapshot = OfflineSyncSnapshot::disarmed(Some(reason_code));
        runtime.stop_requested = true;
    }
}

fn offline_sync_persist_or_block(
    control: &OfflineSyncControl,
    generation: u64,
    config: &mut OfflineSyncConfig,
    state: &str,
    reason_code: Option<&str>,
    next_attempt_at_ms: Option<u64>,
    session_write_attempts: u64,
) -> bool {
    match offline_sync_persist_state(config, state, reason_code, next_attempt_at_ms) {
        Ok(()) => true,
        Err(error) => {
            offline_sync_publish_transition(
                control,
                generation,
                "blocked_unsupported",
                Some(error.code),
                None,
                session_write_attempts,
                None,
            );
            false
        }
    }
}

fn run_offline_sync_worker(
    control: Arc<OfflineSyncControl>,
    generation: u64,
    mut config: OfflineSyncConfig,
) {
    let mut session_write_attempts = 0_u64;
    let mut retry_ordinal = 0_u32;
    let mut reconciled_after_backoff = false;
    loop {
        if offline_sync_stop_requested(&control, generation) {
            return;
        }
        if session_write_attempts >= OFFLINE_SYNC_MAX_SESSION_WRITE_ATTEMPTS {
            let persisted = match VaultWriteLock::acquire(&config.vault_path) {
                Ok(_write_lock) => offline_sync_persist_or_block(
                    &control,
                    generation,
                    &mut config,
                    "retry_budget_exhausted",
                    Some("session_write_budget_exhausted"),
                    None,
                    session_write_attempts,
                ),
                Err(_) => true,
            };
            if !persisted {
                return;
            }
            offline_sync_publish_transition(
                &control,
                generation,
                "retry_budget_exhausted",
                Some("session_write_budget_exhausted"),
                None,
                session_write_attempts,
                None,
            );
            return;
        }

        let Ok(_write_lock) = VaultWriteLock::acquire(&config.vault_path) else {
            offline_sync_publish_transition(
                &control,
                generation,
                "blocked_delivery_lock",
                Some("blocked_delivery_lock"),
                None,
                session_write_attempts,
                None,
            );
            return;
        };
        if let Err(error) = validate_offline_sync_binding(&config) {
            if error.code == "provider_admission_replaced" {
                if !offline_sync_persist_or_block(
                    &control,
                    generation,
                    &mut config,
                    "blocked_admission_expired",
                    Some(error.code),
                    None,
                    session_write_attempts,
                ) {
                    return;
                }
                offline_sync_publish_transition(
                    &control,
                    generation,
                    "blocked_admission_expired",
                    Some(error.code),
                    None,
                    session_write_attempts,
                    None,
                );
            } else {
                offline_sync_force_disarmed(&control, generation, error.code);
            }
            return;
        }
        let loaded = match offline_sync_load_target(&config) {
            Ok(loaded) => loaded,
            Err(error) => {
                offline_sync_publish_transition(
                    &control,
                    generation,
                    "blocked_unsupported",
                    Some(error.code),
                    None,
                    session_write_attempts,
                    None,
                );
                return;
            }
        };
        let needs_reconcile =
            offline_sync_target_has_prior_attempt(&loaded.target) || reconciled_after_backoff;
        drop(loaded);
        let mut action_is_reconcile = needs_reconcile;

        loop {
            if offline_sync_stop_requested(&control, generation) {
                return;
            }
            let action_state = if action_is_reconcile {
                "reconciling_exact_evidence"
            } else {
                "submitting_exact_bytes"
            };
            let action_reason = if action_is_reconcile {
                Some("prior_or_uncertain_attempt")
            } else {
                Some("never_attempted_exact_target")
            };
            if let Err(error) =
                offline_sync_persist_state(&mut config, action_state, action_reason, None)
            {
                offline_sync_publish_transition(
                    &control,
                    generation,
                    "blocked_unsupported",
                    Some(error.code),
                    None,
                    session_write_attempts,
                    None,
                );
                return;
            }
            offline_sync_publish_transition(
                &control,
                generation,
                action_state,
                action_reason,
                None,
                session_write_attempts,
                None,
            );

            let cancelled = || offline_sync_stop_requested(&control, generation);
            // Pause is observed between the bounded blob/event calls inside
            // the reused delivery machinery; an individual HTTP request and
            // the bounded projection fetch remain atomic interruption units.
            let operation = if action_is_reconcile {
                reconcile_queued_event_locked(
                    &config.vault_path,
                    &config.credential_path,
                    &config.event_id,
                    &config.provider_id,
                    &config.manifest_id,
                    Some(&cancelled),
                )
            } else {
                let mut budget = DeliveryWriteBudget::Session {
                    attempts: &mut session_write_attempts,
                    cancelled: &cancelled,
                };
                submit_queued_event_locked(
                    &config.vault_path,
                    &config.credential_path,
                    &config.event_id,
                    &config.provider_id,
                    &config.manifest_id,
                    &config.admission_path,
                    &mut budget,
                )
            };
            if refresh_offline_sync_journal_binding(&mut config).is_err() {
                offline_sync_force_disarmed(&control, generation, "offline_sync_binding_changed");
                return;
            }
            let delivery = match operation {
                Ok(delivery) => delivery,
                Err(error) if error.code == "offline_sync_paused" => return,
                Err(error) if error.code == "offline_sync_binding_changed" => {
                    offline_sync_force_disarmed(&control, generation, error.code);
                    return;
                }
                Err(error) => {
                    if let Some((state, reason)) = offline_sync_terminal_from_error(error.code) {
                        if !offline_sync_persist_or_block(
                            &control,
                            generation,
                            &mut config,
                            state,
                            Some(reason),
                            None,
                            session_write_attempts,
                        ) {
                            return;
                        }
                        offline_sync_publish_transition(
                            &control,
                            generation,
                            state,
                            Some(reason),
                            None,
                            session_write_attempts,
                            None,
                        );
                        return;
                    }
                    let waiting_state = if error.code == "provider_status_not_writable" {
                        "waiting_backoff"
                    } else {
                        "waiting_for_connectivity"
                    };
                    retry_ordinal = retry_ordinal.saturating_add(1);
                    let delay = offline_sync_backoff(config.timing, retry_ordinal);
                    let next_attempt_at_ms = offline_sync_next_attempt_at(delay).ok();
                    if !offline_sync_persist_or_block(
                        &control,
                        generation,
                        &mut config,
                        waiting_state,
                        Some(error.code),
                        next_attempt_at_ms,
                        session_write_attempts,
                    ) {
                        return;
                    }
                    offline_sync_publish_transition(
                        &control,
                        generation,
                        waiting_state,
                        Some(error.code),
                        next_attempt_at_ms,
                        session_write_attempts,
                        None,
                    );
                    drop(_write_lock);
                    if offline_sync_wait(&control, generation, delay) {
                        return;
                    }
                    reconciled_after_backoff = true;
                    break;
                }
            };
            let (outcome_state, outcome_reason) = offline_sync_delivery_outcome(&delivery);
            if action_is_reconcile
                && reconciled_after_backoff
                && outcome_reason == Some("exact_evidence_absent")
                && matches!(
                    outcome_state,
                    "waiting_backoff" | "waiting_for_connectivity"
                )
            {
                if session_write_attempts >= OFFLINE_SYNC_MAX_SESSION_WRITE_ATTEMPTS {
                    if !offline_sync_persist_or_block(
                        &control,
                        generation,
                        &mut config,
                        "retry_budget_exhausted",
                        Some("session_write_budget_exhausted"),
                        None,
                        session_write_attempts,
                    ) {
                        return;
                    }
                    offline_sync_publish_transition(
                        &control,
                        generation,
                        "retry_budget_exhausted",
                        Some("session_write_budget_exhausted"),
                        None,
                        session_write_attempts,
                        Some(delivery),
                    );
                    return;
                }
                action_is_reconcile = false;
                reconciled_after_backoff = false;
                continue;
            }
            if matches!(
                outcome_state,
                "exact_retrieval_verified"
                    | "conflict_observed"
                    | "blocked_refusal"
                    | "blocked_unsupported"
            ) {
                if !offline_sync_persist_or_block(
                    &control,
                    generation,
                    &mut config,
                    outcome_state,
                    outcome_reason,
                    None,
                    session_write_attempts,
                ) {
                    return;
                }
                offline_sync_publish_transition(
                    &control,
                    generation,
                    outcome_state,
                    outcome_reason,
                    None,
                    session_write_attempts,
                    Some(delivery),
                );
                return;
            }

            retry_ordinal = retry_ordinal.saturating_add(1);
            let delay = offline_sync_backoff(config.timing, retry_ordinal);
            let next_attempt_at_ms = offline_sync_next_attempt_at(delay).ok();
            if !offline_sync_persist_or_block(
                &control,
                generation,
                &mut config,
                outcome_state,
                outcome_reason,
                next_attempt_at_ms,
                session_write_attempts,
            ) {
                return;
            }
            offline_sync_publish_transition(
                &control,
                generation,
                outcome_state,
                outcome_reason,
                next_attempt_at_ms,
                session_write_attempts,
                Some(delivery),
            );
            drop(_write_lock);
            if offline_sync_wait(&control, generation, delay) {
                return;
            }
            reconciled_after_backoff = true;
            break;
        }
    }
}

fn offline_sync_prearm_failure(state: &OfflineSyncState, error: &NativeOperationFailure) {
    let mut runtime = state
        .control
        .runtime
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    runtime.snapshot = OfflineSyncSnapshot::disarmed(Some(error.code));
    runtime.lifecycle_busy = false;
    state.control.wake.notify_all();
}

// The frozen command contract has six target selectors; the internal helper
// additionally receives Tauri state and testable timing.
#[allow(clippy::too_many_arguments)]
fn arm_offline_sync_inner(
    state: &OfflineSyncState,
    vault_path: String,
    credential_path: String,
    event_id: String,
    provider_id: String,
    manifest_id: String,
    admission_path: String,
    timing: OfflineSyncTiming,
) -> Result<OfflineSyncSnapshot, NativeOperationFailure> {
    let (finished_worker, arming_generation) = {
        let mut runtime = state
            .control
            .runtime
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if runtime.lifecycle_busy
            || runtime
                .worker
                .as_ref()
                .is_some_and(|worker| !worker.is_finished())
        {
            return Err(NativeOperationFailure::new("offline_sync_already_armed"));
        }
        let next_generation = runtime
            .generation
            .checked_add(1)
            .ok_or_else(|| NativeOperationFailure::new("offline_sync_state_rejected"))?;
        runtime.lifecycle_busy = true;
        runtime.stop_requested = false;
        runtime.generation = next_generation;
        (runtime.worker.take(), next_generation)
    };
    if let Some(worker) = finished_worker {
        let _ = worker.join();
    }
    let (config, target, delivery) = match prepare_offline_sync_config(
        vault_path,
        credential_path,
        event_id,
        provider_id,
        manifest_id,
        admission_path,
        timing,
    ) {
        Ok(prepared) => prepared,
        Err(error) => {
            let interrupted = {
                let mut runtime = state
                    .control
                    .runtime
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                let interrupted = runtime.generation != arming_generation || runtime.stop_requested;
                if interrupted {
                    runtime.lifecycle_busy = false;
                    state.control.wake.notify_all();
                }
                interrupted
            };
            if interrupted {
                return Err(NativeOperationFailure::new("offline_sync_paused"));
            }
            offline_sync_prearm_failure(state, &error);
            return Err(error);
        }
    };
    let generation = {
        let mut runtime = state
            .control
            .runtime
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if runtime.generation != arming_generation || runtime.stop_requested {
            runtime.lifecycle_busy = false;
            state.control.wake.notify_all();
            return Err(NativeOperationFailure::new("offline_sync_paused"));
        }
        runtime.stop_requested = false;
        runtime.snapshot = OfflineSyncSnapshot {
            schema: OFFLINE_SYNC_SCHEMA,
            state: "armed_idle".to_owned(),
            armed: true,
            app_lifetime_only: true,
            target: Some(target),
            session_write_attempts: 0,
            max_session_write_attempts: OFFLINE_SYNC_MAX_SESSION_WRITE_ATTEMPTS,
            next_attempt_at_ms: None,
            last_transition_at_ms: authored_now().unwrap_or(0),
            reason_code: None,
            last_http_status: None,
            last_refusal_code: None,
            delivery: Some(delivery),
            warning: OFFLINE_SYNC_WARNING,
        };
        arming_generation
    };
    let worker_control = Arc::clone(&state.control);
    let worker = thread::Builder::new()
        .name("ion-offline-sync".to_owned())
        .spawn(move || run_offline_sync_worker(worker_control, generation, config))
        .map_err(|_| NativeOperationFailure::new("offline_sync_worker_unavailable"));
    let mut runtime = state
        .control
        .runtime
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    if runtime.generation != arming_generation || runtime.stop_requested {
        drop(runtime);
        if let Ok(worker) = worker {
            let _ = worker.join();
        }
        let mut runtime = state
            .control
            .runtime
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        runtime.lifecycle_busy = false;
        state.control.wake.notify_all();
        return Err(NativeOperationFailure::new("offline_sync_paused"));
    }
    let result = match worker {
        Ok(worker) => {
            runtime.worker = Some(worker);
            Ok(runtime.snapshot.clone())
        }
        Err(error) => {
            runtime.snapshot = OfflineSyncSnapshot::disarmed(Some(error.code));
            Err(error)
        }
    };
    runtime.lifecycle_busy = false;
    state.control.wake.notify_all();
    result
}

fn pause_offline_sync_state(state: &OfflineSyncState, reason_code: &str) -> OfflineSyncSnapshot {
    let worker = {
        let mut runtime = state
            .control
            .runtime
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let mut pause_requested = false;
        if runtime.lifecycle_busy {
            runtime.stop_requested = true;
            runtime.generation = runtime.generation.saturating_add(1);
            state.control.wake.notify_all();
            pause_requested = true;
            while runtime.lifecycle_busy {
                runtime = state
                    .control
                    .wake
                    .wait(runtime)
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
            }
        }
        runtime.lifecycle_busy = true;
        runtime.stop_requested = true;
        if !pause_requested {
            runtime.generation = runtime.generation.saturating_add(1);
        }
        state.control.wake.notify_all();
        runtime.worker.take()
    };
    // Join outside every state and delivery lock. Paths and custody binding
    // digests live only in the worker closure and drop before this returns.
    if let Some(worker) = worker {
        let _ = worker.join();
    }
    let mut runtime = state
        .control
        .runtime
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    runtime.snapshot = OfflineSyncSnapshot::disarmed(Some(reason_code));
    runtime.stop_requested = false;
    runtime.lifecycle_busy = false;
    state.control.wake.notify_all();
    runtime.snapshot.clone()
}

#[tauri::command]
fn arm_offline_sync(
    state: tauri::State<'_, OfflineSyncState>,
    vault_path: String,
    credential_path: String,
    event_id: String,
    provider_id: String,
    manifest_id: String,
    admission_path: String,
) -> Result<OfflineSyncSnapshot, NativeOperationFailure> {
    arm_offline_sync_inner(
        &state,
        vault_path,
        credential_path,
        event_id,
        provider_id,
        manifest_id,
        admission_path,
        OfflineSyncTiming::default(),
    )
}

#[tauri::command]
fn pause_offline_sync(
    state: tauri::State<'_, OfflineSyncState>,
) -> Result<OfflineSyncSnapshot, NativeOperationFailure> {
    Ok(pause_offline_sync_state(&state, "user_paused"))
}

#[tauri::command]
fn offline_sync_snapshot(state: tauri::State<'_, OfflineSyncState>) -> OfflineSyncSnapshot {
    state
        .control
        .runtime
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .snapshot
        .clone()
}

fn write_public_event_export(
    directory: &Path,
    session: &ClientSession,
) -> Result<usize, NativeOperationFailure> {
    let uncertain = || NativeOperationFailure::new("public_event_export_state_uncertain");
    create_private_directory(directory).map_err(|_| uncertain())?;
    let events = session.export_public_continuity();
    if events.is_empty() || events.len() > MAX_EVENTS {
        return Err(uncertain());
    }
    let mut expected_ids = BTreeSet::new();
    for event in &events {
        let event_id = event_id_from_complete_bytes(event).ok_or_else(&uncertain)?;
        if !expected_ids.insert(event_id) {
            return Err(uncertain());
        }
        write_new_synced(&directory.join(format!("{event_id}.cbor")), event)
            .map_err(|_| uncertain())?;
    }
    File::open(directory)
        .and_then(|root| root.sync_all())
        .and_then(|_| File::open(directory.parent().expect("validated export has a parent")))
        .and_then(|parent| parent.sync_all())
        .map_err(|_| uncertain())?;
    let observed = read_public_continuity_directory(directory).map_err(|_| uncertain())?;
    let observed_ids: BTreeSet<_> = observed
        .events
        .iter()
        .map(|bytes| event_id_from_complete_bytes(bytes).ok_or_else(&uncertain))
        .collect::<Result<_, _>>()?;
    if observed_ids != expected_ids {
        return Err(uncertain());
    }
    Ok(events.len())
}

fn publish_pairing_response(
    response_directory: &Path,
    response: &DevicePairingResponse,
) -> Result<(), NativeOperationFailure> {
    let publication_uncertain =
        || NativeOperationFailure::new("pairing_response_publication_uncertain");
    // `mkdir` is the create-only publication reservation. Unlike a plain
    // directory rename on Unix, it cannot replace an empty destination that
    // appeared after the final pre-sign absence check.
    create_private_directory(response_directory).map_err(|_| publication_uncertain())?;
    let result = (|| -> Result<(), NativeOperationFailure> {
        let events_directory = response_directory.join("events");
        create_private_directory(&events_directory).map_err(|_| publication_uncertain())?;
        let events = response.public_events();
        if events.is_empty() || events.len() > MAX_EVENTS {
            return Err(publication_uncertain());
        }
        let mut event_ids = BTreeSet::new();
        for event in events {
            if event.bytes.is_empty() || event.bytes.len() > MAX_EVENT_BYTES {
                return Err(publication_uncertain());
            }
            let event_id =
                event_id_from_complete_bytes(&event.bytes).ok_or_else(&publication_uncertain)?;
            if event.event_id != event_id.to_string() || !event_ids.insert(event_id) {
                return Err(publication_uncertain());
            }
            let path = events_directory.join(format!("{event_id}.cbor"));
            write_new_synced(&path, &event.bytes).map_err(|_| publication_uncertain())?;
        }

        let mut metadata_bytes =
            serde_json::to_vec_pretty(response.metadata()).map_err(|_| publication_uncertain())?;
        metadata_bytes.push(b'\n');
        if metadata_bytes.len() > MAX_PAIRING_JSON_BYTES {
            return Err(publication_uncertain());
        }
        // Metadata is written last, so its presence follows the complete
        // create-only event inventory on the cooperative path.
        write_new_synced(
            &response_directory.join("pairing-response.json"),
            &metadata_bytes,
        )
        .map_err(|_| publication_uncertain())?;
        File::open(&events_directory)
            .and_then(|directory| directory.sync_all())
            .and_then(|_| File::open(response_directory))
            .and_then(|directory| directory.sync_all())
            .map_err(|_| publication_uncertain())?;
        #[cfg(unix)]
        File::open(
            response_directory
                .parent()
                .expect("validated response directory has a parent"),
        )
        .and_then(|directory| directory.sync_all())
        .map_err(|_| publication_uncertain())?;
        Ok(())
    })();
    // The root vault is already advanced. On failure, leave the public-only
    // partial directory in place and report uncertainty; recursive cleanup
    // would reintroduce path-swap deletion risk.
    result?;
    Ok(())
}

fn same_destination(left: &Path, right: &Path) -> Result<bool, NativeOperationFailure> {
    let left_parent = left
        .parent()
        .and_then(|parent| fs::canonicalize(parent).ok())
        .ok_or_else(|| NativeOperationFailure::new("identity_destination_rejected"))?;
    let left = left_parent.join(
        left.file_name()
            .ok_or_else(|| NativeOperationFailure::new("identity_destination_rejected"))?,
    );
    let right = fs::canonicalize(right)
        .map_err(|_| NativeOperationFailure::new("identity_destination_rejected"))?;
    Ok(left == right)
}

fn require_signing_review_classification(
    operation: ClientSigningOperation,
    kind: &str,
    impact: u8,
    failure_code: &'static str,
) -> Result<(), NativeOperationFailure> {
    let descriptor = client_signing_operation_descriptor(operation);
    let class_matches_impact = matches!(
        (descriptor.class, impact),
        (ClientSigningClass::HighImpactAuthorityChanging, 1)
            | (ClientSigningClass::OrdinaryAuthoredContent, 0)
    );
    if descriptor.control != ClientSigningControl::ExactSummaryIdConfirmation
        || descriptor.core_kind != Some(kind)
        || descriptor.core_impact != Some(impact)
        || !class_matches_impact
    {
        return Err(NativeOperationFailure::new(failure_code));
    }
    Ok(())
}

fn identity_review_snapshot(review: &Core00DelegationSigningReview) -> SigningReviewSnapshot {
    SigningReviewSnapshot {
        summary_id: review.summary_id.to_string(),
        kind: review.kind.clone(),
        impact: review.impact,
        authored_at_ms: review.authored_at_ms,
        payload_hex: review.payload_hex.clone(),
        payload_sha256: review.payload_sha256.to_string(),
        signature_structure_hex: review.signature_structure_hex.clone(),
        signature_structure_sha256: review.signature_structure_sha256.to_string(),
        issuer_identity: Some(review.issuer_identity.to_string()),
        signing_key_ref: Some(review.signing_key_ref.to_string()),
        signer_sequence: Some(review.signer_sequence.to_string()),
        signer_previous: Some(review.signer_previous.to_string()),
        device_key_id: Some(review.device_key_id.to_string()),
        device_public_key_hex: Some(review.device_public_key_hex.clone()),
        permitted_event_kinds: Some(review.permitted_event_kinds.clone()),
        scope: review.scope.map(|value| value.to_string()),
        expires_at_ms: review.expires_at_ms,
    }
}

fn profile_review_snapshot(
    review: &Core01SigningReview,
    authored_at_ms: u64,
) -> SigningReviewSnapshot {
    SigningReviewSnapshot {
        summary_id: review.summary_id.to_string(),
        kind: review.kind.clone(),
        impact: review.impact,
        authored_at_ms,
        payload_hex: review.payload_hex.clone(),
        payload_sha256: review.payload_sha256.to_string(),
        signature_structure_hex: review.signature_structure_hex.clone(),
        signature_structure_sha256: review.signature_structure_sha256.to_string(),
        issuer_identity: None,
        signing_key_ref: None,
        signer_sequence: None,
        signer_previous: None,
        device_key_id: None,
        device_public_key_hex: None,
        permitted_event_kinds: None,
        scope: None,
        expires_at_ms: None,
    }
}

fn revocation_review_snapshot(
    review: &Core01SigningReview,
    semantics: &DeviceRevocationSemantics,
) -> SigningReviewSnapshot {
    SigningReviewSnapshot {
        summary_id: review.summary_id.to_string(),
        kind: review.kind.clone(),
        impact: review.impact,
        authored_at_ms: semantics.authored_at_ms,
        payload_hex: review.payload_hex.clone(),
        payload_sha256: review.payload_sha256.to_string(),
        signature_structure_hex: review.signature_structure_hex.clone(),
        signature_structure_sha256: review.signature_structure_sha256.to_string(),
        issuer_identity: Some(semantics.issuer_identity.to_string()),
        signing_key_ref: Some(semantics.signing_key_ref.to_string()),
        signer_sequence: Some(semantics.signer_sequence.to_string()),
        signer_previous: semantics.signer_previous.map(|value| value.to_string()),
        device_key_id: Some(semantics.target_device_key_id.to_string()),
        device_public_key_hex: None,
        permitted_event_kinds: None,
        scope: None,
        expires_at_ms: None,
    }
}

fn generate_credential_file_inner(
    credential_path: String,
) -> Result<CredentialCreationSnapshot, NativeOperationFailure> {
    let path = PathBuf::from(credential_path);
    let path = validate_new_destination(&path, false)
        .map_err(|_| NativeOperationFailure::new("credential_creation_rejected"))?;
    let mut credential = Zeroizing::new(vec![0_u8; GENERATED_CREDENTIAL_BYTES]);
    getrandom::fill(&mut credential)
        .map_err(|_| NativeOperationFailure::new("credential_creation_rejected"))?;
    write_new_synced(&path, &credential).map_err(|failure| match failure {
        NewFileWriteFailure::NotCreated => {
            NativeOperationFailure::new("credential_creation_rejected")
        }
        NewFileWriteFailure::StateUncertain => {
            NativeOperationFailure::new("credential_state_uncertain")
        }
    })?;
    Ok(CredentialCreationSnapshot { created: true })
}

#[tauri::command]
fn generate_credential_file(
    credential_path: String,
) -> Result<CredentialCreationSnapshot, NativeOperationFailure> {
    generate_credential_file_inner(credential_path)
}

fn begin_device_pairing_inner(
    identity_id: String,
    event_directory: String,
    credential_path: String,
    pending_path: String,
    request_path: String,
) -> Result<BegunDevicePairingSnapshot, NativeOperationFailure> {
    let identity_id = parse_digest32_with_code(&identity_id, "pairing_input_rejected")?;
    let event_directory = PathBuf::from(event_directory);
    let continuity = read_public_continuity_directory(&event_directory)?;
    let canonical_event_directory = fs::canonicalize(&event_directory)
        .map_err(|_| NativeOperationFailure::new("pairing_input_rejected"))?;

    let credential_path = validate_new_pairing_file(Path::new(&credential_path), "ioncredential")?;
    let pending_path = validate_new_pairing_file(Path::new(&pending_path), "ionpair")?;
    let request_path = validate_new_pairing_file(Path::new(&request_path), "json")?;
    ensure_distinct_new_paths(&[&credential_path, &pending_path, &request_path])?;
    if [&credential_path, &pending_path, &request_path]
        .iter()
        .any(|path| path.parent() == Some(canonical_event_directory.as_path()))
    {
        return Err(NativeOperationFailure::new("pairing_selection_rejected"));
    }

    let mut credential = Zeroizing::new(vec![0_u8; GENERATED_CREDENTIAL_BYTES]);
    getrandom::fill(&mut credential)
        .map_err(|_| NativeOperationFailure::new("pairing_preparation_rejected"))?;
    let prepared = engine_prepare_device_pairing(
        identity_id,
        &continuity.evidence_inputs(),
        credential.to_vec(),
    )
    .map_err(|_| NativeOperationFailure::new("pairing_preparation_rejected"))?;
    let mut request_bytes = serde_json::to_vec_pretty(prepared.request())
        .map_err(|_| NativeOperationFailure::new("pairing_preparation_rejected"))?;
    request_bytes.push(b'\n');
    if request_bytes.len() > MAX_PAIRING_JSON_BYTES {
        return Err(NativeOperationFailure::new("pairing_preparation_rejected"));
    }

    write_new_synced(&credential_path, &credential).map_err(|failure| match failure {
        NewFileWriteFailure::NotCreated => NativeOperationFailure::new("pairing_output_rejected"),
        NewFileWriteFailure::StateUncertain => {
            NativeOperationFailure::new("pairing_output_state_uncertain")
        }
    })?;
    write_new_synced(&pending_path, prepared.sealed_pending_bytes())
        .map_err(|_| NativeOperationFailure::new("pairing_output_state_uncertain"))?;
    write_new_synced(&request_path, &request_bytes)
        .map_err(|_| NativeOperationFailure::new("pairing_output_state_uncertain"))?;

    let (stored_credential, credential_metadata) =
        validate_existing_pairing_file(&credential_path, "ioncredential", MAX_CREDENTIAL_BYTES)
            .map_err(|_| NativeOperationFailure::new("pairing_output_state_uncertain"))?;
    let (stored_pending, _) =
        validate_existing_pairing_file(&pending_path, "ionpair", MAX_CONTAINER_BYTES)
            .map_err(|_| NativeOperationFailure::new("pairing_output_state_uncertain"))?;
    let (stored_request, _, parsed_request) = read_device_pairing_request(&request_path)
        .map_err(|_| NativeOperationFailure::new("pairing_output_state_uncertain"))?;
    if !credential_permissions_restrictive(&credential_metadata)
        || stored_credential.as_slice() != credential.as_slice()
        || stored_pending.as_slice() != prepared.sealed_pending_bytes()
        || stored_request.as_slice() != request_bytes.as_slice()
        || parsed_request != *prepared.request()
    {
        return Err(NativeOperationFailure::new(
            "pairing_output_state_uncertain",
        ));
    }

    Ok(BegunDevicePairingSnapshot {
        operation: "device_pair_begin",
        request_id: prepared.request().request_id.clone(),
        identity_id: prepared.request().body.identity_id.clone(),
        device_key_id: prepared.request().body.device_key_id.clone(),
        request_path_label: path_label(&request_path),
        pending_path_label: path_label(&pending_path),
        credential_path_label: path_label(&credential_path),
        warning: "The public request contains a local device-key possession signature created without a SummaryId. It proves only control of the proposed device key, correlates that key with this identity, and grants no authority; any delegation still requires the root holder's separate exact high-impact review. The encrypted pending package and separate credential remain on this installation; transfer only the named request JSON for review.",
    })
}

#[tauri::command]
fn begin_device_pairing(
    identity_id: String,
    event_directory: String,
    credential_path: String,
    pending_path: String,
    request_path: String,
) -> Result<BegunDevicePairingSnapshot, NativeOperationFailure> {
    begin_device_pairing_inner(
        identity_id,
        event_directory,
        credential_path,
        pending_path,
        request_path,
    )
}

fn prepare_identity_creation_inner(
    state: &OperationState,
    vault_path: String,
    credential_path: String,
) -> Result<IdentityPreparationSnapshot, NativeOperationFailure> {
    let vault_path = validate_new_destination(Path::new(&vault_path), true)?;
    let credential_path = PathBuf::from(credential_path);
    let (credential_bytes, credential_metadata) =
        read_checked_input(&credential_path, MAX_CREDENTIAL_BYTES, false)
            .map_err(|_| NativeOperationFailure::new("identity_preparation_rejected"))?;
    if credential_bytes.len() != GENERATED_CREDENTIAL_BYTES
        || credential_metadata.len() != GENERATED_CREDENTIAL_BYTES as u64
        || !credential_permissions_restrictive(&credential_metadata)
        || same_destination(&vault_path, &credential_path)?
    {
        return Err(NativeOperationFailure::new("identity_destination_rejected"));
    }
    let authored_at_ms = authored_now()?;
    let prepared = engine_prepare_identity_creation(authored_at_ms)
        .map_err(|_| NativeOperationFailure::new("identity_preparation_rejected"))?;
    require_signing_review_classification(
        prepared.operation(),
        &prepared.review().kind,
        prepared.review().impact,
        "identity_preparation_rejected",
    )?;
    let signing_review = identity_review_snapshot(prepared.review());
    let snapshot = IdentityPreparationSnapshot {
        operation: "identity_create",
        signing_review,
        vault_path_label: path_label(&vault_path),
        credential_path_label: path_label(&credential_path),
        warning: "Preparation has already created a self-certifying identity-genesis signature locally; the displayed SummaryId does not cover those genesis bytes. It covers only this exact high-impact first-device delegation, which remains unsigned, and no identity vault is written until that SummaryId is confirmed. The separate credential file already exists and remains user-held if this operation is cancelled.",
    };
    let mut pending = state
        .pending
        .lock()
        .map_err(|_| NativeOperationFailure::new("pending_operation_unavailable"))?;
    if pending.is_some() {
        return Err(NativeOperationFailure::new("pending_operation_exists"));
    }
    *pending = Some(PendingOperation::Identity(Box::new(
        PendingIdentityCreation {
            prepared,
            vault_path,
            credential_path,
            credential_bytes,
        },
    )));
    Ok(snapshot)
}

#[tauri::command]
fn prepare_identity_creation(
    state: tauri::State<'_, OperationState>,
    vault_path: String,
    credential_path: String,
) -> Result<IdentityPreparationSnapshot, NativeOperationFailure> {
    prepare_identity_creation_inner(&state, vault_path, credential_path)
}

fn confirm_identity_creation_inner(
    state: &OperationState,
    summary_id: String,
) -> Result<ClientSnapshot, NativeOperationFailure> {
    let confirmed_summary_id = parse_digest32(&summary_id)?;
    let mut guard = state
        .pending
        .lock()
        .map_err(|_| NativeOperationFailure::new("pending_operation_unavailable"))?;
    let Some(PendingOperation::Identity(pending)) = guard.as_ref() else {
        return Err(NativeOperationFailure::new("stale_prepared_operation"));
    };
    if pending.prepared.review().summary_id != confirmed_summary_id {
        return Err(NativeOperationFailure::new("review_confirmation_mismatch"));
    }
    let Some(PendingOperation::Identity(pending)) = guard.take() else {
        unreachable!("checked identity preparation")
    };
    drop(guard);

    validate_new_destination(&pending.vault_path, true)?;
    let (current_credential, metadata) =
        read_checked_input(&pending.credential_path, MAX_CREDENTIAL_BYTES, false)
            .map_err(|_| NativeOperationFailure::new("identity_preparation_rejected"))?;
    if metadata.len() != GENERATED_CREDENTIAL_BYTES as u64
        || !credential_permissions_restrictive(&metadata)
        || current_credential.as_slice() != pending.credential_bytes.as_slice()
    {
        return Err(NativeOperationFailure::new("stale_prepared_operation"));
    }
    let mut current_credential = current_credential;
    let mut verification_credential = current_credential.clone();
    let created = engine_confirm_identity_creation(
        pending.prepared,
        confirmed_summary_id,
        std::mem::take(&mut *current_credential),
    )
    .map_err(|_| NativeOperationFailure::new("identity_preparation_rejected"))?;
    write_new_synced(&pending.vault_path, created.sealed_vault_bytes()).map_err(|failure| {
        match failure {
            NewFileWriteFailure::NotCreated => {
                NativeOperationFailure::new("storage_commit_rejected")
            }
            NewFileWriteFailure::StateUncertain => {
                NativeOperationFailure::new("storage_state_uncertain")
            }
        }
    })?;

    let (stored_vault, _) = read_checked_input(&pending.vault_path, MAX_CONTAINER_BYTES, true)
        .map_err(|_| NativeOperationFailure::new("storage_state_uncertain"))?;
    let reopened = open_session(
        &stored_vault,
        std::mem::take(&mut *verification_credential),
        &[],
    )
    .map_err(|_| NativeOperationFailure::new("storage_state_uncertain"))?;
    if stored_vault.as_slice() != created.sealed_vault_bytes()
        || reopened.snapshot() != created.snapshot()
    {
        return Err(NativeOperationFailure::new("storage_state_uncertain"));
    }
    Ok(created.into_snapshot())
}

#[tauri::command]
fn confirm_identity_creation(
    state: tauri::State<'_, OperationState>,
    summary_id: String,
) -> Result<ClientSnapshot, NativeOperationFailure> {
    confirm_identity_creation_inner(&state, summary_id)
}

fn prepare_device_pairing_approval_inner(
    state: &OperationState,
    vault_path: String,
    credential_path: String,
    request_path: String,
    response_directory: String,
) -> Result<PairingApprovalPreparationSnapshot, NativeOperationFailure> {
    let vault_path = PathBuf::from(vault_path);
    let credential_path = PathBuf::from(credential_path);
    let request_path = PathBuf::from(request_path);
    let response_directory = validate_new_pairing_directory(Path::new(&response_directory))?;
    let (vault_bytes, vault_metadata) = read_checked_input(&vault_path, MAX_CONTAINER_BYTES, true)
        .map_err(|_| NativeOperationFailure::new("pairing_input_rejected"))?;
    let (mut credential_bytes, credential_metadata) =
        read_checked_input(&credential_path, MAX_CREDENTIAL_BYTES, false)
            .map_err(|_| NativeOperationFailure::new("pairing_input_rejected"))?;
    let (request_bytes, request_metadata, request) = read_device_pairing_request(&request_path)?;
    if same_file(&vault_metadata, &credential_metadata)
        || same_file(&vault_metadata, &request_metadata)
        || same_file(&credential_metadata, &request_metadata)
        || !credential_permissions_restrictive(&credential_metadata)
    {
        return Err(NativeOperationFailure::new("pairing_selection_rejected"));
    }

    let original_vault = vault_bytes;
    let original_request = request_bytes;
    let verification_credential = credential_bytes.clone();
    let session = open_session(&original_vault, std::mem::take(&mut *credential_bytes), &[])
        .map_err(|_| NativeOperationFailure::new("pairing_preparation_rejected"))?;
    let authored_at_ms = authored_now()?;
    let prepared = session
        .prepare_device_pairing_request(&request, authored_at_ms)
        .map_err(|_| NativeOperationFailure::new("pairing_preparation_rejected"))?;
    require_signing_review_classification(
        prepared.operation(),
        &prepared.review().kind,
        prepared.review().impact,
        "pairing_preparation_rejected",
    )?;
    let signing_review = identity_review_snapshot(prepared.review());
    let snapshot = PairingApprovalPreparationSnapshot {
        operation: "device_pair_approve",
        request_id: prepared.request_id().to_string(),
        signing_review,
        device_key_id: request.body.device_key_id.clone(),
        device_public_key_hex: request.body.device_public_key_hex.clone(),
        permitted_event_kinds: request.body.permitted_event_kinds.clone(),
        response_directory_label: path_label(&response_directory),
        warning: "This exact high-impact review directly delegates device authority from the locally held root. Confirmation first compare-checks the root vault, then advances it atomically; only after authenticated reopen is a vault-free public response directory published.",
    };
    let mut pending = state
        .pending
        .lock()
        .map_err(|_| NativeOperationFailure::new("pending_operation_unavailable"))?;
    if pending.is_some() {
        return Err(NativeOperationFailure::new("pending_operation_exists"));
    }
    *pending = Some(PendingOperation::PairingApproval(Box::new(
        PendingPairingApproval {
            session,
            prepared,
            vault_path,
            credential_path,
            request_path,
            response_directory,
            original_vault,
            original_request,
            verification_credential,
        },
    )));
    Ok(snapshot)
}

#[tauri::command]
fn prepare_device_pairing_approval(
    state: tauri::State<'_, OperationState>,
    vault_path: String,
    credential_path: String,
    request_path: String,
    response_directory: String,
) -> Result<PairingApprovalPreparationSnapshot, NativeOperationFailure> {
    prepare_device_pairing_approval_inner(
        &state,
        vault_path,
        credential_path,
        request_path,
        response_directory,
    )
}

fn confirm_device_pairing_approval_inner(
    state: &OperationState,
    summary_id: String,
) -> Result<ConfirmedDevicePairingApprovalSnapshot, NativeOperationFailure> {
    let confirmed_summary_id = parse_digest32(&summary_id)?;
    let mut guard = state
        .pending
        .lock()
        .map_err(|_| NativeOperationFailure::new("pending_operation_unavailable"))?;
    let Some(PendingOperation::PairingApproval(pending)) = guard.as_ref() else {
        return Err(NativeOperationFailure::new("stale_prepared_operation"));
    };
    if pending.prepared.review().summary_id != confirmed_summary_id {
        return Err(NativeOperationFailure::new("review_confirmation_mismatch"));
    }
    let Some(PendingOperation::PairingApproval(mut pending)) = guard.take() else {
        unreachable!("checked pairing approval preparation")
    };
    drop(guard);

    let _write_lock = VaultWriteLock::acquire(&pending.vault_path)?;
    let (current_vault, _) = read_checked_input(&pending.vault_path, MAX_CONTAINER_BYTES, true)
        .map_err(|_| NativeOperationFailure::new("stale_prepared_operation"))?;
    let (current_credential, credential_metadata) =
        read_checked_input(&pending.credential_path, MAX_CREDENTIAL_BYTES, false)
            .map_err(|_| NativeOperationFailure::new("stale_prepared_operation"))?;
    let (current_request, _, _) = read_device_pairing_request(&pending.request_path)
        .map_err(|_| NativeOperationFailure::new("stale_prepared_operation"))?;
    let current_response_destination = validate_new_pairing_directory(&pending.response_directory)
        .map_err(|_| NativeOperationFailure::new("stale_prepared_operation"))?;
    if current_vault.as_slice() != pending.original_vault.as_slice()
        || current_credential.as_slice() != pending.verification_credential.as_slice()
        || current_request.as_slice() != pending.original_request.as_slice()
        || !credential_permissions_restrictive(&credential_metadata)
        || current_response_destination != pending.response_directory
    {
        return Err(NativeOperationFailure::new("stale_prepared_operation"));
    }

    let commit = pending
        .session
        .confirm_device_pairing_request(&pending.prepared, confirmed_summary_id)
        .map_err(|_| NativeOperationFailure::new("pairing_preparation_rejected"))?;
    let validated = commit
        .validate_for_application(&current_vault)
        .map_err(|_| NativeOperationFailure::new("stale_prepared_operation"))?;
    let (final_vault, _) = read_checked_input(&pending.vault_path, MAX_CONTAINER_BYTES, true)
        .map_err(|_| NativeOperationFailure::new("stale_prepared_operation"))?;
    let (final_credential, final_credential_metadata) =
        read_checked_input(&pending.credential_path, MAX_CREDENTIAL_BYTES, false)
            .map_err(|_| NativeOperationFailure::new("stale_prepared_operation"))?;
    let (final_request, _, _) = read_device_pairing_request(&pending.request_path)
        .map_err(|_| NativeOperationFailure::new("stale_prepared_operation"))?;
    if final_vault.as_slice() != pending.original_vault.as_slice()
        || final_credential.as_slice() != pending.verification_credential.as_slice()
        || final_request.as_slice() != pending.original_request.as_slice()
        || !credential_permissions_restrictive(&final_credential_metadata)
        || validate_new_pairing_directory(&pending.response_directory).is_err()
    {
        return Err(NativeOperationFailure::new("stale_prepared_operation"));
    }

    let atomic_write_failed =
        write_atomic(&pending.vault_path, validated.replacement_vault_bytes()).is_err();
    let (stored_vault, _) = read_checked_input(&pending.vault_path, MAX_CONTAINER_BYTES, true)
        .map_err(|_| NativeOperationFailure::new("storage_state_uncertain"))?;
    let durability_uncertain = match classify_atomic_write_observation(
        atomic_write_failed,
        &pending.original_vault,
        validated.replacement_vault_bytes(),
        &stored_vault,
    ) {
        AtomicWriteObservation::UnchangedAfterFailure => {
            return Err(NativeOperationFailure::new("storage_commit_rejected"));
        }
        AtomicWriteObservation::Replacement {
            durability_uncertain,
        } => durability_uncertain,
        AtomicWriteObservation::StateUncertain => {
            return Err(NativeOperationFailure::new("storage_state_uncertain"));
        }
    };
    let reopened = open_session(
        &stored_vault,
        std::mem::take(&mut *pending.verification_credential),
        &[],
    )
    .map_err(|_| NativeOperationFailure::new("storage_state_uncertain"))?;
    if reopened.snapshot() != validated.resulting_snapshot()
        || !reopened
            .export_public_continuity()
            .iter()
            .any(|bytes| bytes == validated.signed_event_bytes())
    {
        return Err(NativeOperationFailure::new("storage_state_uncertain"));
    }
    require_durable_pairing_publication(durability_uncertain)?;

    let request_id = pending.prepared.request_id().to_string();
    let (snapshot, response) = validated.into_parts();
    // Persisting the signed public response happens only after A's exact
    // replacement vault has been reread and authenticated. A publication
    // failure therefore cannot be reported as an ordinary rejection.
    publish_pairing_response(&pending.response_directory, &response)?;
    Ok(ConfirmedDevicePairingApprovalSnapshot {
        snapshot,
        request_id,
        response_created: true,
    })
}

#[tauri::command]
fn confirm_device_pairing_approval(
    state: tauri::State<'_, OperationState>,
    summary_id: String,
) -> Result<ConfirmedDevicePairingApprovalSnapshot, NativeOperationFailure> {
    confirm_device_pairing_approval_inner(&state, summary_id)
}

fn complete_device_pairing_inner(
    pending_path: String,
    credential_path: String,
    response_directory: String,
    vault_path: String,
) -> Result<ClientSnapshot, NativeOperationFailure> {
    let pending_path = PathBuf::from(pending_path);
    let credential_path = PathBuf::from(credential_path);
    let response_directory = PathBuf::from(response_directory);
    let vault_path = validate_new_destination(Path::new(&vault_path), true)
        .map_err(|_| NativeOperationFailure::new("pairing_selection_rejected"))?;
    let (pending_bytes, pending_metadata) =
        validate_existing_pairing_file(&pending_path, "ionpair", MAX_CONTAINER_BYTES)?;
    let (mut credential_bytes, credential_metadata) =
        read_checked_input(&credential_path, MAX_CREDENTIAL_BYTES, false)
            .map_err(|_| NativeOperationFailure::new("pairing_input_rejected"))?;
    if same_file(&pending_metadata, &credential_metadata)
        || !credential_permissions_restrictive(&credential_metadata)
        || same_destination(&vault_path, &pending_path)
            .map_err(|_| NativeOperationFailure::new("pairing_selection_rejected"))?
        || same_destination(&vault_path, &credential_path)
            .map_err(|_| NativeOperationFailure::new("pairing_selection_rejected"))?
    {
        return Err(NativeOperationFailure::new("pairing_selection_rejected"));
    }
    let response_input = read_pairing_response_directory(&response_directory)?;
    let response =
        engine_parse_device_pairing_response(response_input.metadata, response_input.events)
            .map_err(|_| NativeOperationFailure::new("pairing_completion_rejected"))?;
    let verification_credential = credential_bytes.clone();
    let completed = engine_complete_device_pairing(
        &pending_bytes,
        std::mem::take(&mut *credential_bytes),
        &response,
    )
    .map_err(|_| NativeOperationFailure::new("pairing_completion_rejected"))?;
    if completed
        .snapshot()
        .root_secret_present_on_this_installation
    {
        return Err(NativeOperationFailure::new("pairing_completion_rejected"));
    }

    let current_destination = validate_new_destination(&vault_path, true)
        .map_err(|_| NativeOperationFailure::new("stale_prepared_operation"))?;
    let (final_pending, _) =
        validate_existing_pairing_file(&pending_path, "ionpair", MAX_CONTAINER_BYTES)
            .map_err(|_| NativeOperationFailure::new("stale_prepared_operation"))?;
    let (final_credential, final_credential_metadata) =
        read_checked_input(&credential_path, MAX_CREDENTIAL_BYTES, false)
            .map_err(|_| NativeOperationFailure::new("stale_prepared_operation"))?;
    if current_destination != vault_path
        || final_pending.as_slice() != pending_bytes.as_slice()
        || final_credential.as_slice() != verification_credential.as_slice()
        || !credential_permissions_restrictive(&final_credential_metadata)
    {
        return Err(NativeOperationFailure::new("stale_prepared_operation"));
    }

    write_new_synced(&vault_path, completed.sealed_vault_bytes()).map_err(
        |failure| match failure {
            NewFileWriteFailure::NotCreated => {
                NativeOperationFailure::new("storage_commit_rejected")
            }
            NewFileWriteFailure::StateUncertain => {
                NativeOperationFailure::new("storage_state_uncertain")
            }
        },
    )?;
    let (stored_vault, _) = read_checked_input(&vault_path, MAX_CONTAINER_BYTES, true)
        .map_err(|_| NativeOperationFailure::new("storage_state_uncertain"))?;
    let reopened = open_session(&stored_vault, verification_credential.to_vec(), &[])
        .map_err(|_| NativeOperationFailure::new("storage_state_uncertain"))?;
    if stored_vault.as_slice() != completed.sealed_vault_bytes()
        || reopened.snapshot() != completed.snapshot()
        || reopened.snapshot().root_secret_present_on_this_installation
    {
        return Err(NativeOperationFailure::new("storage_state_uncertain"));
    }
    Ok(completed.into_snapshot())
}

#[tauri::command]
fn complete_device_pairing(
    pending_path: String,
    credential_path: String,
    response_directory: String,
    vault_path: String,
) -> Result<ClientSnapshot, NativeOperationFailure> {
    complete_device_pairing_inner(
        pending_path,
        credential_path,
        response_directory,
        vault_path,
    )
}

struct VaultWriteLock {
    path: PathBuf,
    file: File,
}

fn vault_write_lock_path(vault_path: &Path) -> Result<PathBuf, NativeOperationFailure> {
    let file_name = vault_path
        .file_name()
        .ok_or_else(|| NativeOperationFailure::new("storage_commit_rejected"))?;
    let mut lock_name = file_name.to_os_string();
    lock_name.push(".ion-client-write-lock");
    Ok(vault_path.with_file_name(lock_name))
}

impl VaultWriteLock {
    fn acquire(vault_path: &Path) -> Result<Self, NativeOperationFailure> {
        let path = vault_write_lock_path(vault_path)?;
        let mut options = OpenOptions::new();
        options.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options.mode(0o600);
        }
        let file = options
            .open(&path)
            .map_err(|_| NativeOperationFailure::new("storage_commit_rejected"))?;
        if file.sync_all().is_err() {
            remove_open_file_path_if_unchanged(&path, &file);
            return Err(NativeOperationFailure::new("storage_commit_rejected"));
        }
        Ok(Self { path, file })
    }
}

impl Drop for VaultWriteLock {
    fn drop(&mut self) {
        remove_open_file_path_if_unchanged(&self.path, &self.file);
    }
}

fn remove_open_file_path_if_unchanged(path: &Path, file: &File) {
    let Ok(open_metadata) = file.metadata() else {
        return;
    };
    let Ok(path_metadata) = fs::symlink_metadata(path) else {
        return;
    };
    if !path_metadata.file_type().is_symlink() && same_file(&open_metadata, &path_metadata) {
        let _ = fs::remove_file(path);
    }
}

#[derive(Debug, Eq, PartialEq)]
enum AtomicWriteObservation {
    UnchangedAfterFailure,
    Replacement { durability_uncertain: bool },
    StateUncertain,
}

fn classify_atomic_write_observation(
    write_failed: bool,
    original: &[u8],
    replacement: &[u8],
    observed: &[u8],
) -> AtomicWriteObservation {
    if write_failed && observed == original {
        AtomicWriteObservation::UnchangedAfterFailure
    } else if observed == replacement {
        AtomicWriteObservation::Replacement {
            durability_uncertain: write_failed,
        }
    } else {
        AtomicWriteObservation::StateUncertain
    }
}

fn require_durable_pairing_publication(
    durability_uncertain: bool,
) -> Result<(), NativeOperationFailure> {
    if durability_uncertain {
        return Err(NativeOperationFailure::new("storage_state_uncertain"));
    }
    Ok(())
}

fn prepare_profile_update_inner(
    state: &OperationState,
    vault_path: String,
    credential_path: String,
    display_name: String,
    biography: Option<String>,
) -> Result<ProfilePreparationSnapshot, NativeOperationFailure> {
    let vault_path = PathBuf::from(vault_path);
    let credential_path = PathBuf::from(credential_path);
    let (vault_bytes, vault_metadata) = read_checked_input(&vault_path, MAX_CONTAINER_BYTES, true)
        .map_err(|_| NativeOperationFailure::new("profile_preparation_rejected"))?;
    let (mut credential_bytes, credential_metadata) =
        read_checked_input(&credential_path, MAX_CREDENTIAL_BYTES, false)
            .map_err(|_| NativeOperationFailure::new("profile_preparation_rejected"))?;
    if same_file(&vault_metadata, &credential_metadata)
        || !credential_permissions_restrictive(&credential_metadata)
    {
        return Err(NativeOperationFailure::new("profile_preparation_rejected"));
    }
    let original_vault = vault_bytes;
    let verification_credential = credential_bytes.clone();
    let session = open_session(&original_vault, std::mem::take(&mut *credential_bytes), &[])
        .map_err(|_| NativeOperationFailure::new("profile_preparation_rejected"))?;
    let authored_at_ms = authored_now()?;
    let current_profile = ProfileFieldsSnapshot {
        display_name: session
            .snapshot()
            .profile
            .display_name
            .clone()
            .unwrap_or_default(),
        biography: session.snapshot().profile.biography.clone(),
    };
    let prepared = session
        .prepare_profile_update(display_name, biography, authored_at_ms)
        .map_err(|_| NativeOperationFailure::new("profile_preparation_rejected"))?;
    require_signing_review_classification(
        prepared.operation(),
        &prepared.review().kind,
        prepared.review().impact,
        "profile_preparation_rejected",
    )?;
    let proposed_profile = ProfileFieldsSnapshot {
        display_name: prepared.semantics().display_name.clone(),
        biography: prepared.semantics().biography.clone(),
    };
    let signing_review =
        profile_review_snapshot(prepared.review(), prepared.semantics().authored_at_ms);
    let snapshot = ProfilePreparationSnapshot {
        operation: "profile_update",
        signing_review,
        current_profile,
        proposed_profile,
        warning: "This public profile successor is prepared from the authenticated local vault. Confirmation signs only the displayed SummaryId, then compare-checks and atomically replaces that same vault. No provider is contacted.",
    };
    let mut pending = state
        .pending
        .lock()
        .map_err(|_| NativeOperationFailure::new("pending_operation_unavailable"))?;
    if pending.is_some() {
        return Err(NativeOperationFailure::new("pending_operation_exists"));
    }
    *pending = Some(PendingOperation::Profile(Box::new(PendingProfileUpdate {
        session,
        prepared,
        vault_path,
        credential_path,
        original_vault,
        verification_credential,
    })));
    Ok(snapshot)
}

#[tauri::command]
fn prepare_profile_update(
    state: tauri::State<'_, OperationState>,
    vault_path: String,
    credential_path: String,
    display_name: String,
    biography: Option<String>,
) -> Result<ProfilePreparationSnapshot, NativeOperationFailure> {
    prepare_profile_update_inner(&state, vault_path, credential_path, display_name, biography)
}

fn confirm_profile_update_inner(
    state: &OperationState,
    summary_id: String,
) -> Result<ClientSnapshot, NativeOperationFailure> {
    let confirmed_summary_id = parse_digest32(&summary_id)?;
    let mut guard = state
        .pending
        .lock()
        .map_err(|_| NativeOperationFailure::new("pending_operation_unavailable"))?;
    let Some(PendingOperation::Profile(pending)) = guard.as_ref() else {
        return Err(NativeOperationFailure::new("stale_prepared_operation"));
    };
    if pending.prepared.review().summary_id != confirmed_summary_id {
        return Err(NativeOperationFailure::new("review_confirmation_mismatch"));
    }
    let Some(PendingOperation::Profile(mut pending)) = guard.take() else {
        unreachable!("checked profile preparation")
    };
    drop(guard);

    let _write_lock = VaultWriteLock::acquire(&pending.vault_path)?;
    let (current_vault, _) = read_checked_input(&pending.vault_path, MAX_CONTAINER_BYTES, true)
        .map_err(|_| NativeOperationFailure::new("stale_prepared_operation"))?;
    let (current_credential, credential_metadata) =
        read_checked_input(&pending.credential_path, MAX_CREDENTIAL_BYTES, false)
            .map_err(|_| NativeOperationFailure::new("stale_prepared_operation"))?;
    if current_vault.as_slice() != pending.original_vault.as_slice()
        || current_credential.as_slice() != pending.verification_credential.as_slice()
        || !credential_permissions_restrictive(&credential_metadata)
    {
        return Err(NativeOperationFailure::new("stale_prepared_operation"));
    }

    let commit = pending
        .session
        .confirm_profile_update(&pending.prepared, confirmed_summary_id)
        .map_err(|_| NativeOperationFailure::new("profile_preparation_rejected"))?;
    let validated = commit
        .validate_for_application(&current_vault)
        .map_err(|_| NativeOperationFailure::new("stale_prepared_operation"))?;
    let (final_current_vault, _) =
        read_checked_input(&pending.vault_path, MAX_CONTAINER_BYTES, true)
            .map_err(|_| NativeOperationFailure::new("stale_prepared_operation"))?;
    let (final_credential, final_credential_metadata) =
        read_checked_input(&pending.credential_path, MAX_CREDENTIAL_BYTES, false)
            .map_err(|_| NativeOperationFailure::new("stale_prepared_operation"))?;
    if final_current_vault.as_slice() != pending.original_vault.as_slice()
        || final_credential.as_slice() != pending.verification_credential.as_slice()
        || !credential_permissions_restrictive(&final_credential_metadata)
    {
        return Err(NativeOperationFailure::new("stale_prepared_operation"));
    }

    let atomic_write_failed =
        write_atomic(&pending.vault_path, validated.replacement_vault_bytes()).is_err();
    let (stored_vault, _) = read_checked_input(&pending.vault_path, MAX_CONTAINER_BYTES, true)
        .map_err(|_| NativeOperationFailure::new("storage_state_uncertain"))?;
    let durability_uncertain = match classify_atomic_write_observation(
        atomic_write_failed,
        &pending.original_vault,
        validated.replacement_vault_bytes(),
        &stored_vault,
    ) {
        AtomicWriteObservation::UnchangedAfterFailure => {
            return Err(NativeOperationFailure::new("storage_commit_rejected"));
        }
        AtomicWriteObservation::Replacement {
            durability_uncertain,
        } => durability_uncertain,
        AtomicWriteObservation::StateUncertain => {
            return Err(NativeOperationFailure::new("storage_state_uncertain"));
        }
    };
    let reopened = open_session(
        &stored_vault,
        std::mem::take(&mut *pending.verification_credential),
        &[],
    )
    .map_err(|_| NativeOperationFailure::new("storage_state_uncertain"))?;
    if reopened.snapshot() != validated.resulting_snapshot()
        || !reopened
            .export_public_continuity()
            .iter()
            .any(|bytes| bytes == validated.signed_event_bytes())
    {
        return Err(NativeOperationFailure::new("storage_state_uncertain"));
    }
    if durability_uncertain {
        return Err(NativeOperationFailure::new("storage_state_uncertain"));
    }
    Ok(validated.into_resulting_snapshot())
}

#[tauri::command]
fn confirm_profile_update(
    state: tauri::State<'_, OperationState>,
    summary_id: String,
) -> Result<ClientSnapshot, NativeOperationFailure> {
    confirm_profile_update_inner(&state, summary_id)
}

fn prepare_text_publication_inner(
    state: &OperationState,
    vault_path: String,
    credential_path: String,
    text: String,
) -> Result<TextPublicationPreparationSnapshot, NativeOperationFailure> {
    let vault_path = PathBuf::from(vault_path);
    let credential_path = PathBuf::from(credential_path);
    let (vault_bytes, vault_metadata) = read_checked_input(&vault_path, MAX_CONTAINER_BYTES, true)
        .map_err(|_| NativeOperationFailure::new("text_publication_preparation_rejected"))?;
    let (mut credential_bytes, credential_metadata) =
        read_checked_input(&credential_path, MAX_CREDENTIAL_BYTES, false)
            .map_err(|_| NativeOperationFailure::new("text_publication_preparation_rejected"))?;
    if same_file(&vault_metadata, &credential_metadata)
        || !credential_permissions_restrictive(&credential_metadata)
    {
        return Err(NativeOperationFailure::new(
            "text_publication_preparation_rejected",
        ));
    }
    let original_vault = vault_bytes;
    let verification_credential = credential_bytes.clone();
    let session = open_session(&original_vault, std::mem::take(&mut *credential_bytes), &[])
        .map_err(|_| NativeOperationFailure::new("text_publication_preparation_rejected"))?;
    let queue_path = local_authorship_queue_path(&vault_path)?;
    validate_local_queue_before_signing(&queue_path, &session)?;
    // Receipt uses ordinary signed text. A retry on the same vault should reopen
    // the existing proof, and the selected vault must belong to the payee.
    if text.starts_with(r#"{"v":1,"type":"receipt."#) {
        if let Ok(record) = serde_json::from_str::<serde_json::Value>(&text) {
            let kind = record["type"].as_str();
            if matches!(kind, Some("receipt.received" | "receipt.corrected"))
                && record.get("terms").is_some()
                && record.get("previous").is_some()
                && record["currency"] == "AUD"
            {
                if record["receiver"].as_str() != Some(session.snapshot().identity_id.as_str()) {
                    return Err(NativeOperationFailure::new("receipt_identity_mismatch"));
                }
                let exists = session.snapshot().records.iter()
                    .flat_map(|entry| &entry.publications)
                    .filter(|post| post.text.starts_with(r#"{"v":1,"type":"receipt."#))
                    .filter_map(|post| serde_json::from_str::<serde_json::Value>(&post.text).ok())
                    .any(|prior| prior["type"] == record["type"]
                        && prior["receiver"] == record["receiver"]
                        && prior["ref"] == record["ref"]
                        && prior["previous"] == record["previous"]);
                if exists {
                    return Err(NativeOperationFailure::new("receipt_already_signed"));
                }
            }
        }
    }
    let authored_at_ms = authored_now()?;
    let prepared = session
        .prepare_text_publication(text, authored_at_ms)
        .map_err(|_| NativeOperationFailure::new("text_publication_preparation_rejected"))?;
    require_signing_review_classification(
        prepared.operation(),
        &prepared.review().kind,
        prepared.review().impact,
        "text_publication_preparation_rejected",
    )?;
    let mut signing_review = profile_review_snapshot(prepared.review(), authored_at_ms);
    signing_review.issuer_identity = Some(session.snapshot().identity_id.clone());
    let snapshot = TextPublicationPreparationSnapshot {
        operation: "text_publish",
        signing_review,
        record_key: prepared.record_key().to_string(),
        text: prepared.text().to_owned(),
        queue_path_label: path_label(&queue_path),
        warning: "This exact public text event will be signed and committed to the selected local vault, then copied to a local authorship queue with no provider selected. Queued does not mean submitted, delivered, relayed, synchronised, durable, or published.",
    };
    let mut pending = state
        .pending
        .lock()
        .map_err(|_| NativeOperationFailure::new("pending_operation_unavailable"))?;
    if pending.is_some() {
        return Err(NativeOperationFailure::new("pending_operation_exists"));
    }
    *pending = Some(PendingOperation::TextPublication(Box::new(
        PendingTextPublication {
            session,
            prepared,
            vault_path,
            credential_path,
            queue_path,
            original_vault,
            verification_credential,
        },
    )));
    Ok(snapshot)
}

#[tauri::command]
fn prepare_text_publication(
    state: tauri::State<'_, OperationState>,
    vault_path: String,
    credential_path: String,
    text: String,
) -> Result<TextPublicationPreparationSnapshot, NativeOperationFailure> {
    prepare_text_publication_inner(&state, vault_path, credential_path, text)
}

fn confirm_text_publication_inner(
    state: &OperationState,
    summary_id: String,
) -> Result<ConfirmedTextPublicationSnapshot, NativeOperationFailure> {
    let confirmed_summary_id = parse_digest32(&summary_id)?;
    let mut guard = state
        .pending
        .lock()
        .map_err(|_| NativeOperationFailure::new("pending_operation_unavailable"))?;
    let Some(PendingOperation::TextPublication(pending)) = guard.as_ref() else {
        return Err(NativeOperationFailure::new("stale_prepared_operation"));
    };
    if pending.prepared.review().summary_id != confirmed_summary_id {
        return Err(NativeOperationFailure::new("review_confirmation_mismatch"));
    }
    let Some(PendingOperation::TextPublication(mut pending)) = guard.take() else {
        unreachable!("checked text publication preparation")
    };
    drop(guard);

    let _write_lock = VaultWriteLock::acquire(&pending.vault_path)?;
    let (current_vault, _) = read_checked_input(&pending.vault_path, MAX_CONTAINER_BYTES, true)
        .map_err(|_| NativeOperationFailure::new("stale_prepared_operation"))?;
    let (current_credential, credential_metadata) =
        read_checked_input(&pending.credential_path, MAX_CREDENTIAL_BYTES, false)
            .map_err(|_| NativeOperationFailure::new("stale_prepared_operation"))?;
    let current_queue_path = local_authorship_queue_path(&pending.vault_path)
        .map_err(|_| NativeOperationFailure::new("stale_prepared_operation"))?;
    if current_vault.as_slice() != pending.original_vault.as_slice()
        || current_credential.as_slice() != pending.verification_credential.as_slice()
        || !credential_permissions_restrictive(&credential_metadata)
        || current_queue_path != pending.queue_path
    {
        return Err(NativeOperationFailure::new("stale_prepared_operation"));
    }
    validate_local_queue_before_signing(&pending.queue_path, &pending.session)?;

    let commit = pending
        .session
        .confirm_text_publication(&pending.prepared, confirmed_summary_id)
        .map_err(|_| NativeOperationFailure::new("text_publication_preparation_rejected"))?;
    let validated = commit
        .validate_for_application(&current_vault)
        .map_err(|_| NativeOperationFailure::new("stale_prepared_operation"))?;
    let event_id = validated.signed_event_id();
    let event_bytes = validated.signed_event_bytes().to_vec();
    let record_key = pending.prepared.record_key();

    let (final_vault, _) = read_checked_input(&pending.vault_path, MAX_CONTAINER_BYTES, true)
        .map_err(|_| NativeOperationFailure::new("stale_prepared_operation"))?;
    let (final_credential, final_credential_metadata) =
        read_checked_input(&pending.credential_path, MAX_CREDENTIAL_BYTES, false)
            .map_err(|_| NativeOperationFailure::new("stale_prepared_operation"))?;
    let final_queue_path = local_authorship_queue_path(&pending.vault_path)
        .map_err(|_| NativeOperationFailure::new("stale_prepared_operation"))?;
    if final_vault.as_slice() != pending.original_vault.as_slice()
        || final_credential.as_slice() != pending.verification_credential.as_slice()
        || !credential_permissions_restrictive(&final_credential_metadata)
        || final_queue_path != pending.queue_path
    {
        return Err(NativeOperationFailure::new("stale_prepared_operation"));
    }
    validate_local_queue_before_signing(&pending.queue_path, &pending.session)?;

    let atomic_write_failed =
        write_atomic(&pending.vault_path, validated.replacement_vault_bytes()).is_err();
    let (stored_vault, _) = read_checked_input(&pending.vault_path, MAX_CONTAINER_BYTES, true)
        .map_err(|_| NativeOperationFailure::new("storage_state_uncertain"))?;
    let durability_uncertain = match classify_atomic_write_observation(
        atomic_write_failed,
        &pending.original_vault,
        validated.replacement_vault_bytes(),
        &stored_vault,
    ) {
        AtomicWriteObservation::UnchangedAfterFailure => {
            return Err(NativeOperationFailure::new("storage_commit_rejected"));
        }
        AtomicWriteObservation::Replacement {
            durability_uncertain,
        } => durability_uncertain,
        AtomicWriteObservation::StateUncertain => {
            return Err(NativeOperationFailure::new("storage_state_uncertain"));
        }
    };
    let reopened = open_session(
        &stored_vault,
        std::mem::take(&mut *pending.verification_credential),
        &[],
    )
    .map_err(|_| NativeOperationFailure::new("storage_state_uncertain"))?;
    if reopened.snapshot() != validated.resulting_snapshot()
        || !reopened
            .export_public_continuity()
            .iter()
            .any(|bytes| bytes == event_bytes.as_slice())
        || !reopened.snapshot().records.iter().any(|record| {
            record.record_key == record_key.to_string()
                && record
                    .publications
                    .iter()
                    .any(|publication| publication.event_id == event_id.to_string())
        })
    {
        return Err(NativeOperationFailure::new("storage_state_uncertain"));
    }
    if durability_uncertain {
        return Err(NativeOperationFailure::new("storage_state_uncertain"));
    }

    // The vault is already durably advanced. A queue failure cannot be
    // reported as an ordinary rejection and must never be retried by signing.
    let queue_entry = append_local_authorship_queue(
        &pending.queue_path,
        &reopened,
        event_id,
        &event_bytes,
        record_key,
        None,
    )
    .map_err(|_| {
        NativeOperationFailure::new("local_authorship_committed_queue_recovery_required")
    })?;
    Ok(ConfirmedTextPublicationSnapshot {
        snapshot: validated.into_resulting_snapshot(),
        queue_entry,
    })
}

#[tauri::command]
fn confirm_text_publication(
    state: tauri::State<'_, OperationState>,
    summary_id: String,
) -> Result<ConfirmedTextPublicationSnapshot, NativeOperationFailure> {
    confirm_text_publication_inner(&state, summary_id)
}

fn prepare_image_publication_inner(
    state: &OperationState,
    vault_path: String,
    credential_path: String,
    image_path: String,
    text: String,
    alt_text: String,
) -> Result<ImageManifestPreparationSnapshot, NativeOperationFailure> {
    let vault_path = PathBuf::from(vault_path);
    let credential_path = PathBuf::from(credential_path);
    let image_path = PathBuf::from(image_path);
    let (vault_bytes, vault_metadata) = read_checked_input(&vault_path, MAX_CONTAINER_BYTES, true)
        .map_err(|_| NativeOperationFailure::new("image_publication_preparation_rejected"))?;
    let (mut credential_bytes, credential_metadata) =
        read_checked_input(&credential_path, MAX_CREDENTIAL_BYTES, false)
            .map_err(|_| NativeOperationFailure::new("image_publication_preparation_rejected"))?;
    let (source_bytes, source_metadata) =
        read_checked_input(&image_path, MAX_IMAGE_SOURCE_BYTES, false)
            .map_err(|_| NativeOperationFailure::new("image_input_rejected"))?;
    if same_file(&vault_metadata, &credential_metadata)
        || same_file(&vault_metadata, &source_metadata)
        || same_file(&credential_metadata, &source_metadata)
        || !credential_permissions_restrictive(&credential_metadata)
    {
        return Err(NativeOperationFailure::new(
            "image_publication_preparation_rejected",
        ));
    }
    let original_vault = vault_bytes;
    let verification_credential = credential_bytes.clone();
    let session = open_session(&original_vault, std::mem::take(&mut *credential_bytes), &[])
        .map_err(|_| NativeOperationFailure::new("image_publication_preparation_rejected"))?;
    let queue_path = local_authorship_queue_path(&vault_path)?;
    let media_path = local_media_path(&vault_path)?;
    validate_local_queue_before_signing(&queue_path, &session)?;
    read_local_media_store(&media_path, &session)?;
    let manifest_authored_at_ms = authored_now()?;
    let text_authored_at_ms = manifest_authored_at_ms
        .checked_add(1)
        .filter(|value| *value <= MAX_SAFE_UINT)
        .ok_or_else(|| NativeOperationFailure::new("local_time_rejected"))?;
    let prepared = session
        .prepare_image_publication(
            source_bytes.as_slice(),
            alt_text,
            text,
            manifest_authored_at_ms,
            text_authored_at_ms,
        )
        .map_err(|_| NativeOperationFailure::new("image_publication_preparation_rejected"))?;
    require_signing_review_classification(
        prepared.operation(),
        &prepared.manifest_review().kind,
        prepared.manifest_review().impact,
        "image_publication_preparation_rejected",
    )?;
    let asset = prepared.asset();
    let snapshot = ImageManifestPreparationSnapshot {
        operation: "image_manifest_publish",
        signing_review: profile_review_snapshot(
            prepared.manifest_review(),
            manifest_authored_at_ms,
        ),
        preview_png_base64: BASE64_STANDARD.encode(prepared.normalized_png_bytes()),
        media_type: asset.media_type.to_owned(),
        width: asset.pixel_width,
        height: asset.pixel_height,
        byte_length: asset.blob_length as u64,
        sha256: asset.blob_digest.clone(),
        alt_text: asset.alt_text.clone(),
        warning: "Review the exact normalized PNG facts and manifest signing summary. Source encoding and metadata have been discarded; no event is signed and no vault, media store, queue, or provider has changed yet.",
    };
    let mut pending = state
        .pending
        .lock()
        .map_err(|_| NativeOperationFailure::new("pending_operation_unavailable"))?;
    if pending.is_some() {
        return Err(NativeOperationFailure::new("pending_operation_exists"));
    }
    *pending = Some(PendingOperation::ImageManifest(Box::new(
        PendingImageManifestPublication {
            session,
            prepared,
            vault_path,
            credential_path,
            queue_path,
            media_path,
            original_vault,
            verification_credential,
            text_authored_at_ms,
        },
    )));
    Ok(snapshot)
}

#[tauri::command]
fn prepare_image_publication(
    state: tauri::State<'_, OperationState>,
    vault_path: String,
    credential_path: String,
    image_path: String,
    text: String,
    alt_text: String,
) -> Result<ImageManifestPreparationSnapshot, NativeOperationFailure> {
    prepare_image_publication_inner(
        &state,
        vault_path,
        credential_path,
        image_path,
        text,
        alt_text,
    )
}

fn validate_pending_image_custody(
    session: &ClientSession,
    vault_path: &Path,
    credential_path: &Path,
    queue_path: &Path,
    media_path: &Path,
    original_vault: &[u8],
    verification_credential: &[u8],
) -> Result<(), NativeOperationFailure> {
    let (current_vault, _) = read_checked_input(vault_path, MAX_CONTAINER_BYTES, true)
        .map_err(|_| NativeOperationFailure::new("stale_prepared_operation"))?;
    let (current_credential, credential_metadata) =
        read_checked_input(credential_path, MAX_CREDENTIAL_BYTES, false)
            .map_err(|_| NativeOperationFailure::new("stale_prepared_operation"))?;
    if current_vault.as_slice() != original_vault
        || current_credential.as_slice() != verification_credential
        || !credential_permissions_restrictive(&credential_metadata)
        || local_authorship_queue_path(vault_path)? != queue_path
        || local_media_path(vault_path)? != media_path
    {
        return Err(NativeOperationFailure::new("stale_prepared_operation"));
    }
    validate_local_queue_before_signing(queue_path, session)?;
    read_local_media_store(media_path, session)?;
    Ok(())
}

fn confirm_image_manifest_publication_inner(
    state: &OperationState,
    summary_id: String,
) -> Result<ImageTextPublicationPreparationSnapshot, NativeOperationFailure> {
    let confirmed_summary_id = parse_digest32(&summary_id)?;
    let mut guard = state
        .pending
        .lock()
        .map_err(|_| NativeOperationFailure::new("pending_operation_unavailable"))?;
    let Some(PendingOperation::ImageManifest(pending)) = guard.as_ref() else {
        return Err(NativeOperationFailure::new("stale_prepared_operation"));
    };
    if pending.prepared.manifest_review().summary_id != confirmed_summary_id {
        return Err(NativeOperationFailure::new("review_confirmation_mismatch"));
    }
    let Some(PendingOperation::ImageManifest(pending)) = guard.take() else {
        unreachable!("checked image manifest preparation")
    };
    let _write_lock = VaultWriteLock::acquire(&pending.vault_path)?;
    validate_pending_image_custody(
        &pending.session,
        &pending.vault_path,
        &pending.credential_path,
        &pending.queue_path,
        &pending.media_path,
        &pending.original_vault,
        &pending.verification_credential,
    )?;
    let prepared = pending
        .session
        .confirm_image_manifest(&pending.prepared, confirmed_summary_id)
        .map_err(|_| NativeOperationFailure::new("image_manifest_confirmation_rejected"))?;
    require_signing_review_classification(
        prepared.operation(),
        &prepared.text_review().kind,
        prepared.text_review().impact,
        "image_text_confirmation_rejected",
    )?;
    validate_pending_image_custody(
        &pending.session,
        &pending.vault_path,
        &pending.credential_path,
        &pending.queue_path,
        &pending.media_path,
        &pending.original_vault,
        &pending.verification_credential,
    )?;
    let asset = prepared.asset();
    let snapshot = ImageTextPublicationPreparationSnapshot {
        operation: "image_text_publish",
        signing_review: profile_review_snapshot(
            prepared.text_review(),
            pending.text_authored_at_ms,
        ),
        record_key: prepared.record_key().to_string(),
        text: prepared.text().to_owned(),
        image_manifest_id: prepared.manifest_event_id().to_string(),
        preview_png_base64: BASE64_STANDARD.encode(prepared.normalized_png_bytes()),
        media_type: asset.media_type.to_owned(),
        width: asset.pixel_width,
        height: asset.pixel_height,
        byte_length: asset.blob_length as u64,
        sha256: asset.blob_digest.clone(),
        alt_text: asset.alt_text.clone(),
        queue_path_label: path_label(&pending.queue_path),
        warning: "The exact image manifest has been signed only inside this pending native operation. Review the dependent text summary; nothing has been written to the vault, media store, queue, or provider yet.",
    };
    *guard = Some(PendingOperation::ImageText(Box::new(
        PendingImageTextPublication {
            session: pending.session,
            prepared,
            vault_path: pending.vault_path,
            credential_path: pending.credential_path,
            queue_path: pending.queue_path,
            media_path: pending.media_path,
            original_vault: pending.original_vault,
            verification_credential: pending.verification_credential,
        },
    )));
    Ok(snapshot)
}

#[tauri::command]
fn confirm_image_manifest_publication(
    state: tauri::State<'_, OperationState>,
    summary_id: String,
) -> Result<ImageTextPublicationPreparationSnapshot, NativeOperationFailure> {
    confirm_image_manifest_publication_inner(&state, summary_id)
}

fn confirm_image_text_publication_inner(
    state: &OperationState,
    summary_id: String,
) -> Result<ConfirmedImagePublicationSnapshot, NativeOperationFailure> {
    let confirmed_summary_id = parse_digest32(&summary_id)?;
    let mut guard = state
        .pending
        .lock()
        .map_err(|_| NativeOperationFailure::new("pending_operation_unavailable"))?;
    let Some(PendingOperation::ImageText(pending)) = guard.as_ref() else {
        return Err(NativeOperationFailure::new("stale_prepared_operation"));
    };
    if pending.prepared.text_review().summary_id != confirmed_summary_id {
        return Err(NativeOperationFailure::new("review_confirmation_mismatch"));
    }
    let Some(PendingOperation::ImageText(mut pending)) = guard.take() else {
        unreachable!("checked image text preparation")
    };
    drop(guard);

    let _write_lock = VaultWriteLock::acquire(&pending.vault_path)?;
    let (current_vault, _) = read_checked_input(&pending.vault_path, MAX_CONTAINER_BYTES, true)
        .map_err(|_| NativeOperationFailure::new("stale_prepared_operation"))?;
    let (current_credential, credential_metadata) =
        read_checked_input(&pending.credential_path, MAX_CREDENTIAL_BYTES, false)
            .map_err(|_| NativeOperationFailure::new("stale_prepared_operation"))?;
    if current_vault.as_slice() != pending.original_vault.as_slice()
        || current_credential.as_slice() != pending.verification_credential.as_slice()
        || !credential_permissions_restrictive(&credential_metadata)
        || local_authorship_queue_path(&pending.vault_path)? != pending.queue_path
        || local_media_path(&pending.vault_path)? != pending.media_path
    {
        return Err(NativeOperationFailure::new("stale_prepared_operation"));
    }
    validate_local_queue_before_signing(&pending.queue_path, &pending.session)?;
    read_local_media_store(&pending.media_path, &pending.session)?;

    let commit = pending
        .session
        .confirm_image_publication(&pending.prepared, confirmed_summary_id)
        .map_err(|_| NativeOperationFailure::new("image_text_confirmation_rejected"))?;
    let validated = commit
        .validate_for_application(&current_vault)
        .map_err(|_| NativeOperationFailure::new("stale_prepared_operation"))?;
    let publication_event_id = validated.publication_event_id();
    let publication_event_bytes = validated.publication_event_bytes().to_vec();
    let manifest_event_id = validated.manifest_event_id();
    let manifest_event_bytes = validated.manifest_event_bytes().to_vec();
    let record_key = validated.record_key();
    let blob_digest = validated.blob_digest();
    let blob_bytes = validated.normalized_png_bytes().to_vec();
    let asset = validated.asset().clone();

    let (final_vault, _) = read_checked_input(&pending.vault_path, MAX_CONTAINER_BYTES, true)
        .map_err(|_| NativeOperationFailure::new("stale_prepared_operation"))?;
    let (final_credential, final_credential_metadata) =
        read_checked_input(&pending.credential_path, MAX_CREDENTIAL_BYTES, false)
            .map_err(|_| NativeOperationFailure::new("stale_prepared_operation"))?;
    if final_vault.as_slice() != pending.original_vault.as_slice()
        || final_credential.as_slice() != pending.verification_credential.as_slice()
        || !credential_permissions_restrictive(&final_credential_metadata)
        || local_authorship_queue_path(&pending.vault_path)? != pending.queue_path
        || local_media_path(&pending.vault_path)? != pending.media_path
    {
        return Err(NativeOperationFailure::new("stale_prepared_operation"));
    }
    validate_local_queue_before_signing(&pending.queue_path, &pending.session)?;
    read_local_media_store(&pending.media_path, &pending.session)?;

    // Stage and fsync the only exact normalized blob plus signed manifest on
    // the same filesystem before advancing custody. The staged directory is
    // deliberately not a committed publication and survives uncertain or
    // post-vault failures for restart recovery without another signature.
    let staged_media = stage_local_media_store(
        &pending.media_path,
        &pending.session,
        &pending.original_vault,
        validated.replacement_vault_bytes(),
        publication_event_id,
        manifest_event_id,
        &manifest_event_bytes,
        record_key,
        blob_digest,
        &blob_bytes,
        asset.media_type,
        asset.pixel_width,
        asset.pixel_height,
        &asset.alt_text,
    )?;
    if take_before_media_vault_write_failure() {
        // Test-only crash boundary: exact staging is durable, while the vault
        // remains the expected original. Restart inspection must discard this
        // uncommitted transaction without treating it as signed custody.
        return Err(NativeOperationFailure::new(
            "committed_media_recovery_required",
        ));
    }

    let atomic_write_failed =
        write_atomic(&pending.vault_path, validated.replacement_vault_bytes()).is_err();
    let (stored_vault, _) = read_checked_input(&pending.vault_path, MAX_CONTAINER_BYTES, true)
        .map_err(|_| NativeOperationFailure::new("storage_state_uncertain"))?;
    let durability_uncertain = match classify_atomic_write_observation(
        atomic_write_failed,
        &pending.original_vault,
        validated.replacement_vault_bytes(),
        &stored_vault,
    ) {
        AtomicWriteObservation::UnchangedAfterFailure => {
            rollback_staged_local_media(&pending.media_path, &staged_media)?;
            return Err(NativeOperationFailure::new("storage_commit_rejected"));
        }
        AtomicWriteObservation::Replacement {
            durability_uncertain,
        } => durability_uncertain,
        AtomicWriteObservation::StateUncertain => {
            return Err(NativeOperationFailure::new("storage_state_uncertain"));
        }
    };
    let reopened = open_session(
        &stored_vault,
        std::mem::take(&mut *pending.verification_credential),
        &[],
    )
    .map_err(|_| NativeOperationFailure::new("storage_state_uncertain"))?;
    if reopened.snapshot() != validated.resulting_snapshot()
        || !reopened
            .export_public_continuity()
            .iter()
            .any(|event| event.as_slice() == manifest_event_bytes.as_slice())
        || !reopened
            .export_public_continuity()
            .iter()
            .any(|event| event.as_slice() == publication_event_bytes.as_slice())
        || !reopened.snapshot().records.iter().any(|record| {
            record.record_key == record_key.to_string()
                && record.publications.iter().any(|publication| {
                    publication.event_id == publication_event_id.to_string()
                        && publication.image_manifests.as_slice() == [manifest_event_id.to_string()]
                })
        })
    {
        return Err(NativeOperationFailure::new("storage_state_uncertain"));
    }
    if durability_uncertain {
        return Err(NativeOperationFailure::new("storage_state_uncertain"));
    }

    // Vault advancement is now paired with the already-durable staging
    // directory. Installation moves that directory atomically and renames its
    // marker last; failure preserves exact recovery bytes, never a retry cue.
    let media_entry = commit_staged_local_media(&pending.media_path, &reopened, &staged_media)?;
    let queue_entry = append_local_authorship_queue(
        &pending.queue_path,
        &reopened,
        publication_event_id,
        &publication_event_bytes,
        record_key,
        Some(manifest_event_id),
    )
    .map_err(|_| {
        NativeOperationFailure::new("local_authorship_committed_queue_recovery_required")
    })?;
    Ok(ConfirmedImagePublicationSnapshot {
        snapshot: validated.into_resulting_snapshot(),
        queue_entry,
        media_entry,
    })
}

#[tauri::command]
fn confirm_image_text_publication(
    state: tauri::State<'_, OperationState>,
    summary_id: String,
) -> Result<ConfirmedImagePublicationSnapshot, NativeOperationFailure> {
    confirm_image_text_publication_inner(&state, summary_id)
}

fn inspect_local_authorship_queue_inner(
    vault_path: String,
    credential_path: String,
) -> Result<LocalAuthorshipQueueSnapshot, NativeOperationFailure> {
    let vault_path = PathBuf::from(vault_path);
    let credential_path = PathBuf::from(credential_path);
    let _write_lock = VaultWriteLock::acquire(&vault_path)?;
    let (vault_bytes, vault_metadata) = read_checked_input(&vault_path, MAX_CONTAINER_BYTES, true)
        .map_err(|_| NativeOperationFailure::new("local_queue_input_rejected"))?;
    let (mut credential_bytes, credential_metadata) =
        read_checked_input(&credential_path, MAX_CREDENTIAL_BYTES, false)
            .map_err(|_| NativeOperationFailure::new("local_queue_input_rejected"))?;
    if same_file(&vault_metadata, &credential_metadata)
        || !credential_permissions_restrictive(&credential_metadata)
    {
        return Err(NativeOperationFailure::new("local_queue_input_rejected"));
    }
    let session = open_session(&vault_bytes, std::mem::take(&mut *credential_bytes), &[])
        .map_err(|_| NativeOperationFailure::new("local_queue_input_rejected"))?;
    let media_path = local_media_path(&vault_path)?;
    let media_recovery = match fs::symlink_metadata(&media_path) {
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            LocalMediaRecoveryOutcome::default()
        }
        Ok(_) => recover_staged_media(&media_path, &session, vault_bytes.as_slice())?,
        Err(_) => {
            return Err(NativeOperationFailure::new(
                "committed_media_recovery_required",
            ));
        }
    };
    let queue_path = local_authorship_queue_path(&vault_path)?;
    let media_entries: Vec<_> = read_local_media_store(&media_path, &session)?
        .into_iter()
        .map(|entry| entry.snapshot)
        .collect();
    let mut recovered_queue_entries =
        recover_local_authorship_queue(&queue_path, &session, &media_entries)?;
    let (mut initialized, mut entries) = match fs::symlink_metadata(&queue_path) {
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => (false, Vec::new()),
        Ok(_) => (
            true,
            read_existing_local_authorship_queue(&queue_path, &session)?,
        ),
        Err(_) => return Err(NativeOperationFailure::new("local_queue_recovery_required")),
    };
    let continuity = session.export_public_continuity();
    for media in &media_entries {
        if entries.iter().any(|entry| {
            entry.event_id == media.target_event_id
                && entry.image_manifest_id.as_deref() == Some(media.manifest_event_id.as_str())
                && entry.record_key == media.record_key
        }) {
            continue;
        }
        if entries
            .iter()
            .any(|entry| entry.event_id == media.target_event_id)
        {
            return Err(NativeOperationFailure::new(
                "local_authorship_committed_queue_recovery_required",
            ));
        }
        let target_event_id = parse_digest32_with_code(
            &media.target_event_id,
            "local_authorship_committed_queue_recovery_required",
        )?;
        let manifest_event_id = parse_digest32_with_code(
            &media.manifest_event_id,
            "local_authorship_committed_queue_recovery_required",
        )?;
        let record_key = parse_digest32_with_code(
            &media.record_key,
            "local_authorship_committed_queue_recovery_required",
        )?;
        let event_bytes = continuity
            .iter()
            .find(|bytes| event_id_from_complete_bytes(bytes) == Some(target_event_id))
            .ok_or_else(|| {
                NativeOperationFailure::new("local_authorship_committed_queue_recovery_required")
            })?;
        append_local_authorship_queue(
            &queue_path,
            &session,
            target_event_id,
            event_bytes,
            record_key,
            Some(manifest_event_id),
        )
        .map_err(|_| {
            NativeOperationFailure::new("local_authorship_committed_queue_recovery_required")
        })?;
        initialized = true;
        recovered_queue_entries += 1;
        entries = read_existing_local_authorship_queue(&queue_path, &session).map_err(|_| {
            NativeOperationFailure::new("local_authorship_committed_queue_recovery_required")
        })?;
    }
    let image_queue_count = entries
        .iter()
        .filter(|entry| entry.image_manifest_id.is_some())
        .count();
    let joined = image_queue_count == media_entries.len()
        && entries.iter().all(|entry| {
            entry.image_manifest_id.as_ref().is_none_or(|manifest_id| {
                media_entries.iter().any(|media| {
                    media.target_event_id == entry.event_id
                        && media.manifest_event_id == *manifest_id
                        && media.record_key == entry.record_key
                })
            })
        });
    if !joined {
        return Err(NativeOperationFailure::new(
            "local_authorship_committed_queue_recovery_required",
        ));
    }
    Ok(LocalAuthorshipQueueSnapshot {
        schema: LOCAL_AUTHORSHIP_QUEUE_SCHEMA,
        identity_id: session.snapshot().identity_id.clone(),
        location_label: path_label(&queue_path),
        initialized,
        entries,
        media_entries,
        recovered_media_entries: media_recovery.recovered_entries,
        discarded_uncommitted_media_stages: media_recovery.discarded_uncommitted_stages,
        recovered_queue_entries,
        warning: LOCAL_AUTHORSHIP_QUEUE_WARNING,
    })
}

#[tauri::command]
fn inspect_local_authorship_queue(
    vault_path: String,
    credential_path: String,
) -> Result<LocalAuthorshipQueueSnapshot, NativeOperationFailure> {
    inspect_local_authorship_queue_inner(vault_path, credential_path)
}

fn export_public_event_bytes_inner(
    vault_path: String,
    credential_path: String,
    output_directory: String,
) -> Result<PublicEventExportSnapshot, NativeOperationFailure> {
    let output_directory = validate_new_public_event_directory(Path::new(&output_directory))?;
    let vault_path = PathBuf::from(vault_path);
    let credential_path = PathBuf::from(credential_path);
    let (vault_bytes, vault_metadata) = read_checked_input(&vault_path, MAX_CONTAINER_BYTES, true)
        .map_err(|_| NativeOperationFailure::new("public_event_export_input_rejected"))?;
    let (mut credential_bytes, credential_metadata) =
        read_checked_input(&credential_path, MAX_CREDENTIAL_BYTES, false)
            .map_err(|_| NativeOperationFailure::new("public_event_export_input_rejected"))?;
    if same_file(&vault_metadata, &credential_metadata)
        || !credential_permissions_restrictive(&credential_metadata)
    {
        return Err(NativeOperationFailure::new(
            "public_event_export_input_rejected",
        ));
    }
    let session = open_session(&vault_bytes, std::mem::take(&mut *credential_bytes), &[])
        .map_err(|_| NativeOperationFailure::new("public_event_export_input_rejected"))?;
    let queue_path = local_authorship_queue_path(&vault_path)
        .map_err(|_| NativeOperationFailure::new("public_event_export_input_rejected"))?;
    let lock_path = vault_write_lock_path(
        &fs::canonicalize(&vault_path)
            .map_err(|_| NativeOperationFailure::new("public_event_export_input_rejected"))?,
    )
    .map_err(|_| NativeOperationFailure::new("public_event_export_input_rejected"))?;
    if output_directory.starts_with(&queue_path) || output_directory == lock_path {
        return Err(NativeOperationFailure::new(
            "public_event_export_selection_rejected",
        ));
    }
    let event_count = write_public_event_export(&output_directory, &session)?;
    Ok(PublicEventExportSnapshot {
        schema: "ion-client-public-event-export/1",
        identity_id: session.snapshot().identity_id.clone(),
        event_count,
        directory_label: path_label(&output_directory),
        warning: "This folder contains exact public Ion event bytes named by EventId. It contains no vault secret, provider manifest, relay receipt, blob, or custody evidence and is not a complete continuity or provider-switch bundle.",
    })
}

#[tauri::command]
fn export_public_event_bytes(
    vault_path: String,
    credential_path: String,
    output_directory: String,
) -> Result<PublicEventExportSnapshot, NativeOperationFailure> {
    export_public_event_bytes_inner(vault_path, credential_path, output_directory)
}

#[cfg(not(mobile))]
fn public_event_map(
    events: &[Vec<u8>],
    failure_code: &'static str,
) -> Result<BTreeMap<String, Vec<u8>>, NativeOperationFailure> {
    let mut mapped = BTreeMap::new();
    for bytes in events {
        let event_id = event_id_from_complete_bytes(bytes)
            .ok_or_else(|| NativeOperationFailure::new(failure_code))?
            .to_string();
        if mapped.insert(event_id, bytes.clone()).is_some() {
            return Err(NativeOperationFailure::new(failure_code));
        }
    }
    Ok(mapped)
}

#[cfg(not(mobile))]
fn capsule_sha256(bytes: &[u8]) -> String {
    Digest32::new(Sha256::digest(bytes).into()).to_string()
}

#[cfg(not(mobile))]
#[cfg(unix)]
fn prepare_pairing_capsule_destination(
    path: &Path,
) -> Result<PreparedPairingCapsuleDestination, NativeOperationFailure> {
    if !path.is_absolute()
        || path.file_name().is_none()
        || path.extension() != Some(OsStr::new("json"))
    {
        return Err(NativeOperationFailure::new(
            "android_pairing_capsule_destination_rejected",
        ));
    }
    let parent_path = path
        .parent()
        .filter(|parent| !parent.as_os_str().is_empty())
        .ok_or_else(|| {
            NativeOperationFailure::new("android_pairing_capsule_destination_rejected")
        })?;
    let selected_metadata = fs::symlink_metadata(parent_path)
        .map_err(|_| NativeOperationFailure::new("android_pairing_capsule_destination_rejected"))?;
    if selected_metadata.file_type().is_symlink() || !selected_metadata.is_dir() {
        return Err(NativeOperationFailure::new(
            "android_pairing_capsule_destination_rejected",
        ));
    }
    let canonical_parent = fs::canonicalize(parent_path)
        .map_err(|_| NativeOperationFailure::new("android_pairing_capsule_destination_rejected"))?;
    let parent = File::from(
        open_unix(
            &canonical_parent,
            OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
            Mode::empty(),
        )
        .map_err(|_| NativeOperationFailure::new("android_pairing_capsule_destination_rejected"))?,
    );
    let opened_metadata = parent
        .metadata()
        .map_err(|_| NativeOperationFailure::new("android_pairing_capsule_destination_rejected"))?;
    if !opened_metadata.is_dir() || !same_file(&selected_metadata, &opened_metadata) {
        return Err(NativeOperationFailure::new(
            "android_pairing_capsule_destination_rejected",
        ));
    }
    let file_name = path
        .file_name()
        .expect("absolute JSON destination has a file name")
        .to_os_string();
    let path = canonical_parent.join(&file_name);
    match fs::symlink_metadata(&path) {
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
        _ => {
            return Err(NativeOperationFailure::new(
                "android_pairing_capsule_destination_rejected",
            ));
        }
    }
    Ok(PreparedPairingCapsuleDestination {
        path,
        parent,
        file_name,
    })
}

#[cfg(all(not(mobile), not(unix)))]
fn prepare_pairing_capsule_destination(
    _path: &Path,
) -> Result<PreparedPairingCapsuleDestination, NativeOperationFailure> {
    Err(NativeOperationFailure::new(
        "android_pairing_capsule_platform_unsupported",
    ))
}

#[cfg(all(not(mobile), unix))]
fn write_checked_pairing_capsule(
    destination: &PreparedPairingCapsuleDestination,
    capsule_bytes: &[u8],
) -> Result<Zeroizing<Vec<u8>>, NativeOperationFailure> {
    let uncertain = || NativeOperationFailure::new("android_pairing_capsule_state_uncertain");
    let current_parent = fs::symlink_metadata(
        destination
            .path
            .parent()
            .expect("prepared destination has a parent"),
    )
    .map_err(|_| uncertain())?;
    let pinned_parent = destination.parent.metadata().map_err(|_| uncertain())?;
    if current_parent.file_type().is_symlink()
        || !current_parent.is_dir()
        || !same_file(&current_parent, &pinned_parent)
    {
        return Err(NativeOperationFailure::new(
            "android_pairing_capsule_destination_rejected",
        ));
    }
    let mut created = File::from(
        openat(
            &destination.parent,
            &destination.file_name,
            OFlags::RDWR | OFlags::CREATE | OFlags::EXCL | OFlags::NOFOLLOW | OFlags::CLOEXEC,
            Mode::RUSR | Mode::WUSR,
        )
        .map_err(|_| NativeOperationFailure::new("android_pairing_capsule_destination_rejected"))?,
    );
    created.write_all(capsule_bytes).map_err(|_| uncertain())?;
    created.sync_all().map_err(|_| uncertain())?;
    destination.parent.sync_all().map_err(|_| uncertain())?;
    let created_metadata = created.metadata().map_err(|_| uncertain())?;
    if !created_metadata.is_file() || created_metadata.len() != capsule_bytes.len() as u64 {
        return Err(uncertain());
    }

    let mut observed = File::from(
        openat(
            &destination.parent,
            &destination.file_name,
            OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
            Mode::empty(),
        )
        .map_err(|_| uncertain())?,
    );
    let observed_metadata = observed.metadata().map_err(|_| uncertain())?;
    if !observed_metadata.is_file() || !same_file(&created_metadata, &observed_metadata) {
        return Err(uncertain());
    }
    let mut stored = Zeroizing::new(Vec::with_capacity(capsule_bytes.len()));
    (&mut observed)
        .take((MAX_PAIRING_CAPSULE_JSON_BYTES as u64).saturating_add(1))
        .read_to_end(&mut stored)
        .map_err(|_| uncertain())?;
    let observed_after = observed.metadata().map_err(|_| uncertain())?;
    let selected_parent_after = fs::symlink_metadata(
        destination
            .path
            .parent()
            .expect("prepared destination has a parent"),
    )
    .map_err(|_| uncertain())?;
    if stored.len() > MAX_PAIRING_CAPSULE_JSON_BYTES
        || stored.as_slice() != capsule_bytes
        || !same_file(&observed_metadata, &observed_after)
        || observed_after.len() != stored.len() as u64
        || selected_parent_after.file_type().is_symlink()
        || !selected_parent_after.is_dir()
        || !same_file(&selected_parent_after, &pinned_parent)
    {
        return Err(NativeOperationFailure::new(
            "android_pairing_capsule_state_uncertain",
        ));
    }
    Ok(stored)
}

#[cfg(all(not(mobile), not(unix)))]
fn write_checked_pairing_capsule(
    _destination: &PreparedPairingCapsuleDestination,
    _capsule_bytes: &[u8],
) -> Result<Zeroizing<Vec<u8>>, NativeOperationFailure> {
    Err(NativeOperationFailure::new(
        "android_pairing_capsule_platform_unsupported",
    ))
}

#[cfg(not(mobile))]
fn export_android_pairing_continuity_capsule_inner(
    vault_path: String,
    credential_path: String,
    output_path: String,
) -> Result<AndroidPairingCapsuleExportSnapshot, NativeOperationFailure> {
    let output = prepare_pairing_capsule_destination(Path::new(&output_path))?;
    let vault_path = PathBuf::from(vault_path);
    let credential_path = PathBuf::from(credential_path);
    let (vault_bytes, vault_metadata) = read_checked_input(&vault_path, MAX_CONTAINER_BYTES, true)
        .map_err(|_| NativeOperationFailure::new("android_pairing_capsule_input_rejected"))?;
    let (mut credential_bytes, credential_metadata) =
        read_checked_input(&credential_path, MAX_CREDENTIAL_BYTES, false)
            .map_err(|_| NativeOperationFailure::new("android_pairing_capsule_input_rejected"))?;
    if same_file(&vault_metadata, &credential_metadata)
        || !credential_permissions_restrictive(&credential_metadata)
        || same_destination(&output.path, &vault_path).map_err(|_| {
            NativeOperationFailure::new("android_pairing_capsule_destination_rejected")
        })?
        || same_destination(&output.path, &credential_path).map_err(|_| {
            NativeOperationFailure::new("android_pairing_capsule_destination_rejected")
        })?
    {
        return Err(NativeOperationFailure::new(
            "android_pairing_capsule_destination_rejected",
        ));
    }

    let queue_path = local_authorship_queue_path(&vault_path)
        .map_err(|_| NativeOperationFailure::new("android_pairing_capsule_input_rejected"))?;
    let media_path = local_media_path(&vault_path)
        .map_err(|_| NativeOperationFailure::new("android_pairing_capsule_input_rejected"))?;
    let lock_path = vault_write_lock_path(
        &fs::canonicalize(&vault_path)
            .map_err(|_| NativeOperationFailure::new("android_pairing_capsule_input_rejected"))?,
    )
    .map_err(|_| NativeOperationFailure::new("android_pairing_capsule_input_rejected"))?;
    if output.path.starts_with(&queue_path)
        || output.path.starts_with(&media_path)
        || output.path == lock_path
    {
        return Err(NativeOperationFailure::new(
            "android_pairing_capsule_destination_rejected",
        ));
    }

    let session = open_session(&vault_bytes, std::mem::take(&mut *credential_bytes), &[])
        .map_err(|_| NativeOperationFailure::new("android_pairing_capsule_input_rejected"))?;
    let identity_id = parse_digest32_with_code(
        &session.snapshot().identity_id,
        "android_pairing_capsule_input_rejected",
    )?;
    let events = session.export_public_continuity();
    let expected_events = public_event_map(&events, "android_pairing_capsule_input_rejected")?;
    let capsule_bytes = encode_public_continuity_capsule(identity_id, &events)
        .map_err(|_| NativeOperationFailure::new("android_pairing_capsule_input_rejected"))?;
    let verified = decode_public_continuity_capsule(&capsule_bytes)
        .map_err(|_| NativeOperationFailure::new("android_pairing_capsule_input_rejected"))?;
    enforce_android_initial_continuity_bounds(&verified)
        .map_err(|_| NativeOperationFailure::new("android_pairing_capsule_input_rejected"))?;
    if verified.identity_id() != identity_id
        || public_event_map(
            verified.event_bytes(),
            "android_pairing_capsule_input_rejected",
        )? != expected_events
    {
        return Err(NativeOperationFailure::new(
            "android_pairing_capsule_input_rejected",
        ));
    }

    let stored = write_checked_pairing_capsule(&output, &capsule_bytes)?;
    let stored_verified = decode_public_continuity_capsule(&stored)
        .map_err(|_| NativeOperationFailure::new("android_pairing_capsule_state_uncertain"))?;
    enforce_android_initial_continuity_bounds(&stored_verified)
        .map_err(|_| NativeOperationFailure::new("android_pairing_capsule_state_uncertain"))?;
    if stored_verified.identity_id() != identity_id
        || public_event_map(
            stored_verified.event_bytes(),
            "android_pairing_capsule_state_uncertain",
        )? != expected_events
    {
        return Err(NativeOperationFailure::new(
            "android_pairing_capsule_state_uncertain",
        ));
    }

    Ok(AndroidPairingCapsuleExportSnapshot {
        schema: "ion-community-client-android-pairing-capsule-export/1",
        capsule_kind: "continuity",
        capsule_schema: PUBLIC_CONTINUITY_CAPSULE_SCHEMA,
        identity_id: identity_id.to_string(),
        request_id: None,
        delegation_event_id: None,
        event_count: stored_verified.event_count(),
        byte_length: stored.len(),
        sha256: capsule_sha256(&stored),
        file_label: path_label(&output.path),
        warning: PUBLIC_CONTINUITY_CAPSULE_WARNING,
    })
}

#[cfg(not(mobile))]
#[tauri::command]
fn export_android_pairing_continuity_capsule(
    vault_path: String,
    credential_path: String,
    output_path: String,
) -> Result<AndroidPairingCapsuleExportSnapshot, NativeOperationFailure> {
    export_android_pairing_continuity_capsule_inner(vault_path, credential_path, output_path)
}

#[cfg(not(mobile))]
fn pack_android_pairing_response_capsule_inner(
    response_directory: String,
    output_path: String,
) -> Result<AndroidPairingCapsuleExportSnapshot, NativeOperationFailure> {
    let output = prepare_pairing_capsule_destination(Path::new(&output_path))?;
    let response_directory = PathBuf::from(response_directory);
    let canonical_response_directory = fs::canonicalize(&response_directory)
        .map_err(|_| NativeOperationFailure::new("android_pairing_capsule_input_rejected"))?;
    if output.path.starts_with(&canonical_response_directory) {
        return Err(NativeOperationFailure::new(
            "android_pairing_capsule_destination_rejected",
        ));
    }
    let input = read_pairing_response_directory(&response_directory)
        .map_err(|_| NativeOperationFailure::new("android_pairing_capsule_input_rejected"))?;
    let response = engine_parse_device_pairing_response(input.metadata, input.events)
        .map_err(|_| NativeOperationFailure::new("android_pairing_capsule_input_rejected"))?;
    let expected_metadata = response.metadata().clone();
    let expected_event_bytes: Vec<Vec<u8>> = response
        .public_events()
        .iter()
        .map(|event| event.bytes.clone())
        .collect();
    let expected_events = public_event_map(
        &expected_event_bytes,
        "android_pairing_capsule_input_rejected",
    )?;
    let capsule_bytes = encode_device_pairing_response_capsule(&response)
        .map_err(|_| NativeOperationFailure::new("android_pairing_capsule_input_rejected"))?;
    let verified = decode_device_pairing_response_capsule(&capsule_bytes)
        .map_err(|_| NativeOperationFailure::new("android_pairing_capsule_input_rejected"))?;
    let verified_events: Vec<Vec<u8>> = verified
        .public_events()
        .iter()
        .map(|event| event.bytes.clone())
        .collect();
    if verified.metadata() != &expected_metadata
        || public_event_map(&verified_events, "android_pairing_capsule_input_rejected")?
            != expected_events
    {
        return Err(NativeOperationFailure::new(
            "android_pairing_capsule_input_rejected",
        ));
    }

    let stored = write_checked_pairing_capsule(&output, &capsule_bytes)?;
    let stored_verified = decode_device_pairing_response_capsule(&stored)
        .map_err(|_| NativeOperationFailure::new("android_pairing_capsule_state_uncertain"))?;
    let stored_events: Vec<Vec<u8>> = stored_verified
        .public_events()
        .iter()
        .map(|event| event.bytes.clone())
        .collect();
    if stored_verified.metadata() != &expected_metadata
        || public_event_map(&stored_events, "android_pairing_capsule_state_uncertain")?
            != expected_events
    {
        return Err(NativeOperationFailure::new(
            "android_pairing_capsule_state_uncertain",
        ));
    }

    Ok(AndroidPairingCapsuleExportSnapshot {
        schema: "ion-community-client-android-pairing-capsule-export/1",
        capsule_kind: "response",
        capsule_schema: DEVICE_PAIRING_RESPONSE_CAPSULE_SCHEMA,
        identity_id: expected_metadata.identity_id,
        request_id: Some(expected_metadata.request_id),
        delegation_event_id: Some(expected_metadata.delegation_event_id),
        event_count: stored_verified.public_events().len(),
        byte_length: stored.len(),
        sha256: capsule_sha256(&stored),
        file_label: path_label(&output.path),
        warning: DEVICE_PAIRING_RESPONSE_CAPSULE_WARNING,
    })
}

#[cfg(not(mobile))]
#[tauri::command]
fn pack_android_pairing_response_capsule(
    response_directory: String,
    output_path: String,
) -> Result<AndroidPairingCapsuleExportSnapshot, NativeOperationFailure> {
    pack_android_pairing_response_capsule_inner(response_directory, output_path)
}

fn export_publication_bundle_inner(
    vault_path: String,
    credential_path: String,
    output_directory: String,
) -> Result<PublicationBundleExportSnapshot, NativeOperationFailure> {
    let output_directory = validate_new_public_event_directory(Path::new(&output_directory))
        .map_err(|_| NativeOperationFailure::new("publication_bundle_selection_rejected"))?;
    let vault_path = PathBuf::from(vault_path);
    let credential_path = PathBuf::from(credential_path);
    let (vault_bytes, vault_metadata) = read_checked_input(&vault_path, MAX_CONTAINER_BYTES, true)
        .map_err(|_| NativeOperationFailure::new("publication_bundle_input_rejected"))?;
    let (mut credential_bytes, credential_metadata) =
        read_checked_input(&credential_path, MAX_CREDENTIAL_BYTES, false)
            .map_err(|_| NativeOperationFailure::new("publication_bundle_input_rejected"))?;
    if same_file(&vault_metadata, &credential_metadata)
        || !credential_permissions_restrictive(&credential_metadata)
    {
        return Err(NativeOperationFailure::new(
            "publication_bundle_input_rejected",
        ));
    }
    let session = open_session(&vault_bytes, std::mem::take(&mut *credential_bytes), &[])
        .map_err(|_| NativeOperationFailure::new("publication_bundle_input_rejected"))?;
    let queue_path = local_authorship_queue_path(&vault_path)
        .map_err(|_| NativeOperationFailure::new("publication_bundle_input_rejected"))?;
    let media_path = local_media_path(&vault_path)
        .map_err(|_| NativeOperationFailure::new("publication_bundle_input_rejected"))?;
    let delivery_path = provider_delivery_path(&vault_path)
        .map_err(|_| NativeOperationFailure::new("publication_bundle_input_rejected"))?;
    let lock_path = vault_write_lock_path(
        &fs::canonicalize(&vault_path)
            .map_err(|_| NativeOperationFailure::new("publication_bundle_input_rejected"))?,
    )
    .map_err(|_| NativeOperationFailure::new("publication_bundle_input_rejected"))?;
    if output_directory.starts_with(&queue_path)
        || output_directory.starts_with(&media_path)
        || output_directory.starts_with(&delivery_path)
        || output_directory == lock_path
    {
        return Err(NativeOperationFailure::new(
            "publication_bundle_selection_rejected",
        ));
    }
    let media_entries = read_local_media_store(&media_path, &session)?;
    let uncertain = || NativeOperationFailure::new("publication_bundle_state_uncertain");
    create_private_directory(&output_directory).map_err(|_| uncertain())?;
    create_private_directory(&output_directory.join("events")).map_err(|_| uncertain())?;
    create_private_directory(&output_directory.join("blobs")).map_err(|_| uncertain())?;

    let mut events = Vec::new();
    for event_bytes in session.export_public_continuity() {
        let event_id = event_id_from_complete_bytes(&event_bytes).ok_or_else(uncertain)?;
        events.push((event_id.to_string(), event_bytes));
    }
    events.sort_by(|left, right| left.0.cmp(&right.0));
    if events.is_empty() || events.len() > MAX_EVENTS {
        return Err(uncertain());
    }
    for (event_id, bytes) in &events {
        write_new_synced(
            &output_directory
                .join("events")
                .join(format!("{event_id}.cbor")),
            bytes,
        )
        .map_err(|_| uncertain())?;
    }

    let mut unique_blobs: BTreeMap<String, &LocalMediaEntry> = BTreeMap::new();
    for entry in &media_entries {
        let collision = unique_blobs
            .insert(entry.snapshot.blob.sha256.clone(), entry)
            .is_some_and(|existing| {
                existing.blob_bytes != entry.blob_bytes
                    || existing.snapshot.blob != entry.snapshot.blob
            });
        if collision {
            return Err(uncertain());
        }
    }
    for (digest, entry) in &unique_blobs {
        write_new_synced(
            &output_directory.join("blobs").join(digest),
            &entry.blob_bytes,
        )
        .map_err(|_| uncertain())?;
    }

    let manifest = PublicationBundleManifestFile {
        schema_version: PUBLICATION_BUNDLE_SCHEMA,
        identity_id: &session.snapshot().identity_id,
        events: events
            .iter()
            .map(|(event_id, _)| PublicationBundleEventFile {
                event_id,
                file: format!("events/{event_id}.cbor"),
            })
            .collect(),
        blobs: unique_blobs
            .iter()
            .map(|(digest, entry)| PublicationBundleBlobFile {
                blob_digest: digest,
                byte_length: entry.snapshot.blob.byte_length,
                media_type: &entry.snapshot.blob.media_type,
                pixel_width: entry.snapshot.blob.width,
                pixel_height: entry.snapshot.blob.height,
                file: format!("blobs/{digest}"),
            })
            .collect(),
        publications: media_entries
            .iter()
            .map(|entry| PublicationBundlePublicationFile {
                target_event_id: &entry.snapshot.target_event_id,
                manifest_event_id: &entry.snapshot.manifest_event_id,
                record_key: &entry.snapshot.record_key,
                blob_digest: &entry.snapshot.blob.sha256,
                alt_text: &entry.snapshot.alt_text,
            })
            .collect(),
        warning: PUBLICATION_BUNDLE_WARNING,
    };
    let mut manifest_bytes = serde_json::to_vec_pretty(&manifest).map_err(|_| uncertain())?;
    manifest_bytes.push(b'\n');
    if manifest_bytes.len() > MAX_LOCAL_MEDIA_JSON_BYTES {
        return Err(uncertain());
    }
    // Root marker last: readers never infer a complete exit bundle from a
    // directory that lacks this exact manifest.
    write_new_synced(&output_directory.join("bundle.json"), &manifest_bytes)
        .map_err(|_| uncertain())?;
    File::open(&output_directory)
        .and_then(|directory| directory.sync_all())
        .and_then(|_| {
            File::open(
                output_directory
                    .parent()
                    .expect("validated bundle directory has parent"),
            )
        })
        .and_then(|directory| directory.sync_all())
        .map_err(|_| uncertain())?;
    let (observed, _) = read_checked_input(
        &output_directory.join("bundle.json"),
        MAX_LOCAL_MEDIA_JSON_BYTES,
        false,
    )
    .map_err(|_| uncertain())?;
    if observed.as_slice() != manifest_bytes.as_slice() {
        return Err(uncertain());
    }
    for (event_id, expected) in &events {
        let (observed, _) = read_checked_input(
            &output_directory
                .join("events")
                .join(format!("{event_id}.cbor")),
            MAX_EVENT_BYTES,
            false,
        )
        .map_err(|_| uncertain())?;
        if observed.as_slice() != expected.as_slice()
            || event_id_from_complete_bytes(&observed).is_none_or(|id| id.to_string() != *event_id)
        {
            return Err(uncertain());
        }
    }
    for (digest, entry) in &unique_blobs {
        let (observed, _) = read_checked_input(
            &output_directory.join("blobs").join(digest),
            MAX_IMAGE_SOURCE_BYTES,
            false,
        )
        .map_err(|_| uncertain())?;
        if observed.as_slice() != entry.blob_bytes.as_slice()
            || Digest32::new(Sha256::digest(observed.as_slice()).into()).to_string() != *digest
        {
            return Err(uncertain());
        }
    }
    Ok(PublicationBundleExportSnapshot {
        schema: PUBLICATION_BUNDLE_SCHEMA,
        identity_id: session.snapshot().identity_id.clone(),
        event_count: events.len(),
        blob_count: unique_blobs.len(),
        directory_label: path_label(&output_directory),
        warning: PUBLICATION_BUNDLE_WARNING,
    })
}

#[tauri::command]
fn export_publication_bundle(
    vault_path: String,
    credential_path: String,
    output_directory: String,
) -> Result<PublicationBundleExportSnapshot, NativeOperationFailure> {
    export_publication_bundle_inner(vault_path, credential_path, output_directory)
}

fn continuity_exit_limitations() -> Vec<&'static str> {
    vec![
        "Every event in the authenticated local vault is included; events or forks absent from that vault remain unknown.",
        "Only normalized blobs in the validated local media store are included; a referenced blob absent locally remains absent.",
        "Only signed manifests and relay receipts retained in validated local delivery journals are included; provider indexes and omitted provider history are not complete.",
        "The encrypted vault is included but its separate credential is not; the bundle alone cannot unlock recovery custody.",
        "Provider receipt means attributed observation, not custody, durability, retention, availability, independence, or authority.",
    ]
}

fn update_continuity_inventory_digest(digest: &mut Sha256, label: &str, bytes: &[u8]) {
    digest.update((label.len() as u64).to_be_bytes());
    digest.update(label.as_bytes());
    digest.update((bytes.len() as u64).to_be_bytes());
    digest.update(bytes);
}

fn continuity_exit_events(
    session: &ClientSession,
) -> Result<Vec<(String, Vec<u8>)>, NativeOperationFailure> {
    let uncertain = || NativeOperationFailure::new("continuity_exit_state_uncertain");
    let mut events = session
        .export_public_continuity()
        .into_iter()
        .map(|bytes| {
            event_id_from_complete_bytes(&bytes)
                .map(|event_id| (event_id.to_string(), bytes))
                .ok_or_else(uncertain)
        })
        .collect::<Result<Vec<_>, _>>()?;
    events.sort_by(|left, right| left.0.cmp(&right.0));
    if events.is_empty() || events.len() > MAX_EVENTS {
        return Err(uncertain());
    }
    Ok(events)
}

fn continuity_unique_blobs(
    media_entries: &[LocalMediaEntry],
) -> Result<BTreeMap<String, &LocalMediaEntry>, NativeOperationFailure> {
    let uncertain = || NativeOperationFailure::new("continuity_exit_state_uncertain");
    let mut unique_blobs = BTreeMap::new();
    for entry in media_entries {
        let collision = unique_blobs
            .insert(entry.snapshot.blob.sha256.clone(), entry)
            .is_some_and(|existing| {
                existing.blob_bytes != entry.blob_bytes
                    || existing.snapshot.blob != entry.snapshot.blob
            });
        if collision {
            return Err(uncertain());
        }
    }
    Ok(unique_blobs)
}

struct ContinuityProviderEvidence {
    manifest_bytes_by_id: BTreeMap<(String, String), Vec<u8>>,
    manifest_endpoint_by_id: BTreeMap<(String, String), String>,
    receipt_bytes_by_id: BTreeMap<(String, String), (u64, Vec<u8>)>,
    receipt_manifest_by_id: BTreeMap<(String, String), (String, String)>,
    provider_targets: Vec<ContinuityExitProviderTargetFile>,
    byte_length: usize,
}

fn enforce_continuity_delivery_input_limits(
    delivery_path: &Path,
) -> Result<(), NativeOperationFailure> {
    let rejected = || NativeOperationFailure::new("continuity_exit_input_rejected");
    let exceeded = || NativeOperationFailure::new("continuity_exit_limits_exceeded");
    match fs::symlink_metadata(delivery_path) {
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(()),
        Err(_) => return Err(rejected()),
        Ok(metadata) if metadata.file_type().is_symlink() || !metadata.is_dir() => {
            return Err(rejected());
        }
        Ok(_) => {}
    }
    let root_path = delivery_path.join("delivery.json");
    let root_metadata = fs::symlink_metadata(&root_path).map_err(|_| rejected())?;
    if root_metadata.file_type().is_symlink() || !root_metadata.is_file() {
        return Err(rejected());
    }
    let mut total_bytes = usize::try_from(root_metadata.len()).map_err(|_| exceeded())?;
    if total_bytes > MAX_CONTINUITY_EXIT_DELIVERY_INPUT_BYTES {
        return Err(exceeded());
    }
    let targets_path = delivery_path.join("targets");
    let targets_metadata = fs::symlink_metadata(&targets_path).map_err(|_| rejected())?;
    if targets_metadata.file_type().is_symlink() || !targets_metadata.is_dir() {
        return Err(rejected());
    }
    let mut target_count = 0_usize;
    for entry in fs::read_dir(&targets_path).map_err(|_| rejected())? {
        let entry = entry.map_err(|_| rejected())?;
        let metadata = entry.metadata().map_err(|_| rejected())?;
        let file_type = entry.file_type().map_err(|_| rejected())?;
        if file_type.is_symlink() || !file_type.is_file() {
            return Err(rejected());
        }
        target_count = target_count.checked_add(1).ok_or_else(exceeded)?;
        total_bytes = total_bytes
            .checked_add(usize::try_from(metadata.len()).map_err(|_| exceeded())?)
            .ok_or_else(exceeded)?;
        if target_count > MAX_CONTINUITY_EXIT_DELIVERY_TARGETS
            || total_bytes > MAX_CONTINUITY_EXIT_DELIVERY_INPUT_BYTES
        {
            return Err(exceeded());
        }
    }
    Ok(())
}

fn collect_continuity_provider_evidence(
    delivery_targets: &[(PathBuf, ProviderDeliveryTargetFile)],
) -> Result<ContinuityProviderEvidence, NativeOperationFailure> {
    let uncertain = || NativeOperationFailure::new("continuity_exit_state_uncertain");
    let exceeded = || NativeOperationFailure::new("continuity_exit_limits_exceeded");
    let mut manifest_bytes_by_id = BTreeMap::new();
    let mut manifest_endpoint_by_id = BTreeMap::new();
    let mut receipt_bytes_by_id = BTreeMap::new();
    let mut receipt_manifest_by_id = BTreeMap::new();
    let mut provider_targets = Vec::with_capacity(delivery_targets.len());
    let mut byte_length = 0_usize;
    for (_, target) in delivery_targets {
        let manifest_bytes = decode_delivery_hex(&target.manifest_hex, MAX_PROVIDER_DOCUMENT_BYTES)
            .map_err(|_| NativeOperationFailure::new("continuity_exit_input_rejected"))?;
        let manifest_key = (target.provider_id.clone(), target.manifest_id.clone());
        if let Some(existing) = manifest_bytes_by_id.get(&manifest_key) {
            if existing != &manifest_bytes {
                return Err(uncertain());
            }
        } else {
            if manifest_bytes_by_id.len() + receipt_bytes_by_id.len()
                >= MAX_CONTINUITY_EXIT_PROVIDER_FILES
            {
                return Err(exceeded());
            }
            byte_length = byte_length
                .checked_add(manifest_bytes.len())
                .filter(|value| *value <= MAX_CONTINUITY_EXIT_PROVIDER_EVIDENCE_BYTES)
                .ok_or_else(exceeded)?;
            manifest_endpoint_by_id.insert(manifest_key.clone(), target.endpoint_origin.clone());
            manifest_bytes_by_id.insert(manifest_key.clone(), manifest_bytes);
        }
        let mut receipt_event_ids = Vec::new();
        for event in &target.events {
            let Some(receipt) = &event.receipt else {
                continue;
            };
            let bytes = stored_receipt_bytes(receipt)
                .map_err(|_| NativeOperationFailure::new("continuity_exit_input_rejected"))?;
            let receipt_key = (receipt.provider_id.clone(), receipt.event_id.clone());
            if let Some(existing) = receipt_bytes_by_id.get(&receipt_key) {
                if existing != &(receipt.observed_at_ms, bytes) {
                    return Err(uncertain());
                }
            } else {
                if manifest_bytes_by_id.len() + receipt_bytes_by_id.len()
                    >= MAX_CONTINUITY_EXIT_PROVIDER_FILES
                {
                    return Err(exceeded());
                }
                byte_length = byte_length
                    .checked_add(bytes.len())
                    .filter(|value| *value <= MAX_CONTINUITY_EXIT_PROVIDER_EVIDENCE_BYTES)
                    .ok_or_else(exceeded)?;
                receipt_manifest_by_id.insert(receipt_key.clone(), manifest_key.clone());
                receipt_bytes_by_id.insert(receipt_key, (receipt.observed_at_ms, bytes));
            }
            receipt_event_ids.push(receipt.event_id.clone());
        }
        receipt_event_ids.sort();
        provider_targets.push(ContinuityExitProviderTargetFile {
            target_event_id: target.target_event_id.clone(),
            provider_id: target.provider_id.clone(),
            manifest_id: target.manifest_id.clone(),
            endpoint_origin: target.endpoint_origin.clone(),
            receipt_event_ids,
            limitation: "Validated local delivery-journal view only; omitted provider observations and current availability remain unknown.",
        });
    }
    provider_targets.sort_by(|left, right| {
        (&left.target_event_id, &left.provider_id, &left.manifest_id).cmp(&(
            &right.target_event_id,
            &right.provider_id,
            &right.manifest_id,
        ))
    });
    Ok(ContinuityProviderEvidence {
        manifest_bytes_by_id,
        manifest_endpoint_by_id,
        receipt_bytes_by_id,
        receipt_manifest_by_id,
        provider_targets,
        byte_length,
    })
}

fn continuity_delivery_inventory_digest(
    provider_evidence: &ContinuityProviderEvidence,
) -> Result<String, NativeOperationFailure> {
    let uncertain = || NativeOperationFailure::new("continuity_exit_state_uncertain");
    let mut digest = Sha256::new();
    digest.update(b"ion:client-continuity-delivery-inventory:v1\0");
    digest.update((provider_evidence.provider_targets.len() as u64).to_be_bytes());
    for target in &provider_evidence.provider_targets {
        let label = format!(
            "target:{}:{}:{}",
            target.target_event_id, target.provider_id, target.manifest_id
        );
        let bytes = serde_json::to_vec(target).map_err(|_| uncertain())?;
        update_continuity_inventory_digest(&mut digest, &label, &bytes);
    }
    for ((provider_id, manifest_id), bytes) in &provider_evidence.manifest_bytes_by_id {
        update_continuity_inventory_digest(
            &mut digest,
            &format!("manifest:{provider_id}:{manifest_id}"),
            bytes,
        );
    }
    for ((provider_id, event_id), (_, bytes)) in &provider_evidence.receipt_bytes_by_id {
        update_continuity_inventory_digest(
            &mut digest,
            &format!("receipt:{provider_id}:{event_id}"),
            bytes,
        );
    }
    Ok(delivery_lower_hex(&digest.finalize()))
}

fn continuity_exit_inventory_snapshot(
    events: &[(String, Vec<u8>)],
    unique_blobs: &BTreeMap<String, &LocalMediaEntry>,
    delivery_targets: &[(PathBuf, ProviderDeliveryTargetFile)],
    provider_evidence: &ContinuityProviderEvidence,
) -> Result<ContinuityExitInventorySnapshot, NativeOperationFailure> {
    let uncertain = || NativeOperationFailure::new("continuity_exit_state_uncertain");
    let mut event_digest = Sha256::new();
    event_digest.update(b"ion:client-continuity-event-inventory:v1\0");
    event_digest.update((events.len() as u64).to_be_bytes());
    for (event_id, bytes) in events {
        update_continuity_inventory_digest(&mut event_digest, event_id, bytes);
    }
    let mut media_digest = Sha256::new();
    media_digest.update(b"ion:client-continuity-media-inventory:v1\0");
    media_digest.update((unique_blobs.len() as u64).to_be_bytes());
    for (blob_digest, entry) in unique_blobs {
        let descriptor = serde_json::to_vec(&entry.snapshot.blob).map_err(|_| uncertain())?;
        update_continuity_inventory_digest(&mut media_digest, blob_digest, &descriptor);
        update_continuity_inventory_digest(&mut media_digest, blob_digest, &entry.blob_bytes);
    }
    Ok(ContinuityExitInventorySnapshot {
        event_count: events.len(),
        event_inventory_sha256: delivery_lower_hex(&event_digest.finalize()),
        blob_count: unique_blobs.len(),
        media_inventory_sha256: delivery_lower_hex(&media_digest.finalize()),
        delivery_target_count: delivery_targets.len(),
        provider_manifest_count: provider_evidence.manifest_bytes_by_id.len(),
        relay_receipt_count: provider_evidence.receipt_bytes_by_id.len(),
        provider_evidence_byte_length: provider_evidence.byte_length,
        delivery_inventory_sha256: continuity_delivery_inventory_digest(provider_evidence)?,
    })
}

fn create_continuity_staging_directory(
    output_directory: &Path,
) -> Result<PathBuf, NativeOperationFailure> {
    let parent = output_directory
        .parent()
        .ok_or_else(|| NativeOperationFailure::new("continuity_exit_selection_rejected"))?;
    for _ in 0..4 {
        let mut nonce = [0_u8; 16];
        getrandom::fill(&mut nonce)
            .map_err(|_| NativeOperationFailure::new("continuity_exit_state_uncertain"))?;
        let staging = parent.join(format!(
            ".ion-continuity-staging-{}",
            delivery_lower_hex(&nonce)
        ));
        match create_private_directory(&staging) {
            Ok(()) => return Ok(staging),
            Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => continue,
            Err(_) => {
                return Err(NativeOperationFailure::new(
                    "continuity_exit_state_uncertain",
                ));
            }
        }
    }
    Err(NativeOperationFailure::new(
        "continuity_exit_state_uncertain",
    ))
}

fn continuity_exit_output_directory(
    vault_path: &Path,
    output_directory: &Path,
) -> Result<PathBuf, NativeOperationFailure> {
    let output_directory = validate_new_public_event_directory(output_directory)
        .map_err(|_| NativeOperationFailure::new("continuity_exit_selection_rejected"))?;
    let queue_path = local_authorship_queue_path(vault_path)
        .map_err(|_| NativeOperationFailure::new("continuity_exit_input_rejected"))?;
    let media_path = local_media_path(vault_path)
        .map_err(|_| NativeOperationFailure::new("continuity_exit_input_rejected"))?;
    let delivery_path = provider_delivery_path(vault_path)
        .map_err(|_| NativeOperationFailure::new("continuity_exit_input_rejected"))?;
    let lock_path = vault_write_lock_path(
        &fs::canonicalize(vault_path)
            .map_err(|_| NativeOperationFailure::new("continuity_exit_input_rejected"))?,
    )
    .map_err(|_| NativeOperationFailure::new("continuity_exit_input_rejected"))?;
    if output_directory.starts_with(&queue_path)
        || output_directory.starts_with(&media_path)
        || output_directory.starts_with(&delivery_path)
        || output_directory == lock_path
    {
        return Err(NativeOperationFailure::new(
            "continuity_exit_selection_rejected",
        ));
    }
    Ok(output_directory)
}

fn write_continuity_exit_bundle_locked(
    vault_path: &Path,
    credential_path: &Path,
    output_directory: &Path,
    provider_switch: Option<ProviderSwitchReceiptFile>,
) -> Result<ContinuityExitBundleExportSnapshot, NativeOperationFailure> {
    let uncertain = || NativeOperationFailure::new("continuity_exit_state_uncertain");
    let output_directory = continuity_exit_output_directory(vault_path, output_directory)?;
    let (vault_bytes, vault_metadata) =
        read_checked_input(vault_path, MAX_CONTAINER_BYTES, true)
            .map_err(|_| NativeOperationFailure::new("continuity_exit_input_rejected"))?;
    let (mut credential_bytes, credential_metadata) =
        read_checked_input(credential_path, MAX_CREDENTIAL_BYTES, false)
            .map_err(|_| NativeOperationFailure::new("continuity_exit_input_rejected"))?;
    if same_file(&vault_metadata, &credential_metadata)
        || !credential_permissions_restrictive(&credential_metadata)
    {
        return Err(NativeOperationFailure::new(
            "continuity_exit_input_rejected",
        ));
    }
    let session = open_session(&vault_bytes, std::mem::take(&mut *credential_bytes), &[])
        .map_err(|_| NativeOperationFailure::new("continuity_exit_input_rejected"))?;
    if provider_switch.as_ref().is_some_and(|receipt| {
        receipt.identity_id_before != session.snapshot().identity_id
            || receipt.identity_id_after != session.snapshot().identity_id
    }) {
        return Err(NativeOperationFailure::new(
            "provider_switch_identity_mismatch",
        ));
    }

    let media_path = local_media_path(vault_path)
        .map_err(|_| NativeOperationFailure::new("continuity_exit_input_rejected"))?;
    let media_entries = read_local_media_store(&media_path, &session)
        .map_err(|_| NativeOperationFailure::new("continuity_exit_input_rejected"))?;
    let delivery_path = provider_delivery_path(vault_path)
        .map_err(|_| NativeOperationFailure::new("continuity_exit_input_rejected"))?;
    enforce_continuity_delivery_input_limits(&delivery_path)?;
    let delivery_targets = match fs::symlink_metadata(&delivery_path) {
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Vec::new(),
        Ok(_) => {
            let queue_path = local_authorship_queue_path(vault_path)
                .map_err(|_| NativeOperationFailure::new("continuity_exit_input_rejected"))?;
            let queue = read_existing_local_authorship_queue(&queue_path, &session)
                .map_err(|_| NativeOperationFailure::new("continuity_exit_input_rejected"))?;
            read_delivery_targets(&delivery_path, &session, &queue)
                .map_err(|_| NativeOperationFailure::new("continuity_exit_input_rejected"))?
        }
        Err(_) => {
            return Err(NativeOperationFailure::new(
                "continuity_exit_input_rejected",
            ));
        }
    };
    let events = continuity_exit_events(&session)?;
    let unique_blobs = continuity_unique_blobs(&media_entries)?;
    let provider_evidence = collect_continuity_provider_evidence(&delivery_targets)?;
    let inventory = continuity_exit_inventory_snapshot(
        &events,
        &unique_blobs,
        &delivery_targets,
        &provider_evidence,
    )?;

    let recovery = ContinuityExitRecoveryFile {
        encrypted_vault_file: "recovery/encrypted-vault.ionvault",
        encrypted_vault_sha256: vault_sha256(&vault_bytes),
        encrypted_vault_byte_length: vault_bytes.len(),
        root_recovery_available: session.snapshot().root_secret_present_on_this_installation,
        locally_held_key_count: session.locally_held_key_count(),
        separate_credential_included: false,
        statement: "The encrypted vault is copied byte-for-byte. Its separate opaque credential remains separately user-held and is never copied into this bundle.",
    };
    let manifest = ContinuityExitManifestFile {
        schema_version: CONTINUITY_EXIT_BUNDLE_SCHEMA,
        identity_id: session.snapshot().identity_id.clone(),
        inventory: inventory.clone(),
        recovery,
        events: events
            .iter()
            .map(|(event_id, _)| ContinuityExitEventFile {
                event_id: event_id.clone(),
                file: format!("events/{event_id}.cbor"),
            })
            .collect(),
        blobs: unique_blobs
            .iter()
            .map(|(digest, entry)| ContinuityExitBlobFile {
                blob_digest: digest.clone(),
                byte_length: entry.snapshot.blob.byte_length,
                media_type: entry.snapshot.blob.media_type.clone(),
                pixel_width: entry.snapshot.blob.width,
                pixel_height: entry.snapshot.blob.height,
                file: format!("blobs/{digest}"),
            })
            .collect(),
        provider_manifests: provider_evidence
            .manifest_bytes_by_id
            .keys()
            .map(
                |(provider_id, manifest_id)| ContinuityExitProviderManifestFile {
                    provider_id: provider_id.clone(),
                    manifest_id: manifest_id.clone(),
                    file: format!("providers/manifests/{provider_id}-{manifest_id}.json"),
                },
            )
            .collect(),
        relay_receipts: provider_evidence
            .receipt_bytes_by_id
            .iter()
            .map(
                |((provider_id, event_id), (observed_at_ms, _))| ContinuityExitRelayReceiptFile {
                    provider_id: provider_id.clone(),
                    event_id: event_id.clone(),
                    observed_at_ms: *observed_at_ms,
                    file: format!("providers/receipts/{provider_id}-{event_id}.json"),
                },
            )
            .collect(),
        provider_targets: provider_evidence.provider_targets.clone(),
        provider_switch,
        completeness: ContinuityExitCompletenessFile {
            authenticated_local_vault_inventory_complete: true,
            locally_held_media_inventory_complete: true,
            validated_delivery_journal_inventory_complete: true,
            global_history_complete: false,
            provider_history_complete: false,
            limitations: continuity_exit_limitations(),
        },
        warning: CONTINUITY_EXIT_BUNDLE_WARNING,
    };
    let mut root_bytes = serde_json::to_vec_pretty(&manifest).map_err(|_| uncertain())?;
    root_bytes.push(b'\n');
    if root_bytes.len() > MAX_CONTINUITY_EXIT_MANIFEST_BYTES {
        return Err(NativeOperationFailure::new(
            "continuity_exit_limits_exceeded",
        ));
    }
    let staging_directory = create_continuity_staging_directory(&output_directory)?;
    let mut renamed = false;
    let result = (|| {
        for relative in [
            "recovery",
            "events",
            "blobs",
            "providers",
            "providers/manifests",
            "providers/receipts",
        ] {
            create_private_directory(&staging_directory.join(relative)).map_err(|_| uncertain())?;
        }
        write_new_synced(
            &staging_directory.join("recovery/encrypted-vault.ionvault"),
            &vault_bytes,
        )
        .map_err(|_| uncertain())?;
        for (event_id, bytes) in &events {
            write_new_synced(
                &staging_directory.join(format!("events/{event_id}.cbor")),
                bytes,
            )
            .map_err(|_| uncertain())?;
        }
        for (digest, entry) in &unique_blobs {
            write_new_synced(
                &staging_directory.join(format!("blobs/{digest}")),
                &entry.blob_bytes,
            )
            .map_err(|_| uncertain())?;
        }
        for ((provider_id, manifest_id), bytes) in &provider_evidence.manifest_bytes_by_id {
            write_new_synced(
                &staging_directory.join(format!(
                    "providers/manifests/{provider_id}-{manifest_id}.json"
                )),
                bytes,
            )
            .map_err(|_| uncertain())?;
        }
        for ((provider_id, event_id), (_, bytes)) in &provider_evidence.receipt_bytes_by_id {
            write_new_synced(
                &staging_directory
                    .join(format!("providers/receipts/{provider_id}-{event_id}.json")),
                bytes,
            )
            .map_err(|_| uncertain())?;
        }

        let (observed_vault, _) = read_checked_input(
            &staging_directory.join("recovery/encrypted-vault.ionvault"),
            MAX_CONTAINER_BYTES,
            false,
        )
        .map_err(|_| uncertain())?;
        if observed_vault.as_slice() != vault_bytes.as_slice() {
            return Err(uncertain());
        }
        for (event_id, expected) in &events {
            let (observed, _) = read_checked_input(
                &staging_directory.join(format!("events/{event_id}.cbor")),
                MAX_EVENT_BYTES,
                false,
            )
            .map_err(|_| uncertain())?;
            if observed.as_slice() != expected.as_slice()
                || event_id_from_complete_bytes(&observed)
                    .is_none_or(|id| id.to_string() != *event_id)
            {
                return Err(uncertain());
            }
        }
        for (digest, entry) in &unique_blobs {
            let (observed, _) = read_checked_input(
                &staging_directory.join(format!("blobs/{digest}")),
                MAX_IMAGE_SOURCE_BYTES,
                false,
            )
            .map_err(|_| uncertain())?;
            if observed.as_slice() != entry.blob_bytes.as_slice()
                || vault_sha256(&observed) != *digest
            {
                return Err(uncertain());
            }
        }
        for ((provider_id, manifest_id), expected) in &provider_evidence.manifest_bytes_by_id {
            let (observed, _) = read_checked_input(
                &staging_directory.join(format!(
                    "providers/manifests/{provider_id}-{manifest_id}.json"
                )),
                MAX_PROVIDER_DOCUMENT_BYTES,
                false,
            )
            .map_err(|_| uncertain())?;
            let endpoint = provider_evidence
                .manifest_endpoint_by_id
                .get(&(provider_id.clone(), manifest_id.clone()))
                .ok_or_else(uncertain)?;
            let verified =
                verify_provider_manifest(&observed, endpoint).map_err(|_| uncertain())?;
            if observed.as_slice() != expected.as_slice()
                || verified.provider_id().to_string() != *provider_id
                || verified.manifest_id().to_string() != *manifest_id
            {
                return Err(uncertain());
            }
        }
        for ((provider_id, event_id), (observed_at_ms, expected)) in
            &provider_evidence.receipt_bytes_by_id
        {
            let (observed, _) = read_checked_input(
                &staging_directory
                    .join(format!("providers/receipts/{provider_id}-{event_id}.json")),
                MAX_PROVIDER_DOCUMENT_BYTES,
                false,
            )
            .map_err(|_| uncertain())?;
            let manifest_key = provider_evidence
                .receipt_manifest_by_id
                .get(&(provider_id.clone(), event_id.clone()))
                .ok_or_else(uncertain)?;
            let manifest_bytes = provider_evidence
                .manifest_bytes_by_id
                .get(manifest_key)
                .ok_or_else(uncertain)?;
            let endpoint = provider_evidence
                .manifest_endpoint_by_id
                .get(manifest_key)
                .ok_or_else(uncertain)?;
            let manifest =
                verify_provider_manifest(manifest_bytes, endpoint).map_err(|_| uncertain())?;
            let exact = events
                .iter()
                .find(|(candidate, _)| candidate == event_id)
                .ok_or_else(uncertain)?;
            let parsed_event_id =
                parse_digest32_with_code(event_id, "continuity_exit_state_uncertain")?;
            let verified =
                verify_relay_receipt(&observed, &manifest, parsed_event_id, exact.1.len())
                    .map_err(|_| uncertain())?;
            let stored = StoredRelayReceipt::from(verified);
            if observed.as_slice() != expected.as_slice()
                || stored.provider_id != *provider_id
                || stored.event_id != *event_id
                || stored.observed_at_ms != *observed_at_ms
            {
                return Err(uncertain());
            }
        }

        // The root appears only after every referenced artifact was reread and
        // cryptographically reverified inside the private staging directory.
        write_new_synced(&staging_directory.join("bundle.json"), &root_bytes)
            .map_err(|_| uncertain())?;
        let (observed_root, _) = read_checked_input(
            &staging_directory.join("bundle.json"),
            MAX_CONTINUITY_EXIT_MANIFEST_BYTES,
            false,
        )
        .map_err(|_| uncertain())?;
        if observed_root.as_slice() != root_bytes.as_slice() {
            return Err(uncertain());
        }
        File::open(&staging_directory)
            .and_then(|directory| directory.sync_all())
            .map_err(|_| uncertain())?;
        if fs::symlink_metadata(&output_directory).is_ok() {
            return Err(NativeOperationFailure::new(
                "continuity_exit_selection_rejected",
            ));
        }
        fs::rename(&staging_directory, &output_directory).map_err(|_| uncertain())?;
        renamed = true;
        File::open(
            output_directory
                .parent()
                .expect("validated exit bundle has a parent"),
        )
        .and_then(|directory| directory.sync_all())
        .map_err(|_| uncertain())?;
        Ok(ContinuityExitBundleExportSnapshot {
            schema: CONTINUITY_EXIT_BUNDLE_SCHEMA,
            identity_id: session.snapshot().identity_id.clone(),
            event_count: inventory.event_count,
            blob_count: inventory.blob_count,
            provider_manifest_count: inventory.provider_manifest_count,
            relay_receipt_count: inventory.relay_receipt_count,
            recovery_vault_included: true,
            root_recovery_available: session.snapshot().root_secret_present_on_this_installation,
            root_manifest_sha256: vault_sha256(&root_bytes),
            directory_label: path_label(&output_directory),
            warning: CONTINUITY_EXIT_BUNDLE_WARNING,
        })
    })();
    if result.is_err() && !renamed {
        let _ = fs::remove_file(staging_directory.join("bundle.json"));
        let _ = fs::remove_dir_all(&staging_directory);
    }
    result
}

fn export_continuity_exit_bundle_inner(
    vault_path: String,
    credential_path: String,
    output_directory: String,
) -> Result<ContinuityExitBundleExportSnapshot, NativeOperationFailure> {
    let vault_path = PathBuf::from(vault_path);
    let credential_path = PathBuf::from(credential_path);
    let _write_lock = VaultWriteLock::acquire(&vault_path)?;
    write_continuity_exit_bundle_locked(
        &vault_path,
        &credential_path,
        Path::new(&output_directory),
        None,
    )
}

#[tauri::command]
fn export_continuity_exit_bundle(
    vault_path: String,
    credential_path: String,
    output_directory: String,
) -> Result<ContinuityExitBundleExportSnapshot, NativeOperationFailure> {
    export_continuity_exit_bundle_inner(vault_path, credential_path, output_directory)
}

#[derive(Serialize)]
struct ProviderSwitchReviewInput<'a> {
    schema: &'static str,
    identity_id: &'a str,
    target_event_id: &'a str,
    source_provider_id: &'a str,
    source_manifest_id: &'a str,
    source_journal_sha256: &'a str,
    replacement_provider_id: &'a str,
    replacement_manifest_id: &'a str,
    replacement_endpoint_origin: &'a str,
    admission_id: &'a str,
    continuity_inventory: &'a ContinuityExitInventorySnapshot,
    encrypted_vault_sha256: &'a str,
    output_directory: &'a str,
}

fn provider_switch_review_id(
    input: &ProviderSwitchReviewInput<'_>,
) -> Result<String, NativeOperationFailure> {
    let bytes = serde_json::to_vec(input)
        .map_err(|_| NativeOperationFailure::new("provider_switch_preparation_rejected"))?;
    let mut digest = Sha256::new();
    digest.update(b"ion:client-provider-switch-review:v1\0");
    digest.update(bytes);
    Ok(delivery_lower_hex(&digest.finalize()))
}

#[allow(clippy::too_many_arguments)]
fn prepare_provider_switch_locked(
    vault_path: &Path,
    credential_path: &Path,
    admission_path: &Path,
    output_directory: &Path,
    target_event_id: &str,
    source_provider_id: &str,
    source_manifest_id: &str,
    replacement_endpoint_origin: &str,
) -> Result<PreparedProviderSwitchContext, NativeOperationFailure> {
    let output_directory = continuity_exit_output_directory(vault_path, output_directory)?;
    let (session, delivery_path, queue) = open_delivery_context(vault_path, credential_path)
        .map_err(|_| NativeOperationFailure::new("provider_switch_input_rejected"))?;
    enforce_continuity_delivery_input_limits(&delivery_path)?;
    let LoadedDeliveryTarget {
        path: source_path,
        target: source_target,
        chain,
        media,
    } = load_delivery_target(
        &delivery_path,
        &session,
        &queue,
        target_event_id,
        source_provider_id,
        source_manifest_id,
    )
    .map_err(|_| NativeOperationFailure::new("provider_switch_source_rejected"))?;
    if source_target.events.is_empty()
        || source_target
            .events
            .iter()
            .any(|event| event.receipt.is_none())
    {
        return Err(NativeOperationFailure::new(
            "provider_switch_source_unconfirmed",
        ));
    }
    let source_manifest_bytes =
        decode_delivery_hex(&source_target.manifest_hex, MAX_PROVIDER_DOCUMENT_BYTES)
            .map_err(|_| NativeOperationFailure::new("provider_switch_source_rejected"))?;
    let source_manifest =
        verify_provider_manifest(&source_manifest_bytes, &source_target.endpoint_origin)
            .map_err(|_| NativeOperationFailure::new("provider_switch_source_rejected"))?;
    let replacement_endpoint_origin =
        validate_loopback_provider_origin(replacement_endpoint_origin)?;
    let (replacement_manifest, _, replacement_status, replacement_negotiation) =
        verified_provider_handshake(&replacement_endpoint_origin, None)?;
    if replacement_manifest.provider_id().to_string() == source_target.provider_id {
        return Err(NativeOperationFailure::new(
            "provider_switch_same_provider_rejected",
        ));
    }
    require_provider_write_status(&replacement_status)?;
    require_chain_within_provider_event_limit(&chain, replacement_manifest.snapshot())?;
    if media.as_ref().is_some_and(|entry| {
        !replacement_manifest.supports_capabilities(&["blob"])
            || usize::try_from(entry.snapshot.blob.byte_length)
                .ok()
                .is_none_or(|length| length > replacement_manifest.snapshot().quotas.max_blob_bytes)
    }) {
        return Err(NativeOperationFailure::new(
            "provider_manifest_blob_limit_exceeded",
        ));
    }
    let admission = verified_provider_admission_file(
        admission_path,
        &replacement_manifest,
        &session.snapshot().identity_id,
        "event.submit",
    )?;
    if media.is_some() {
        verified_provider_admission_file(
            admission_path,
            &replacement_manifest,
            &session.snapshot().identity_id,
            "blob.put",
        )?;
    }
    require_provider_write_evidence_current(&replacement_status, admission.snapshot())?;

    let (vault_bytes, _) = read_checked_input(vault_path, MAX_CONTAINER_BYTES, true)
        .map_err(|_| NativeOperationFailure::new("provider_switch_input_rejected"))?;
    let (source_journal_bytes, _) =
        read_checked_input(&source_path, MAX_DELIVERY_JOURNAL_BYTES, false)
            .map_err(|_| NativeOperationFailure::new("provider_switch_source_rejected"))?;
    let source_journal_sha256 = vault_sha256(&source_journal_bytes);
    let media_path = local_media_path(vault_path)
        .map_err(|_| NativeOperationFailure::new("provider_switch_input_rejected"))?;
    let media_entries = read_local_media_store(&media_path, &session)
        .map_err(|_| NativeOperationFailure::new("provider_switch_input_rejected"))?;
    let delivery_targets = read_delivery_targets(&delivery_path, &session, &queue)
        .map_err(|_| NativeOperationFailure::new("provider_switch_input_rejected"))?;
    let events = continuity_exit_events(&session)?;
    let unique_blobs = continuity_unique_blobs(&media_entries)?;
    let provider_evidence = collect_continuity_provider_evidence(&delivery_targets)?;
    let continuity_inventory = continuity_exit_inventory_snapshot(
        &events,
        &unique_blobs,
        &delivery_targets,
        &provider_evidence,
    )?;
    let encrypted_vault_sha256 = vault_sha256(&vault_bytes);
    let output_label = output_directory.to_string_lossy().into_owned();
    let replacement_provider_id = replacement_manifest.provider_id().to_string();
    let replacement_manifest_id = replacement_manifest.manifest_id().to_string();
    let review_id = provider_switch_review_id(&ProviderSwitchReviewInput {
        schema: "ion-client-provider-switch-review/1",
        identity_id: &session.snapshot().identity_id,
        target_event_id,
        source_provider_id,
        source_manifest_id,
        source_journal_sha256: &source_journal_sha256,
        replacement_provider_id: &replacement_provider_id,
        replacement_manifest_id: &replacement_manifest_id,
        replacement_endpoint_origin: &replacement_endpoint_origin,
        admission_id: &admission.snapshot().admission_id,
        continuity_inventory: &continuity_inventory,
        encrypted_vault_sha256: &encrypted_vault_sha256,
        output_directory: &output_label,
    })?;
    let snapshot = PreparedProviderSwitchSnapshot {
        operation: "provider_switch",
        review_id,
        identity_id: session.snapshot().identity_id.clone(),
        target_event_id: target_event_id.to_owned(),
        source: binding_snapshot(
            source_manifest.snapshot(),
            &source_target.endpoint_origin,
            None,
            None,
            None,
        ),
        replacement: binding_snapshot(
            replacement_manifest.snapshot(),
            &replacement_endpoint_origin,
            Some(&replacement_negotiation),
            Some(&replacement_status),
            Some(admission.snapshot()),
        ),
        exact_event_count: chain.len(),
        blob_count: usize::from(media.is_some()),
        continuity_inventory,
        recovery_custody: ProviderSwitchCustodySnapshot {
            encrypted_vault_will_be_copied: true,
            separate_credential_will_be_copied: false,
            root_recovery_available: session.snapshot().root_secret_present_on_this_installation,
            locally_held_key_count: session.locally_held_key_count(),
            statement: "Confirmation copies the exact encrypted vault but deliberately excludes its separate credential.",
        },
        completeness_limitations: continuity_exit_limitations(),
        warning: PROVIDER_SWITCH_WARNING,
    };
    Ok(PreparedProviderSwitchContext {
        snapshot,
        output_directory,
        vault_path: vault_path.to_path_buf(),
        credential_path: credential_path.to_path_buf(),
        admission_path: admission_path.to_path_buf(),
        target_endpoint_origin: replacement_endpoint_origin,
    })
}

#[allow(clippy::too_many_arguments)]
fn prepare_provider_switch_inner(
    vault_path: String,
    credential_path: String,
    admission_path: String,
    output_directory: String,
    target_event_id: String,
    source_provider_id: String,
    source_manifest_id: String,
    replacement_endpoint_origin: String,
) -> Result<PreparedProviderSwitchSnapshot, NativeOperationFailure> {
    let vault_path = PathBuf::from(vault_path);
    let credential_path = PathBuf::from(credential_path);
    let admission_path = PathBuf::from(admission_path);
    let _write_lock = VaultWriteLock::acquire(&vault_path)?;
    Ok(prepare_provider_switch_locked(
        &vault_path,
        &credential_path,
        &admission_path,
        Path::new(&output_directory),
        &target_event_id,
        &source_provider_id,
        &source_manifest_id,
        &replacement_endpoint_origin,
    )?
    .snapshot)
}

#[tauri::command]
#[allow(clippy::too_many_arguments)]
fn prepare_provider_switch(
    vault_path: String,
    credential_path: String,
    admission_path: String,
    output_directory: String,
    target_event_id: String,
    source_provider_id: String,
    source_manifest_id: String,
    replacement_endpoint_origin: String,
) -> Result<PreparedProviderSwitchSnapshot, NativeOperationFailure> {
    prepare_provider_switch_inner(
        vault_path,
        credential_path,
        admission_path,
        output_directory,
        target_event_id,
        source_provider_id,
        source_manifest_id,
        replacement_endpoint_origin,
    )
}

#[allow(clippy::too_many_arguments)]
fn confirm_provider_switch_inner(
    vault_path: String,
    credential_path: String,
    admission_path: String,
    output_directory: String,
    target_event_id: String,
    source_provider_id: String,
    source_manifest_id: String,
    replacement_endpoint_origin: String,
    review_id: String,
) -> Result<CompletedProviderSwitchSnapshot, NativeOperationFailure> {
    let vault_path = PathBuf::from(vault_path);
    let credential_path = PathBuf::from(credential_path);
    let admission_path = PathBuf::from(admission_path);
    let _write_lock = VaultWriteLock::acquire(&vault_path)?;
    let prepared = prepare_provider_switch_locked(
        &vault_path,
        &credential_path,
        &admission_path,
        Path::new(&output_directory),
        &target_event_id,
        &source_provider_id,
        &source_manifest_id,
        &replacement_endpoint_origin,
    )?;
    if prepared.snapshot.review_id != review_id {
        return Err(NativeOperationFailure::new(
            "provider_switch_review_mismatch",
        ));
    }
    let replacement_provider_id = prepared.snapshot.replacement.provider_id.clone();
    let replacement_manifest_id = prepared.snapshot.replacement.manifest_id.clone();
    let selected = verify_and_select_provider_locked(
        &prepared.vault_path,
        &prepared.credential_path,
        target_event_id.clone(),
        prepared.target_endpoint_origin.clone(),
        Some((&replacement_provider_id, &replacement_manifest_id)),
    )?;
    if selected.identity_id != prepared.snapshot.identity_id
        || selected.binding.provider_id != replacement_provider_id
        || selected.binding.manifest_id != replacement_manifest_id
    {
        return Err(NativeOperationFailure::new(
            "provider_switch_identity_mismatch",
        ));
    }
    let mut write_budget = DeliveryWriteBudget::Unbounded;
    let delivered = submit_queued_event_locked(
        &prepared.vault_path,
        &prepared.credential_path,
        &target_event_id,
        &replacement_provider_id,
        &replacement_manifest_id,
        &prepared.admission_path,
        &mut write_budget,
    )?;
    let events_checked_now = delivered
        .events
        .iter()
        .filter(|event| event.state == DELIVERY_STATE_VERIFIED)
        .count();
    let blob_checked_now = delivered.blob.as_ref().is_none_or(|blob| {
        blob.state == BLOB_STATE_VERIFIED_NOW && blob.exact_retrieval_checked_now
    });
    if delivered.identity_id != prepared.snapshot.identity_id
        || events_checked_now != delivered.events.len()
        || !blob_checked_now
    {
        return Err(NativeOperationFailure::new(
            "provider_switch_continuation_unverified",
        ));
    }
    let switch_receipt = ProviderSwitchReceiptFile {
        schema: "ion-client-provider-switch-receipt/1",
        review_id,
        identity_id_before: prepared.snapshot.identity_id.clone(),
        identity_id_after: delivered.identity_id.clone(),
        target_event_id,
        source_provider_id: prepared.snapshot.source.provider_id.clone(),
        source_manifest_id: prepared.snapshot.source.manifest_id.clone(),
        replacement_provider_id: replacement_provider_id.clone(),
        replacement_manifest_id,
        completed_at_ms: authored_now()?,
        exact_event_retrievals_checked_now: events_checked_now,
        exact_blob_retrieval_checked_now: delivered.blob.is_some() && blob_checked_now,
        reviewed_pre_switch_inventory: prepared.snapshot.continuity_inventory.clone(),
        statement: "Unsigned local ceremony receipt. It records checked-now exact continuation and grants no protocol, provider, community, or governance authority.",
    };
    let continuity_bundle = write_continuity_exit_bundle_locked(
        &prepared.vault_path,
        &prepared.credential_path,
        &prepared.output_directory,
        Some(switch_receipt),
    )
    .map_err(|_| NativeOperationFailure::new("provider_switch_export_recovery_required"))?;
    if continuity_bundle.identity_id != prepared.snapshot.identity_id {
        return Err(NativeOperationFailure::new(
            "provider_switch_identity_mismatch",
        ));
    }
    Ok(CompletedProviderSwitchSnapshot {
        schema: "ion-client-provider-switch-result/1",
        same_identity: true,
        identity_id: prepared.snapshot.identity_id,
        source_provider_id,
        replacement_provider_id,
        delivery: delivered,
        continuity_bundle,
        warning: PROVIDER_SWITCH_WARNING,
    })
}

#[tauri::command]
#[allow(clippy::too_many_arguments)]
fn confirm_provider_switch(
    vault_path: String,
    credential_path: String,
    admission_path: String,
    output_directory: String,
    target_event_id: String,
    source_provider_id: String,
    source_manifest_id: String,
    replacement_endpoint_origin: String,
    review_id: String,
) -> Result<CompletedProviderSwitchSnapshot, NativeOperationFailure> {
    confirm_provider_switch_inner(
        vault_path,
        credential_path,
        admission_path,
        output_directory,
        target_event_id,
        source_provider_id,
        source_manifest_id,
        replacement_endpoint_origin,
        review_id,
    )
}

fn prepare_device_revocation_inner(
    state: &OperationState,
    vault_path: String,
    credential_path: String,
    delegation_event_id: String,
) -> Result<DeviceRevocationPreparationSnapshot, NativeOperationFailure> {
    let target_delegation_event_id =
        parse_digest32_with_code(&delegation_event_id, "revocation_target_unsuitable")?;
    let vault_path = PathBuf::from(vault_path);
    let credential_path = PathBuf::from(credential_path);
    let (vault_bytes, vault_metadata) = read_checked_input(&vault_path, MAX_CONTAINER_BYTES, true)
        .map_err(|_| NativeOperationFailure::new("revocation_preparation_rejected"))?;
    let (mut credential_bytes, credential_metadata) =
        read_checked_input(&credential_path, MAX_CREDENTIAL_BYTES, false)
            .map_err(|_| NativeOperationFailure::new("revocation_preparation_rejected"))?;
    if same_file(&vault_metadata, &credential_metadata)
        || !credential_permissions_restrictive(&credential_metadata)
    {
        return Err(NativeOperationFailure::new(
            "revocation_preparation_rejected",
        ));
    }
    let original_vault = vault_bytes;
    let verification_credential = credential_bytes.clone();
    let session = open_session(&original_vault, std::mem::take(&mut *credential_bytes), &[])
        .map_err(|_| NativeOperationFailure::new("revocation_preparation_rejected"))?;
    let target_device = session
        .snapshot()
        .devices
        .iter()
        .find(|device| device.delegation_event_id == target_delegation_event_id.to_string())
        .ok_or_else(|| NativeOperationFailure::new("revocation_target_unsuitable"))?;
    let mut target = DeviceRevocationTargetSnapshot {
        delegation_event_id: target_device.delegation_event_id.clone(),
        key_id: target_device.key_id.clone(),
        public_key_hex: target_device.public_key_hex.clone(),
        secret_present_on_this_installation: target_device.secret_present_on_this_installation,
        authoritative: target_device.authoritative,
        revoked: target_device.revoked,
        accepted_head: target_device.accepted_head.clone(),
    };
    let authored_at_ms = authored_now()?;
    let prepared = session
        .prepare_device_revocation(target_delegation_event_id, authored_at_ms)
        .map_err(|_| NativeOperationFailure::new("revocation_target_unsuitable"))?;
    require_signing_review_classification(
        prepared.operation(),
        &prepared.review().kind,
        prepared.review().impact,
        "revocation_preparation_rejected",
    )?;
    target.accepted_head = prepared
        .semantics()
        .accepted_device_head
        .map(|value| value.to_string());
    let signing_review = revocation_review_snapshot(prepared.review(), prepared.semantics());
    let snapshot = DeviceRevocationPreparationSnapshot {
        operation: "device_revoke",
        signing_review,
        target: target.clone(),
        warning: "This exact high-impact root action permanently revokes the selected direct delegation while preserving its public history. It does not erase copied key material. Confirmation compare-checks and atomically replaces only the selected root-bearing vault.",
    };
    let mut pending = state
        .pending
        .lock()
        .map_err(|_| NativeOperationFailure::new("pending_operation_unavailable"))?;
    if pending.is_some() {
        return Err(NativeOperationFailure::new("pending_operation_exists"));
    }
    *pending = Some(PendingOperation::Revocation(Box::new(
        PendingDeviceRevocation {
            session,
            prepared,
            vault_path,
            credential_path,
            original_vault,
            verification_credential,
            target,
        },
    )));
    Ok(snapshot)
}

#[tauri::command]
fn prepare_device_revocation(
    state: tauri::State<'_, OperationState>,
    vault_path: String,
    credential_path: String,
    delegation_event_id: String,
) -> Result<DeviceRevocationPreparationSnapshot, NativeOperationFailure> {
    prepare_device_revocation_inner(&state, vault_path, credential_path, delegation_event_id)
}

fn confirm_device_revocation_inner(
    state: &OperationState,
    summary_id: String,
) -> Result<ClientSnapshot, NativeOperationFailure> {
    let confirmed_summary_id = parse_digest32(&summary_id)?;
    let mut guard = state
        .pending
        .lock()
        .map_err(|_| NativeOperationFailure::new("pending_operation_unavailable"))?;
    let Some(PendingOperation::Revocation(pending)) = guard.as_ref() else {
        return Err(NativeOperationFailure::new("stale_prepared_operation"));
    };
    if pending.prepared.review().summary_id != confirmed_summary_id {
        return Err(NativeOperationFailure::new("review_confirmation_mismatch"));
    }
    let Some(PendingOperation::Revocation(mut pending)) = guard.take() else {
        unreachable!("checked revocation preparation")
    };
    drop(guard);

    let _write_lock = VaultWriteLock::acquire(&pending.vault_path)?;
    let (current_vault, _) = read_checked_input(&pending.vault_path, MAX_CONTAINER_BYTES, true)
        .map_err(|_| NativeOperationFailure::new("stale_prepared_operation"))?;
    let (current_credential, credential_metadata) =
        read_checked_input(&pending.credential_path, MAX_CREDENTIAL_BYTES, false)
            .map_err(|_| NativeOperationFailure::new("stale_prepared_operation"))?;
    if current_vault.as_slice() != pending.original_vault.as_slice()
        || current_credential.as_slice() != pending.verification_credential.as_slice()
        || !credential_permissions_restrictive(&credential_metadata)
    {
        return Err(NativeOperationFailure::new("stale_prepared_operation"));
    }

    let commit = pending
        .session
        .confirm_device_revocation(&pending.prepared, confirmed_summary_id)
        .map_err(|_| NativeOperationFailure::new("revocation_preparation_rejected"))?;
    let validated = commit
        .validate_for_application(&current_vault)
        .map_err(|_| NativeOperationFailure::new("stale_prepared_operation"))?;
    let (final_vault, _) = read_checked_input(&pending.vault_path, MAX_CONTAINER_BYTES, true)
        .map_err(|_| NativeOperationFailure::new("stale_prepared_operation"))?;
    let (final_credential, final_credential_metadata) =
        read_checked_input(&pending.credential_path, MAX_CREDENTIAL_BYTES, false)
            .map_err(|_| NativeOperationFailure::new("stale_prepared_operation"))?;
    if final_vault.as_slice() != pending.original_vault.as_slice()
        || final_credential.as_slice() != pending.verification_credential.as_slice()
        || !credential_permissions_restrictive(&final_credential_metadata)
    {
        return Err(NativeOperationFailure::new("stale_prepared_operation"));
    }

    let atomic_write_failed =
        write_atomic(&pending.vault_path, validated.replacement_vault_bytes()).is_err();
    let (stored_vault, _) = read_checked_input(&pending.vault_path, MAX_CONTAINER_BYTES, true)
        .map_err(|_| NativeOperationFailure::new("storage_state_uncertain"))?;
    let durability_uncertain = match classify_atomic_write_observation(
        atomic_write_failed,
        &pending.original_vault,
        validated.replacement_vault_bytes(),
        &stored_vault,
    ) {
        AtomicWriteObservation::UnchangedAfterFailure => {
            return Err(NativeOperationFailure::new("storage_commit_rejected"));
        }
        AtomicWriteObservation::Replacement {
            durability_uncertain,
        } => durability_uncertain,
        AtomicWriteObservation::StateUncertain => {
            return Err(NativeOperationFailure::new("storage_state_uncertain"));
        }
    };
    let reopened = open_session(
        &stored_vault,
        std::mem::take(&mut *pending.verification_credential),
        &[],
    )
    .map_err(|_| NativeOperationFailure::new("storage_state_uncertain"))?;
    let resulting_target = reopened
        .snapshot()
        .devices
        .iter()
        .find(|device| device.delegation_event_id == pending.target.delegation_event_id);
    if reopened.snapshot() != validated.resulting_snapshot()
        || !reopened
            .export_public_continuity()
            .iter()
            .any(|bytes| bytes == validated.signed_event_bytes())
        || !resulting_target.is_some_and(|device| device.revoked && !device.authoritative)
    {
        return Err(NativeOperationFailure::new("storage_state_uncertain"));
    }
    if durability_uncertain {
        return Err(NativeOperationFailure::new("storage_state_uncertain"));
    }
    Ok(validated.into_resulting_snapshot())
}

#[tauri::command]
fn confirm_device_revocation(
    state: tauri::State<'_, OperationState>,
    summary_id: String,
) -> Result<ClientSnapshot, NativeOperationFailure> {
    confirm_device_revocation_inner(&state, summary_id)
}

fn cancel_pending_operation_inner(state: &OperationState) -> Result<(), NativeOperationFailure> {
    let mut pending = state
        .pending
        .lock()
        .map_err(|_| NativeOperationFailure::new("pending_operation_unavailable"))?;
    pending.take();
    Ok(())
}

#[tauri::command]
fn cancel_pending_operation(
    state: tauri::State<'_, OperationState>,
) -> Result<(), NativeOperationFailure> {
    cancel_pending_operation_inner(&state)
}

#[tauri::command]
fn inspect_recovery(
    vault_path: String,
    credential_path: String,
) -> Result<ClientSnapshot, RecoveryInspectionFailure> {
    let vault_path = Path::new(&vault_path);
    let credential_path = Path::new(&credential_path);
    let (vault_bytes, vault_metadata) = read_checked_input(vault_path, MAX_CONTAINER_BYTES, true)?;
    let (mut credential_bytes, credential_metadata) =
        read_checked_input(credential_path, MAX_CREDENTIAL_BYTES, false)?;

    if same_file(&vault_metadata, &credential_metadata)
        || !credential_permissions_restrictive(&credential_metadata)
    {
        return Err(RecoveryInspectionFailure::selection());
    }

    let session = open_session(&vault_bytes, std::mem::take(&mut *credential_bytes), &[])
        .map_err(|_| RecoveryInspectionFailure::material())?;
    let snapshot = session.snapshot().clone();
    drop(session);
    Ok(snapshot)
}

#[tauri::command]
fn diagnostic_reference_snapshot() -> DiagnosticSnapshot {
    DiagnosticSnapshot {
        schema: "ion.community-client-diagnostic-reference@0.1",
        source: "native canonical-language reference stub; no event evaluated",
        warning: "These are definitions, not results about an identity, record, provider, or community.",
        states: vec![
            DiagnosticReference {
                key: "invalid",
                label: "Invalid",
                description: "The cryptographic, encoding, schema, or capability requirements fail.",
                tone: "danger",
            },
            DiagnosticReference {
                key: "conflicting",
                label: "Conflicting",
                description: "Valid records produce unresolved competing histories or claims.",
                tone: "warning",
            },
            DiagnosticReference {
                key: "unsupported",
                label: "Unsupported",
                description: "This client does not implement the referenced profile or semantic version.",
                tone: "violet",
            },
            DiagnosticReference {
                key: "unobserved",
                label: "Unobserved",
                description: "No acceptable evidence establishes observation for the relevant procedure.",
                tone: "informational",
            },
            DiagnosticReference {
                key: "unverified",
                label: "Unverified",
                description: "Necessary evidence has not yet been obtained or checked.",
                tone: "neutral",
            },
            DiagnosticReference {
                key: "valid_non_authoritative",
                label: "Valid, not authoritative",
                description: "The record is authentic but does not grant the claimed power.",
                tone: "informational",
            },
            DiagnosticReference {
                key: "authoritative_within_scope",
                label: "Authoritative within scope",
                description: "The authority lineage succeeds only for the declared action and context.",
                tone: "positive",
            },
        ],
    }
}

#[tauri::command]
fn provider_snapshot() -> ProviderSnapshot {
    ProviderSnapshot {
        schema: "ion.community-client-provider-snapshot@0.1",
        source: "parameter-free native provider overview; no vault delivery journal inspected",
        local_reachability: "not_checked",
        configured_endpoints: 0,
        signed_claims_checked: 0,
        warning: if cfg!(target_os = "android") {
            "This parameter-free overview contacts no provider and retains no claim. Android separately exposes exactly two session-only read commands: native selection verifies one bounded signed HTTPS provider manifest before any network request, and feed loading re-verifies the selected provider and reconstructs only verified public evidence. No remote write, admission, custody, retention, availability, independence, membership or authority is established."
        } else if cfg!(mobile) {
            "No provider command is registered, configured, or contacted by this iOS read-only truth shell. Reachability, service, retention, custody, admission and independence remain unknown."
        } else {
            "No endpoint was contacted by this overview command. Explicit loopback inspection and per-vault delivery commands verify signed manifest, short-lived status, negotiation and receipts; write submission also verifies provider-local admission. Process liveness, retention, custody and independence remain separate and unknown here."
        },
    }
}

#[tauri::command]
#[cfg(not(target_os = "android"))]
fn client_session_snapshot() -> ClientSessionSnapshot {
    ClientSessionSnapshot {
        schema: "ion.community-client-session@0.1",
        source: "native empty session stub",
        identity_loaded: false,
        vault_opened: false,
        keys_created: false,
        signatures_produced: false,
        provider_requests_made: false,
        warning: if cfg!(mobile) {
            if cfg!(target_os = "android") {
                "No identity session or signer is retained by this snapshot. Android's bounded root-free pairing commands may create one device possession proof, authenticate fixed local custody and immediately drop a verified device-only session, but no Ion authorship, root, provider, synchronisation, invitation, membership or community-participation command is registered."
            } else {
                "No identity, vault, key, signature, path, or custody lifecycle application command is registered by this iOS read-only truth shell."
            }
        } else {
            "No long-lived identity session is retained by this snapshot command. Native create, recovery, profile, pairing and revocation operations keep custody only inside their bounded Rust operation state."
        },
    }
}

#[tauri::command]
#[cfg(target_os = "android")]
fn client_session_snapshot(app: tauri::AppHandle) -> ClientSessionSnapshot {
    let pairing = app.state::<android_pairing_runtime::AndroidPairingRuntime>();
    let snapshot = pairing.snapshot();
    let device_key_created = snapshot.phase().is_some();
    ClientSessionSnapshot {
        schema: "ion.community-client-session@0.1",
        source: "native bounded-session overview joined to secret-free Android pairing state",
        identity_loaded: false,
        vault_opened: false,
        keys_created: device_key_created,
        signatures_produced: device_key_created,
        provider_requests_made: false,
        warning: "No identity session or signer is retained by this snapshot. A true signature field means only that the retained Android pairing request contains its proof-only device-possession signature; it is not an Ion event, authority, approval, consent or authorship. This snapshot itself makes no provider request; the separate provider state retains only one verified public manifest anchor for this app session. Bounded pairing completion/unlock immediately drops the verified device-only session, and no root, remote write, synchronisation, invitation, membership or community-participation command is registered.",
    }
}

#[cfg_attr(mobile, tauri::mobile_entry_point)]
pub fn run() {
    #[cfg(target_os = "android")]
    ion_android_jni_bridge::ensure_linked();
    #[cfg(target_os = "android")]
    ion_android_document_bridge::ensure_linked();
    #[cfg(target_os = "android")]
    ion_android_storage_bootstrap::ensure_linked();

    #[cfg(mobile)]
    let mobile_builder = tauri::Builder::default();
    #[cfg(target_os = "android")]
    let mobile_builder = mobile_builder
        .manage(RemoteProviderState::default())
        .plugin(android_vault_plugin::init())
        .plugin(android_document_plugin::init());
    #[cfg(target_os = "android")]
    mobile_builder
        .invoke_handler(tauri::generate_handler![
            capability_snapshot,
            diagnostic_reference_snapshot,
            provider_snapshot,
            client_session_snapshot,
            android_pairing_commands::android_pairing_snapshot,
            android_pairing_commands::begin_android_pairing,
            android_pairing_commands::export_android_pairing_request,
            android_pairing_commands::complete_android_pairing,
            android_pairing_commands::unlock_android_pairing,
            select_remote_provider,
            load_remote_provider_feed,
        ])
        .run(tauri::generate_context!())
        .expect("Ion Community Client Android pairing shell failed");

    #[cfg(all(mobile, not(target_os = "android")))]
    mobile_builder
        .invoke_handler(tauri::generate_handler![
            capability_snapshot,
            diagnostic_reference_snapshot,
            provider_snapshot,
            client_session_snapshot,
        ])
        .run(tauri::generate_context!())
        .expect("Ion Community Client iOS read-only truth shell failed");

    #[cfg(not(mobile))]
    tauri::Builder::default()
        .manage(OperationState::default())
        .manage(receipt_handoff::ReceiptState::default())
        .manage(receipt_review::DeskState::default())
        .manage(OfflineSyncState::default())
        .manage(RemoteProviderState::default())
        .plugin(tauri_plugin_dialog::init())
        .invoke_handler(tauri::generate_handler![
            capability_snapshot,
            generate_credential_file,
            receipt_handoff::take_receipt_draft,
            receipt_handoff::take_receipt_transfer,
            receipt_transfer::inspect_private_transfer,
            receipt_transfer::save_private_transfer_proof,
            receipt_review::receipt_reviewer_identity,
            receipt_review::receipt_review_queue,
            receipt_review::receipt_review_decide,
            receipt_handoff::inspect_receipt_proof,
            receipt_handoff::submit_receipt_proof,
            receipt_handoff::receipt_project,
            receipt_handoff::open_receipt_market,
            begin_device_pairing,
            prepare_identity_creation,
            confirm_identity_creation,
            prepare_device_pairing_approval,
            confirm_device_pairing_approval,
            complete_device_pairing,
            prepare_profile_update,
            confirm_profile_update,
            prepare_text_publication,
            confirm_text_publication,
            prepare_image_publication,
            confirm_image_manifest_publication,
            confirm_image_text_publication,
            inspect_local_authorship_queue,
            moderation_inspection::inspect_moderation_case,
            inspect_provider_status,
            provider_transport::community_directory_read,
            provider_transport::open_community_url,
            select_remote_provider,
            inspect_provider_comparison,
            inspect_community_disclosure,
            load_provider_feed,
            load_remote_provider_feed,
            verify_and_select_provider,
            inspect_provider_deliveries,
            submit_queued_event,
            reconcile_queued_event,
            arm_offline_sync,
            pause_offline_sync,
            offline_sync_snapshot,
            export_public_event_bytes,
            export_android_pairing_continuity_capsule,
            pack_android_pairing_response_capsule,
            export_publication_bundle,
            export_continuity_exit_bundle,
            prepare_provider_switch,
            confirm_provider_switch,
            prepare_device_revocation,
            confirm_device_revocation,
            cancel_pending_operation,
            inspect_recovery,
            diagnostic_reference_snapshot,
            provider_snapshot,
            client_session_snapshot,
        ])
        .build(tauri::generate_context!())
        .expect("Ion Community Client Tauri shell failed")
        .run(receipt_handoff::on_run_event);
}

#[cfg(test)]
mod tests {
    use super::*;
    use ed25519_dalek::{Signer, SigningKey};
    use ion_core::{
        Core00DelegationDraft, create_core_0_0_delegation, create_core_0_0_identity,
        custody_0_2_provider_id, identity_id_from_genesis, key_id,
    };
    use ion_vault::{Credential, KdfParams, KeyRole, KeySecret, Plaintext, seal};
    use std::net::{SocketAddr, TcpListener, TcpStream};
    use std::sync::{
        Arc, Mutex as StdMutex,
        atomic::{AtomicBool, AtomicUsize, Ordering},
    };
    use std::thread::{self, JoinHandle};

    #[derive(Debug, Eq, PartialEq)]
    struct PendingSignatureBoundary {
        operation: &'static str,
        signing_operation: ClientSigningOperation,
        prior_proof_only_or_low_impact_signature: Option<&'static str>,
    }

    fn pending_signature_boundary(pending: &PendingOperation) -> PendingSignatureBoundary {
        match pending {
            PendingOperation::Identity(_) => PendingSignatureBoundary {
                operation: "identity_create",
                signing_operation: ClientSigningOperation::InitialDeviceDelegation,
                prior_proof_only_or_low_impact_signature: Some("identity.genesis"),
            },
            PendingOperation::PairingApproval(_) => PendingSignatureBoundary {
                operation: "device_pair_approve",
                signing_operation: ClientSigningOperation::PairingApprovalDelegation,
                prior_proof_only_or_low_impact_signature: None,
            },
            PendingOperation::Profile(_) => PendingSignatureBoundary {
                operation: "profile_update",
                signing_operation: ClientSigningOperation::ProfileUpdate,
                prior_proof_only_or_low_impact_signature: None,
            },
            PendingOperation::Revocation(_) => PendingSignatureBoundary {
                operation: "device_revoke",
                signing_operation: ClientSigningOperation::DeviceRevocation,
                prior_proof_only_or_low_impact_signature: None,
            },
            PendingOperation::TextPublication(_) => PendingSignatureBoundary {
                operation: "text_publish",
                signing_operation: ClientSigningOperation::TextPublication,
                prior_proof_only_or_low_impact_signature: None,
            },
            PendingOperation::ImageManifest(_) => PendingSignatureBoundary {
                operation: "image_manifest_publish",
                signing_operation: ClientSigningOperation::ImageManifest,
                prior_proof_only_or_low_impact_signature: None,
            },
            PendingOperation::ImageText(_) => PendingSignatureBoundary {
                operation: "image_text_publish",
                signing_operation: ClientSigningOperation::ImageTextPublication,
                prior_proof_only_or_low_impact_signature: Some("content.image.manifest"),
            },
        }
    }

    #[test]
    fn native_signing_surface_is_closed_and_impact_classification_fails_closed() {
        let source = include_str!("lib.rs");
        let production = source
            .split("#[cfg(test)]\nmod tests")
            .next()
            .expect("production source");
        assert!(
            !production.contains(".sign("),
            "the native adapter must not expose a direct signer"
        );
        let handler = production
            .split("tauri::generate_handler![")
            .nth(1)
            .and_then(|tail| tail.split("])").next())
            .expect("bounded Tauri handler list");
        let registered_commands: Vec<_> = handler
            .split(',')
            .map(str::trim)
            .filter(|name| !name.is_empty())
            .collect();
        assert!(
            registered_commands
                .iter()
                .all(|name| { !name.starts_with("sign_") && !name.starts_with("generic_sign") })
        );

        for explicit_engine_boundary in [
            "engine_prepare_identity_creation(",
            "engine_prepare_device_pairing(",
            "engine_confirm_identity_creation(",
            ".confirm_device_pairing_request(",
            ".confirm_profile_update(",
            ".confirm_text_publication(",
            ".confirm_image_manifest(",
            ".confirm_image_publication(",
            ".confirm_device_revocation(",
        ] {
            assert_eq!(
                production.matches(explicit_engine_boundary).count(),
                1,
                "unexpected native signature boundary count for {explicit_engine_boundary}"
            );
        }

        assert!(
            require_signing_review_classification(
                ClientSigningOperation::InitialDeviceDelegation,
                "key.delegate",
                1,
                "classification_rejected",
            )
            .is_ok()
        );
        assert_eq!(
            require_signing_review_classification(
                ClientSigningOperation::InitialDeviceDelegation,
                "key.delegate",
                2,
                "classification_rejected",
            )
            .expect_err("unknown impact must fail closed")
            .code,
            "classification_rejected"
        );
        assert!(
            require_signing_review_classification(
                ClientSigningOperation::ProfileUpdate,
                "profile.update",
                1,
                "classification_rejected",
            )
            .is_err()
        );
    }

    #[test]
    fn capability_command_is_the_shared_engine_registry() {
        let snapshot = capability_snapshot();
        assert_eq!(snapshot.schema, CAPABILITY_SCHEMA);
        assert_eq!(snapshot.capabilities, client_capabilities());
        assert_eq!(
            snapshot.connected_read_only,
            ["identity.recover", "device.list", "continuity.export"]
        );
        assert_eq!(
            snapshot.connected_local_mutations,
            [
                "identity.create",
                "device.pair",
                "device.revoke",
                "profile.update",
                "content.publish",
                "provider.switch"
            ]
        );
    }

    #[test]
    fn mobile_webview_has_zero_permissions_and_closed_platform_command_sets() {
        let source = include_str!("lib.rs");
        let mobile_builder = source
            .split("#[cfg(mobile)]\n    let mobile_builder = tauri::Builder::default();")
            .nth(1)
            .and_then(|tail| tail.split("#[cfg(not(mobile))]").next())
            .expect("mobile-only builder");
        let android_handler = mobile_builder
            .split("tauri::generate_handler![")
            .nth(1)
            .and_then(|tail| tail.split("])").next())
            .expect("Android handler list");
        let android_commands: Vec<_> = android_handler
            .split(',')
            .map(str::trim)
            .filter(|name| !name.is_empty())
            .collect();
        assert_eq!(
            android_commands,
            [
                "capability_snapshot",
                "diagnostic_reference_snapshot",
                "provider_snapshot",
                "client_session_snapshot",
                "android_pairing_commands::android_pairing_snapshot",
                "android_pairing_commands::begin_android_pairing",
                "android_pairing_commands::export_android_pairing_request",
                "android_pairing_commands::complete_android_pairing",
                "android_pairing_commands::unlock_android_pairing",
                "select_remote_provider",
                "load_remote_provider_feed"
            ]
        );
        let android_remote_commands: Vec<_> = android_commands
            .iter()
            .copied()
            .filter(|command| {
                matches!(
                    *command,
                    "select_remote_provider" | "load_remote_provider_feed"
                )
            })
            .collect();
        assert_eq!(
            android_remote_commands,
            ["select_remote_provider", "load_remote_provider_feed"]
        );
        for forbidden in [
            "submit_queued_event",
            "reconcile_queued_event",
            "verify_and_select_provider",
            "arm_offline_sync",
            "prepare_provider_switch",
            "confirm_provider_switch",
        ] {
            assert!(!android_commands.contains(&forbidden));
        }
        let ios_handler = mobile_builder
            .split("tauri::generate_handler![")
            .nth(2)
            .and_then(|tail| tail.split("])").next())
            .expect("iOS handler list");
        let ios_commands: Vec<_> = ios_handler
            .split(',')
            .map(str::trim)
            .filter(|name| !name.is_empty())
            .collect();
        assert_eq!(
            ios_commands,
            [
                "capability_snapshot",
                "diagnostic_reference_snapshot",
                "provider_snapshot",
                "client_session_snapshot"
            ]
        );
        assert_eq!(mobile_builder.matches(".manage(").count(), 1);
        assert!(mobile_builder.contains(".manage(RemoteProviderState::default())"));
        assert_eq!(mobile_builder.matches(".plugin(").count(), 2);
        assert!(mobile_builder.contains(".plugin(android_vault_plugin::init())"));
        assert!(mobile_builder.contains(".plugin(android_document_plugin::init())"));
        assert!(!mobile_builder.contains(".setup("));

        let capability: serde_json::Value =
            serde_json::from_str(include_str!("../capabilities/mobile-readonly.json"))
                .expect("mobile capability JSON");
        assert_eq!(capability["identifier"], "mobile-readonly");
        assert_eq!(capability["permissions"], serde_json::json!([]));

        let android_config: serde_json::Value =
            serde_json::from_str(include_str!("../tauri.android.conf.json"))
                .expect("Android Tauri config JSON");
        assert_eq!(
            android_config["app"]["security"]["capabilities"],
            serde_json::json!(["mobile-readonly"])
        );
    }

    #[test]
    fn android_backup_and_device_transfer_are_explicitly_excluded() {
        let manifest = include_str!("../gen/android/app/src/main/AndroidManifest.xml");
        assert!(manifest.contains("android:allowBackup=\"false\""));
        assert!(manifest.contains("android:dataExtractionRules=\"@xml/data_extraction_rules\""));
        assert!(manifest.contains("android:fullBackupContent=\"@xml/backup_rules\""));

        let legacy = include_str!("../gen/android/app/src/main/res/xml/backup_rules.xml");
        let modern = include_str!("../gen/android/app/src/main/res/xml/data_extraction_rules.xml");
        let domains = [
            "root",
            "file",
            "database",
            "sharedpref",
            "external",
            "device_root",
            "device_file",
            "device_database",
            "device_sharedpref",
        ];
        for domain in domains {
            let exclusion = format!("<exclude domain=\"{domain}\" path=\".\" />");
            assert_eq!(legacy.matches(&exclusion).count(), 1);
            assert_eq!(modern.matches(&exclusion).count(), 2);
        }
        assert!(modern.contains("<cloud-backup>"));
        assert!(modern.contains("<device-transfer>"));
    }

    #[test]
    fn android_biometric_adapter_is_native_only_strong_and_secret_free_over_json() {
        let gradle = include_str!("../gen/android/app/build.gradle.kts");
        assert_eq!(
            gradle.matches("androidx.biometric:biometric:1.1.0").count(),
            1
        );

        let manifest = include_str!("../gen/android/app/src/main/AndroidManifest.xml");
        assert_eq!(
            manifest.matches("android.permission.USE_BIOMETRIC").count(),
            1
        );
        assert_eq!(manifest.matches("android.permission.INTERNET").count(), 1);
        assert_eq!(
            manifest
                .matches("android.permission.USE_FINGERPRINT")
                .count(),
            1
        );
        assert!(manifest.contains("tools:node=\"remove\""));

        let kotlin = include_str!(
            "../gen/android/app/src/main/java/org/ionprotocol/community_client/VaultCredentialPlugin.kt"
        );
        assert_eq!(kotlin.matches("private external fun native").count(), 5);
        assert_eq!(kotlin.matches("@Command").count(), 5);
        assert!(kotlin.contains("): ByteBuffer?"));
        assert!(kotlin.contains("SCRATCH_MODE_WRAP = 1"));
        assert!(kotlin.contains("SCRATCH_MODE_UNLOCK = 2"));
        assert!(kotlin.contains("BIOMETRIC_STRONG"));
        assert!(kotlin.contains("AUTH_BIOMETRIC_STRONG"));
        assert!(kotlin.contains("setUserAuthenticationParameters(\n          0,"));
        assert!(kotlin.contains("setInvalidatedByBiometricEnrollment(true)"));
        assert!(kotlin.contains(
            "val unavailableBacking = if (expectsEmpty) BACKING_NOT_APPLICABLE else backing"
        ));
        assert!(!kotlin.contains("BIOMETRIC_WEAK"));
        assert!(!kotlin.contains("DEVICE_CREDENTIAL"));
        assert!(!kotlin.contains("setUnlockedDeviceRequired"));
        assert!(!kotlin.contains("credential: ByteArray"));
        assert!(!kotlin.contains("android.util.Log"));
        assert!(!kotlin.contains("println("));
        let mut response_keys: Vec<_> = kotlin
            .lines()
            .filter_map(|line| line.trim().strip_prefix("response.put(\""))
            .filter_map(|line| line.split('"').next())
            .collect();
        response_keys.sort_unstable();
        response_keys.dedup();
        assert_eq!(response_keys, ["backing", "errorCode", "status"]);

        let proguard = include_str!("../gen/android/app/proguard-rules.pro");
        assert!(
            proguard.contains(
                "-keep class org.ionprotocol.community_client.VaultCredentialPlugin { *; }"
            )
        );
    }

    #[test]
    fn android_pairing_document_boundary_is_fixed_transient_and_uri_free() {
        let kotlin = include_str!(
            "../gen/android/app/src/main/java/org/ionprotocol/community_client/PairingDocumentPlugin.kt"
        );
        assert_eq!(kotlin.matches("private external fun native").count(), 6);
        assert_eq!(kotlin.matches("@Command").count(), 4);
        assert_eq!(kotlin.matches("@ActivityCallback").count(), 4);
        assert!(kotlin.contains("fun pickProviderManifest(invoke: Invoke)"));
        assert!(kotlin.contains("nativeConsumeProviderManifestDescriptor("));
        assert!(kotlin.contains("PROVIDER_MANIFEST(\"providerManifestPickerResult\")"));
        assert!(kotlin.contains("Intent.ACTION_OPEN_DOCUMENT"));
        assert!(kotlin.contains("Intent.ACTION_CREATE_DOCUMENT"));
        assert!(kotlin.contains("Intent.CATEGORY_OPENABLE"));
        assert!(kotlin.contains("type = JSON_MIME"));
        assert!(kotlin.contains("putExtra(Intent.EXTRA_ALLOW_MULTIPLE, false)"));
        assert!(kotlin.contains("putExtra(Intent.EXTRA_TITLE, REQUEST_FILE_NAME)"));
        assert!(kotlin.contains("uri.scheme != ContentResolver.SCHEME_CONTENT"));
        assert!(kotlin.contains("resultIntent?.clipData != null"));
        assert!(kotlin.contains("openFileDescriptor("));
        assert!(kotlin.contains("uri,\n      \"wt\","));
        assert!(kotlin.matches("uri,\n      \"r\",").count() >= 2);
        assert!(!kotlin.contains("takePersistableUriPermission"));
        assert!(!kotlin.contains("FLAG_GRANT_PERSISTABLE_URI_PERMISSION"));
        assert!(!kotlin.contains("ACTION_GET_CONTENT"));
        assert!(!kotlin.contains("ACTION_OPEN_DOCUMENT_TREE"));
        assert!(!kotlin.contains("ACTION_SEND"));
        assert!(!kotlin.contains("android.provider.Settings.Secure"));
        assert!(!kotlin.contains("Build.SERIAL"));
        assert!(!kotlin.contains("android.util.Log"));
        assert!(!kotlin.contains("println("));
        let export_body = kotlin
            .split("private fun performExport")
            .nth(1)
            .and_then(|tail| tail.split("private fun finishNative").next())
            .expect("fixed export body");
        assert!(export_body.contains("catch (_: LinkageError)"));

        let mut response_keys: Vec<_> = kotlin
            .lines()
            .filter_map(|line| line.trim().strip_prefix("response.put(\""))
            .filter_map(|line| line.split('"').next())
            .collect();
        response_keys.sort_unstable();
        response_keys.dedup();
        assert_eq!(response_keys, ["errorCode", "status"]);

        let wrapper = include_str!("android_document_plugin.rs");
        let payload = wrapper
            .split("struct DocumentOperationPayload {")
            .nth(1)
            .and_then(|tail| tail.split('}').next())
            .expect("closed document payload");
        assert_eq!(payload.trim(), "operation_id: i64,");
        for forbidden in ["uri", "path", "filename", "mime", "bytes_base64"] {
            assert!(!payload.to_ascii_lowercase().contains(forbidden));
        }

        let proguard = include_str!("../gen/android/app/proguard-rules.pro");
        assert!(
            proguard.contains(
                "-keep class org.ionprotocol.community_client.PairingDocumentPlugin { *; }"
            )
        );
    }

    #[test]
    fn community_disclosure_command_accepts_no_renderer_path_argument() {
        let source = include_str!("lib.rs");
        let signature = source
            .split("fn inspect_community_disclosure(")
            .nth(1)
            .and_then(|tail| tail.split(") ->").next())
            .expect("registered disclosure command signature");
        assert_eq!(signature.trim(), "app: tauri::AppHandle,");
        assert!(source.contains("async fn inspect_community_disclosure("));
        assert!(source.contains(".blocking_pick_file()"));
        assert!(source.contains("community_disclosure::inspect_community_disclosure_inner("));
    }

    #[test]
    fn provider_comparison_command_accepts_no_renderer_input_or_network_path() {
        let source = include_str!("lib.rs");
        let signature = source
            .split("async fn inspect_provider_comparison(")
            .nth(1)
            .and_then(|tail| tail.split(") ->").next())
            .expect("registered provider comparison command signature");
        assert_eq!(signature.trim(), "app: tauri::AppHandle,");
        let body = source
            .split("async fn inspect_provider_comparison(")
            .nth(1)
            .and_then(|tail| tail.split("async fn inspect_community_disclosure(").next())
            .expect("bounded provider comparison command body");
        assert_eq!(body.matches(".blocking_pick_file()").count(), 2);
        assert!(body.contains("community_disclosure::inspect_provider_comparison_inner("));
        for forbidden in [
            "reqwest::",
            "TcpStream",
            "fs::write",
            "OpenOptions",
            "File::create",
            "credential",
            "authority",
        ] {
            assert!(
                !body.contains(forbidden),
                "unexpected command input: {forbidden}"
            );
        }
    }

    #[test]
    fn remote_provider_commands_accept_no_renderer_destination_or_manifest_path() {
        let source = include_str!("lib.rs");
        let selection_signature = source
            .split("async fn select_remote_provider(")
            .nth(1)
            .and_then(|tail| tail.split(") ->").next())
            .expect("registered remote provider selection signature");
        assert!(selection_signature.contains("app: tauri::AppHandle"));
        assert!(selection_signature.contains("RemoteProviderState"));
        assert!(!selection_signature.contains("String"));
        assert!(!selection_signature.contains("Path"));

        let selection_body = source
            .split("async fn select_remote_provider(")
            .nth(1)
            .and_then(|tail| tail.split("async fn inspect_community_disclosure(").next())
            .expect("bounded remote provider selection body");
        let clear = selection_body
            .find("state.clear()?")
            .expect("stale provider state clear");
        let begin = selection_body
            .find("state.begin_operation()?")
            .expect("serialized remote-provider operation");
        let picker = selection_body
            .find("pick_provider_manifest()")
            .expect("native Android provider-manifest picker");
        let verify = selection_body
            .find("RemoteProviderAnchor::from_selected_manifest")
            .expect("offline selected-manifest verification");
        let network = selection_body
            .find("RemoteProviderOperation::begin")
            .expect("bounded remote network operation");
        assert!(clear < begin);
        assert!(begin < picker);
        assert!(picker < verify);
        assert!(verify < network);

        let feed_signature = source
            .split("async fn load_remote_provider_feed(")
            .nth(1)
            .and_then(|tail| tail.split(") ->").next())
            .expect("registered remote feed signature");
        assert!(feed_signature.contains("RemoteProviderState"));
        assert!(feed_signature.contains("before_observed_at_ms: Option<u64>"));
        assert!(feed_signature.contains("before_event_id: Option<String>"));
        assert!(!feed_signature.contains("endpoint"));
        assert!(!feed_signature.contains("path"));
        assert!(!feed_signature.contains("url"));

        let handshake = source
            .split("fn verified_provider_handshake_with_client")
            .nth(1)
            .and_then(|tail| tail.split("fn verified_remote_provider_handshake").next())
            .expect("bounded remote provider handshake body");
        assert_eq!(handshake.matches("reqwest::Method::POST").count(), 1);
        assert!(handshake.contains("\"/v0/negotiate\""));
        for forbidden_method in [
            "reqwest::Method::PUT",
            "reqwest::Method::PATCH",
            "reqwest::Method::DELETE",
        ] {
            assert!(!handshake.contains(forbidden_method));
        }
    }

    #[test]
    fn provider_feed_cursor_rejects_values_outside_renderer_safe_integer_range() {
        let event_id = "11".repeat(32);
        assert!(parse_provider_feed_cursor(Some(MAX_SAFE_UINT), Some(event_id.clone())).is_ok());
        let rejected = parse_provider_feed_cursor(MAX_SAFE_UINT.checked_add(1), Some(event_id))
            .expect_err("renderer-unsafe observed time must reject");
        assert_eq!(rejected.code, "provider_feed_cursor_rejected");
    }

    fn isolated_directory(label: &str) -> PathBuf {
        let directory = std::env::temp_dir().join(format!(
            "ion-community-client-{label}-{}-{}",
            std::process::id(),
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .expect("time")
                .as_nanos()
        ));
        fs::create_dir(&directory).expect("isolated directory");
        directory
    }

    const TEST_MANIFEST_DOMAIN: &[u8] = b"ion:provider-manifest:v0";
    const TEST_NEGOTIATION_DOMAIN: &[u8] = b"ion:protocol-negotiation:v0";
    const TEST_RECEIPT_DOMAIN: &[u8] = b"ion:relay-receipt:v0";
    const TEST_STATUS_DOMAIN: &[u8] = b"ion:provider-status:v0";
    const TEST_ADMISSION_DOMAIN: &[u8] = b"ion:provider-admission:v0";

    #[derive(Clone, Serialize)]
    struct TestSignedEnvelope<T> {
        body: T,
        signed_payload_hex: String,
        signature_hex: String,
    }

    #[derive(Clone, Serialize)]
    struct TestProviderQuotas {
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
    struct TestManifestBody {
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
        intermediary_fees: Vec<serde_json::Value>,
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
        quotas: TestProviderQuotas,
        authored_event_boundary: String,
    }

    #[derive(Clone, Serialize)]
    struct TestNegotiationBody {
        schema: String,
        provider_id: String,
        provider_manifest_payload_sha256: String,
        request_sha256: String,
        selected_protocol_version: Option<String>,
        selected_profiles: Vec<String>,
        accepted_properties: Vec<String>,
        status: String,
    }

    #[derive(Clone, Serialize)]
    struct TestReceiptBody {
        receipt_version: String,
        transport_status: String,
        provider_id: String,
        event_id: String,
        byte_length: usize,
        observed_at_ms: u64,
        statement: String,
    }

    #[derive(Clone, Serialize)]
    struct TestStatusCounts {
        events: u64,
        blobs: u64,
        admission_usage_records: u64,
    }

    #[derive(Clone, Serialize)]
    struct TestStatusCapacity {
        max_events: u64,
        max_blob_bytes: u64,
        max_total_data_bytes: u64,
        max_connections: u64,
    }

    #[derive(Clone, Serialize)]
    struct TestStatusBody {
        schema: String,
        provider_id: String,
        provider_manifest_payload_sha256: String,
        mode: String,
        ready: bool,
        accepting_writes: bool,
        admission_required: bool,
        counts: TestStatusCounts,
        capacity: TestStatusCapacity,
        retention_enforcement: String,
        last_catastrophic_exit_drill: Option<String>,
        limitations: Vec<String>,
        observed_at_ms: u64,
        expires_at_ms: u64,
    }

    #[derive(Clone, Serialize)]
    struct TestAdmissionQuota {
        max_requests_per_window: u64,
        window_seconds: u64,
        max_events: u64,
        max_blobs: u64,
        max_write_bytes: u64,
    }

    #[derive(Clone, Serialize)]
    struct TestAdmissionBody {
        schema: String,
        provider_id: String,
        identity_id: String,
        bearer_secret_sha256: String,
        not_before_ms: u64,
        expires_at_ms: u64,
        allowed_routes: Vec<String>,
        quota: TestAdmissionQuota,
        statement: String,
    }

    #[derive(Serialize)]
    struct TestAdmissionToken {
        admission: TestSignedEnvelope<TestAdmissionBody>,
        bearer_secret_hex: String,
    }

    #[derive(Serialize)]
    struct TestSubmissionResponse {
        event_id: String,
        profile: String,
        namespace_id: Option<String>,
        disposition: String,
        authoritative: bool,
        verification: String,
        receipt: TestSignedEnvelope<TestReceiptBody>,
    }

    fn test_lower_hex(bytes: &[u8]) -> String {
        const HEX: &[u8; 16] = b"0123456789abcdef";
        let mut output = String::with_capacity(bytes.len() * 2);
        for byte in bytes {
            output.push(HEX[(byte >> 4) as usize] as char);
            output.push(HEX[(byte & 0x0f) as usize] as char);
        }
        output
    }

    fn test_sha256(bytes: &[u8]) -> String {
        test_lower_hex(&Sha256::digest(bytes))
    }

    fn test_base64url_unpadded(bytes: &[u8]) -> String {
        const ALPHABET: &[u8; 64] =
            b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
        let mut output = String::with_capacity(bytes.len().div_ceil(3) * 4);
        for chunk in bytes.chunks(3) {
            let first = chunk[0];
            let second = chunk.get(1).copied().unwrap_or(0);
            let third = chunk.get(2).copied().unwrap_or(0);
            output.push(ALPHABET[(first >> 2) as usize] as char);
            output.push(ALPHABET[(((first & 0x03) << 4) | (second >> 4)) as usize] as char);
            if chunk.len() > 1 {
                output.push(ALPHABET[(((second & 0x0f) << 2) | (third >> 6)) as usize] as char);
            }
            if chunk.len() > 2 {
                output.push(ALPHABET[(third & 0x3f) as usize] as char);
            }
        }
        output
    }

    fn test_signed<T: Serialize>(
        domain: &[u8],
        body: T,
        key: &SigningKey,
    ) -> TestSignedEnvelope<T> {
        let payload = serde_json::to_vec(&body).expect("serialize provider test payload");
        let mut message = Vec::with_capacity(domain.len() + 1 + payload.len());
        message.extend_from_slice(domain);
        message.push(0);
        message.extend_from_slice(&payload);
        TestSignedEnvelope {
            body,
            signed_payload_hex: test_lower_hex(&payload),
            signature_hex: test_lower_hex(&key.sign(&message).to_bytes()),
        }
    }

    #[derive(Clone, Copy)]
    enum TestProviderMode {
        Success,
        Refuse,
        RateLimited,
        StoredUnknown,
        Unknown,
        ReadOnly,
    }

    struct TestHttpRequest {
        method: String,
        path: String,
        accept: Option<String>,
        authorization: Option<String>,
        body: Vec<u8>,
    }

    fn read_test_http_request(stream: &mut TcpStream) -> Option<TestHttpRequest> {
        stream.set_read_timeout(Some(Duration::from_secs(2))).ok()?;
        let mut bytes = Vec::new();
        let mut buffer = [0_u8; 4096];
        let (header_end, content_length) = loop {
            let read = stream.read(&mut buffer).ok()?;
            if read == 0 || bytes.len().saturating_add(read) > 128 * 1024 {
                return None;
            }
            bytes.extend_from_slice(&buffer[..read]);
            let Some(header_end) = bytes.windows(4).position(|value| value == b"\r\n\r\n") else {
                continue;
            };
            let header_end = header_end + 4;
            let headers = std::str::from_utf8(&bytes[..header_end]).ok()?;
            let content_length = headers
                .lines()
                .find_map(|line| {
                    let (name, value) = line.split_once(':')?;
                    name.eq_ignore_ascii_case("content-length")
                        .then(|| value.trim().parse::<usize>().ok())
                        .flatten()
                })
                .unwrap_or(0);
            if content_length > MAX_EVENT_BYTES.max(MAX_PROVIDER_DOCUMENT_BYTES) {
                return None;
            }
            break (header_end, content_length);
        };
        while bytes.len() < header_end.saturating_add(content_length) {
            let read = stream.read(&mut buffer).ok()?;
            if read == 0
                || bytes.len().saturating_add(read) > header_end.saturating_add(content_length)
            {
                return None;
            }
            bytes.extend_from_slice(&buffer[..read]);
        }
        let headers = std::str::from_utf8(&bytes[..header_end]).ok()?;
        let mut request_line = headers.lines().next()?.split_ascii_whitespace();
        Some(TestHttpRequest {
            method: request_line.next()?.to_owned(),
            path: request_line.next()?.to_owned(),
            accept: headers.lines().find_map(|line| {
                let (name, value) = line.split_once(':')?;
                name.eq_ignore_ascii_case("accept")
                    .then(|| value.trim().to_ascii_lowercase())
            }),
            authorization: headers.lines().find_map(|line| {
                let (name, value) = line.split_once(':')?;
                name.eq_ignore_ascii_case("authorization")
                    .then(|| value.trim().to_owned())
            }),
            body: bytes[header_end..header_end + content_length].to_vec(),
        })
    }

    fn write_test_http_response(mut stream: TcpStream, status: u16, media_type: &str, body: &[u8]) {
        let reason = match status {
            200 => "OK",
            201 => "Created",
            406 => "Not Acceptable",
            404 => "Not Found",
            422 => "Unprocessable Content",
            503 => "Service Unavailable",
            _ => "Response",
        };
        let headers = format!(
            "HTTP/1.1 {status} {reason}\r\nContent-Type: {media_type}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
            body.len()
        );
        let _ = stream.write_all(headers.as_bytes());
        let _ = stream.write_all(body);
        let _ = stream.flush();
    }

    struct TestProviderState {
        mode: TestProviderMode,
        key: SigningKey,
        manifest_bytes: Vec<u8>,
        provider_id: String,
        manifest_id: String,
        manifest_payload_sha256: String,
        events: StdMutex<std::collections::BTreeMap<String, Vec<u8>>>,
        blobs: StdMutex<std::collections::BTreeMap<String, Vec<u8>>>,
        accepted_authorizations: StdMutex<BTreeSet<String>>,
        public_route_authorization_seen: AtomicBool,
        request_count: AtomicUsize,
        event_post_count: AtomicUsize,
        event_get_count: AtomicUsize,
        blob_put_count: AtomicUsize,
        corrupt_blob_reads: AtomicBool,
        feed_response_delay: StdMutex<Duration>,
    }

    fn test_receipt(
        state: &TestProviderState,
        event_id: String,
        byte_length: usize,
    ) -> TestSignedEnvelope<TestReceiptBody> {
        test_signed(
            TEST_RECEIPT_DOMAIN,
            TestReceiptBody {
                receipt_version: "ion-reference-receipt-v0".to_owned(),
                transport_status: "provisional".to_owned(),
                provider_id: state.provider_id.clone(),
                event_id,
                byte_length,
                observed_at_ms: 1,
                statement: PROVIDER_RECEIPT_STATEMENT.to_owned(),
            },
            &state.key,
        )
    }

    fn test_status(state: &TestProviderState) -> (u16, Vec<u8>) {
        let now_ms = authored_now().expect("test provider time");
        let (mode, ready, accepting_writes, http_status) = match state.mode {
            TestProviderMode::ReadOnly => ("read_only", true, false, 503),
            _ => ("normal", true, true, 200),
        };
        let event_count = state.events.lock().expect("provider event lock").len() as u64;
        let blob_count = state.blobs.lock().expect("provider blob lock").len() as u64;
        let body = TestStatusBody {
            schema: "ion.provider-status@0.1".to_owned(),
            provider_id: state.provider_id.clone(),
            provider_manifest_payload_sha256: state.manifest_payload_sha256.clone(),
            mode: mode.to_owned(),
            ready,
            accepting_writes,
            admission_required: true,
            counts: TestStatusCounts {
                events: event_count,
                blobs: blob_count,
                admission_usage_records: 0,
            },
            capacity: TestStatusCapacity {
                max_events: 100,
                max_blob_bytes: 10 * 1024 * 1024,
                max_total_data_bytes: 10 * 1024 * 1024,
                max_connections: 8,
            },
            retention_enforcement: "not_implemented".to_owned(),
            last_catastrophic_exit_drill: None,
            limitations: vec!["same-process synthetic provider".to_owned()],
            observed_at_ms: now_ms.saturating_sub(1_000),
            expires_at_ms: now_ms + 60_000,
        };
        let signed = test_signed(TEST_STATUS_DOMAIN, body, &state.key);
        (
            http_status,
            serde_json::to_vec(&signed).expect("serialize status"),
        )
    }

    fn handle_test_provider_request(stream: TcpStream, state: &TestProviderState) {
        let Some(request) = read_test_http_request(&mut stream.try_clone().expect("clone stream"))
        else {
            return;
        };
        state.request_count.fetch_add(1, Ordering::SeqCst);
        let write_route = (request.method == "POST" && request.path == "/v0/events")
            || (request.method == "PUT" && request.path.starts_with("/v0/blobs/"));
        if !write_route && request.authorization.is_some() {
            state
                .public_route_authorization_seen
                .store(true, Ordering::SeqCst);
            write_test_http_response(stream, 400, "application/json", &[]);
            return;
        }
        if request.method == "GET" && request.path == "/v0/manifest" {
            if request.accept.as_deref() != Some("application/json") {
                write_test_http_response(stream, 406, "application/json", &[]);
                return;
            }
            write_test_http_response(stream, 200, "application/json", &state.manifest_bytes);
            return;
        }
        if request.method == "GET" && request.path == "/v0/status" {
            if request.accept.as_deref() != Some("application/json") {
                write_test_http_response(stream, 406, "application/json", &[]);
                return;
            }
            let (status, response) = test_status(state);
            write_test_http_response(stream, status, "application/json", &response);
            return;
        }
        if request.method == "POST" && request.path == "/v0/negotiate" {
            if request.accept.as_deref() != Some("application/json") {
                write_test_http_response(stream, 406, "application/json", &[]);
                return;
            }
            let body = TestNegotiationBody {
                schema: "ion.protocol-negotiation-response@0.1".to_owned(),
                provider_id: state.provider_id.clone(),
                provider_manifest_payload_sha256: state.manifest_payload_sha256.clone(),
                request_sha256: test_sha256(&request.body),
                selected_protocol_version: Some("ion.transport@0.1".to_owned()),
                selected_profiles: vec!["ion.core@0.1".to_owned()],
                accepted_properties: vec![
                    "exact-event-bytes".to_owned(),
                    "signed-provider-manifest".to_owned(),
                    "signed-relay-receipts".to_owned(),
                ],
                status: "accepted".to_owned(),
            };
            let response =
                serde_json::to_vec(&test_signed(TEST_NEGOTIATION_DOMAIN, body, &state.key))
                    .expect("serialize negotiation");
            write_test_http_response(stream, 200, "application/json", &response);
            return;
        }
        if request.method == "GET"
            && request.path == format!("/v0/index/chronological?limit={PROVIDER_FEED_PAGE_LIMIT}")
        {
            if request.accept.as_deref() != Some("application/json") {
                write_test_http_response(stream, 406, "application/json", &[]);
                return;
            }
            let delay = *state
                .feed_response_delay
                .lock()
                .expect("provider feed delay lock");
            if !delay.is_zero() {
                thread::sleep(delay);
            }
            let events = state.events.lock().expect("provider event lock").clone();
            let labels: Vec<_> = (0..events.len())
                .map(|index| format!("test-feed-index-{index}"))
                .collect();
            let evidence: Vec<_> = events
                .values()
                .zip(&labels)
                .map(|(bytes, label)| Core01Evidence { label, bytes })
                .collect();
            let reconstruction = reconstruct_core_0_1(&evidence, &[], &[])
                .expect("test provider reconstructs indexed events");
            let mut items = Vec::new();
            for result in &reconstruction.event_results {
                if result.kind.as_deref() != Some("content.text.publish") {
                    continue;
                }
                let event_id = result.event_id.expect("indexed event id");
                let bytes = events
                    .get(&event_id.to_string())
                    .expect("indexed event bytes");
                items.push(serde_json::json!({
                    "event_id": event_id.to_string(),
                    "receipt": test_receipt(state, event_id.to_string(), bytes.len()),
                }));
            }
            items.sort_by(|left, right| right["event_id"].as_str().cmp(&left["event_id"].as_str()));
            let response = serde_json::json!({
                "schema": ion_client_engine::PROVIDER_CHRONOLOGICAL_INDEX_SCHEMA,
                "provider_id": state.provider_id,
                "provider_manifest_id": state.manifest_id,
                "order": ion_client_engine::PROVIDER_CHRONOLOGICAL_INDEX_ORDER,
                "items": items,
                "next_before": null,
                "transport_status": "provisional",
                "limitations": ion_client_engine::PROVIDER_CHRONOLOGICAL_INDEX_LIMITATIONS,
            });
            write_test_http_response(
                stream,
                200,
                "application/json",
                &serde_json::to_vec(&response).expect("serialize feed page"),
            );
            return;
        }
        if request.method == "GET"
            && request.path.starts_with("/v0/identities/")
            && request.path.ends_with("/events")
        {
            if request.accept.as_deref() != Some("application/json") {
                write_test_http_response(stream, 406, "application/json", &[]);
                return;
            }
            let identity_id = request
                .path
                .trim_start_matches("/v0/identities/")
                .trim_end_matches("/events");
            let events = state.events.lock().expect("provider event lock").clone();
            let labels: Vec<_> = (0..events.len())
                .map(|index| format!("test-identity-index-{index}"))
                .collect();
            let evidence_inputs: Vec<_> = events
                .values()
                .zip(&labels)
                .map(|(bytes, label)| Core01Evidence { label, bytes })
                .collect();
            let reconstruction = reconstruct_core_0_1(&evidence_inputs, &[], &[])
                .expect("test provider reconstructs identity events");
            let mut event_ids = Vec::new();
            let mut index_evidence = Vec::new();
            for result in &reconstruction.event_results {
                if result.identity_id.map(|value| value.to_string()).as_deref() != Some(identity_id)
                {
                    continue;
                }
                let event_id = result.event_id.expect("identity event id").to_string();
                event_ids.push(event_id.clone());
                index_evidence.push(serde_json::json!({
                    "event_id": event_id,
                    "profile": "ion.core@0.1",
                    "namespace_id": null,
                    "disposition": result.disposition,
                    "authoritative": result.authoritative,
                }));
            }
            let mut paired: Vec<_> = event_ids.into_iter().zip(index_evidence).collect();
            paired.sort_by(|left, right| left.0.cmp(&right.0));
            let (event_ids, index_evidence): (Vec<_>, Vec<_>) = paired.into_iter().unzip();
            let response = serde_json::json!({
                "identity_id": identity_id,
                "event_ids": event_ids,
                "evidence": index_evidence,
                "transport_status": "provisional",
                "limitation": ion_client_engine::PROVIDER_IDENTITY_INDEX_LIMITATION,
            });
            write_test_http_response(
                stream,
                200,
                "application/json",
                &serde_json::to_vec(&response).expect("serialize identity index"),
            );
            return;
        }
        if request.path.starts_with("/v0/blobs/") {
            let digest = request.path.trim_start_matches("/v0/blobs/");
            if parse_digest32_with_code(digest, "test_blob_digest").is_err() {
                write_test_http_response(stream, 404, "application/json", &[]);
                return;
            }
            if request.method == "PUT" {
                state.blob_put_count.fetch_add(1, Ordering::SeqCst);
                let admitted = request.authorization.as_ref().is_some_and(|value| {
                    state
                        .accepted_authorizations
                        .lock()
                        .expect("provider admissions lock")
                        .contains(value)
                });
                if !admitted || request.accept.as_deref() != Some("application/json") {
                    write_test_http_response(stream, 401, "application/json", &[]);
                    return;
                }
                if test_sha256(&request.body) != digest {
                    write_test_http_response(stream, 422, "application/json", &[]);
                    return;
                }
                state
                    .blobs
                    .lock()
                    .expect("provider blob lock")
                    .insert(digest.to_owned(), request.body.clone());
                let response = serde_json::json!({
                    "blob_digest": digest,
                    "byte_length": request.body.len(),
                    "transport_status": "provisional"
                });
                write_test_http_response(
                    stream,
                    201,
                    "application/json",
                    &serde_json::to_vec(&response).expect("serialize blob PUT response"),
                );
                return;
            }
            if request.method == "GET" {
                if request.accept.as_deref() != Some("application/octet-stream") {
                    write_test_http_response(stream, 406, "application/json", &[]);
                    return;
                }
                let blob = state
                    .blobs
                    .lock()
                    .expect("provider blob lock")
                    .get(digest)
                    .cloned();
                let Some(mut blob) = blob else {
                    write_test_http_response(stream, 404, "application/json", &[]);
                    return;
                };
                if state.corrupt_blob_reads.load(Ordering::SeqCst) && !blob.is_empty() {
                    blob[0] ^= 1;
                }
                write_test_http_response(stream, 200, "application/octet-stream", &blob);
                return;
            }
        }
        if request.method == "POST" && request.path == "/v0/events" {
            state.event_post_count.fetch_add(1, Ordering::SeqCst);
            if request.accept.as_deref() != Some("application/json") {
                write_test_http_response(stream, 406, "application/json", &[]);
                return;
            }
            let admitted = request.authorization.as_ref().is_some_and(|value| {
                state
                    .accepted_authorizations
                    .lock()
                    .expect("provider admissions lock")
                    .contains(value)
            });
            if !admitted {
                write_test_http_response(stream, 401, "application/json", &[]);
                return;
            }
            match state.mode {
                TestProviderMode::Refuse => {
                    write_test_http_response(stream, 422, "application/json", &[]);
                    return;
                }
                TestProviderMode::RateLimited => {
                    write_test_http_response(stream, 429, "application/json", &[]);
                    return;
                }
                TestProviderMode::StoredUnknown => {
                    let Some(event_id) = event_id_from_complete_bytes(&request.body) else {
                        write_test_http_response(stream, 422, "application/json", &[]);
                        return;
                    };
                    state
                        .events
                        .lock()
                        .expect("provider event lock")
                        .insert(event_id.to_string(), request.body.clone());
                    write_test_http_response(stream, 503, "application/json", &[]);
                    return;
                }
                TestProviderMode::Unknown => {
                    write_test_http_response(stream, 503, "application/json", &[]);
                    return;
                }
                TestProviderMode::Success => {}
                TestProviderMode::ReadOnly => {
                    write_test_http_response(stream, 503, "application/json", &[]);
                    return;
                }
            }
            let Some(event_id) = event_id_from_complete_bytes(&request.body) else {
                write_test_http_response(stream, 422, "application/json", &[]);
                return;
            };
            let event_id = event_id.to_string();
            state
                .events
                .lock()
                .expect("provider event lock")
                .insert(event_id.clone(), request.body.clone());
            let response = TestSubmissionResponse {
                event_id: event_id.clone(),
                profile: "ion.core@0.1".to_owned(),
                namespace_id: None,
                disposition: "accept_without_authority".to_owned(),
                authoritative: false,
                verification: "untrusted-host-diagnostic".to_owned(),
                receipt: test_receipt(state, event_id, request.body.len()),
            };
            write_test_http_response(
                stream,
                201,
                "application/json",
                &serde_json::to_vec(&response).expect("serialize submission response"),
            );
            return;
        }
        if request.method == "GET" && request.path.starts_with("/v0/events/") {
            state.event_get_count.fetch_add(1, Ordering::SeqCst);
            let suffix = request.path.trim_start_matches("/v0/events/");
            let (event_id, receipt_requested) = suffix
                .strip_suffix("/receipt")
                .map_or((suffix, false), |value| (value, true));
            let expected_accept = if receipt_requested {
                "application/json"
            } else {
                "application/ion-event+cbor"
            };
            if request.accept.as_deref() != Some(expected_accept) {
                write_test_http_response(stream, 406, "application/json", &[]);
                return;
            }
            let event = state
                .events
                .lock()
                .expect("provider event lock")
                .get(event_id)
                .cloned();
            let Some(event) = event else {
                write_test_http_response(stream, 404, "application/json", &[]);
                return;
            };
            if receipt_requested {
                let receipt =
                    serde_json::to_vec(&test_receipt(state, event_id.to_owned(), event.len()))
                        .expect("serialize receipt");
                write_test_http_response(stream, 200, "application/json", &receipt);
            } else {
                write_test_http_response(stream, 200, "application/ion-event+cbor", &event);
            }
            return;
        }
        write_test_http_response(stream, 404, "application/json", &[]);
    }

    fn test_provider_manifest_bytes(
        endpoint: &str,
        key: &SigningKey,
        max_event_bytes: usize,
    ) -> Vec<u8> {
        test_provider_manifest_bytes_with_operator(
            endpoint,
            key,
            max_event_bytes,
            "same-process-test-provider",
        )
    }

    fn test_provider_manifest_bytes_with_operator(
        endpoint: &str,
        key: &SigningKey,
        max_event_bytes: usize,
        operator_identity: &str,
    ) -> Vec<u8> {
        let public_key = key.verifying_key().to_bytes();
        let provider_id = custody_0_2_provider_id(&public_key).to_string();
        let manifest = test_signed(
            TEST_MANIFEST_DOMAIN,
            TestManifestBody {
                manifest_schema: "ion.provider-manifest@0.2".to_owned(),
                manifest_version: 2,
                previous_manifest_id: None,
                protocol: "ion-reference-host-v0".to_owned(),
                transport_status: "provisional".to_owned(),
                provider_id,
                operator_label: "Synthetic local provider".to_owned(),
                operator_identity: operator_identity.to_owned(),
                endpoint: endpoint.to_owned(),
                endpoints: vec![format!("ion.transport@0.1={endpoint}")],
                provider_public_key_hex: test_lower_hex(&public_key),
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
                operator_disclosures: vec!["same-process synthetic provider".to_owned()],
                dependencies: vec!["ion-core".to_owned()],
                upstream_dependencies: vec!["local operating system".to_owned()],
                exit_export_route: "GET /v0/continuity/{identity_id}".to_owned(),
                exit_and_migration_process: "user-held exact bytes".to_owned(),
                quotas: TestProviderQuotas {
                    max_events: 100,
                    max_blobs: 100,
                    max_event_bytes,
                    max_blob_bytes: 10 * 1024 * 1024,
                    max_total_data_bytes: 10 * 1024 * 1024,
                    max_continuity_bundle_bytes: 1024 * 1024,
                    max_sse_replay_records: 10,
                    max_connections: 8,
                },
                authored_event_boundary: "provider metadata is excluded from authored bytes"
                    .to_owned(),
            },
            key,
        );
        serde_json::to_vec(&manifest).expect("serialize manifest")
    }

    #[test]
    fn remote_anchor_binds_exact_manifest_identity_and_operation_exclusion() {
        let endpoint = "https://provider.example";
        let key = SigningKey::from_bytes(&[0x35; 32]);
        let selected_bytes = test_provider_manifest_bytes(endpoint, &key, MAX_EVENT_BYTES);
        let anchor = RemoteProviderAnchor::from_selected_manifest(&selected_bytes)
            .expect("selected remote manifest verifies offline");
        let live = anchor
            .verify_live_manifest(&selected_bytes)
            .expect("identical live manifest remains bound");
        assert_eq!(live.snapshot().endpoint, endpoint);
        assert_eq!(anchor.selected_manifest_byte_length(), selected_bytes.len());
        assert_eq!(
            anchor.selected_manifest_sha256(),
            test_sha256(&selected_bytes)
        );

        let substituted_key = SigningKey::from_bytes(&[0x36; 32]);
        let substituted = test_provider_manifest_bytes(endpoint, &substituted_key, MAX_EVENT_BYTES);
        let failure = match anchor.verify_live_manifest(&substituted) {
            Ok(_) => panic!("validly signed different provider must not replace the anchor"),
            Err(failure) => failure,
        };
        assert_eq!(failure.code, "remote_provider_manifest_substitution");

        let state = RemoteProviderState::default();
        state
            .replace(anchor.clone())
            .expect("select anchor in memory");
        assert_eq!(
            state
                .selected()
                .expect("reopen selected anchor")
                .endpoint_origin(),
            endpoint
        );
        state
            .clear()
            .expect("explicit reselection clears old anchor");
        assert!(state.selected().is_err());
        state
            .replace(anchor)
            .expect("test anchor can be selected again");
        let first = state.begin_operation().expect("first operation starts");
        let worker_clone = first.clone();
        drop(worker_clone);
        let overlapping = match state.begin_operation() {
            Ok(_) => panic!("overlapping remote operation must reject"),
            Err(failure) => failure,
        };
        assert_eq!(overlapping.code, "remote_provider_operation_in_progress");
        drop(first);
        drop(state.begin_operation().expect("permit releases on drop"));
    }

    struct TestProvider {
        endpoint: String,
        address: SocketAddr,
        state: Arc<TestProviderState>,
        shutdown: Arc<AtomicBool>,
        worker: Option<JoinHandle<()>>,
    }

    impl TestProvider {
        fn start(mode: TestProviderMode) -> Self {
            Self::start_with_event_limit_and_seed(mode, MAX_EVENT_BYTES, 0x5a)
        }

        fn start_with_seed(mode: TestProviderMode, signing_seed: u8) -> Self {
            Self::start_with_event_limit_and_seed(mode, MAX_EVENT_BYTES, signing_seed)
        }

        fn start_with_event_limit(mode: TestProviderMode, max_event_bytes: usize) -> Self {
            Self::start_with_event_limit_and_seed(mode, max_event_bytes, 0x5a)
        }

        fn start_with_event_limit_and_seed(
            mode: TestProviderMode,
            max_event_bytes: usize,
            signing_seed: u8,
        ) -> Self {
            let listener = TcpListener::bind(("127.0.0.1", 0)).expect("bind test provider");
            let address = listener.local_addr().expect("provider address");
            let endpoint = format!("http://127.0.0.1:{}", address.port());
            let key = SigningKey::from_bytes(&[signing_seed; 32]);
            let public_key = key.verifying_key().to_bytes();
            let provider_id = custody_0_2_provider_id(&public_key).to_string();
            let manifest_bytes = test_provider_manifest_bytes(&endpoint, &key, max_event_bytes);
            let verified = verify_provider_manifest(&manifest_bytes, &endpoint)
                .expect("test provider manifest verifies");
            let manifest_payload_sha256 = verified.signed_payload_sha256().to_string();
            let manifest_id = verified.manifest_id().to_string();
            let state = Arc::new(TestProviderState {
                mode,
                key,
                manifest_bytes,
                provider_id,
                manifest_id,
                manifest_payload_sha256,
                events: StdMutex::new(std::collections::BTreeMap::new()),
                blobs: StdMutex::new(std::collections::BTreeMap::new()),
                accepted_authorizations: StdMutex::new(BTreeSet::new()),
                public_route_authorization_seen: AtomicBool::new(false),
                request_count: AtomicUsize::new(0),
                event_post_count: AtomicUsize::new(0),
                event_get_count: AtomicUsize::new(0),
                blob_put_count: AtomicUsize::new(0),
                corrupt_blob_reads: AtomicBool::new(false),
                feed_response_delay: StdMutex::new(Duration::ZERO),
            });
            let shutdown = Arc::new(AtomicBool::new(false));
            let thread_shutdown = Arc::clone(&shutdown);
            let thread_state = Arc::clone(&state);
            let worker = thread::spawn(move || {
                for incoming in listener.incoming() {
                    let Ok(stream) = incoming else {
                        break;
                    };
                    if thread_shutdown.load(Ordering::SeqCst) {
                        break;
                    }
                    handle_test_provider_request(stream, &thread_state);
                }
            });
            Self {
                endpoint,
                address,
                state,
                shutdown,
                worker: Some(worker),
            }
        }

        fn admission_file(&self, directory: &Path, identity_id: &str) -> PathBuf {
            let now_ms = authored_now().expect("admission fixture time");
            self.admission_file_with_window(
                directory,
                identity_id,
                now_ms.saturating_sub(1_000),
                now_ms + 60_000,
            )
        }

        fn admission_file_with_window(
            &self,
            directory: &Path,
            identity_id: &str,
            not_before_ms: u64,
            expires_at_ms: u64,
        ) -> PathBuf {
            let bearer_secret = [0x6b_u8; 32];
            let body = TestAdmissionBody {
                schema: "ion.provider-admission@0.1".to_owned(),
                provider_id: self.state.provider_id.clone(),
                identity_id: identity_id.to_owned(),
                bearer_secret_sha256: test_sha256(&bearer_secret),
                not_before_ms,
                expires_at_ms,
                allowed_routes: vec!["blob.put".to_owned(), "event.submit".to_owned()],
                quota: TestAdmissionQuota {
                    max_requests_per_window: 100,
                    window_seconds: 60,
                    max_events: 100,
                    max_blobs: 100,
                    max_write_bytes: 10 * 1024 * 1024,
                },
                statement: "provider-local/no identity membership capability validity authority"
                    .to_owned(),
            };
            let token = TestAdmissionToken {
                admission: test_signed(TEST_ADMISSION_DOMAIN, body, &self.state.key),
                bearer_secret_hex: test_lower_hex(&bearer_secret),
            };
            let bytes = serde_json::to_vec(&token).expect("serialize admission token");
            self.state
                .accepted_authorizations
                .lock()
                .expect("provider admissions lock")
                .insert(format!("Ion-Admission {}", test_base64url_unpadded(&bytes)));
            let path = directory.join(format!("{}.admission.json", test_sha256(&bytes)));
            write_new_synced(&path, &bytes).expect("write restrictive admission token");
            path
        }
    }

    impl Drop for TestProvider {
        fn drop(&mut self) {
            self.shutdown.store(true, Ordering::SeqCst);
            let _ = TcpStream::connect(self.address);
            if let Some(worker) = self.worker.take() {
                let _ = worker.join();
            }
        }
    }

    #[test]
    fn new_file_write_refuses_and_preserves_an_existing_destination() {
        let directory = isolated_directory("create-new-preserves-existing");
        let destination = directory.join("existing.ioncredential");
        fs::write(&destination, b"user-owned bytes").expect("existing destination");

        let failure = write_new_synced(&destination, b"replacement")
            .expect_err("create-new write must reject an existing path");

        assert!(matches!(failure, NewFileWriteFailure::NotCreated));
        assert_eq!(
            fs::read(&destination).expect("preserved destination"),
            b"user-owned bytes"
        );
    }

    #[test]
    fn write_lock_drop_preserves_a_replaced_path() {
        let directory = isolated_directory("lock-preserves-replacement");
        let vault_path = directory.join("identity.ionvault");
        fs::write(&vault_path, b"vault").expect("vault placeholder");
        let lock = VaultWriteLock::acquire(&vault_path).expect("lock");
        let lock_path = lock.path.clone();

        fs::remove_file(&lock_path).expect("remove held lock name");
        fs::write(&lock_path, b"uncooperative writer").expect("replacement lock path");
        drop(lock);

        assert_eq!(
            fs::read(&lock_path).expect("replacement survives lock drop"),
            b"uncooperative writer"
        );
    }

    #[test]
    fn atomic_write_error_never_reports_a_renamed_replacement_as_rejected() {
        let original = b"original";
        let replacement = b"replacement";

        assert_eq!(
            classify_atomic_write_observation(true, original, replacement, original),
            AtomicWriteObservation::UnchangedAfterFailure
        );
        assert_eq!(
            classify_atomic_write_observation(true, original, replacement, replacement),
            AtomicWriteObservation::Replacement {
                durability_uncertain: true
            }
        );
        assert_eq!(
            classify_atomic_write_observation(false, original, replacement, replacement),
            AtomicWriteObservation::Replacement {
                durability_uncertain: false
            }
        );
        assert_eq!(
            classify_atomic_write_observation(true, original, replacement, b"third state"),
            AtomicWriteObservation::StateUncertain
        );
        assert!(require_durable_pairing_publication(false).is_ok());
        assert_eq!(
            require_durable_pairing_publication(true)
                .expect_err("uncertain durability must block response publication")
                .code,
            "storage_state_uncertain"
        );
    }

    fn create_identity_through_native_boundary(
        state: &OperationState,
        directory: &Path,
    ) -> (PathBuf, PathBuf, ClientSnapshot) {
        let vault_path = directory.join("identity.ionvault");
        let credential_path = directory.join("recovery.ioncredential");
        generate_credential_file_inner(credential_path.to_string_lossy().into_owned())
            .expect("generate credential");
        let prepared = prepare_identity_creation_inner(
            state,
            vault_path.to_string_lossy().into_owned(),
            credential_path.to_string_lossy().into_owned(),
        )
        .expect("prepare identity");
        let snapshot = confirm_identity_creation_inner(state, prepared.signing_review.summary_id)
            .expect("confirm identity");
        (vault_path, credential_path, snapshot)
    }

    #[test]
    fn receipt_handoff_signed_chain_and_retry() {
        let directory = isolated_directory("receipt-handoff");
        let state = OperationState::default();
        let (vault, credential, identity) = create_identity_through_native_boundary(&state, &directory);
        let (vault,credential)=(vault.to_str().unwrap(),credential.to_str().unwrap());
        let session = || receipt_handoff::read_session(vault,credential).unwrap();
        let sign=|text:&str|{
            let p=prepare_text_publication_inner(&state,vault.to_owned(),credential.to_owned(),text.to_owned()).unwrap();
            confirm_text_publication_inner(&state,p.signing_review.summary_id).unwrap().queue_entry.event_id
        };
        let ask=r#"{"v":1,"type":"receipt.ask","network":"https://ion.coherence.ngo/networks/receipt/","title":"Pump","details":"Replace seal","contact":"https://example.org/pump","cents":4800,"currency":"AUD"}"#;
        let (first,unused)=receipt_handoff::inspect(&session(),ask,None).unwrap();
        assert_eq!(first.identity,identity.identity_id);
        assert!(unused.is_none());
        let ask_id=sign(ask);
        let (exact,_)=receipt_handoff::inspect(&session(),ask,None).unwrap();
        assert_eq!(exact.id.as_deref(),Some(ask_id.as_str()));
        let update=format!(r#"{{"v":1,"type":"receipt.update","network":"https://ion.coherence.ngo/networks/receipt/","ask":"{ask_id}","note":"Fixed","source":null}}"#);
        let id=sign(&update);
        let (later,_)=receipt_handoff::inspect(&session(),&update,Some(&id)).unwrap();
        assert!(later.records.iter().any(|row|row.id==ask_id));
        assert!(later.records.iter().any(|row|row.id==id));
        sign("A private unrelated post");
        assert!(receipt_handoff::inspect(&session(),&ask.replace("Pump","Garden"),None).is_err());
        // Earlier exact signed records still use only their own predecessor chain.
        assert!(receipt_handoff::inspect(&session(),ask,Some(&ask_id)).is_ok());
        fs::remove_dir_all(directory).unwrap();
    }

    #[test]
    fn receipt_signing_checks_receiver_and_reuses_the_existing_acknowledgment() {
        let directory = isolated_directory("receipt-signing");
        let state = OperationState::default();
        let (vault, credential, identity) = create_identity_through_native_boundary(&state, &directory);
        let prepare = |receiver: &str| {
            let text = format!(r#"{{"v":1,"type":"receipt.received","receiver":"{receiver}","ref":"R0123456789AB","cents":1200,"currency":"AUD","terms":"{}","previous":null}}"#, "ab".repeat(32));
            prepare_text_publication_inner(&state, vault.to_string_lossy().into_owned(),
                credential.to_string_lossy().into_owned(), text)
        };
        assert_eq!(prepare(&"00".repeat(32)).expect_err("wrong vault").code, "receipt_identity_mismatch");
        let prepared = prepare(&identity.identity_id).expect("matching receiver");
        assert_eq!(prepared.signing_review.issuer_identity.as_deref(), Some(identity.identity_id.as_str()));
        confirm_text_publication_inner(&state, prepared.signing_review.summary_id).expect("signed");
        let before = fs::read(&vault).expect("vault");
        assert_eq!(prepare(&identity.identity_id).expect_err("already signed").code, "receipt_already_signed");
        assert_eq!(fs::read(&vault).expect("same vault"), before);
        fs::remove_dir_all(directory).expect("dispose test identity");
    }

    fn queued_text_fixture(label: &str) -> (PathBuf, PathBuf, PathBuf, String) {
        let directory = isolated_directory(label);
        let state = OperationState::default();
        let (vault_path, credential_path, _) =
            create_identity_through_native_boundary(&state, &directory);
        let prepared = prepare_text_publication_inner(
            &state,
            vault_path.to_string_lossy().into_owned(),
            credential_path.to_string_lossy().into_owned(),
            "Exact provider delivery fixture".to_owned(),
        )
        .expect("prepare queued text");
        let confirmed = confirm_text_publication_inner(&state, prepared.signing_review.summary_id)
            .expect("confirm queued text");
        (
            directory,
            vault_path,
            credential_path,
            confirmed.queue_entry.event_id,
        )
    }

    fn test_offline_sync_snapshot(state: &OfflineSyncState) -> OfflineSyncSnapshot {
        state
            .control
            .runtime
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .snapshot
            .clone()
    }

    fn wait_for_offline_sync_state(
        state: &OfflineSyncState,
        expected: &[&str],
    ) -> OfflineSyncSnapshot {
        let deadline = Instant::now() + Duration::from_secs(90);
        loop {
            let snapshot = test_offline_sync_snapshot(state);
            if expected.contains(&snapshot.state.as_str()) {
                return snapshot;
            }
            assert!(
                Instant::now() < deadline,
                "offline sync did not reach {expected:?}; snapshot={snapshot:?}"
            );
            thread::sleep(Duration::from_millis(5));
        }
    }

    fn test_source_png(left: [u8; 3], right: [u8; 3]) -> Vec<u8> {
        let mut bytes = Vec::new();
        {
            let mut encoder = png::Encoder::new(&mut bytes, 2, 1);
            encoder.set_color(png::ColorType::Rgb);
            encoder.set_depth(png::BitDepth::Eight);
            let mut writer = encoder.write_header().expect("PNG header");
            writer
                .write_image_data(&[left[0], left[1], left[2], right[0], right[1], right[2]])
                .expect("PNG pixels");
        }
        bytes
    }

    fn queued_image_fixture(label: &str) -> (PathBuf, PathBuf, PathBuf, String) {
        let directory = isolated_directory(label);
        let state = OperationState::default();
        let (vault_path, credential_path, _) =
            create_identity_through_native_boundary(&state, &directory);
        let image_path = directory.join("source.png");
        fs::write(&image_path, test_source_png([255, 0, 0], [0, 96, 255]))
            .expect("write image fixture");
        let manifest = prepare_image_publication_inner(
            &state,
            vault_path.to_string_lossy().into_owned(),
            credential_path.to_string_lossy().into_owned(),
            image_path.to_string_lossy().into_owned(),
            "Exact image-backed provider fixture".to_owned(),
            "Two coloured pixels used by the local test".to_owned(),
        )
        .expect("prepare image fixture");
        let text =
            confirm_image_manifest_publication_inner(&state, manifest.signing_review.summary_id)
                .expect("confirm image manifest fixture");
        let confirmed =
            confirm_image_text_publication_inner(&state, text.signing_review.summary_id)
                .expect("confirm image text fixture");
        (
            directory,
            vault_path,
            credential_path,
            confirmed.queue_entry.event_id,
        )
    }

    fn export_public_events(
        vault_path: &Path,
        credential_path: &Path,
        event_directory: &Path,
    ) -> String {
        create_private_directory(event_directory).expect("event directory");
        let vault = fs::read(vault_path).expect("vault bytes");
        let credential = fs::read(credential_path).expect("credential bytes");
        let session = open_session(&vault, credential, &[]).expect("open source session");
        for event in session.export_public_continuity() {
            let event_id = event_id_from_complete_bytes(&event).expect("event id");
            write_new_synced(&event_directory.join(format!("{event_id}.cbor")), &event)
                .expect("write public event");
        }
        session.snapshot().identity_id.clone()
    }

    #[test]
    fn exact_text_authorship_commits_then_queues_and_exports_public_events() {
        let directory = isolated_directory("text-queue-export");
        let state = OperationState::default();
        let (vault_path, credential_path, before_snapshot) =
            create_identity_through_native_boundary(&state, &directory);
        let before_vault = fs::read(&vault_path).expect("original vault");
        let queue_path = local_authorship_queue_path(&vault_path).expect("derived queue path");
        let reserved_queue_error = export_public_event_bytes_inner(
            vault_path.to_string_lossy().into_owned(),
            credential_path.to_string_lossy().into_owned(),
            queue_path.to_string_lossy().into_owned(),
        )
        .expect_err("event export must not occupy the queue sidecar");
        assert_eq!(
            reserved_queue_error.code,
            "public_event_export_selection_rejected"
        );
        let canonical_vault = fs::canonicalize(&vault_path).expect("canonical vault");
        let lock_path = vault_write_lock_path(&canonical_vault).expect("lock path");
        let reserved_lock_error = export_public_event_bytes_inner(
            vault_path.to_string_lossy().into_owned(),
            credential_path.to_string_lossy().into_owned(),
            lock_path.to_string_lossy().into_owned(),
        )
        .expect_err("event export must not occupy the mutation lock sidecar");
        assert_eq!(
            reserved_lock_error.code,
            "public_event_export_selection_rejected"
        );
        assert!(!queue_path.exists());
        assert!(!lock_path.exists());
        let absent_queue = inspect_local_authorship_queue_inner(
            vault_path.to_string_lossy().into_owned(),
            credential_path.to_string_lossy().into_owned(),
        )
        .expect("inspect absent queue honestly");
        assert!(!absent_queue.initialized);
        assert!(absent_queue.entries.is_empty());
        let prepared = prepare_text_publication_inner(
            &state,
            vault_path.to_string_lossy().into_owned(),
            credential_path.to_string_lossy().into_owned(),
            "Exact local authorship, not a delivery claim. \u{1f49c}".to_owned(),
        )
        .expect("prepare exact text");
        assert_eq!(prepared.operation, "text_publish");
        assert_eq!(prepared.signing_review.kind, "content.text.publish");
        assert!(!prepared.record_key.is_empty());
        assert!(!queue_path.exists());
        let summary_id = prepared.signing_review.summary_id.clone();
        let record_key = prepared.record_key.clone();

        let wrong = confirm_text_publication_inner(&state, "00".repeat(32))
            .expect_err("wrong review must reject before signing");
        assert_eq!(wrong.code, "review_confirmation_mismatch");
        assert_eq!(
            fs::read(&vault_path).expect("unchanged vault"),
            before_vault
        );
        assert!(!queue_path.exists());

        let confirmed =
            confirm_text_publication_inner(&state, summary_id).expect("confirm exact text");
        assert_eq!(confirmed.queue_entry.state, LOCAL_AUTHORSHIP_QUEUE_STATE);
        assert_eq!(
            confirmed.queue_entry.event_id,
            confirmed.snapshot.records[0].publications[0].event_id
        );
        assert_eq!(confirmed.queue_entry.record_key, record_key);
        assert_eq!(
            confirmed.snapshot.evidence_event_count,
            before_snapshot.evidence_event_count + 1
        );
        assert!(queue_path.join("queue.json").is_file());

        let inspected = inspect_local_authorship_queue_inner(
            vault_path.to_string_lossy().into_owned(),
            credential_path.to_string_lossy().into_owned(),
        )
        .expect("inspect durable local queue");
        assert!(inspected.initialized);
        assert_eq!(inspected.identity_id, confirmed.snapshot.identity_id);
        assert_eq!(inspected.entries, vec![confirmed.queue_entry.clone()]);

        let second_prepared = prepare_text_publication_inner(
            &state,
            vault_path.to_string_lossy().into_owned(),
            credential_path.to_string_lossy().into_owned(),
            "A second event advances the existing signer chain and queue.".to_owned(),
        )
        .expect("prepare second text");
        let second =
            confirm_text_publication_inner(&state, second_prepared.signing_review.summary_id)
                .expect("confirm second text");
        assert_ne!(second.queue_entry.event_id, confirmed.queue_entry.event_id);
        assert_eq!(
            second.snapshot.evidence_event_count,
            before_snapshot.evidence_event_count + 2
        );
        let inspected_after_second = inspect_local_authorship_queue_inner(
            vault_path.to_string_lossy().into_owned(),
            credential_path.to_string_lossy().into_owned(),
        )
        .expect("inspect appended queue");
        assert_eq!(inspected_after_second.entries.len(), 2);
        assert!(
            inspected_after_second
                .entries
                .iter()
                .any(|entry| entry == &confirmed.queue_entry)
        );
        assert!(
            inspected_after_second
                .entries
                .iter()
                .any(|entry| entry == &second.queue_entry)
        );

        let queue_child = queue_path.join("must-not-be-exported-here");
        let reserved_child_error = export_public_event_bytes_inner(
            vault_path.to_string_lossy().into_owned(),
            credential_path.to_string_lossy().into_owned(),
            queue_child.to_string_lossy().into_owned(),
        )
        .expect_err("event export must not create a child inside the queue");
        assert_eq!(
            reserved_child_error.code,
            "public_event_export_selection_rejected"
        );
        assert!(!queue_child.exists());

        let export_path = directory.join("exact-public-events");
        let exported = export_public_event_bytes_inner(
            vault_path.to_string_lossy().into_owned(),
            credential_path.to_string_lossy().into_owned(),
            export_path.to_string_lossy().into_owned(),
        )
        .expect("export exact public event bytes");
        assert_eq!(exported.event_count, second.snapshot.evidence_event_count);
        let observed = read_public_continuity_directory(&export_path)
            .expect("export reopens through bounded public reader");
        assert_eq!(observed.events.len(), exported.event_count);
    }

    #[test]
    fn exact_image_reviews_commit_media_then_queue_and_export_restart_safe_bundle() {
        let directory = isolated_directory("image-custody-bundle");
        let state = OperationState::default();
        let (vault_path, credential_path, before) =
            create_identity_through_native_boundary(&state, &directory);
        let before_vault = fs::read(&vault_path).expect("before image vault");
        let image_path = directory.join("camera-source.png");
        fs::write(&image_path, test_source_png([255, 0, 0], [0, 96, 255]))
            .expect("write source PNG");
        let prepared = prepare_image_publication_inner(
            &state,
            vault_path.to_string_lossy().into_owned(),
            credential_path.to_string_lossy().into_owned(),
            image_path.to_string_lossy().into_owned(),
            "A bounded image publication".to_owned(),
            "A red pixel beside a blue pixel".to_owned(),
        )
        .expect("prepare image");
        assert_eq!(prepared.operation, "image_manifest_publish");
        assert_eq!(prepared.signing_review.kind, "content.image.manifest");
        let prepared_json = serde_json::to_string(&prepared).expect("serialize preparation");
        assert!(!prepared_json.contains("camera-source.png"));
        let normalized = BASE64_STANDARD
            .decode(&prepared.preview_png_base64)
            .expect("decode normalized preview");
        assert_eq!(test_sha256(&normalized), prepared.sha256);

        let wrong_manifest = confirm_image_manifest_publication_inner(&state, "00".repeat(32))
            .expect_err("wrong manifest review rejects");
        assert_eq!(wrong_manifest.code, "review_confirmation_mismatch");
        assert_eq!(
            fs::read(&vault_path).expect("unchanged vault"),
            before_vault
        );
        assert!(!local_media_path(&vault_path).expect("media path").exists());
        assert!(
            !local_authorship_queue_path(&vault_path)
                .expect("queue path")
                .exists()
        );

        let original_credential = fs::read(&credential_path).expect("image credential");
        let external_credential = vec![0x7e; GENERATED_CREDENTIAL_BYTES];
        fs::write(&credential_path, &external_credential)
            .expect("replace image credential after preparation");
        let stale_manifest =
            confirm_image_manifest_publication_inner(&state, prepared.signing_review.summary_id)
                .expect_err("stale credential must reject before manifest signing");
        assert_eq!(stale_manifest.code, "stale_prepared_operation");
        assert_eq!(
            fs::read(&vault_path).expect("unchanged image vault after stale credential"),
            before_vault
        );
        assert_eq!(
            fs::read(&credential_path).expect("external image credential remains"),
            external_credential
        );
        assert!(!local_media_path(&vault_path).expect("media path").exists());
        assert!(
            !local_authorship_queue_path(&vault_path)
                .expect("queue path")
                .exists()
        );
        fs::write(&credential_path, original_credential).expect("restore image credential fixture");

        let prepared = prepare_image_publication_inner(
            &state,
            vault_path.to_string_lossy().into_owned(),
            credential_path.to_string_lossy().into_owned(),
            image_path.to_string_lossy().into_owned(),
            "A bounded image publication".to_owned(),
            "A red pixel beside a blue pixel".to_owned(),
        )
        .expect("prepare image after stale rejection");

        // The hostile source path is no longer trusted after preparation. A
        // substitution cannot affect either later review or committed bytes.
        fs::write(&image_path, test_source_png([0, 255, 0], [255, 255, 0]))
            .expect("substitute source after sanitation");
        let text_review =
            confirm_image_manifest_publication_inner(&state, prepared.signing_review.summary_id)
                .expect("confirm exact manifest review");
        assert_eq!(text_review.operation, "image_text_publish");
        assert_eq!(text_review.signing_review.kind, "content.text.publish");
        assert_eq!(text_review.preview_png_base64, prepared.preview_png_base64);
        assert_eq!(text_review.sha256, prepared.sha256);
        assert!(
            !serde_json::to_string(&text_review)
                .expect("serialize text review")
                .contains("camera-source.png")
        );

        let wrong_text = confirm_image_text_publication_inner(&state, "00".repeat(32))
            .expect_err("wrong text review rejects");
        assert_eq!(wrong_text.code, "review_confirmation_mismatch");
        assert_eq!(
            fs::read(&vault_path).expect("still unchanged vault"),
            before_vault
        );
        let confirmed =
            confirm_image_text_publication_inner(&state, text_review.signing_review.summary_id)
                .expect("commit exact image publication");
        assert_eq!(
            confirmed.snapshot.evidence_event_count,
            before.evidence_event_count + 2
        );
        assert_eq!(
            confirmed.queue_entry.image_manifest_id.as_deref(),
            Some(confirmed.media_entry.manifest_event_id.as_str())
        );
        assert_eq!(confirmed.media_entry.state, LOCAL_MEDIA_STATE);
        assert_eq!(confirmed.media_entry.blob.sha256, prepared.sha256);
        assert_eq!(
            confirmed.media_entry.blob.byte_length,
            normalized.len() as u64
        );

        let vault = fs::read(&vault_path).expect("committed image vault");
        let credential = fs::read(&credential_path).expect("image credential");
        let reopened = open_session(&vault, credential, &[]).expect("reopen image vault");
        let queue = read_existing_local_authorship_queue(
            &local_authorship_queue_path(&vault_path).expect("queue path"),
            &reopened,
        )
        .expect("reopen image queue");
        assert_eq!(queue, vec![confirmed.queue_entry.clone()]);
        let media_path = local_media_path(&vault_path).expect("media path");
        let media = read_local_media_store(&media_path, &reopened).expect("reopen media store");
        assert_eq!(media.len(), 1);
        assert_eq!(media[0].snapshot, confirmed.media_entry);
        assert_eq!(media[0].blob_bytes, normalized);
        let inspected = inspect_local_authorship_queue_inner(
            vault_path.to_string_lossy().into_owned(),
            credential_path.to_string_lossy().into_owned(),
        )
        .expect("inspect joined queue and media sidecars");
        assert_eq!(inspected.entries, vec![confirmed.queue_entry.clone()]);
        assert_eq!(inspected.media_entries, vec![confirmed.media_entry.clone()]);

        let bundle_path = directory.join("exact-publication-bundle");
        let bundle = export_publication_bundle_inner(
            vault_path.to_string_lossy().into_owned(),
            credential_path.to_string_lossy().into_owned(),
            bundle_path.to_string_lossy().into_owned(),
        )
        .expect("export exact event and blob bundle");
        assert_eq!(bundle.event_count, confirmed.snapshot.evidence_event_count);
        assert_eq!(bundle.blob_count, 1);
        assert_eq!(
            fs::read(
                bundle_path
                    .join("blobs")
                    .join(&confirmed.media_entry.blob.sha256)
            )
            .expect("exported blob"),
            media[0].blob_bytes
        );

        fs::remove_dir_all(local_authorship_queue_path(&vault_path).expect("queue path"))
            .expect("simulate committed queue marker loss");
        let repaired = inspect_local_authorship_queue_inner(
            vault_path.to_string_lossy().into_owned(),
            credential_path.to_string_lossy().into_owned(),
        )
        .expect("authenticated media reconstructs its exact queue target");
        assert_eq!(repaired.entries, vec![confirmed.queue_entry.clone()]);
        assert_eq!(repaired.media_entries, vec![confirmed.media_entry.clone()]);
        assert_eq!(repaired.recovered_queue_entries, 1);
        assert_eq!(repaired.recovered_media_entries, 0);
        assert_eq!(repaired.discarded_uncommitted_media_stages, 0);

        let stored_blob = media_path
            .join("publications")
            .join(&confirmed.media_entry.target_event_id)
            .join("blob");
        let mut substituted = fs::read(&stored_blob).expect("stored blob");
        substituted[0] ^= 1;
        fs::write(&stored_blob, substituted).expect("substitute committed blob");
        let recovery = read_local_media_store(&media_path, &reopened)
            .expect_err("substituted committed blob requires recovery");
        assert_eq!(recovery.code, "committed_media_recovery_required");
        fs::remove_dir_all(directory).expect("clean image custody fixture");
    }

    #[test]
    fn pre_vault_media_stage_restart_discards_only_the_uncommitted_transaction() {
        let directory = isolated_directory("image-pre-vault-stage-recovery");
        let state = OperationState::default();
        let (vault_path, credential_path, before) =
            create_identity_through_native_boundary(&state, &directory);
        let before_vault = fs::read(&vault_path).expect("pre-stage vault");
        let image_path = directory.join("pre-vault.png");
        fs::write(&image_path, test_source_png([10, 20, 30], [40, 50, 60]))
            .expect("write pre-vault source");
        let manifest = prepare_image_publication_inner(
            &state,
            vault_path.to_string_lossy().into_owned(),
            credential_path.to_string_lossy().into_owned(),
            image_path.to_string_lossy().into_owned(),
            "Pre-vault crash boundary".to_owned(),
            "Two pixels before vault advancement".to_owned(),
        )
        .expect("prepare pre-vault image");
        let text =
            confirm_image_manifest_publication_inner(&state, manifest.signing_review.summary_id)
                .expect("confirm pre-vault manifest review");
        let normalized = BASE64_STANDARD
            .decode(&text.preview_png_base64)
            .expect("decode normalized pre-vault bytes");
        inject_before_media_vault_write_failure_once();
        let interrupted =
            confirm_image_text_publication_inner(&state, text.signing_review.summary_id)
                .expect_err("injected stop after durable staging");
        assert_eq!(interrupted.code, "committed_media_recovery_required");
        assert_eq!(
            fs::read(&vault_path).expect("unchanged vault"),
            before_vault
        );

        let media_path = local_media_path(&vault_path).expect("media path");
        let staged_path = fs::read_dir(media_path.join("staging"))
            .expect("staging directory")
            .next()
            .expect("one complete stage")
            .expect("staged entry")
            .path();
        assert_eq!(
            fs::read(staged_path.join("blob")).expect("staged normalized blob"),
            normalized
        );
        assert!(staged_path.join("manifest.cbor").is_file());
        assert!(staged_path.join("staged.json").is_file());

        let repaired = inspect_local_authorship_queue_inner(
            vault_path.to_string_lossy().into_owned(),
            credential_path.to_string_lossy().into_owned(),
        )
        .expect("restart discards transaction bound to unchanged original vault");
        assert!(!repaired.initialized);
        assert!(repaired.entries.is_empty());
        assert!(repaired.media_entries.is_empty());
        assert_eq!(repaired.recovered_media_entries, 0);
        assert_eq!(repaired.discarded_uncommitted_media_stages, 1);
        assert_eq!(repaired.recovered_queue_entries, 0);
        assert_eq!(
            fs::read_dir(media_path.join("staging"))
                .expect("empty staging after recovery")
                .count(),
            0
        );
        let reopened = open_session(
            &fs::read(&vault_path).expect("reopen unchanged vault"),
            fs::read(&credential_path).expect("credential"),
            &[],
        )
        .expect("unchanged session");
        assert_eq!(
            reopened.snapshot().evidence_event_count,
            before.evidence_event_count
        );
        fs::remove_dir_all(directory).expect("clean pre-vault recovery fixture");
    }

    #[test]
    fn image_media_root_initialization_crash_never_exposes_a_partial_store() {
        let directory = isolated_directory("image-media-root-initialization");
        let state = OperationState::default();
        let (vault_path, credential_path, before) =
            create_identity_through_native_boundary(&state, &directory);
        let original_vault = fs::read(&vault_path).expect("original vault");
        let image_path = directory.join("initialization.png");
        fs::write(&image_path, test_source_png([9, 8, 7], [6, 5, 4]))
            .expect("write initialization source");
        let first = prepare_image_publication_inner(
            &state,
            vault_path.to_string_lossy().into_owned(),
            credential_path.to_string_lossy().into_owned(),
            image_path.to_string_lossy().into_owned(),
            "Initialization boundary".to_owned(),
            "Two pixels during media root initialization".to_owned(),
        )
        .expect("prepare first initialization image");
        let first_text =
            confirm_image_manifest_publication_inner(&state, first.signing_review.summary_id)
                .expect("confirm first initialization manifest");
        inject_media_initialization_failure_once();
        let interrupted =
            confirm_image_text_publication_inner(&state, first_text.signing_review.summary_id)
                .expect_err("simulate process loss during private root construction");
        assert_eq!(interrupted.code, "committed_media_recovery_required");
        assert_eq!(
            fs::read(&vault_path).expect("unchanged vault"),
            original_vault
        );
        let media_path = local_media_path(&vault_path).expect("media path");
        let initializing_path = sidecar_initializing_path(&media_path).expect("initializing path");
        assert!(!media_path.exists());
        assert!(initializing_path.join("publications").is_dir());

        let second = prepare_image_publication_inner(
            &state,
            vault_path.to_string_lossy().into_owned(),
            credential_path.to_string_lossy().into_owned(),
            image_path.to_string_lossy().into_owned(),
            "Initialization retry".to_owned(),
            "The same pixels after safe private-root cleanup".to_owned(),
        )
        .expect("prepare after partial private initialization");
        let second_text =
            confirm_image_manifest_publication_inner(&state, second.signing_review.summary_id)
                .expect("confirm retry manifest");
        let confirmed =
            confirm_image_text_publication_inner(&state, second_text.signing_review.summary_id)
                .expect("atomic media root initializes on retry");
        assert!(!initializing_path.exists());
        assert!(media_path.join("media.json").is_file());
        assert_eq!(
            confirmed.snapshot.evidence_event_count,
            before.evidence_event_count + 2
        );
        fs::remove_dir_all(directory).expect("clean media initialization fixture");
    }

    #[test]
    fn post_vault_media_install_failure_recovers_exact_bytes_without_resigning() {
        let directory = isolated_directory("image-post-vault-media-recovery");
        let state = OperationState::default();
        let (vault_path, credential_path, before) =
            create_identity_through_native_boundary(&state, &directory);
        let image_path = directory.join("post-vault.png");
        fs::write(&image_path, test_source_png([70, 80, 90], [100, 110, 120]))
            .expect("write post-vault source");
        let manifest = prepare_image_publication_inner(
            &state,
            vault_path.to_string_lossy().into_owned(),
            credential_path.to_string_lossy().into_owned(),
            image_path.to_string_lossy().into_owned(),
            "Post-vault crash boundary".to_owned(),
            "Two pixels retained through recovery".to_owned(),
        )
        .expect("prepare post-vault image");
        let text =
            confirm_image_manifest_publication_inner(&state, manifest.signing_review.summary_id)
                .expect("confirm post-vault manifest review");
        let normalized = BASE64_STANDARD
            .decode(&text.preview_png_base64)
            .expect("decode normalized post-vault bytes");
        let expected_digest = text.sha256.clone();
        inject_media_install_failure_once();
        let interrupted =
            confirm_image_text_publication_inner(&state, text.signing_review.summary_id)
                .expect_err("injected install failure after vault advancement");
        assert_eq!(interrupted.code, "committed_media_recovery_required");

        let advanced_vault = fs::read(&vault_path).expect("advanced vault");
        let advanced = open_session(
            &advanced_vault,
            fs::read(&credential_path).expect("credential"),
            &[],
        )
        .expect("reopen advanced vault");
        assert_eq!(
            advanced.snapshot().evidence_event_count,
            before.evidence_event_count + 2
        );
        let media_path = local_media_path(&vault_path).expect("media path");
        let staged_path = fs::read_dir(media_path.join("staging"))
            .expect("staging directory")
            .next()
            .expect("preserved stage")
            .expect("staged entry")
            .path();
        assert_eq!(
            fs::read(staged_path.join("blob")).expect("preserved exact blob"),
            normalized
        );
        assert_eq!(test_sha256(&normalized), expected_digest);
        assert!(
            !local_authorship_queue_path(&vault_path)
                .expect("queue path")
                .exists()
        );

        let repaired = inspect_local_authorship_queue_inner(
            vault_path.to_string_lossy().into_owned(),
            credential_path.to_string_lossy().into_owned(),
        )
        .expect("restart installs exact stage and reconstructs queue marker");
        assert_eq!(repaired.recovered_media_entries, 1);
        assert_eq!(repaired.discarded_uncommitted_media_stages, 0);
        assert_eq!(repaired.recovered_queue_entries, 1);
        assert_eq!(repaired.entries.len(), 1);
        assert_eq!(repaired.media_entries.len(), 1);
        assert_eq!(repaired.media_entries[0].blob.sha256, expected_digest);
        assert_eq!(
            repaired.entries[0].event_id,
            repaired.media_entries[0].target_event_id
        );
        assert_eq!(
            repaired.entries[0].image_manifest_id.as_deref(),
            Some(repaired.media_entries[0].manifest_event_id.as_str())
        );
        assert_eq!(
            fs::read(
                media_path
                    .join("publications")
                    .join(&repaired.media_entries[0].target_event_id)
                    .join("blob")
            )
            .expect("installed exact blob"),
            normalized
        );
        assert_eq!(
            fs::read_dir(media_path.join("staging"))
                .expect("empty staging")
                .count(),
            0
        );
        assert_eq!(
            fs::read(&vault_path).expect("recovery does not rewrite vault"),
            advanced_vault
        );
        let second = inspect_local_authorship_queue_inner(
            vault_path.to_string_lossy().into_owned(),
            credential_path.to_string_lossy().into_owned(),
        )
        .expect("second inspection is read-only");
        assert_eq!(second.recovered_media_entries, 0);
        assert_eq!(second.recovered_queue_entries, 0);
        assert_eq!(
            fs::read(&vault_path).expect("no retry signature"),
            advanced_vault
        );
        fs::remove_dir_all(directory).expect("clean post-vault recovery fixture");
    }

    #[test]
    fn queue_marker_failure_recovers_exact_vault_event_without_resigning() {
        let directory = isolated_directory("image-queue-marker-recovery");
        let state = OperationState::default();
        let (vault_path, credential_path, before) =
            create_identity_through_native_boundary(&state, &directory);
        let image_path = directory.join("queue-marker.png");
        fs::write(&image_path, test_source_png([1, 3, 5], [2, 4, 6]))
            .expect("write queue marker source");
        let manifest = prepare_image_publication_inner(
            &state,
            vault_path.to_string_lossy().into_owned(),
            credential_path.to_string_lossy().into_owned(),
            image_path.to_string_lossy().into_owned(),
            "Queue marker crash boundary".to_owned(),
            "Two pixels with an exact recoverable queue event".to_owned(),
        )
        .expect("prepare queue marker image");
        let text =
            confirm_image_manifest_publication_inner(&state, manifest.signing_review.summary_id)
                .expect("confirm queue marker manifest review");
        inject_queue_entry_install_failure_once();
        let interrupted =
            confirm_image_text_publication_inner(&state, text.signing_review.summary_id)
                .expect_err("injected stop between exact event and queue marker");
        assert_eq!(
            interrupted.code,
            "local_authorship_committed_queue_recovery_required"
        );
        let advanced_vault = fs::read(&vault_path).expect("advanced queue vault");
        let advanced = open_session(
            &advanced_vault,
            fs::read(&credential_path).expect("credential"),
            &[],
        )
        .expect("reopen queue vault");
        assert_eq!(
            advanced.snapshot().evidence_event_count,
            before.evidence_event_count + 2
        );
        let queue_path = local_authorship_queue_path(&vault_path).expect("queue path");
        assert_eq!(
            fs::read_dir(queue_path.join("events"))
                .expect("one exact queue event")
                .count(),
            1
        );
        assert_eq!(
            fs::read_dir(queue_path.join("queued"))
                .expect("one pending queue marker")
                .filter_map(Result::ok)
                .filter(|entry| entry.path().extension() == Some(OsStr::new("pending")))
                .count(),
            1
        );

        let repaired = inspect_local_authorship_queue_inner(
            vault_path.to_string_lossy().into_owned(),
            credential_path.to_string_lossy().into_owned(),
        )
        .expect("restart promotes exact pending queue marker");
        assert_eq!(repaired.recovered_media_entries, 0);
        assert_eq!(repaired.recovered_queue_entries, 1);
        assert_eq!(repaired.entries.len(), 1);
        assert_eq!(repaired.media_entries.len(), 1);
        assert_eq!(
            fs::read_dir(queue_path.join("queued"))
                .expect("recovered queued marker")
                .filter_map(Result::ok)
                .filter(|entry| entry.path().extension() == Some(OsStr::new("pending")))
                .count(),
            0
        );
        assert_eq!(
            fs::read(&vault_path).expect("queue repair leaves vault exact"),
            advanced_vault
        );
        fs::remove_dir_all(directory).expect("clean queue marker recovery fixture");
    }

    #[cfg(unix)]
    #[test]
    fn image_intake_rejects_relative_and_symlink_sources_before_pending_state() {
        use std::os::unix::fs::symlink;

        let directory = isolated_directory("image-source-rejection");
        let state = OperationState::default();
        let (vault_path, credential_path, _) =
            create_identity_through_native_boundary(&state, &directory);
        let before = fs::read(&vault_path).expect("before rejected source");
        let relative = prepare_image_publication_inner(
            &state,
            vault_path.to_string_lossy().into_owned(),
            credential_path.to_string_lossy().into_owned(),
            "relative.png".to_owned(),
            "text".to_owned(),
            "alt text".to_owned(),
        )
        .expect_err("relative image source rejects");
        assert_eq!(relative.code, "image_input_rejected");
        let real = directory.join("real.png");
        let alias = directory.join("alias.png");
        fs::write(&real, test_source_png([1, 2, 3], [4, 5, 6])).expect("real PNG");
        symlink(&real, &alias).expect("source symlink");
        let linked = prepare_image_publication_inner(
            &state,
            vault_path.to_string_lossy().into_owned(),
            credential_path.to_string_lossy().into_owned(),
            alias.to_string_lossy().into_owned(),
            "text".to_owned(),
            "alt text".to_owned(),
        )
        .expect_err("symlink image source rejects");
        assert_eq!(linked.code, "image_input_rejected");
        assert_eq!(fs::read(&vault_path).expect("unchanged vault"), before);
        assert!(state.pending.lock().expect("pending state").is_none());
        fs::remove_dir_all(directory).expect("clean source rejection fixture");
    }

    #[test]
    fn signed_provider_event_limit_rejects_dependency_closure_before_selection() {
        let (directory, vault_path, credential_path, event_id) =
            queued_text_fixture("provider-event-limit");
        let provider = TestProvider::start_with_event_limit(TestProviderMode::Success, 1);
        let error = verify_and_select_provider_inner(
            vault_path.to_string_lossy().into_owned(),
            credential_path.to_string_lossy().into_owned(),
            event_id,
            provider.endpoint.clone(),
        )
        .expect_err("every dependency must fit the signed provider event limit");
        assert_eq!(error.code, "provider_manifest_event_limit_exceeded");
        assert!(
            !provider_delivery_path(&vault_path)
                .expect("delivery path")
                .exists()
        );
        drop(provider);
        fs::remove_dir_all(directory).expect("clean provider event limit fixture");
    }

    #[test]
    fn provider_status_inspection_accepts_signed_read_only_claim_under_http_503() {
        let provider = TestProvider::start(TestProviderMode::ReadOnly);
        let inspected = inspect_provider_status_inner(provider.endpoint.clone())
            .expect("503 may carry a valid signed read-only status");
        assert_eq!(inspected.schema, PROVIDER_INSPECTION_SCHEMA);
        assert!(inspected.binding.negotiation_checked_now);
        assert!(inspected.binding.status_checked_now);
        let status = inspected.binding.status.expect("fresh signed status");
        assert_eq!(status.mode, "read_only");
        assert!(status.ready);
        assert!(!status.accepting_writes);
        assert!(!inspected.binding.admission_checked_now);
        assert!(inspected.binding.admission.is_none());
        assert!(
            !provider
                .state
                .public_route_authorization_seen
                .load(Ordering::SeqCst)
        );
    }

    #[cfg(unix)]
    #[test]
    fn provider_comparison_reads_two_exact_signed_claims_without_writes() {
        let directory = isolated_directory("provider-comparison-valid");
        let left_path = directory.join("left-provider.json");
        let right_path = directory.join("right-provider.json");
        let left_bytes = test_provider_manifest_bytes(
            "https://left-provider.example",
            &SigningKey::from_bytes(&[0x61; 32]),
            MAX_EVENT_BYTES,
        );
        let right_bytes = test_provider_manifest_bytes_with_operator(
            "https://right-provider.example",
            &SigningKey::from_bytes(&[0x62; 32]),
            MAX_EVENT_BYTES,
            "separate-test-operator",
        );
        fs::write(&left_path, &left_bytes).expect("write left manifest");
        fs::write(&right_path, &right_bytes).expect("write right manifest");
        let mut before: Vec<_> = fs::read_dir(&directory)
            .expect("read comparison directory")
            .map(|entry| entry.expect("comparison entry").file_name())
            .collect();
        before.sort();

        let first =
            community_disclosure::inspect_provider_comparison_inner(&left_path, &right_path)
                .expect("valid provider comparison");
        let second =
            community_disclosure::inspect_provider_comparison_inner(&left_path, &right_path)
                .expect("deterministic provider comparison");
        let first = serde_json::to_value(first).expect("serialize first comparison");
        let second = serde_json::to_value(second).expect("serialize second comparison");

        assert_eq!(first, second);
        assert_eq!(first["schema"], "ion.provider-comparison@0.1-dev");
        assert_eq!(first["status"], "local_signed_claim_comparison_only");
        assert_eq!(first["authority"], "none");
        assert_eq!(first["recommendation"], "none");
        assert_eq!(first["networkChecked"], false);
        assert_eq!(first["providerRelationship"], "independence_unverified");
        assert_eq!(
            first["providers"][0]["signedClaim"]["billingPrincipal"],
            first["providers"][1]["signedClaim"]["billingPrincipal"]
        );
        assert_eq!(
            first["comparisonSha256"]
                .as_str()
                .expect("comparison digest")
                .len(),
            64
        );
        assert!(first.get("selectionSha256").is_none());
        assert_eq!(first["providers"].as_array().expect("providers").len(), 2);
        assert_eq!(first["providers"][0]["side"], "left");
        assert_eq!(first["providers"][1]["side"], "right");
        assert_eq!(
            first["providers"][0]["manifestSha256"],
            test_sha256(&left_bytes)
        );
        assert_eq!(
            first["providers"][1]["manifestSha256"],
            test_sha256(&right_bytes)
        );
        assert_eq!(
            first["comparison"]
                .as_array()
                .expect("comparison fields")
                .len(),
            35
        );
        let mut snapshot_fields: Vec<_> = first["providers"][0]["signedClaim"]
            .as_object()
            .expect("signed manifest snapshot")
            .keys()
            .map(String::as_str)
            .collect();
        snapshot_fields.sort_unstable();
        let mut compared_fields: Vec<_> = first["comparison"]
            .as_array()
            .expect("comparison fields")
            .iter()
            .map(|entry| entry["field"].as_str().expect("comparison field name"))
            .collect();
        compared_fields.sort_unstable();
        assert_eq!(compared_fields, snapshot_fields);
        assert!(
            first["comparison"]
                .as_array()
                .expect("comparison fields")
                .iter()
                .all(|field| matches!(field["result"].as_str(), Some("same" | "different")))
        );
        assert_eq!(fs::read(&left_path).expect("left unchanged"), left_bytes);
        assert_eq!(fs::read(&right_path).expect("right unchanged"), right_bytes);
        let mut after: Vec<_> = fs::read_dir(&directory)
            .expect("reread comparison directory")
            .map(|entry| entry.expect("comparison entry").file_name())
            .collect();
        after.sort();
        assert_eq!(after, before);

        fs::remove_dir_all(directory).expect("clean comparison fixture");
    }

    #[cfg(unix)]
    #[test]
    fn provider_comparison_refuses_collision_signature_and_link_substitution() {
        use std::os::unix::fs::symlink;

        let directory = isolated_directory("provider-comparison-refusal");
        let left_path = directory.join("left-provider.json");
        let right_path = directory.join("right-provider.json");
        let linked_path = directory.join("linked-provider.json");
        let left_bytes = test_provider_manifest_bytes(
            "https://left-provider.example",
            &SigningKey::from_bytes(&[0x71; 32]),
            MAX_EVENT_BYTES,
        );
        let right_bytes = test_provider_manifest_bytes(
            "https://right-provider.example",
            &SigningKey::from_bytes(&[0x72; 32]),
            MAX_EVENT_BYTES,
        );
        fs::write(&left_path, &left_bytes).expect("write left manifest");
        fs::write(&right_path, &right_bytes).expect("write right manifest");

        let shared_operator =
            community_disclosure::inspect_provider_comparison_inner(&left_path, &right_path)
                .expect("matching signed operator identities remain visible");
        assert_eq!(
            serde_json::to_value(shared_operator).expect("serialize shared operator comparison")["providerRelationship"],
            "same_operator_declared"
        );

        let collision =
            community_disclosure::inspect_provider_comparison_inner(&left_path, &left_path)
                .expect_err("one provider cannot fill both sides");
        assert_eq!(collision.code, "provider_comparison_collision");

        let mut tampered: serde_json::Value =
            serde_json::from_slice(&right_bytes).expect("manifest JSON");
        let signature = tampered["signature_hex"]
            .as_str()
            .expect("signature hex")
            .to_owned();
        tampered["signature_hex"] = serde_json::Value::String(format!(
            "{}{}",
            if signature.starts_with('0') { '1' } else { '0' },
            &signature[1..]
        ));
        fs::write(
            &right_path,
            serde_json::to_vec(&tampered).expect("tampered manifest JSON"),
        )
        .expect("write tampered manifest");
        let rejected =
            community_disclosure::inspect_provider_comparison_inner(&left_path, &right_path)
                .expect_err("invalid provider signature refuses");
        assert_eq!(rejected.code, "provider_comparison_manifest_rejected");

        symlink(&left_path, &linked_path).expect("manifest symlink");
        let linked =
            community_disclosure::inspect_provider_comparison_inner(&linked_path, &right_path)
                .expect_err("symlink refuses before manifest parsing");
        assert_eq!(linked.code, "provider_comparison_input_rejected");

        fs::remove_dir_all(directory).expect("clean comparison refusal fixture");
    }

    #[cfg(unix)]
    #[test]
    fn community_disclosure_reads_exact_public_inputs_without_network_or_writes() {
        let directory = isolated_directory("community-disclosure-valid");
        let primary = TestProvider::start_with_seed(TestProviderMode::Success, 0x31);
        let secondary = TestProvider::start_with_seed(TestProviderMode::Success, 0x32);
        let rules_path = directory.join("community-rules.md");
        let primary_path = directory.join("primary-provider.json");
        let secondary_path = directory.join("secondary-provider.json");
        let rules = b"# Selected development rules\n\nDevelopment or founder-controlled namespace. Not Ion Democratic Community Profile conformant.\n";
        fs::write(&rules_path, rules).expect("write selected rules");
        fs::write(&primary_path, &primary.state.manifest_bytes).expect("write primary manifest");
        fs::write(&secondary_path, &secondary.state.manifest_bytes)
            .expect("write secondary manifest");
        let mut before: Vec<_> = fs::read_dir(&directory)
            .expect("read disclosure directory")
            .map(|entry| entry.expect("disclosure entry").file_name())
            .collect();
        before.sort();

        let first = community_disclosure::inspect_community_disclosure_inner(
            &rules_path,
            &primary_path,
            &secondary_path,
        )
        .expect("valid disclosure selection");
        let second = community_disclosure::inspect_community_disclosure_inner(
            &rules_path,
            &primary_path,
            &secondary_path,
        )
        .expect("deterministic disclosure selection");
        let first = serde_json::to_value(first).expect("serialize first disclosure");
        let second = serde_json::to_value(second).expect("serialize second disclosure");

        assert_eq!(first, second);
        assert_eq!(first["schema"], "ion.community-client-disclosure@0.1-dev");
        assert_eq!(first["status"], "synthetic_pre_enrolment_disclosure_only");
        assert_eq!(first["pilotProfile"]["formalCoreGatesPassed"], "0/10");
        assert_eq!(
            first["participation"]["state"],
            "invitation_and_enrolment_held_unratified"
        );
        assert_eq!(first["participation"]["authority"], "none");
        assert_eq!(first["providers"].as_array().expect("providers").len(), 2);
        assert_eq!(
            first["funding"]["pilotState"],
            "unassigned_blocks_enrolment"
        );
        assert_eq!(
            first["retention"]["pilotState"],
            "not_implemented_blocks_enrolment"
        );
        assert_eq!(
            first["appeal"]["humanRouteState"],
            "unassigned_blocks_enrolment"
        );
        assert_eq!(primary.state.request_count.load(Ordering::SeqCst), 0);
        assert_eq!(secondary.state.request_count.load(Ordering::SeqCst), 0);
        assert_eq!(fs::read(&rules_path).expect("rules unchanged"), rules);
        assert_eq!(
            fs::read(&primary_path).expect("primary unchanged"),
            primary.state.manifest_bytes
        );
        assert_eq!(
            fs::read(&secondary_path).expect("secondary unchanged"),
            secondary.state.manifest_bytes
        );
        let mut after: Vec<_> = fs::read_dir(&directory)
            .expect("reread disclosure directory")
            .map(|entry| entry.expect("disclosure entry").file_name())
            .collect();
        after.sort();
        assert_eq!(after, before);

        drop(primary);
        drop(secondary);
        fs::remove_dir_all(directory).expect("clean disclosure fixture");
    }

    #[cfg(unix)]
    #[test]
    fn community_disclosure_refuses_provider_collision_and_invalid_signature() {
        let directory = isolated_directory("community-disclosure-provider-refusal");
        let primary = TestProvider::start_with_seed(TestProviderMode::Success, 0x41);
        let secondary = TestProvider::start_with_seed(TestProviderMode::Success, 0x42);
        let rules_path = directory.join("community-rules.md");
        let primary_path = directory.join("primary-provider.json");
        let secondary_path = directory.join("secondary-provider.json");
        fs::write(
            &rules_path,
            b"Development or founder-controlled namespace. Not Ion Democratic Community Profile conformant.\n",
        )
        .expect("write selected rules");
        fs::write(&primary_path, &primary.state.manifest_bytes).expect("write primary manifest");
        fs::write(&secondary_path, &secondary.state.manifest_bytes)
            .expect("write secondary manifest");

        let collision = community_disclosure::inspect_community_disclosure_inner(
            &rules_path,
            &primary_path,
            &primary_path,
        )
        .expect_err("one provider cannot fill both roles");
        assert_eq!(collision.code, "community_disclosure_provider_collision");

        let mut tampered: serde_json::Value =
            serde_json::from_slice(&secondary.state.manifest_bytes).expect("manifest JSON");
        let signature = tampered["signature_hex"]
            .as_str()
            .expect("signature hex")
            .to_owned();
        tampered["signature_hex"] = serde_json::Value::String(format!(
            "{}{}",
            if signature.starts_with('0') { '1' } else { '0' },
            &signature[1..]
        ));
        fs::write(
            &secondary_path,
            serde_json::to_vec(&tampered).expect("tampered manifest JSON"),
        )
        .expect("write tampered manifest");
        let rejected = community_disclosure::inspect_community_disclosure_inner(
            &rules_path,
            &primary_path,
            &secondary_path,
        )
        .expect_err("invalid provider signature refuses");
        assert_eq!(rejected.code, "community_disclosure_provider_rejected");
        assert_eq!(primary.state.request_count.load(Ordering::SeqCst), 0);
        assert_eq!(secondary.state.request_count.load(Ordering::SeqCst), 0);

        drop(primary);
        drop(secondary);
        fs::remove_dir_all(directory).expect("clean provider refusal fixture");
    }

    #[cfg(unix)]
    #[test]
    fn community_disclosure_refuses_link_substitution() {
        use std::os::unix::fs::symlink;

        let directory = isolated_directory("community-disclosure-link-refusal");
        let primary = TestProvider::start_with_seed(TestProviderMode::Success, 0x51);
        let secondary = TestProvider::start_with_seed(TestProviderMode::Success, 0x52);
        let rules_path = directory.join("community-rules.md");
        let linked_rules_path = directory.join("linked-rules.md");
        let hardlinked_rules_path = directory.join("hardlinked-rules.md");
        let primary_path = directory.join("primary-provider.json");
        let secondary_path = directory.join("secondary-provider.json");
        fs::write(
            &rules_path,
            b"Development or founder-controlled namespace. Not Ion Democratic Community Profile conformant.\n",
        )
        .expect("write selected rules");
        fs::write(&primary_path, &primary.state.manifest_bytes).expect("write primary manifest");
        fs::write(&secondary_path, &secondary.state.manifest_bytes)
            .expect("write secondary manifest");
        symlink(&rules_path, &linked_rules_path).expect("rules symlink");
        let linked = community_disclosure::inspect_community_disclosure_inner(
            &linked_rules_path,
            &primary_path,
            &secondary_path,
        )
        .expect_err("symlink refuses");
        assert_eq!(linked.code, "community_disclosure_input_rejected");

        fs::hard_link(&rules_path, &hardlinked_rules_path).expect("rules hardlink");
        let hardlinked = community_disclosure::inspect_community_disclosure_inner(
            &rules_path,
            &primary_path,
            &secondary_path,
        )
        .expect_err("multiply linked input refuses");
        assert_eq!(hardlinked.code, "community_disclosure_input_rejected");

        drop(primary);
        drop(secondary);
        fs::remove_dir_all(directory).expect("clean link refusal fixture");
    }

    #[test]
    fn provider_feed_fetches_exact_identity_evidence_and_reconstructs_three_clocks() {
        let (directory, vault_path, credential_path, target_event_id) =
            queued_text_fixture("provider-feed-reconstruction");
        let session = open_session(
            &fs::read(&vault_path).expect("feed vault"),
            fs::read(&credential_path).expect("feed credential"),
            &[],
        )
        .expect("open feed fixture");
        let provider = TestProvider::start(TestProviderMode::Success);
        {
            let mut events = provider.state.events.lock().expect("provider events");
            for bytes in session.export_public_continuity() {
                let event_id = event_id_from_complete_bytes(&bytes).expect("fixture EventId");
                events.insert(event_id.to_string(), bytes);
            }
        }

        let feed = load_provider_feed_inner(provider.endpoint.clone(), None, None)
            .expect("exact provider feed");
        assert_eq!(feed.schema, PROVIDER_FEED_SCHEMA);
        assert_eq!(feed.state, ProviderFeedState::Current);
        assert_eq!(feed.items.len(), 1);
        assert_eq!(feed.items[0].event_id, target_event_id);
        assert_eq!(
            feed.items[0].text.as_deref(),
            Some("Exact provider delivery fixture")
        );
        assert_eq!(feed.items[0].observed.at_ms, 1);
        assert!(feed.items[0].authored.at_ms > 1);
        assert_eq!(feed.items[0].effective.at_ms, None);
        assert_eq!(
            feed.items[0].publication_state,
            ion_client_engine::ProviderFeedPublicationState::Current
        );
        assert!(feed.next_before.is_none());
        assert!(
            !provider
                .state
                .public_route_authorization_seen
                .load(Ordering::SeqCst)
        );

        let partial_cursor = load_provider_feed_inner(provider.endpoint.clone(), Some(1), None)
            .expect_err("partial cursor rejects before network use");
        assert_eq!(partial_cursor.code, "provider_feed_cursor_rejected");
        drop(provider);
        fs::remove_dir_all(directory).expect("clean provider feed fixture");
    }

    #[test]
    fn provider_feed_enforces_one_aggregate_deadline() {
        let provider = TestProvider::start(TestProviderMode::Success);
        *provider
            .state
            .feed_response_delay
            .lock()
            .expect("provider feed delay") = Duration::from_millis(150);
        let started = Instant::now();
        let error = load_provider_feed_inner_with_timeout(
            provider.endpoint.clone(),
            None,
            None,
            Duration::from_millis(30),
        )
        .expect_err("delaying provider must not outlive the whole-feed deadline");
        assert_eq!(error.code, "provider_feed_deadline_exceeded");
        assert!(started.elapsed() < Duration::from_millis(500));
    }

    #[test]
    fn provider_admission_is_identity_bound_and_rejected_before_any_event_post() {
        let (directory, vault_path, credential_path, event_id) =
            queued_text_fixture("provider-admission-identity");
        let provider = TestProvider::start(TestProviderMode::Success);
        let selected = verify_and_select_provider_inner(
            vault_path.to_string_lossy().into_owned(),
            credential_path.to_string_lossy().into_owned(),
            event_id.clone(),
            provider.endpoint.clone(),
        )
        .expect("select provider before testing admission binding");
        let wrong_identity = "11".repeat(32);
        assert_ne!(wrong_identity, selected.identity_id);
        let admission_path = provider.admission_file(&directory, &wrong_identity);
        let error = submit_queued_event_inner(
            vault_path.to_string_lossy().into_owned(),
            credential_path.to_string_lossy().into_owned(),
            event_id,
            selected.binding.provider_id,
            selected.binding.manifest_id,
            admission_path.to_string_lossy().into_owned(),
        )
        .expect_err("admission for another identity must fail closed");
        assert_eq!(error.code, "provider_admission_rejected");
        assert_eq!(provider.state.event_post_count.load(Ordering::SeqCst), 0);
        assert!(
            !provider
                .state
                .public_route_authorization_seen
                .load(Ordering::SeqCst)
        );
        drop(provider);
        fs::remove_dir_all(directory).expect("clean admission identity fixture");
    }

    #[test]
    fn provider_write_recheck_rejects_expired_status_or_admission() {
        let directory = isolated_directory("provider-write-expiry");
        let provider = TestProvider::start(TestProviderMode::Success);
        let inspected = inspect_provider_status_inner(provider.endpoint.clone())
            .expect("inspect current provider status");
        let identity_id = "11".repeat(32);
        let admission_path = provider.admission_file(&directory, &identity_id);
        let manifest = verify_provider_manifest(&provider.state.manifest_bytes, &provider.endpoint)
            .expect("reverify fixture manifest");
        let admission = verified_provider_admission_file(
            &admission_path,
            &manifest,
            &identity_id,
            "event.submit",
        )
        .expect("verify current fixture admission");
        let mut status = inspected.binding.status.expect("fresh signed status");
        let mut admission_snapshot = admission.snapshot().clone();
        status.expires_at_ms = 0;
        assert_eq!(
            require_provider_write_evidence_current(&status, &admission_snapshot)
                .expect_err("expired status must stop a later dependency write")
                .code,
            "provider_status_rejected"
        );
        status.expires_at_ms = MAX_SAFE_UINT;
        admission_snapshot.expires_at_ms = 0;
        assert_eq!(
            require_provider_write_evidence_current(&status, &admission_snapshot)
                .expect_err("expired admission must stop a later dependency write")
                .code,
            "provider_admission_rejected"
        );
        drop(provider);
        fs::remove_dir_all(directory).expect("clean write expiry fixture");
    }

    #[cfg(unix)]
    #[test]
    fn provider_admission_requires_a_restrictive_regular_file() {
        use std::os::unix::fs::PermissionsExt;

        let (directory, vault_path, credential_path, event_id) =
            queued_text_fixture("provider-admission-permissions");
        let provider = TestProvider::start(TestProviderMode::Success);
        let selected = verify_and_select_provider_inner(
            vault_path.to_string_lossy().into_owned(),
            credential_path.to_string_lossy().into_owned(),
            event_id.clone(),
            provider.endpoint.clone(),
        )
        .expect("select provider before testing admission permissions");
        let admission_path = provider.admission_file(&directory, &selected.identity_id);
        fs::set_permissions(&admission_path, fs::Permissions::from_mode(0o644))
            .expect("loosen admission permissions");
        let error = submit_queued_event_inner(
            vault_path.to_string_lossy().into_owned(),
            credential_path.to_string_lossy().into_owned(),
            event_id,
            selected.binding.provider_id,
            selected.binding.manifest_id,
            admission_path.to_string_lossy().into_owned(),
        )
        .expect_err("group/world-readable admission must fail closed");
        assert_eq!(error.code, "provider_admission_input_rejected");
        assert_eq!(provider.state.event_post_count.load(Ordering::SeqCst), 0);
        drop(provider);
        fs::remove_dir_all(directory).expect("clean admission permissions fixture");
    }

    #[test]
    fn loopback_provider_delivery_verifies_receipts_exact_bytes_and_restart_state() {
        let (directory, vault_path, credential_path, event_id) =
            queued_text_fixture("provider-success");
        let provider = TestProvider::start(TestProviderMode::Success);
        let selected = verify_and_select_provider_inner(
            vault_path.to_string_lossy().into_owned(),
            credential_path.to_string_lossy().into_owned(),
            event_id.clone(),
            provider.endpoint.clone(),
        )
        .expect("select verified provider");
        assert_eq!(selected.events.len(), 3);
        assert!(selected.binding.negotiation_checked_now);
        assert!(selected.binding.status_checked_now);
        assert_eq!(
            selected
                .binding
                .status
                .as_ref()
                .map(|value| value.mode.as_str()),
            Some("normal")
        );
        assert!(!selected.binding.admission_checked_now);
        assert!(selected.binding.admission.is_none());
        assert!(
            selected
                .binding
                .signed_manifest
                .capabilities
                .contains(&"relay".to_owned())
        );
        assert!(
            selected
                .events
                .iter()
                .all(|event| event.state == DELIVERY_STATE_QUEUED)
        );
        let admission_path = provider.admission_file(&directory, &selected.identity_id);

        let delivered = submit_queued_event_inner(
            vault_path.to_string_lossy().into_owned(),
            credential_path.to_string_lossy().into_owned(),
            event_id.clone(),
            selected.binding.provider_id.clone(),
            selected.binding.manifest_id.clone(),
            admission_path.to_string_lossy().into_owned(),
        )
        .expect("submit exact dependency closure");
        assert_eq!(delivered.target_event_id, event_id);
        assert!(delivered.binding.status_checked_now);
        assert!(delivered.binding.admission_checked_now);
        assert_eq!(
            delivered
                .binding
                .admission
                .as_ref()
                .map(|value| value.identity_id.as_str()),
            Some(delivered.identity_id.as_str())
        );
        let public_snapshot = serde_json::to_string(&delivered).expect("serialize public delivery");
        assert!(!public_snapshot.contains("Ion-Admission "));
        assert!(!public_snapshot.contains(&"6b".repeat(32)));
        assert!(delivered.events.iter().all(|event| {
            event.state == DELIVERY_STATE_VERIFIED
                && event.attempt_count == 1
                && event.http_status == Some(200)
                && event.receipt_observed_at_ms.as_deref() == Some("1")
        }));

        let delivery_path = provider_delivery_path(&vault_path).expect("delivery journal path");
        let target_path = fs::read_dir(delivery_path.join("targets"))
            .expect("target directory")
            .next()
            .expect("one target")
            .expect("target entry")
            .path();
        let plain_journal =
            read_delivery_target_file(&target_path).expect("read plain target journal");
        assert!(
            plain_journal
                .events
                .iter()
                .all(|event| event.state == DELIVERY_STATE_RECEIPT_PENDING)
        );

        let reopened = inspect_provider_deliveries_inner(
            vault_path.to_string_lossy().into_owned(),
            credential_path.to_string_lossy().into_owned(),
        )
        .expect("reopen durable provider journal");
        assert!(reopened.initialized);
        assert_eq!(reopened.entries.len(), 1);
        assert!(!reopened.entries[0].binding.negotiation_checked_now);
        assert!(reopened.entries[0].binding.protocol_version.is_none());
        assert!(!reopened.entries[0].binding.status_checked_now);
        assert!(reopened.entries[0].binding.status.is_none());
        assert!(!reopened.entries[0].binding.admission_checked_now);
        assert!(reopened.entries[0].binding.admission.is_none());
        assert!(
            reopened.entries[0]
                .events
                .iter()
                .all(|event| event.state == DELIVERY_STATE_RECEIPT_PENDING)
        );
        let reobserved = reconcile_queued_event_inner(
            vault_path.to_string_lossy().into_owned(),
            credential_path.to_string_lossy().into_owned(),
            event_id,
            selected.binding.provider_id,
            selected.binding.manifest_id,
        )
        .expect("re-observe exact bytes before restoring the terminal claim");
        assert!(reobserved.binding.status_checked_now);
        assert!(reobserved.binding.status.is_some());
        assert!(!reobserved.binding.admission_checked_now);
        assert!(reobserved.binding.admission.is_none());
        assert!(
            reobserved
                .events
                .iter()
                .all(|event| event.state == DELIVERY_STATE_VERIFIED)
        );
        assert!(
            !provider
                .state
                .public_route_authorization_seen
                .load(Ordering::SeqCst)
        );
        drop(provider);
        fs::remove_dir_all(directory).expect("clean provider success fixture");
    }

    #[test]
    fn reviewed_provider_switch_preserves_identity_and_exports_exact_private_continuity() {
        let (directory, vault_path, credential_path, event_id) =
            queued_text_fixture("reviewed-provider-switch");
        let source = TestProvider::start_with_seed(TestProviderMode::Success, 0x5a);
        let source_selected = verify_and_select_provider_inner(
            vault_path.to_string_lossy().into_owned(),
            credential_path.to_string_lossy().into_owned(),
            event_id.clone(),
            source.endpoint.clone(),
        )
        .expect("select source provider");
        let source_admission = source.admission_file(&directory, &source_selected.identity_id);
        let source_delivered = submit_queued_event_inner(
            vault_path.to_string_lossy().into_owned(),
            credential_path.to_string_lossy().into_owned(),
            event_id.clone(),
            source_selected.binding.provider_id.clone(),
            source_selected.binding.manifest_id.clone(),
            source_admission.to_string_lossy().into_owned(),
        )
        .expect("establish receipt-backed source");
        assert!(
            source_delivered
                .events
                .iter()
                .all(|event| event.state == DELIVERY_STATE_VERIFIED)
        );

        let replacement = TestProvider::start_with_seed(TestProviderMode::Success, 0x6c);
        let replacement_admission =
            replacement.admission_file(&directory, &source_delivered.identity_id);
        let output_directory = directory.join("private-continuity-after-switch");
        let prepared = prepare_provider_switch_inner(
            vault_path.to_string_lossy().into_owned(),
            credential_path.to_string_lossy().into_owned(),
            replacement_admission.to_string_lossy().into_owned(),
            output_directory.to_string_lossy().into_owned(),
            event_id.clone(),
            source_delivered.binding.provider_id.clone(),
            source_delivered.binding.manifest_id.clone(),
            replacement.endpoint.clone(),
        )
        .expect("prepare bounded switch review");
        assert_eq!(prepared.operation, "provider_switch");
        assert_eq!(prepared.identity_id, source_delivered.identity_id);
        assert_ne!(
            prepared.source.provider_id,
            prepared.replacement.provider_id
        );
        assert_eq!(prepared.exact_event_count, 3);
        assert_eq!(prepared.blob_count, 0);
        assert_eq!(prepared.continuity_inventory.event_count, 3);
        assert_eq!(prepared.continuity_inventory.blob_count, 0);
        assert_eq!(prepared.continuity_inventory.delivery_target_count, 1);
        assert_eq!(prepared.continuity_inventory.provider_manifest_count, 1);
        assert_eq!(prepared.continuity_inventory.relay_receipt_count, 3);
        assert_eq!(
            prepared.continuity_inventory.event_inventory_sha256.len(),
            64
        );
        assert_eq!(
            prepared.continuity_inventory.media_inventory_sha256.len(),
            64
        );
        assert_eq!(
            prepared
                .continuity_inventory
                .delivery_inventory_sha256
                .len(),
            64
        );
        assert!(prepared.recovery_custody.encrypted_vault_will_be_copied);
        assert!(!prepared.recovery_custody.separate_credential_will_be_copied);

        let wrong_review = confirm_provider_switch_inner(
            vault_path.to_string_lossy().into_owned(),
            credential_path.to_string_lossy().into_owned(),
            replacement_admission.to_string_lossy().into_owned(),
            output_directory.to_string_lossy().into_owned(),
            event_id.clone(),
            source_delivered.binding.provider_id.clone(),
            source_delivered.binding.manifest_id.clone(),
            replacement.endpoint.clone(),
            "00".repeat(32),
        )
        .expect_err("wrong review cannot create provider writes or an export");
        assert_eq!(wrong_review.code, "provider_switch_review_mismatch");
        assert_eq!(replacement.state.event_post_count.load(Ordering::SeqCst), 0);
        assert!(!output_directory.exists());

        let same_provider = prepare_provider_switch_inner(
            vault_path.to_string_lossy().into_owned(),
            credential_path.to_string_lossy().into_owned(),
            source_admission.to_string_lossy().into_owned(),
            directory
                .join("same-provider-not-a-switch")
                .to_string_lossy()
                .into_owned(),
            event_id.clone(),
            source_delivered.binding.provider_id.clone(),
            source_delivered.binding.manifest_id.clone(),
            source.endpoint.clone(),
        )
        .expect_err("same ProviderId cannot be relabelled as replacement");
        assert_eq!(same_provider.code, "provider_switch_same_provider_rejected");

        let completed = confirm_provider_switch_inner(
            vault_path.to_string_lossy().into_owned(),
            credential_path.to_string_lossy().into_owned(),
            replacement_admission.to_string_lossy().into_owned(),
            output_directory.to_string_lossy().into_owned(),
            event_id,
            source_delivered.binding.provider_id.clone(),
            source_delivered.binding.manifest_id.clone(),
            replacement.endpoint.clone(),
            prepared.review_id,
        )
        .expect("confirm exact provider replacement and private export");
        assert!(completed.same_identity);
        assert_eq!(completed.identity_id, source_delivered.identity_id);
        assert_ne!(
            completed.source_provider_id,
            completed.replacement_provider_id
        );
        assert!(
            completed
                .delivery
                .events
                .iter()
                .all(|event| event.state == DELIVERY_STATE_VERIFIED)
        );
        assert_eq!(completed.continuity_bundle.event_count, 3);
        assert_eq!(completed.continuity_bundle.provider_manifest_count, 2);
        assert_eq!(completed.continuity_bundle.relay_receipt_count, 6);
        assert!(completed.continuity_bundle.recovery_vault_included);
        assert_eq!(completed.continuity_bundle.root_manifest_sha256.len(), 64);
        assert_eq!(
            fs::read(output_directory.join("recovery/encrypted-vault.ionvault"))
                .expect("copied encrypted vault"),
            fs::read(&vault_path).expect("source encrypted vault")
        );
        assert!(
            !output_directory
                .join("recovery/recovery.ioncredential")
                .exists()
        );
        let root: serde_json::Value = serde_json::from_slice(
            &fs::read(output_directory.join("bundle.json")).expect("bundle root"),
        )
        .expect("parse bundle root");
        assert_eq!(root["identity_id"], completed.identity_id);
        assert_eq!(root["recovery"]["separate_credential_included"], false);
        assert_eq!(root["completeness"]["global_history_complete"], false);
        assert_eq!(root["inventory"]["deliveryTargetCount"], 2);
        assert_eq!(root["inventory"]["providerManifestCount"], 2);
        assert_eq!(root["inventory"]["relayReceiptCount"], 6);
        assert_eq!(
            root["provider_switch"]["identity_id_before"],
            root["provider_switch"]["identity_id_after"]
        );
        assert_eq!(
            root["provider_switch"]["reviewed_pre_switch_inventory"]["deliveryTargetCount"],
            1
        );
        assert!(root["provider_switch"]["statement"].as_str().is_some());
        assert!(
            fs::read_dir(&directory)
                .expect("fixture root")
                .filter_map(Result::ok)
                .all(|entry| !entry
                    .file_name()
                    .to_string_lossy()
                    .starts_with(".ion-continuity-staging-"))
        );

        drop(source);
        drop(replacement);
        fs::remove_dir_all(directory).expect("clean reviewed provider-switch fixture");
    }

    #[test]
    fn provider_switch_review_rejects_new_unreviewed_delivery_inventory_before_writes() {
        let (directory, vault_path, credential_path, event_id) =
            queued_text_fixture("provider-switch-stale-delivery-inventory");
        let source = TestProvider::start_with_seed(TestProviderMode::Success, 0x31);
        let source_selected = verify_and_select_provider_inner(
            vault_path.to_string_lossy().into_owned(),
            credential_path.to_string_lossy().into_owned(),
            event_id.clone(),
            source.endpoint.clone(),
        )
        .expect("select source provider");
        let source_admission = source.admission_file(&directory, &source_selected.identity_id);
        let source_delivered = submit_queued_event_inner(
            vault_path.to_string_lossy().into_owned(),
            credential_path.to_string_lossy().into_owned(),
            event_id.clone(),
            source_selected.binding.provider_id,
            source_selected.binding.manifest_id,
            source_admission.to_string_lossy().into_owned(),
        )
        .expect("establish receipt-backed source");
        let replacement = TestProvider::start_with_seed(TestProviderMode::Success, 0x32);
        let replacement_admission =
            replacement.admission_file(&directory, &source_delivered.identity_id);
        let output_directory = directory.join("stale-review-must-not-export");
        let prepared = prepare_provider_switch_inner(
            vault_path.to_string_lossy().into_owned(),
            credential_path.to_string_lossy().into_owned(),
            replacement_admission.to_string_lossy().into_owned(),
            output_directory.to_string_lossy().into_owned(),
            event_id.clone(),
            source_delivered.binding.provider_id.clone(),
            source_delivered.binding.manifest_id.clone(),
            replacement.endpoint.clone(),
        )
        .expect("prepare exact pre-change inventory");
        assert_eq!(prepared.continuity_inventory.delivery_target_count, 1);

        let unreviewed = TestProvider::start_with_seed(TestProviderMode::Success, 0x33);
        verify_and_select_provider_inner(
            vault_path.to_string_lossy().into_owned(),
            credential_path.to_string_lossy().into_owned(),
            event_id.clone(),
            unreviewed.endpoint.clone(),
        )
        .expect("add a second valid but unreviewed delivery target");
        let error = confirm_provider_switch_inner(
            vault_path.to_string_lossy().into_owned(),
            credential_path.to_string_lossy().into_owned(),
            replacement_admission.to_string_lossy().into_owned(),
            output_directory.to_string_lossy().into_owned(),
            event_id,
            source_delivered.binding.provider_id,
            source_delivered.binding.manifest_id,
            replacement.endpoint.clone(),
            prepared.review_id,
        )
        .expect_err("changed full delivery inventory invalidates the review");
        assert_eq!(error.code, "provider_switch_review_mismatch");
        assert_eq!(replacement.state.event_post_count.load(Ordering::SeqCst), 0);
        assert!(!output_directory.exists());

        drop(source);
        drop(replacement);
        drop(unreviewed);
        fs::remove_dir_all(directory).expect("clean stale inventory fixture");
    }

    #[test]
    fn continuity_export_preflight_refuses_excess_delivery_targets_before_decode() {
        let directory = isolated_directory("continuity-export-delivery-bound");
        let delivery_path = directory.join("bounded.iondelivery");
        create_private_directory(&delivery_path).expect("delivery directory");
        create_private_directory(&delivery_path.join("targets")).expect("targets directory");
        fs::write(delivery_path.join("delivery.json"), b"{}\n").expect("bounded root marker");
        for index in 0..=MAX_CONTINUITY_EXIT_DELIVERY_TARGETS {
            fs::write(
                delivery_path
                    .join("targets")
                    .join(format!("{index:04}.json")),
                b"{}\n",
            )
            .expect("bounded target fixture");
        }
        let error = enforce_continuity_delivery_input_limits(&delivery_path)
            .expect_err("export target count must reject before target decoding");
        assert_eq!(error.code, "continuity_exit_limits_exceeded");
        fs::remove_dir_all(directory).expect("clean delivery-bound fixture");
    }

    #[test]
    fn image_provider_upload_requires_exact_blob_get_before_any_event_submission() {
        let (directory, vault_path, credential_path, event_id) =
            queued_image_fixture("provider-image-blob-first");
        let provider = TestProvider::start(TestProviderMode::Success);
        let selected = verify_and_select_provider_inner(
            vault_path.to_string_lossy().into_owned(),
            credential_path.to_string_lossy().into_owned(),
            event_id.clone(),
            provider.endpoint.clone(),
        )
        .expect("select image provider");
        let selected_blob = selected.blob.as_ref().expect("selected image blob");
        assert_eq!(selected_blob.state, BLOB_STATE_LOCAL);
        assert!(selected_blob.status_checked_now);
        assert!(!selected_blob.admission_checked_now);
        assert!(!selected_blob.exact_retrieval_checked_now);

        // Event IDs and blob digests share a hex shape but never a checked-now
        // namespace. An equal event observation cannot verify a blob.
        let delivery_path = provider_delivery_path(&vault_path).expect("delivery path");
        let target_path = fs::read_dir(delivery_path.join("targets"))
            .expect("delivery targets")
            .next()
            .expect("one target")
            .expect("target entry")
            .path();
        let target = read_delivery_target_file(&target_path).expect("target file");
        let mut interrupted = target.clone();
        let interrupted_blob = interrupted.blob.as_mut().expect("interrupted blob");
        interrupted_blob.state = BLOB_STATE_IN_FLIGHT.to_owned();
        interrupted_blob.attempt_count = 1;
        persist_delivery_target(&target_path, &interrupted, false)
            .expect("persist interrupted blob attempt");
        let restart_during_put = inspect_provider_deliveries_inner(
            vault_path.to_string_lossy().into_owned(),
            credential_path.to_string_lossy().into_owned(),
        )
        .expect("restart interrupted blob attempt");
        assert_eq!(
            restart_during_put.entries[0]
                .blob
                .as_ref()
                .expect("interrupted blob snapshot")
                .state,
            BLOB_STATE_UNKNOWN
        );
        persist_delivery_target(&target_path, &target, false)
            .expect("restore unattempted blob target");
        let mut wrong_domain = FreshProviderObservations::default();
        wrong_domain
            .event_ids
            .insert(selected_blob.blob_digest.clone());
        let wrong_snapshot = delivery_snapshot(
            &target,
            &selected.binding.signed_manifest,
            None,
            None,
            None,
            Some(&wrong_domain),
        );
        assert!(
            !wrong_snapshot
                .blob
                .expect("wrong-domain blob snapshot")
                .exact_retrieval_checked_now
        );

        let admission_path = provider.admission_file(&directory, &selected.identity_id);
        provider
            .state
            .corrupt_blob_reads
            .store(true, Ordering::SeqCst);
        let mismatch = submit_queued_event_inner(
            vault_path.to_string_lossy().into_owned(),
            credential_path.to_string_lossy().into_owned(),
            event_id.clone(),
            selected.binding.provider_id.clone(),
            selected.binding.manifest_id.clone(),
            admission_path.to_string_lossy().into_owned(),
        )
        .expect("bounded blob mismatch result");
        let mismatch_blob = mismatch.blob.expect("mismatch blob state");
        assert_eq!(mismatch_blob.state, BLOB_STATE_MISMATCH);
        assert!(mismatch_blob.status_checked_now);
        assert!(mismatch_blob.admission_checked_now);
        assert!(!mismatch_blob.exact_retrieval_checked_now);
        assert!(mismatch.events.iter().all(|event| event.attempt_count == 0));
        assert_eq!(provider.state.event_post_count.load(Ordering::SeqCst), 0);
        assert_eq!(provider.state.blob_put_count.load(Ordering::SeqCst), 1);

        provider
            .state
            .corrupt_blob_reads
            .store(false, Ordering::SeqCst);
        let delivered = submit_queued_event_inner(
            vault_path.to_string_lossy().into_owned(),
            credential_path.to_string_lossy().into_owned(),
            event_id.clone(),
            selected.binding.provider_id.clone(),
            selected.binding.manifest_id.clone(),
            admission_path.to_string_lossy().into_owned(),
        )
        .expect("submit only after exact blob retrieval");
        let delivered_blob = delivered.blob.expect("delivered blob state");
        assert_eq!(delivered_blob.state, BLOB_STATE_VERIFIED_NOW);
        assert!(delivered_blob.exact_retrieval_checked_now);
        assert!(delivered_blob.admission_checked_now);
        assert!(
            delivered.events.iter().all(|event| {
                event.state == DELIVERY_STATE_VERIFIED && event.attempt_count == 1
            })
        );
        assert_eq!(provider.state.blob_put_count.load(Ordering::SeqCst), 1);
        assert!(provider.state.event_post_count.load(Ordering::SeqCst) > 0);

        let restarted = inspect_provider_deliveries_inner(
            vault_path.to_string_lossy().into_owned(),
            credential_path.to_string_lossy().into_owned(),
        )
        .expect("restart image delivery journal");
        let restarted_blob = restarted.entries[0].blob.as_ref().expect("restart blob");
        assert_eq!(restarted_blob.state, BLOB_STATE_RETRIEVAL_PENDING);
        assert!(!restarted_blob.status_checked_now);
        assert!(!restarted_blob.admission_checked_now);
        assert!(!restarted_blob.exact_retrieval_checked_now);
        assert!(
            !provider
                .state
                .public_route_authorization_seen
                .load(Ordering::SeqCst)
        );
        drop(provider);
        fs::remove_dir_all(directory).expect("clean image provider fixture");
    }

    #[test]
    fn unsigned_endpoint_refusal_is_bounded_and_nonretryable_without_a_new_policy() {
        let (directory, vault_path, credential_path, event_id) =
            queued_text_fixture("provider-refusal");
        let provider = TestProvider::start(TestProviderMode::Refuse);
        let selected = verify_and_select_provider_inner(
            vault_path.to_string_lossy().into_owned(),
            credential_path.to_string_lossy().into_owned(),
            event_id.clone(),
            provider.endpoint.clone(),
        )
        .expect("select refusal provider");
        let admission_path = provider.admission_file(&directory, &selected.identity_id);
        let refused = submit_queued_event_inner(
            vault_path.to_string_lossy().into_owned(),
            credential_path.to_string_lossy().into_owned(),
            event_id.clone(),
            selected.binding.provider_id.clone(),
            selected.binding.manifest_id.clone(),
            admission_path.to_string_lossy().into_owned(),
        )
        .expect("persist bounded refusal");
        assert_eq!(refused.events[0].state, DELIVERY_STATE_ENDPOINT_REFUSED);
        assert_eq!(refused.events[0].http_status, Some(422));
        assert_eq!(
            refused.events[0].refusal_code.as_deref(),
            Some("endpoint_semantic_refusal")
        );
        assert!(!refused.events[0].retryable);
        let refused_again = submit_queued_event_inner(
            vault_path.to_string_lossy().into_owned(),
            credential_path.to_string_lossy().into_owned(),
            event_id.clone(),
            selected.binding.provider_id.clone(),
            selected.binding.manifest_id.clone(),
            admission_path.to_string_lossy().into_owned(),
        )
        .expect("nonretryable refusal remains stable");
        assert_eq!(refused_again.events[0].attempt_count, 1);
        assert_eq!(
            refused_again.events[0].state,
            DELIVERY_STATE_ENDPOINT_REFUSED
        );
        provider
            .state
            .events
            .lock()
            .expect("provider event lock")
            .insert(refused.events[0].event_id.clone(), vec![0_u8]);
        let mismatched = reconcile_queued_event_inner(
            vault_path.to_string_lossy().into_owned(),
            credential_path.to_string_lossy().into_owned(),
            event_id,
            selected.binding.provider_id,
            selected.binding.manifest_id,
        )
        .expect("fresh wrong bytes replace the older unsigned refusal observation");
        assert_eq!(mismatched.events[0].state, DELIVERY_STATE_MISMATCH);
        drop(provider);
        fs::remove_dir_all(directory).expect("clean provider refusal fixture");
    }

    #[test]
    fn ambiguous_submission_reconciles_exact_absence_before_same_byte_retry() {
        let (directory, vault_path, credential_path, event_id) =
            queued_text_fixture("provider-ambiguous");
        let provider = TestProvider::start(TestProviderMode::Unknown);
        let selected = verify_and_select_provider_inner(
            vault_path.to_string_lossy().into_owned(),
            credential_path.to_string_lossy().into_owned(),
            event_id.clone(),
            provider.endpoint.clone(),
        )
        .expect("select ambiguous provider");
        let admission_path = provider.admission_file(&directory, &selected.identity_id);
        let unknown = submit_queued_event_inner(
            vault_path.to_string_lossy().into_owned(),
            credential_path.to_string_lossy().into_owned(),
            event_id.clone(),
            selected.binding.provider_id.clone(),
            selected.binding.manifest_id.clone(),
            admission_path.to_string_lossy().into_owned(),
        )
        .expect("persist ambiguous attempt");
        assert_eq!(unknown.events[0].state, DELIVERY_STATE_UNKNOWN);
        assert_eq!(unknown.events[0].attempt_count, 1);
        assert_eq!(unknown.events[0].http_status, Some(503));

        let reopened = inspect_provider_deliveries_inner(
            vault_path.to_string_lossy().into_owned(),
            credential_path.to_string_lossy().into_owned(),
        )
        .expect("reopen ambiguous journal");
        assert_eq!(reopened.entries[0].events[0].state, DELIVERY_STATE_UNKNOWN);
        let retried = submit_queued_event_inner(
            vault_path.to_string_lossy().into_owned(),
            credential_path.to_string_lossy().into_owned(),
            event_id,
            selected.binding.provider_id,
            selected.binding.manifest_id,
            admission_path.to_string_lossy().into_owned(),
        )
        .expect("retry only after exact event and receipt absence");
        assert_eq!(retried.events[0].state, DELIVERY_STATE_UNKNOWN);
        assert_eq!(retried.events[0].attempt_count, 2);
        drop(provider);
        fs::remove_dir_all(directory).expect("clean ambiguous provider fixture");
    }

    #[test]
    fn offline_sync_is_explicit_app_lifetime_secret_free_and_polling_is_passive() {
        fn assert_send_sync<T: Send + Sync>() {}
        assert_send_sync::<OfflineSyncState>();

        let (directory, vault_path, credential_path, event_id) =
            queued_text_fixture("offline-sync-explicit");
        let provider = TestProvider::start(TestProviderMode::Success);
        let selected = verify_and_select_provider_inner(
            vault_path.to_string_lossy().into_owned(),
            credential_path.to_string_lossy().into_owned(),
            event_id.clone(),
            provider.endpoint.clone(),
        )
        .expect("select offline sync provider");
        let admission_path = provider.admission_file(&directory, &selected.identity_id);
        let state = OfflineSyncState::default();
        let requests_before_arm = provider.state.request_count.load(Ordering::SeqCst);
        for _ in 0..8 {
            let snapshot = test_offline_sync_snapshot(&state);
            assert_eq!(snapshot.state, "disarmed");
            assert!(!snapshot.armed);
            assert!(snapshot.target.is_none());
        }
        thread::sleep(Duration::from_millis(20));
        assert_eq!(
            provider.state.request_count.load(Ordering::SeqCst),
            requests_before_arm,
            "opening or polling a disarmed runtime must make no request"
        );

        arm_offline_sync_inner(
            &state,
            vault_path.to_string_lossy().into_owned(),
            credential_path.to_string_lossy().into_owned(),
            event_id,
            selected.binding.provider_id,
            selected.binding.manifest_id,
            admission_path.to_string_lossy().into_owned(),
            OfflineSyncTiming {
                base_backoff: Duration::from_millis(2),
                max_backoff: Duration::from_millis(8),
            },
        )
        .expect("explicitly arm one target");
        let terminal = wait_for_offline_sync_state(&state, &["exact_retrieval_verified"]);
        assert!(terminal.armed);
        assert!(terminal.app_lifetime_only);
        assert_eq!(terminal.max_session_write_attempts, 8);
        let delivery = terminal.delivery.as_ref().expect("armed delivery snapshot");
        assert!(!delivery.binding.negotiation_checked_now);
        assert!(!delivery.binding.status_checked_now);
        assert!(!delivery.binding.admission_checked_now);
        assert!(delivery.binding.status.is_none());
        assert!(delivery.binding.admission.is_none());
        assert!(
            delivery
                .events
                .iter()
                .all(|event| event.state == DELIVERY_STATE_VERIFIED)
        );
        let projection = delivery
            .provider_projection
            .as_ref()
            .expect("latest app-session projection remains visible");
        assert_eq!(
            projection.authored.claim,
            "signed_event_field_not_effective_time"
        );
        assert_eq!(
            projection.observed.claim,
            "signed_provider_receipt_not_global_time"
        );
        assert_eq!(projection.effective.at_ms, None);
        assert!(!delivery.provider_projection_history.is_empty());
        let mut conflict_delivery = delivery.clone();
        let conflict_projection = conflict_delivery
            .provider_projection
            .as_mut()
            .expect("projection to classify");
        conflict_projection.publication_state = ProviderFeedPublicationState::Conflicting;
        conflict_projection
            .evidence
            .conflict_event_ids
            .push(conflict_projection.event_id.clone());
        conflict_delivery
            .events
            .iter_mut()
            .find(|event| event.event_id == conflict_delivery.target_event_id)
            .expect("target event")
            .state = DELIVERY_STATE_VERIFIED.to_owned();
        assert_eq!(
            offline_sync_delivery_outcome(&conflict_delivery),
            ("conflict_observed", Some("selected_provider_conflict"))
        );

        let serialized = serde_json::to_string(&terminal).expect("serialize offline snapshot");
        assert!(!serialized.contains(&vault_path.to_string_lossy().to_string()));
        assert!(!serialized.contains(&credential_path.to_string_lossy().to_string()));
        assert!(!serialized.contains(&admission_path.to_string_lossy().to_string()));
        assert!(!serialized.contains("Ion-Admission "));
        assert!(!serialized.contains(&"6b".repeat(32)));
        let requests_before_poll = provider.state.request_count.load(Ordering::SeqCst);
        for _ in 0..16 {
            let polled = test_offline_sync_snapshot(&state);
            assert_eq!(polled.state, "exact_retrieval_verified");
            let nested = polled.delivery.expect("cached delivery");
            assert!(!nested.binding.status_checked_now);
            assert!(
                nested
                    .events
                    .iter()
                    .all(|event| event.state == DELIVERY_STATE_VERIFIED)
            );
        }
        assert_eq!(
            provider.state.request_count.load(Ordering::SeqCst),
            requests_before_poll,
            "snapshot polling must not contact the provider"
        );

        let paused = pause_offline_sync_state(&state, "user_paused");
        assert_eq!(paused.state, "disarmed");
        assert!(!paused.armed);
        assert!(paused.target.is_none());
        assert!(paused.delivery.is_none());
        assert_eq!(
            OfflineSyncState::default()
                .control
                .runtime
                .lock()
                .unwrap()
                .snapshot
                .state,
            "disarmed"
        );
        drop(provider);
        fs::remove_dir_all(directory).expect("clean explicit offline sync fixture");
    }

    #[test]
    fn offline_sync_reconciles_transport_unknown_without_duplicate_posts() {
        let (directory, vault_path, credential_path, event_id) =
            queued_text_fixture("offline-sync-reconcile");
        let provider = TestProvider::start(TestProviderMode::StoredUnknown);
        let selected = verify_and_select_provider_inner(
            vault_path.to_string_lossy().into_owned(),
            credential_path.to_string_lossy().into_owned(),
            event_id.clone(),
            provider.endpoint.clone(),
        )
        .expect("select stored-unknown provider");
        let admission_path = provider.admission_file(&directory, &selected.identity_id);
        let state = OfflineSyncState::default();
        arm_offline_sync_inner(
            &state,
            vault_path.to_string_lossy().into_owned(),
            credential_path.to_string_lossy().into_owned(),
            event_id,
            selected.binding.provider_id,
            selected.binding.manifest_id,
            admission_path.to_string_lossy().into_owned(),
            OfflineSyncTiming {
                base_backoff: Duration::from_millis(1),
                max_backoff: Duration::from_millis(4),
            },
        )
        .expect("arm stored-unknown target");
        let terminal = wait_for_offline_sync_state(&state, &["exact_retrieval_verified"]);
        assert_eq!(terminal.session_write_attempts, 3);
        assert_eq!(provider.state.event_post_count.load(Ordering::SeqCst), 3);
        assert!(provider.state.event_get_count.load(Ordering::SeqCst) >= 3);
        assert!(terminal.delivery.as_ref().is_some_and(|delivery| {
            delivery.events.iter().all(|event| event.attempt_count == 1)
        }));
        pause_offline_sync_state(&state, "test_complete");
        drop(provider);
        fs::remove_dir_all(directory).expect("clean reconcile offline sync fixture");
    }

    #[test]
    fn offline_sync_rate_limit_has_bounded_backoff_budget_and_refusal_history() {
        let timing = OfflineSyncTiming {
            base_backoff: Duration::from_millis(5),
            max_backoff: Duration::from_millis(20),
        };
        // Retry ordinal, not the independently tracked write count, controls
        // delay: even after several blob/dependency writes the first retry is 5 ms here.
        assert_eq!(offline_sync_backoff(timing, 1), Duration::from_millis(5));
        assert_eq!(offline_sync_backoff(timing, 2), Duration::from_millis(10));
        assert_eq!(offline_sync_backoff(timing, 3), Duration::from_millis(20));
        assert_eq!(offline_sync_backoff(timing, 10), Duration::from_millis(20));

        let (directory, vault_path, credential_path, event_id) =
            queued_text_fixture("offline-sync-rate-limit");
        let provider = TestProvider::start(TestProviderMode::RateLimited);
        let selected = verify_and_select_provider_inner(
            vault_path.to_string_lossy().into_owned(),
            credential_path.to_string_lossy().into_owned(),
            event_id.clone(),
            provider.endpoint.clone(),
        )
        .expect("select rate-limited provider");
        let now_ms = authored_now().expect("rate-limit admission time");
        let admission_path = provider.admission_file_with_window(
            &directory,
            &selected.identity_id,
            now_ms.saturating_sub(1_000),
            now_ms + 10 * 60 * 1_000,
        );
        let state = OfflineSyncState::default();
        let second_arm_event_id = event_id.clone();
        let second_arm_provider_id = selected.binding.provider_id.clone();
        let second_arm_manifest_id = selected.binding.manifest_id.clone();
        let second_arm_admission_path = admission_path.to_string_lossy().into_owned();
        arm_offline_sync_inner(
            &state,
            vault_path.to_string_lossy().into_owned(),
            credential_path.to_string_lossy().into_owned(),
            event_id,
            selected.binding.provider_id,
            selected.binding.manifest_id,
            admission_path.to_string_lossy().into_owned(),
            OfflineSyncTiming {
                base_backoff: Duration::from_millis(1),
                max_backoff: Duration::from_millis(4),
            },
        )
        .expect("arm rate-limited target");
        let second_arm = arm_offline_sync_inner(
            &state,
            vault_path.to_string_lossy().into_owned(),
            credential_path.to_string_lossy().into_owned(),
            second_arm_event_id,
            second_arm_provider_id,
            second_arm_manifest_id,
            second_arm_admission_path,
            OfflineSyncTiming::default(),
        )
        .expect_err("a second app-lifetime worker must not start");
        assert_eq!(second_arm.code, "offline_sync_already_armed");
        let exhausted = wait_for_offline_sync_state(&state, &["retry_budget_exhausted"]);
        assert_eq!(exhausted.session_write_attempts, 8);
        assert_eq!(provider.state.event_post_count.load(Ordering::SeqCst), 8);
        let refusal_history = &exhausted
            .delivery
            .as_ref()
            .expect("rate-limit delivery")
            .events[0]
            .refusal_history;
        assert_eq!(refusal_history.len(), 8);
        assert!(refusal_history.windows(2).all(|entries| {
            (entries[0].attempt_count, entries[0].observed_at_ms)
                < (entries[1].attempt_count, entries[1].observed_at_ms)
        }));
        assert!(refusal_history.iter().all(|entry| {
            entry.http_status == 429
                && entry.refusal_code == "endpoint_quota_refused"
                && entry.retryable
        }));
        pause_offline_sync_state(&state, "test_complete");
        drop(provider);
        fs::remove_dir_all(directory).expect("clean rate-limit offline sync fixture");
    }

    #[test]
    fn offline_sync_blocks_refusal_mismatch_and_expired_admission_without_retrying() {
        let (refusal_directory, refusal_vault, refusal_credential, refusal_event_id) =
            queued_text_fixture("offline-sync-refusal");
        let refusal_provider = TestProvider::start(TestProviderMode::Refuse);
        let refusal_selected = verify_and_select_provider_inner(
            refusal_vault.to_string_lossy().into_owned(),
            refusal_credential.to_string_lossy().into_owned(),
            refusal_event_id.clone(),
            refusal_provider.endpoint.clone(),
        )
        .expect("select refusal provider");
        let refusal_admission =
            refusal_provider.admission_file(&refusal_directory, &refusal_selected.identity_id);
        let refusal_state = OfflineSyncState::default();
        arm_offline_sync_inner(
            &refusal_state,
            refusal_vault.to_string_lossy().into_owned(),
            refusal_credential.to_string_lossy().into_owned(),
            refusal_event_id,
            refusal_selected.binding.provider_id,
            refusal_selected.binding.manifest_id,
            refusal_admission.to_string_lossy().into_owned(),
            OfflineSyncTiming::default(),
        )
        .expect("arm refusal target");
        let refused = wait_for_offline_sync_state(&refusal_state, &["blocked_refusal"]);
        assert_eq!(
            refusal_provider
                .state
                .event_post_count
                .load(Ordering::SeqCst),
            1
        );
        let refused_event = &refused.delivery.as_ref().expect("refused delivery").events[0];
        assert_eq!(refused_event.refusal_history.len(), 1);
        assert_eq!(refused_event.refusal_history[0].http_status, 422);
        pause_offline_sync_state(&refusal_state, "test_complete");
        drop(refusal_provider);
        fs::remove_dir_all(refusal_directory).expect("clean refusal offline fixture");

        let (mismatch_directory, mismatch_vault, mismatch_credential, mismatch_event_id) =
            queued_text_fixture("offline-sync-mismatch");
        let mismatch_provider = TestProvider::start(TestProviderMode::Unknown);
        let mismatch_selected = verify_and_select_provider_inner(
            mismatch_vault.to_string_lossy().into_owned(),
            mismatch_credential.to_string_lossy().into_owned(),
            mismatch_event_id.clone(),
            mismatch_provider.endpoint.clone(),
        )
        .expect("select mismatch provider");
        mismatch_provider
            .state
            .events
            .lock()
            .expect("mismatch provider events")
            .insert(mismatch_selected.events[0].event_id.clone(), vec![0_u8]);
        let mismatch_admission =
            mismatch_provider.admission_file(&mismatch_directory, &mismatch_selected.identity_id);
        let mismatch_state = OfflineSyncState::default();
        arm_offline_sync_inner(
            &mismatch_state,
            mismatch_vault.to_string_lossy().into_owned(),
            mismatch_credential.to_string_lossy().into_owned(),
            mismatch_event_id,
            mismatch_selected.binding.provider_id,
            mismatch_selected.binding.manifest_id,
            mismatch_admission.to_string_lossy().into_owned(),
            OfflineSyncTiming {
                base_backoff: Duration::from_millis(1),
                max_backoff: Duration::from_millis(2),
            },
        )
        .expect("arm mismatch target");
        let mismatch = wait_for_offline_sync_state(&mismatch_state, &["blocked_unsupported"]);
        assert_eq!(
            mismatch.reason_code.as_deref(),
            Some("provider_retrieval_mismatch")
        );
        assert_eq!(
            mismatch_provider
                .state
                .event_post_count
                .load(Ordering::SeqCst),
            1
        );
        pause_offline_sync_state(&mismatch_state, "test_complete");
        drop(mismatch_provider);
        fs::remove_dir_all(mismatch_directory).expect("clean mismatch offline fixture");

        let (expiry_directory, expiry_vault, expiry_credential, expiry_event_id) =
            queued_text_fixture("offline-sync-admission-expiry");
        let expiry_provider = TestProvider::start(TestProviderMode::Success);
        let expiry_selected = verify_and_select_provider_inner(
            expiry_vault.to_string_lossy().into_owned(),
            expiry_credential.to_string_lossy().into_owned(),
            expiry_event_id.clone(),
            expiry_provider.endpoint.clone(),
        )
        .expect("select expiry provider");
        let now_ms = authored_now().expect("expiry time");
        let expired_admission = expiry_provider.admission_file_with_window(
            &expiry_directory,
            &expiry_selected.identity_id,
            now_ms.saturating_sub(2_000),
            now_ms.saturating_sub(1),
        );
        let expiry_state = OfflineSyncState::default();
        arm_offline_sync_inner(
            &expiry_state,
            expiry_vault.to_string_lossy().into_owned(),
            expiry_credential.to_string_lossy().into_owned(),
            expiry_event_id,
            expiry_selected.binding.provider_id,
            expiry_selected.binding.manifest_id,
            expired_admission.to_string_lossy().into_owned(),
            OfflineSyncTiming::default(),
        )
        .expect("arming validates custody before worker checks admission time");
        let expired = wait_for_offline_sync_state(&expiry_state, &["blocked_admission_expired"]);
        assert_eq!(
            expired.reason_code.as_deref(),
            Some("provider_admission_rejected")
        );
        assert_eq!(
            expiry_provider
                .state
                .event_post_count
                .load(Ordering::SeqCst),
            0
        );
        pause_offline_sync_state(&expiry_state, "test_complete");
        drop(expiry_provider);
        fs::remove_dir_all(expiry_directory).expect("clean expiry offline fixture");
    }

    #[test]
    fn offline_sync_rejects_unknown_journal_states_and_oversize_history_before_write() {
        let (directory, vault_path, credential_path, event_id) =
            queued_text_fixture("offline-sync-journal-validation");
        let provider = TestProvider::start(TestProviderMode::Success);
        let selected = verify_and_select_provider_inner(
            vault_path.to_string_lossy().into_owned(),
            credential_path.to_string_lossy().into_owned(),
            event_id.clone(),
            provider.endpoint.clone(),
        )
        .expect("select journal validation provider");
        let admission_path = provider.admission_file(&directory, &selected.identity_id);
        let delivery_path = provider_delivery_path(&vault_path).expect("delivery path");
        let target_path = fs::read_dir(delivery_path.join("targets"))
            .expect("targets")
            .next()
            .expect("one target")
            .expect("target entry")
            .path();
        let original_bytes = fs::read(&target_path).expect("original target bytes");
        let original_text = std::str::from_utf8(&original_bytes).expect("target json");
        assert!(!original_text.contains("refusal_history"));
        assert!(!original_text.contains("provider_projection_history"));
        assert!(!original_text.contains("offline_sync"));

        let mut oversized = read_delivery_target_file(&target_path).expect("target file");
        oversized
            .provider_projection_history
            .push(ProviderProjectionHistoryFile {
                observed_at_ms: authored_now().expect("history time"),
                target_event_id: event_id.clone(),
                exact_retrieval_digest: "00".repeat(32),
                projection_digest: "11".repeat(32),
                evidence_set_digest: "22".repeat(32),
                publication_state: "conflicting".to_owned(),
                conflict_event_ids: vec!["33".repeat(32); 9_000],
                diagnostics: vec!["conflicting".to_owned()],
                omission_claim: "selected_provider_supplied_events_only_omitted_events_unknown"
                    .to_owned(),
            });
        let size_error = persist_delivery_target(&target_path, &oversized, false)
            .expect_err("oversize history must fail before replacement");
        assert_eq!(size_error.code, "provider_delivery_recovery_required");
        assert_eq!(
            fs::read(&target_path).expect("preserved target bytes"),
            original_bytes
        );

        let mut unknown =
            read_delivery_target_file(&target_path).expect("target after size refusal");
        unknown.offline_sync = Some(ProviderOfflineSyncJournalFile {
            schema_version: "ion-client-offline-sync-journal/999".to_owned(),
            state: "future_automatic_success".to_owned(),
            attempt_count_total: 0,
            last_attempt_class: None,
            last_unsigned_http_status: None,
            last_refusal_code: None,
            last_exact_retrieval_digest: None,
            selected_provider_projection_digest: None,
            selected_provider_diagnostics: Vec::new(),
            next_attempt_not_before_ms: None,
            supersession_history: Vec::new(),
        });
        assert!(!validate_offline_sync_journal(
            unknown.offline_sync.as_ref().expect("unknown journal")
        ));
        let mut unknown_schema_only = unknown.offline_sync.clone().expect("unknown journal clone");
        unknown_schema_only.state = "reconciling_exact_evidence".to_owned();
        assert!(!validate_offline_sync_journal(&unknown_schema_only));
        let mut unknown_state_only = unknown_schema_only;
        unknown_state_only.schema_version = OFFLINE_SYNC_JOURNAL_SCHEMA.to_owned();
        unknown_state_only.state = "future_automatic_success".to_owned();
        assert!(!validate_offline_sync_journal(&unknown_state_only));
        persist_delivery_target(&target_path, &unknown, false)
            .expect("hostile fixture writes closed unknown journal bytes");
        let state = OfflineSyncState::default();
        let error = arm_offline_sync_inner(
            &state,
            vault_path.to_string_lossy().into_owned(),
            credential_path.to_string_lossy().into_owned(),
            event_id,
            selected.binding.provider_id,
            selected.binding.manifest_id,
            admission_path.to_string_lossy().into_owned(),
            OfflineSyncTiming::default(),
        )
        .expect_err("unknown journal schema/state must fail closed before worker spawn");
        assert_eq!(error.code, "provider_delivery_recovery_required");
        let blocked = test_offline_sync_snapshot(&state);
        assert_eq!(blocked.state, "disarmed");
        assert!(!blocked.armed);
        assert_eq!(
            blocked.reason_code.as_deref(),
            Some("provider_delivery_recovery_required")
        );
        assert_eq!(provider.state.event_post_count.load(Ordering::SeqCst), 0);
        drop(provider);
        fs::remove_dir_all(directory).expect("clean journal validation fixture");
    }

    #[test]
    fn offline_sync_error_classification_keeps_status_and_admission_claims_distinct() {
        assert_eq!(
            offline_sync_terminal_from_error("provider_admission_rejected"),
            Some(("blocked_admission_expired", "provider_admission_rejected"))
        );
        assert_eq!(
            offline_sync_terminal_from_error("provider_admission_not_required"),
            Some(("blocked_unsupported", "provider_admission_not_required"))
        );
        assert_eq!(
            offline_sync_terminal_from_error("provider_status_rejected"),
            Some(("blocked_unsupported", "provider_status_rejected"))
        );
        assert_eq!(
            offline_sync_terminal_from_error("provider_status_not_writable"),
            None
        );
        assert!(provider_projection_temporarily_unavailable(
            "provider_feed_event_unavailable"
        ));
        assert!(!provider_projection_temporarily_unavailable(
            "provider_feed_event_rejected"
        ));
    }

    #[test]
    fn pause_waits_for_an_in_progress_lifecycle_before_claiming_disarmed() {
        let state = Arc::new(OfflineSyncState::default());
        {
            let mut runtime = state.control.runtime.lock().expect("offline runtime");
            runtime.lifecycle_busy = true;
        }
        let returned = Arc::new(AtomicBool::new(false));
        let thread_state = Arc::clone(&state);
        let thread_returned = Arc::clone(&returned);
        let pause_thread = thread::spawn(move || {
            let snapshot = pause_offline_sync_state(&thread_state, "race_pause");
            assert_eq!(snapshot.state, "disarmed");
            thread_returned.store(true, Ordering::SeqCst);
        });
        thread::sleep(Duration::from_millis(20));
        assert!(!returned.load(Ordering::SeqCst));
        {
            let mut runtime = state.control.runtime.lock().expect("offline runtime");
            runtime.lifecycle_busy = false;
            state.control.wake.notify_all();
        }
        pause_thread.join().expect("pause race thread");
        assert!(returned.load(Ordering::SeqCst));
        assert_eq!(test_offline_sync_snapshot(&state).state, "disarmed");
    }

    #[test]
    fn persisted_in_flight_state_is_never_exposed_as_success() {
        let event = ProviderDeliveryEventFile {
            event_id: "00".repeat(32),
            predecessor_event_id: None,
            byte_length: 1,
            state: DELIVERY_STATE_IN_FLIGHT.to_owned(),
            attempt_count: 1,
            http_status: None,
            refusal_code: None,
            retryable: false,
            receipt: None,
            refusal_history: Vec::new(),
        };
        assert!(validate_delivery_event_file(&event));
        assert_eq!(
            provider_delivery_event_snapshot(&event, None).state,
            DELIVERY_STATE_UNKNOWN
        );
    }

    #[test]
    fn provider_manifest_high_water_survives_newest_target_file_deletion() {
        let directory = isolated_directory("provider-manifest-high-water");
        let delivery_path = directory.join("identity.iondelivery");
        let identity_id = "test-identity";
        initialize_delivery_root(&delivery_path, identity_id).expect("initialize delivery root");
        let root_path = delivery_path.join("delivery.json");
        let provider_id = "11".repeat(32);
        let version_two = ProviderManifestHistoryEntryFile {
            provider_id: provider_id.clone(),
            manifest_version: 2,
            manifest_id: "22".repeat(32),
            previous_manifest_id: None,
        };
        let version_three = ProviderManifestHistoryEntryFile {
            provider_id,
            manifest_version: 3,
            manifest_id: "33".repeat(32),
            previous_manifest_id: Some(version_two.manifest_id.clone()),
        };
        let mut root =
            read_delivery_root_file(&root_path, identity_id).expect("read empty history");
        assert!(
            advance_provider_manifest_history(&mut root, &version_two)
                .expect("record first observed manifest")
        );
        persist_delivery_root(&root_path, &root).expect("persist first high-water");
        let older_target = delivery_path.join("targets/older-target.json");
        write_new_synced(&older_target, b"{}\n").expect("older target marker");

        assert!(
            advance_provider_manifest_history(&mut root, &version_three)
                .expect("advance manifest history")
        );
        persist_delivery_root(&root_path, &root).expect("persist newest high-water");
        let newest_target = delivery_path.join("targets/newest-target.json");
        write_new_synced(&newest_target, b"{}\n").expect("newest target marker");
        fs::remove_file(&newest_target).expect("delete newest target file");

        let mut reopened = read_delivery_root_file(&root_path, identity_id)
            .expect("high-water remains independently readable");
        let rollback = advance_provider_manifest_history(&mut reopened, &version_two)
            .expect_err("deleting a target must not permit an older signed manifest");
        assert_eq!(rollback.code, "provider_manifest_rollback_rejected");
        assert!(older_target.exists());
        fs::remove_dir_all(directory).expect("clean manifest high-water fixture");
    }

    #[test]
    fn remote_alias_and_decorated_provider_origins_fail_closed() {
        for endpoint in [
            "http://localhost:18482",
            "https://127.0.0.1:18482",
            "http://127.0.0.1:18482/path",
            "http://user@127.0.0.1:18482",
            "http://127.0.0.2:18482",
        ] {
            assert!(validate_loopback_provider_origin(endpoint).is_err());
        }
        assert_eq!(
            validate_loopback_provider_origin("http://127.0.0.1:18482")
                .expect("literal loopback origin"),
            "http://127.0.0.1:18482"
        );
        assert_eq!(
            validate_loopback_provider_origin("http://[::1]:18482")
                .expect("literal IPv6 loopback origin with explicit port"),
            "http://[::1]:18482"
        );
        assert_eq!(
            validate_loopback_provider_origin("http://127.0.0.1:80")
                .expect("literal IPv4 loopback origin with explicit default port"),
            "http://127.0.0.1:80"
        );
        assert_eq!(
            validate_loopback_provider_origin("http://[::1]:80")
                .expect("literal IPv6 loopback origin with explicit default port"),
            "http://[::1]:80"
        );
        assert!(validate_loopback_provider_origin("http://127.0.0.1:080").is_err());
        assert!(validate_loopback_provider_origin("http://[::1]").is_err());
    }

    #[test]
    fn unknown_local_queue_schema_refuses_before_signing_or_vault_change() {
        let directory = isolated_directory("unknown-local-queue");
        let state = OperationState::default();
        let (vault_path, credential_path, _) =
            create_identity_through_native_boundary(&state, &directory);
        let original_vault = fs::read(&vault_path).expect("original vault");
        let queue_path = vault_path.with_extension("ionqueue");
        create_private_directory(&queue_path).expect("queue root");
        create_private_directory(&queue_path.join("events")).expect("events");
        create_private_directory(&queue_path.join("queued")).expect("queued");
        write_new_synced(
            &queue_path.join("queue.json"),
            br#"{"schema_version":"unknown/9","identity_id":"untrusted","warning":"wrong"}"#,
        )
        .expect("unknown manifest");

        let error = prepare_text_publication_inner(
            &state,
            vault_path.to_string_lossy().into_owned(),
            credential_path.to_string_lossy().into_owned(),
            "Must not be signed".to_owned(),
        )
        .expect_err("unknown queue schema must fail closed");
        assert_eq!(error.code, "local_queue_recovery_required");
        assert_eq!(
            fs::read(&vault_path).expect("unchanged vault"),
            original_vault
        );
        assert!(state.pending.lock().expect("pending state").is_none());
    }

    fn write_response_input(directory: &Path, input: &PairingResponseInput) {
        create_private_directory(directory).expect("response directory");
        let events_directory = directory.join("events");
        create_private_directory(&events_directory).expect("response events directory");
        for event in &input.events {
            let event_id = event_id_from_complete_bytes(event).expect("response event id");
            write_new_synced(&events_directory.join(format!("{event_id}.cbor")), event)
                .expect("response event");
        }
        let mut metadata = serde_json::to_vec_pretty(&input.metadata).expect("response metadata");
        metadata.push(b'\n');
        write_new_synced(&directory.join("pairing-response.json"), &metadata)
            .expect("response metadata file");
    }

    #[test]
    fn native_pairing_roundtrip_reopens_rejects_mismatch_and_enables_revocation() {
        let directory = isolated_directory("pairing-roundtrip");
        let state = OperationState::default();
        let (root_vault, root_credential, _) =
            create_identity_through_native_boundary(&state, &directory);
        let event_directory = directory.join("public-events");
        let identity_id = export_public_events(&root_vault, &root_credential, &event_directory);
        let continuity_capsule_path = directory.join("android-continuity.json");
        let continuity_capsule = export_android_pairing_continuity_capsule_inner(
            root_vault.to_string_lossy().into_owned(),
            root_credential.to_string_lossy().into_owned(),
            continuity_capsule_path.to_string_lossy().into_owned(),
        )
        .expect("export Android continuity capsule");
        assert_eq!(continuity_capsule.capsule_kind, "continuity");
        assert_eq!(continuity_capsule.identity_id, identity_id);
        assert!(continuity_capsule.event_count >= 1);
        let continuity_capsule_bytes =
            fs::read(&continuity_capsule_path).expect("read Android continuity capsule");
        assert_eq!(
            continuity_capsule.byte_length,
            continuity_capsule_bytes.len()
        );
        assert_eq!(
            continuity_capsule.sha256,
            capsule_sha256(&continuity_capsule_bytes)
        );
        let decoded_continuity = decode_public_continuity_capsule(&continuity_capsule_bytes)
            .expect("decode Android continuity capsule");
        enforce_android_initial_continuity_bounds(&decoded_continuity)
            .expect("continuity fits Android initial bounds");
        assert_eq!(decoded_continuity.identity_id().to_string(), identity_id);
        assert_eq!(
            decoded_continuity.event_count(),
            continuity_capsule.event_count
        );
        let continuity_document =
            String::from_utf8(continuity_capsule_bytes).expect("continuity capsule UTF-8");
        for forbidden in ["credential", "seed", "vault", "signing_review"] {
            assert!(!continuity_document.contains(forbidden));
        }

        let occupied_capsule_path = directory.join("occupied-capsule.json");
        fs::write(&occupied_capsule_path, b"preserve me").expect("occupied capsule sentinel");
        let occupied_capsule_error = export_android_pairing_continuity_capsule_inner(
            root_vault.to_string_lossy().into_owned(),
            root_credential.to_string_lossy().into_owned(),
            occupied_capsule_path.to_string_lossy().into_owned(),
        )
        .expect_err("continuity capsule export must be create-only");
        assert_eq!(
            occupied_capsule_error.code,
            "android_pairing_capsule_destination_rejected"
        );
        assert_eq!(
            fs::read(&occupied_capsule_path).expect("occupied capsule sentinel remains"),
            b"preserve me"
        );
        let pending_credential = directory.join("pairing.ioncredential");
        let pending_path = directory.join("pending-device.ionpair");
        let request_path = directory.join("pairing-request.json");
        let begun = begin_device_pairing_inner(
            identity_id.clone(),
            event_directory.to_string_lossy().into_owned(),
            pending_credential.to_string_lossy().into_owned(),
            pending_path.to_string_lossy().into_owned(),
            request_path.to_string_lossy().into_owned(),
        )
        .expect("begin pairing");
        assert!(pending_path.exists());
        assert!(request_path.exists());
        assert_eq!(begun.operation, "device_pair_begin");

        let response_directory = directory.join("pairing-response");
        let prepared = prepare_device_pairing_approval_inner(
            &state,
            root_vault.to_string_lossy().into_owned(),
            root_credential.to_string_lossy().into_owned(),
            request_path.to_string_lossy().into_owned(),
            response_directory.to_string_lossy().into_owned(),
        )
        .expect("prepare pairing approval");
        let original_root_vault = fs::read(&root_vault).expect("root vault before approval");
        let cancelled_summary_id = prepared.signing_review.summary_id;
        cancel_pending_operation_inner(&state).expect("cancel pairing approval");
        let cancelled = confirm_device_pairing_approval_inner(&state, cancelled_summary_id)
            .expect_err("cancelled pairing approval must stay inert");
        assert_eq!(cancelled.code, "stale_prepared_operation");
        assert_eq!(
            fs::read(&root_vault).expect("unchanged root vault after cancellation"),
            original_root_vault
        );
        assert!(!response_directory.exists());

        let prepared = prepare_device_pairing_approval_inner(
            &state,
            root_vault.to_string_lossy().into_owned(),
            root_credential.to_string_lossy().into_owned(),
            request_path.to_string_lossy().into_owned(),
            response_directory.to_string_lossy().into_owned(),
        )
        .expect("prepare pairing approval again");
        let wrong = confirm_device_pairing_approval_inner(&state, "00".repeat(32))
            .expect_err("wrong SummaryId rejects");
        assert_eq!(wrong.code, "review_confirmation_mismatch");
        assert_eq!(
            fs::read(&root_vault).expect("unchanged root vault"),
            original_root_vault
        );
        assert!(!response_directory.exists());

        let confirmed =
            confirm_device_pairing_approval_inner(&state, prepared.signing_review.summary_id)
                .expect("confirm pairing approval");
        assert!(confirmed.response_created);
        assert_eq!(confirmed.request_id, begun.request_id);
        assert_eq!(confirmed.snapshot.devices.len(), 2);
        assert!(confirmed.snapshot.root_secret_present_on_this_installation);
        assert!(response_directory.exists());

        let nested_capsule_path = response_directory.join("must-not-appear.json");
        let nested_capsule_error = pack_android_pairing_response_capsule_inner(
            response_directory.to_string_lossy().into_owned(),
            nested_capsule_path.to_string_lossy().into_owned(),
        )
        .expect_err("response capsule cannot alter its input directory");
        assert_eq!(
            nested_capsule_error.code,
            "android_pairing_capsule_destination_rejected"
        );
        assert!(!nested_capsule_path.exists());

        let response_capsule_path = directory.join("android-pairing-response.json");
        let response_capsule = pack_android_pairing_response_capsule_inner(
            response_directory.to_string_lossy().into_owned(),
            response_capsule_path.to_string_lossy().into_owned(),
        )
        .expect("pack Android pairing response capsule");
        assert_eq!(response_capsule.capsule_kind, "response");
        assert_eq!(response_capsule.identity_id, identity_id);
        assert_eq!(
            response_capsule.request_id.as_deref(),
            Some(begun.request_id.as_str())
        );
        assert!(response_capsule.delegation_event_id.is_some());
        let response_capsule_bytes =
            fs::read(&response_capsule_path).expect("read Android response capsule");
        assert_eq!(response_capsule.byte_length, response_capsule_bytes.len());
        assert_eq!(
            response_capsule.sha256,
            capsule_sha256(&response_capsule_bytes)
        );
        let decoded_response = decode_device_pairing_response_capsule(&response_capsule_bytes)
            .expect("decode Android response capsule");
        assert_eq!(decoded_response.metadata().identity_id, identity_id);
        assert_eq!(decoded_response.metadata().request_id, begun.request_id);
        assert_eq!(
            decoded_response.public_events().len(),
            response_capsule.event_count
        );
        let response_document =
            String::from_utf8(response_capsule_bytes).expect("response capsule UTF-8");
        for forbidden in ["credential", "seed", "vault", "signing_review"] {
            assert!(!response_document.contains(forbidden));
        }

        let occupied_input = read_pairing_response_directory(&response_directory)
            .expect("read response for create-only publication fixture");
        let occupied_response =
            engine_parse_device_pairing_response(occupied_input.metadata, occupied_input.events)
                .expect("parse response for create-only publication fixture");
        let occupied_directory = directory.join("occupied-response");
        create_private_directory(&occupied_directory).expect("occupied response directory");
        let sentinel = occupied_directory.join("user-owned.txt");
        fs::write(&sentinel, b"preserve me").expect("occupied response sentinel");
        let occupied_error = publish_pairing_response(&occupied_directory, &occupied_response)
            .expect_err("create-only response publication rejects occupied directory");
        assert_eq!(
            occupied_error.code,
            "pairing_response_publication_uncertain"
        );
        assert_eq!(
            fs::read(&sentinel).expect("occupied response sentinel remains"),
            b"preserve me"
        );

        let replay_output = directory.join("pairing-replay-response");
        let replay = prepare_device_pairing_approval_inner(
            &state,
            root_vault.to_string_lossy().into_owned(),
            root_credential.to_string_lossy().into_owned(),
            request_path.to_string_lossy().into_owned(),
            replay_output.to_string_lossy().into_owned(),
        )
        .expect_err("already delegated request cannot replay");
        assert_eq!(replay.code, "pairing_preparation_rejected");
        assert!(!replay_output.exists());

        let mut mismatched = read_pairing_response_directory(&response_directory)
            .expect("read response for mismatch fixture");
        mismatched.metadata.request_id = "00".repeat(32);
        let mismatched_directory = directory.join("mismatched-response");
        write_response_input(&mismatched_directory, &mismatched);
        let mismatched_vault = directory.join("mismatched.ionvault");
        let mismatch = complete_device_pairing_inner(
            pending_path.to_string_lossy().into_owned(),
            pending_credential.to_string_lossy().into_owned(),
            mismatched_directory.to_string_lossy().into_owned(),
            mismatched_vault.to_string_lossy().into_owned(),
        )
        .expect_err("response request mismatch rejects");
        assert_eq!(mismatch.code, "pairing_completion_rejected");
        assert!(!mismatched_vault.exists());

        let device_vault = directory.join("paired-device.ionvault");
        let paired = complete_device_pairing_inner(
            pending_path.to_string_lossy().into_owned(),
            pending_credential.to_string_lossy().into_owned(),
            response_directory.to_string_lossy().into_owned(),
            device_vault.to_string_lossy().into_owned(),
        )
        .expect("complete device pairing");
        assert!(!paired.root_secret_present_on_this_installation);
        assert_eq!(paired.devices.len(), 2);
        assert_eq!(
            paired
                .devices
                .iter()
                .filter(|device| device.secret_present_on_this_installation)
                .count(),
            1
        );
        let reopened_device = inspect_recovery(
            device_vault.to_string_lossy().into_owned(),
            pending_credential.to_string_lossy().into_owned(),
        )
        .expect("reopen paired device");
        assert_eq!(reopened_device, paired);

        let profile = prepare_profile_update_inner(
            &state,
            root_vault.to_string_lossy().into_owned(),
            root_credential.to_string_lossy().into_owned(),
            "Before revocation".to_owned(),
            None,
        )
        .expect("prepare device-authored head");
        let profiled = confirm_profile_update_inner(&state, profile.signing_review.summary_id)
            .expect("author device head before revocation");
        let authored_head = profiled
            .profile
            .event_id
            .clone()
            .expect("profile event head");
        let target = profiled
            .devices
            .iter()
            .find(|device| device.secret_present_on_this_installation)
            .expect("locally held device with authored head")
            .delegation_event_id
            .clone();
        let cancelled_revoke = prepare_device_revocation_inner(
            &state,
            root_vault.to_string_lossy().into_owned(),
            root_credential.to_string_lossy().into_owned(),
            target.clone(),
        )
        .expect("prepare cancellable revocation");
        assert_eq!(
            cancelled_revoke.target.accepted_head.as_deref(),
            Some(authored_head.as_str())
        );
        let root_before_revocation = fs::read(&root_vault).expect("root before revocation");
        let cancelled_summary_id = cancelled_revoke.signing_review.summary_id;
        cancel_pending_operation_inner(&state).expect("cancel revocation");
        let cancelled = confirm_device_revocation_inner(&state, cancelled_summary_id)
            .expect_err("cancelled revocation must stay inert");
        assert_eq!(cancelled.code, "stale_prepared_operation");
        assert_eq!(
            fs::read(&root_vault).expect("unchanged root after cancellation"),
            root_before_revocation
        );

        let original_root_credential =
            fs::read(&root_credential).expect("root credential before stale check");
        let stale_revoke = prepare_device_revocation_inner(
            &state,
            root_vault.to_string_lossy().into_owned(),
            root_credential.to_string_lossy().into_owned(),
            target.clone(),
        )
        .expect("prepare stale revocation");
        let external_credential = vec![0x5c; GENERATED_CREDENTIAL_BYTES];
        fs::write(&root_credential, &external_credential)
            .expect("replace root credential after preparation");
        let stale_error =
            confirm_device_revocation_inner(&state, stale_revoke.signing_review.summary_id)
                .expect_err("stale credential rejects before revocation signing");
        assert_eq!(stale_error.code, "stale_prepared_operation");
        assert_eq!(
            fs::read(&root_vault).expect("unchanged root after stale credential"),
            root_before_revocation
        );
        assert_eq!(
            fs::read(&root_credential).expect("external credential remains"),
            external_credential
        );
        fs::write(&root_credential, original_root_credential)
            .expect("restore root credential fixture");

        let revoke = prepare_device_revocation_inner(
            &state,
            root_vault.to_string_lossy().into_owned(),
            root_credential.to_string_lossy().into_owned(),
            target.clone(),
        )
        .expect("prepare ordinary revocation");
        let wrong = confirm_device_revocation_inner(&state, "00".repeat(32))
            .expect_err("wrong revocation SummaryId rejects");
        assert_eq!(wrong.code, "review_confirmation_mismatch");
        assert_eq!(
            fs::read(&root_vault).expect("unchanged root after wrong SummaryId"),
            root_before_revocation
        );
        let revoked = confirm_device_revocation_inner(&state, revoke.signing_review.summary_id)
            .expect("confirm ordinary revocation");
        assert!(revoked.devices.iter().any(|device| {
            device.delegation_event_id == target && device.revoked && !device.authoritative
        }));
        let reopened_root = inspect_recovery(
            root_vault.to_string_lossy().into_owned(),
            root_credential.to_string_lossy().into_owned(),
        )
        .expect("reopen root after revocation");
        assert_eq!(reopened_root, revoked);

        let already_revoked = prepare_device_revocation_inner(
            &state,
            root_vault.to_string_lossy().into_owned(),
            root_credential.to_string_lossy().into_owned(),
            target,
        )
        .expect_err("already revoked target rejects");
        assert_eq!(already_revoked.code, "revocation_target_unsuitable");
        let remaining = revoked
            .devices
            .iter()
            .find(|device| device.authoritative && !device.revoked)
            .expect("remaining active device")
            .delegation_event_id
            .clone();
        let last_active = prepare_device_revocation_inner(
            &state,
            root_vault.to_string_lossy().into_owned(),
            root_credential.to_string_lossy().into_owned(),
            remaining,
        )
        .expect_err("last active device revocation rejects");
        assert_eq!(last_active.code, "revocation_target_unsuitable");

        fs::remove_dir_all(directory).expect("clean pairing fixture");
    }

    #[test]
    fn pairing_approval_rejects_a_stale_root_vault_before_signing_or_response() {
        let directory = isolated_directory("pairing-stale-root");
        let state = OperationState::default();
        let (root_vault, root_credential, _) =
            create_identity_through_native_boundary(&state, &directory);
        let event_directory = directory.join("public-events");
        let identity_id = export_public_events(&root_vault, &root_credential, &event_directory);
        let pending_credential = directory.join("pairing.ioncredential");
        let pending_path = directory.join("pending-device.ionpair");
        let request_path = directory.join("pairing-request.json");
        begin_device_pairing_inner(
            identity_id,
            event_directory.to_string_lossy().into_owned(),
            pending_credential.to_string_lossy().into_owned(),
            pending_path.to_string_lossy().into_owned(),
            request_path.to_string_lossy().into_owned(),
        )
        .expect("begin stale pairing");
        let response_directory = directory.join("pairing-response");
        let prepared = prepare_device_pairing_approval_inner(
            &state,
            root_vault.to_string_lossy().into_owned(),
            root_credential.to_string_lossy().into_owned(),
            request_path.to_string_lossy().into_owned(),
            response_directory.to_string_lossy().into_owned(),
        )
        .expect("prepare stale approval");
        let external = b"externally replaced root vault";
        fs::write(&root_vault, external).expect("replace root vault");
        let error =
            confirm_device_pairing_approval_inner(&state, prepared.signing_review.summary_id)
                .expect_err("stale root vault rejects");
        assert_eq!(error.code, "stale_prepared_operation");
        assert_eq!(
            fs::read(&root_vault).expect("external bytes remain"),
            external
        );
        assert!(!response_directory.exists());

        fs::remove_dir_all(directory).expect("clean stale fixture");
    }

    #[test]
    fn native_identity_and_profile_flow_reopens_then_rejects_stale_storage() {
        let directory = isolated_directory("mutation");
        let state = OperationState::default();
        let (vault_path, credential_path, created) =
            create_identity_through_native_boundary(&state, &directory);
        assert_eq!(created.evidence_event_count, 2);
        assert_eq!(created.devices.len(), 1);
        assert!(created.devices[0].secret_present_on_this_installation);
        assert!(created.profile.display_name.is_none());

        let prepared = prepare_profile_update_inner(
            &state,
            vault_path.to_string_lossy().into_owned(),
            credential_path.to_string_lossy().into_owned(),
            "Zauh".to_owned(),
            Some("Neighbour-held identity".to_owned()),
        )
        .expect("prepare profile");
        let original_vault = fs::read(&vault_path).expect("original vault");
        let wrong = confirm_profile_update_inner(&state, "00".repeat(32))
            .expect_err("wrong SummaryId must reject");
        assert_eq!(wrong.code, "review_confirmation_mismatch");
        assert_eq!(
            fs::read(&vault_path).expect("unchanged vault"),
            original_vault
        );

        let updated = confirm_profile_update_inner(&state, prepared.signing_review.summary_id)
            .expect("confirm profile");
        assert_eq!(updated.evidence_event_count, 3);
        assert_eq!(updated.profile.display_name.as_deref(), Some("Zauh"));
        assert_eq!(
            updated.profile.biography.as_deref(),
            Some("Neighbour-held identity")
        );

        let original_credential = fs::read(&credential_path).expect("profile credential");
        let stale_credential = prepare_profile_update_inner(
            &state,
            vault_path.to_string_lossy().into_owned(),
            credential_path.to_string_lossy().into_owned(),
            "Must not use stale custody".to_owned(),
            None,
        )
        .expect("prepare profile before credential replacement");
        let vault_before_stale_credential =
            fs::read(&vault_path).expect("vault before credential replacement");
        let external_credential = vec![0x6d; GENERATED_CREDENTIAL_BYTES];
        fs::write(&credential_path, &external_credential)
            .expect("replace profile credential after preparation");
        let credential_error =
            confirm_profile_update_inner(&state, stale_credential.signing_review.summary_id)
                .expect_err("stale credential must reject before profile signing");
        assert_eq!(credential_error.code, "stale_prepared_operation");
        assert_eq!(
            fs::read(&vault_path).expect("unchanged vault after credential replacement"),
            vault_before_stale_credential
        );
        assert_eq!(
            fs::read(&credential_path).expect("external profile credential remains"),
            external_credential
        );
        fs::write(&credential_path, original_credential)
            .expect("restore profile credential fixture");

        let stale = prepare_profile_update_inner(
            &state,
            vault_path.to_string_lossy().into_owned(),
            credential_path.to_string_lossy().into_owned(),
            "Changed elsewhere".to_owned(),
            None,
        )
        .expect("prepare stale candidate");
        let replacement_from_elsewhere = b"externally replaced vault bytes";
        fs::write(&vault_path, replacement_from_elsewhere).expect("replace vault externally");
        let error = confirm_profile_update_inner(&state, stale.signing_review.summary_id)
            .expect_err("changed vault must reject before signing");
        assert_eq!(error.code, "stale_prepared_operation");
        assert_eq!(
            fs::read(&vault_path).expect("external state retained"),
            replacement_from_elsewhere
        );

        let _ = fs::remove_file(vault_path);
        let _ = fs::remove_file(credential_path);
        let _ = fs::remove_dir(directory);
    }

    #[test]
    fn identity_wrong_summary_writes_no_vault_and_can_be_cancelled() {
        let directory = isolated_directory("identity-rejection");
        let state = OperationState::default();
        let vault_path = directory.join("identity.ionvault");
        let credential_path = directory.join("recovery.ioncredential");
        generate_credential_file_inner(credential_path.to_string_lossy().into_owned())
            .expect("generate credential");
        let prepared = prepare_identity_creation_inner(
            &state,
            vault_path.to_string_lossy().into_owned(),
            credential_path.to_string_lossy().into_owned(),
        )
        .expect("prepare identity");
        let pending_boundary = {
            let guard = state.pending.lock().expect("pending identity");
            pending_signature_boundary(guard.as_ref().expect("identity pending"))
        };
        assert_eq!(
            pending_boundary,
            PendingSignatureBoundary {
                operation: "identity_create",
                signing_operation: ClientSigningOperation::InitialDeviceDelegation,
                prior_proof_only_or_low_impact_signature: Some("identity.genesis"),
            }
        );
        assert!(
            prepared
                .warning
                .contains("does not cover those genesis bytes")
        );
        assert_ne!(prepared.signing_review.summary_id, "00".repeat(32));
        let exact_summary_id = prepared.signing_review.summary_id.clone();
        let error = confirm_identity_creation_inner(&state, "00".repeat(32))
            .expect_err("wrong SummaryId must reject");
        assert_eq!(error.code, "review_confirmation_mismatch");
        assert!(!vault_path.exists());
        cancel_pending_operation_inner(&state).expect("cancel pending secrets");
        let cancelled = confirm_identity_creation_inner(&state, exact_summary_id)
            .expect_err("cancelled preparation must stay inert");
        assert_eq!(cancelled.code, "stale_prepared_operation");
        assert!(!vault_path.exists());

        let original_credential = fs::read(&credential_path).expect("original credential");
        let stale = prepare_identity_creation_inner(
            &state,
            vault_path.to_string_lossy().into_owned(),
            credential_path.to_string_lossy().into_owned(),
        )
        .expect("prepare stale identity");
        let externally_replaced_credential = vec![0xa5; GENERATED_CREDENTIAL_BYTES];
        fs::write(&credential_path, &externally_replaced_credential)
            .expect("replace credential after preparation");
        let stale_error = confirm_identity_creation_inner(&state, stale.signing_review.summary_id)
            .expect_err("stale credential must reject before delegation signing");
        assert_eq!(stale_error.code, "stale_prepared_operation");
        assert!(!vault_path.exists());
        assert_eq!(
            fs::read(&credential_path).expect("external credential remains"),
            externally_replaced_credential
        );
        fs::write(&credential_path, original_credential).expect("restore test credential");

        let _ = fs::remove_file(credential_path);
        let _ = fs::remove_dir(directory);
    }

    #[test]
    fn recovery_command_rejects_relative_paths_without_reading() {
        let error = inspect_recovery("relative.ionvault".into(), "credential".into())
            .expect_err("relative paths must be rejected");
        assert_eq!(error.code, "recovery_selection_rejected");
    }

    #[test]
    fn recovery_command_returns_only_the_reconstructed_snapshot() {
        let root_seed = [0x71; 32];
        let device_seed = [0x72; 32];
        let genesis = create_core_0_0_identity(&root_seed, &[0x73; 32]).expect("genesis");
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
                permitted_event_kinds: vec!["profile.update".to_owned()],
                scope: None,
                expires_at_ms: None,
            },
            &root_seed,
        )
        .expect("delegation");
        let plaintext = Plaintext::new(
            identity_id.into_bytes(),
            vec![
                KeySecret::new(root_key_id.into_bytes(), KeyRole::Root, root_seed, None),
                KeySecret::new(
                    device_key_id.into_bytes(),
                    KeyRole::Device,
                    device_seed,
                    Some(delegation.event_id.into_bytes()),
                ),
            ],
            vec![genesis.bytes, delegation.bytes],
        )
        .expect("plaintext");
        let credential_bytes = b"tauri-adapter-test-credential".to_vec();
        let credential = Credential::new(credential_bytes.clone()).expect("credential");
        let vault = seal(&plaintext, &credential, KdfParams::PROFILE_FLOOR).expect("vault");
        let directory = std::env::temp_dir().join(format!(
            "ion-community-client-recovery-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .expect("time")
                .as_nanos()
        ));
        fs::create_dir(&directory).expect("temporary directory");
        let vault_path = directory.join("identity.ionvault");
        let credential_path = directory.join("credential.bin");
        fs::write(&vault_path, vault).expect("vault file");
        fs::write(&credential_path, credential_bytes).expect("credential file");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&credential_path, fs::Permissions::from_mode(0o600))
                .expect("restrict credential file");
        }

        let snapshot = inspect_recovery(
            vault_path.to_string_lossy().into_owned(),
            credential_path.to_string_lossy().into_owned(),
        )
        .expect("inspect recovery");
        assert_eq!(snapshot.identity_id, identity_id.to_string());
        assert_eq!(snapshot.devices.len(), 1);
        assert!(snapshot.devices[0].secret_present_on_this_installation);

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&credential_path, fs::Permissions::from_mode(0o644))
                .expect("make credential permissive");
            let error = inspect_recovery(
                vault_path.to_string_lossy().into_owned(),
                credential_path.to_string_lossy().into_owned(),
            )
            .expect_err("permissive credential file must reject");
            assert_eq!(error.code, "recovery_selection_rejected");
        }

        let _ = fs::remove_file(vault_path);
        let _ = fs::remove_file(credential_path);
        let _ = fs::remove_dir(directory);
    }

    #[cfg(unix)]
    #[test]
    fn recovery_input_rejects_symlinks() {
        use std::os::unix::fs::symlink;

        let directory = std::env::temp_dir().join(format!(
            "ion-community-client-{}-{}",
            std::process::id(),
            std::thread::current().name().unwrap_or("test")
        ));
        fs::create_dir_all(&directory).expect("create isolated test directory");
        let target = directory.join("target.ionvault");
        let link = directory.join("linked.ionvault");
        fs::write(&target, b"not a vault").expect("write target");
        symlink(&target, &link).expect("create symlink");

        let error = read_checked_input(&link, MAX_CONTAINER_BYTES, true)
            .expect_err("symlink must be rejected");
        assert_eq!(error.code, "recovery_input_rejected");

        let _ = fs::remove_file(link);
        let _ = fs::remove_file(target);
        let _ = fs::remove_dir(directory);
    }
}
