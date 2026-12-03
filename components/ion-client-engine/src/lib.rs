#![forbid(unsafe_code)]
//! Shared client capability boundary for the Ion Community Pilot clients.
//!
//! This crate owns reconstruction and custody access for graphical shells. It
//! deliberately exposes secret-free snapshots, never key seeds or a generic
//! `sign(bytes)` primitive. Every mutation is exposed only after it has an
//! exact prepare/review/confirm contract; native shells remain responsible for
//! bounded transport parsing and atomic platform storage.

use std::{
    collections::{BTreeMap, BTreeSet},
    io::{self, Cursor, Write},
};

use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};
use ion_core::{
    Core00DelegationDraft, Core00DelegationSigningReview, Core00PreparedDelegation,
    Core00SignedEvent, Core01BlobEvidence, Core01BlobStatus, Core01Body, Core01DeviceProjection,
    Core01Draft, Core01Evidence, Core01IdentityProjection, Core01PreparedEvent,
    Core01Reconstruction, Core01SignedEvent, Core01SigningReview, Core01SubjectStatus, Digest32,
    core_0_1_record_key, create_core_0_0_identity, event_id_from_complete_bytes,
    identity_id_from_genesis, key_id, prepare_core_0_0_delegation, prepare_core_0_1_event,
    reconstruct_core_0_1, sign_prepared_core_0_0_delegation, sign_prepared_core_0_1_event,
};
use ion_vault::{
    Credential, KdfParams, KeyRole, KeySecret, MAX_CONTAINER_BYTES, MAX_EVENTS,
    PendingDeviceSecret, Plaintext, open, open_pending_device, seal, seal_pending_device,
};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use thiserror::Error;
use zeroize::{Zeroize, Zeroizing};

mod provider;
pub use provider::*;
mod feed;
pub use feed::*;
mod moderation;
pub use moderation::*;
mod pairing_capsule;
pub use pairing_capsule::*;

pub const CLIENT_ENGINE_SCHEMA: &str = "ion-client-engine-snapshot/2";
pub const CAPABILITY_SCHEMA: &str = "ion-client-capabilities/1";
pub const MAX_EVIDENCE_EVENT_BYTES: usize = 65_536;
pub const MAX_PUBLIC_TEXT_BYTES: usize = 16_384;
pub const IMAGE_MEDIA_TYPE: &str = "image/png";
pub const MAX_IMAGE_SOURCE_BYTES: usize = 10 * 1024 * 1024;
pub const MAX_IMAGE_NORMALIZED_BYTES: usize = 10 * 1024 * 1024;
pub const MAX_IMAGE_DIMENSION: u32 = 16_384;
pub const MAX_IMAGE_PIXELS: usize = 16_777_216;
pub const MAX_IMAGE_RGBA_BYTES: usize = 64 * 1024 * 1024;
pub const MAX_IMAGE_ALT_TEXT_BYTES: usize = 2_048;
pub const MAX_PAIRING_JSON_BYTES: usize = 65_536;
pub const PAIRING_REQUEST_SCHEMA: &str = "ion-client-device-pairing-request/1";
pub const PAIRING_RESPONSE_SCHEMA: &str = "ion-client-device-pairing-response/2";
pub const PAIRING_STATUS: &str = "proposed-unratified";
pub const PAIRING_REQUEST_WARNING: &str = "Public request material correlates this identity and device key. It is proof of device-key possession, not authority, membership, or an invitation.";
pub const PAIRING_RESPONSE_WARNING: &str = "Installation B must derive authority from the exact signed delegation and reconstructed continuity. This JSON is closed public transport metadata, not signing-review material or authority.";
pub const PAIRING_REQUEST_SIGNATURE_DOMAIN: &[u8] = b"ion:device-pairing-request:v0.1\0";
pub const PAIRING_REQUEST_ID_DOMAIN: &[u8] = b"ion:device-pairing-request:id:v0.1\0";
const CLIENT_SESSION_REVISION_DOMAIN: &[u8] = b"ion:client-session-revision:v0.1\0";
pub const DEVICE_PERMITTED_KINDS: [&str; 5] = [
    "content.image.manifest",
    "content.retract",
    "content.supersede",
    "content.text.publish",
    "profile.update",
];

/// Every production signature emitted by this crate is named here. The two
/// preparatory operations are distinct from impact-1 transitions: identity
/// genesis establishes a self-certifying root origin but remains retained
/// inside an opaque preparation until its initial delegation is confirmed,
/// while a pairing request only proves possession of the proposed device key.
/// The three
/// impact-1 operations are the complete currently implemented high-impact
/// surface.
#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum ClientSigningOperation {
    IdentityGenesis,
    InitialDeviceDelegation,
    PairingPossessionProof,
    PairingApprovalDelegation,
    DeviceRevocation,
    ProfileUpdate,
    TextPublication,
    ImageManifest,
    ImageTextPublication,
}

impl ClientSigningOperation {
    pub const ALL: [Self; 9] = [
        Self::IdentityGenesis,
        Self::InitialDeviceDelegation,
        Self::PairingPossessionProof,
        Self::PairingApprovalDelegation,
        Self::DeviceRevocation,
        Self::ProfileUpdate,
        Self::TextPublication,
        Self::ImageManifest,
        Self::ImageTextPublication,
    ];
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum ClientSigningClass {
    HighImpactAuthorityChanging,
    OrdinaryAuthoredContent,
    SelfCertifyingOrigin,
    ProofOnly,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum ClientSigningControl {
    /// An immutable Core preparation, human fields, exact bytes/digests and
    /// SummaryId must be reviewed before the separate confirmation call.
    ExactSummaryIdConfirmation,
    /// A preparatory signature is retained inside an opaque object and cannot
    /// be released as an authored mutation through this client boundary.
    OpaquePreparatorySignature,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize)]
pub struct ClientSigningOperationDescriptor {
    pub operation: ClientSigningOperation,
    pub class: ClientSigningClass,
    pub control: ClientSigningControl,
    /// The exact Core event kind, or `None` for the provisional pairing JSON
    /// possession proof which is not an Ion event.
    pub core_kind: Option<&'static str>,
    /// Core deterministic signing-review impact. Identity genesis and the
    /// pairing possession proof have no Core signing-review impact field and
    /// therefore remain `None` rather than being assigned a value here.
    pub core_impact: Option<u8>,
}

const fn signing_descriptor(
    operation: ClientSigningOperation,
    class: ClientSigningClass,
    control: ClientSigningControl,
    core_kind: Option<&'static str>,
    core_impact: Option<u8>,
) -> ClientSigningOperationDescriptor {
    ClientSigningOperationDescriptor {
        operation,
        class,
        control,
        core_kind,
        core_impact,
    }
}

pub const fn client_signing_operation_descriptor(
    operation: ClientSigningOperation,
) -> ClientSigningOperationDescriptor {
    use ClientSigningClass::{
        HighImpactAuthorityChanging, OrdinaryAuthoredContent, ProofOnly, SelfCertifyingOrigin,
    };
    use ClientSigningControl::{ExactSummaryIdConfirmation, OpaquePreparatorySignature};
    use ClientSigningOperation::{
        DeviceRevocation, IdentityGenesis, ImageManifest, ImageTextPublication,
        InitialDeviceDelegation, PairingApprovalDelegation, PairingPossessionProof, ProfileUpdate,
        TextPublication,
    };
    match operation {
        IdentityGenesis => signing_descriptor(
            operation,
            SelfCertifyingOrigin,
            OpaquePreparatorySignature,
            Some("identity.genesis"),
            None,
        ),
        InitialDeviceDelegation | PairingApprovalDelegation => signing_descriptor(
            operation,
            HighImpactAuthorityChanging,
            ExactSummaryIdConfirmation,
            Some("key.delegate"),
            Some(1),
        ),
        PairingPossessionProof => {
            signing_descriptor(operation, ProofOnly, OpaquePreparatorySignature, None, None)
        }
        DeviceRevocation => signing_descriptor(
            operation,
            HighImpactAuthorityChanging,
            ExactSummaryIdConfirmation,
            Some("key.revoke"),
            Some(1),
        ),
        ProfileUpdate => signing_descriptor(
            operation,
            OrdinaryAuthoredContent,
            ExactSummaryIdConfirmation,
            Some("profile.update"),
            Some(0),
        ),
        TextPublication | ImageTextPublication => signing_descriptor(
            operation,
            OrdinaryAuthoredContent,
            ExactSummaryIdConfirmation,
            Some("content.text.publish"),
            Some(0),
        ),
        ImageManifest => signing_descriptor(
            operation,
            OrdinaryAuthoredContent,
            ExactSummaryIdConfirmation,
            Some("content.image.manifest"),
            Some(0),
        ),
    }
}

pub fn client_signing_operation_registry() -> Vec<ClientSigningOperationDescriptor> {
    ClientSigningOperation::ALL
        .into_iter()
        .map(client_signing_operation_descriptor)
        .collect()
}

/// Core high-impact kinds not exposed by the current client API.
/// Invitation, Civic, administration and payment signing are absent rather
/// than silently assigned provisional semantics here.
pub const UNEXPOSED_CORE_HIGH_IMPACT_SIGNING_KINDS: [&str; 3] =
    ["content.retract", "key.rotate", "software.release"];

/// Input labels are local diagnostics only. They never participate in Ion
/// identifiers, signer selection, authority, or conflict resolution.
pub struct EvidenceInput<'a> {
    pub label: &'a str,
    pub bytes: &'a [u8],
}

/// One vocabulary for UI capability gating on every supported platform.
#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
#[serde(tag = "state", rename_all = "snake_case")]
pub enum CapabilityState {
    Available,
    ReadOnly { reason_code: &'static str },
    SyntheticOnly { reason_code: &'static str },
    Blocked { reason_code: &'static str },
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct ClientCapability {
    pub id: &'static str,
    pub label: &'static str,
    pub state: CapabilityState,
}

/// These labels distinguish evidence and authority states; they must not be
/// collapsed into a generic success/failure badge by a platform shell.
#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum DiagnosticState {
    Invalid,
    Conflicting,
    Unsupported,
    Unobserved,
    Unverified,
    ValidNonAuthoritative,
    AuthoritativeWithinScope,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct ProfileSnapshot {
    pub state: DiagnosticState,
    pub event_id: Option<String>,
    pub display_name: Option<String>,
    pub biography: Option<String>,
    pub avatar_manifest: Option<String>,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct DeviceSnapshot {
    pub delegation_event_id: String,
    pub key_id: String,
    pub public_key_hex: String,
    pub permitted_event_kinds: Vec<String>,
    pub scope: Option<String>,
    pub expires_at_ms: Option<u64>,
    pub state: DiagnosticState,
    pub authoritative: bool,
    pub revoked: bool,
    pub secret_present_on_this_installation: bool,
    pub accepted_head: Option<String>,
    pub observed_heads: Vec<String>,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct PublicationSnapshot {
    pub event_id: String,
    pub text: String,
    pub image_manifests: Vec<String>,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct RecordSnapshot {
    pub record_key: String,
    pub state: DiagnosticState,
    pub current_publication: Option<String>,
    pub retraction_event_id: Option<String>,
    pub publications: Vec<PublicationSnapshot>,
    pub missing_dependencies: Vec<String>,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct ClientSnapshot {
    pub schema_version: &'static str,
    pub identity_id: String,
    pub root_secret_present_on_this_installation: bool,
    pub reconstruction_state: DiagnosticState,
    pub evidence_event_count: usize,
    pub profile: ProfileSnapshot,
    pub devices: Vec<DeviceSnapshot>,
    pub records: Vec<RecordSnapshot>,
    pub capabilities: Vec<ClientCapability>,
    pub operation_limitations: Vec<String>,
}

/// An opened session owns decrypted custody material but exposes no secret
/// getter and implements neither `Debug` nor `Serialize`.
pub struct ClientSession {
    plaintext: Plaintext,
    credential: Credential,
    continuity_events: Vec<Vec<u8>>,
    reconstruction: Core01Reconstruction,
    snapshot: ClientSnapshot,
    original_vault_sha256: Digest32,
    revision: Digest32,
}

struct IdentityCreationEntropy {
    root_seed: Zeroizing<[u8; 32]>,
    device_seed: Zeroizing<[u8; 32]>,
    identity_nonce: [u8; 32],
}

struct RootAuthority<'a> {
    identity_id: Digest32,
    root_key_id: Digest32,
    root_public_key: [u8; 32],
    root_seed: &'a [u8; 32],
    root_head: Digest32,
    next_sequence: u64,
}

/// A locally generated identity foundation awaiting exact delegation review.
/// Root and device seeds stay inside this opaque Rust object and are zeroised
/// on drop. The type implements neither `Debug` nor `Serialize`.
pub struct PreparedIdentityCreation {
    entropy: IdentityCreationEntropy,
    genesis: Core00SignedEvent,
    prepared_delegation: Core00PreparedDelegation,
}

impl PreparedIdentityCreation {
    pub const fn operation(&self) -> ClientSigningOperation {
        ClientSigningOperation::InitialDeviceDelegation
    }

    /// The only inspectable preparation surface is Ion Core's complete
    /// human-readable and exact-byte delegation review.
    pub const fn review(&self) -> &Core00DelegationSigningReview {
        self.prepared_delegation.review()
    }
}

/// An inert, portable identity candidate. The encrypted vault remains native
/// custody material and this type implements neither `Debug` nor `Serialize`.
/// A platform adapter must persist it without crossing the bytes into a
/// WebView, then return only the secret-free snapshot.
pub struct CreatedIdentity {
    sealed_vault: Zeroizing<Vec<u8>>,
    snapshot: ClientSnapshot,
}

impl CreatedIdentity {
    pub fn sealed_vault_bytes(&self) -> &[u8] {
        self.sealed_vault.as_slice()
    }

    pub const fn snapshot(&self) -> &ClientSnapshot {
        &self.snapshot
    }

    pub fn into_snapshot(self) -> ClientSnapshot {
        self.snapshot
    }
}

/// Exact public body used by the existing proposed CLI pairing request. The
/// JSON shape is a provisional client transport, not an Ion event.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct DevicePairingRequestBody {
    pub device_key_id: String,
    pub device_public_key_hex: String,
    pub expires_at_ms: Option<u64>,
    pub identity_id: String,
    pub permitted_event_kinds: Vec<String>,
    pub request_nonce_hex: String,
    pub scope: Option<String>,
}

/// Secret-free proof of installation B's possession of its proposed device
/// key. This reproduces `ion-client-device-pairing-request/1` exactly while
/// keeping filesystem, QR, and network transport outside the engine.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct DevicePairingRequest {
    pub body: DevicePairingRequestBody,
    pub request_id: String,
    pub schema_version: String,
    pub signature_hex: String,
    pub signed_payload_hex: String,
    pub status: String,
    pub warning: String,
}

/// A generated pairing proposal plus encrypted pending custody. It implements
/// neither `Debug` nor `Serialize`; only the public request and already-sealed
/// pending bytes can be inspected by a platform adapter.
pub struct PreparedDevicePairing {
    request: DevicePairingRequest,
    sealed_pending: Zeroizing<Vec<u8>>,
}

impl PreparedDevicePairing {
    pub const fn request(&self) -> &DevicePairingRequest {
        &self.request
    }

    pub fn sealed_pending_bytes(&self) -> &[u8] {
        self.sealed_pending.as_slice()
    }
}

struct VerifiedDevicePairingRequest {
    identity_id: Digest32,
    device_public_key: [u8; 32],
    device_key_id: Digest32,
    request_id: Digest32,
    permitted_event_kinds: Vec<String>,
}

/// A session-bound, unsigned root delegation for one verified pairing
/// request. Its exact Core review is the only confirmation surface.
pub struct PreparedDeviceDelegation {
    prepared_delegation: Core00PreparedDelegation,
    session_revision: Digest32,
    request_id: Digest32,
}

impl PreparedDeviceDelegation {
    pub const fn operation(&self) -> ClientSigningOperation {
        ClientSigningOperation::PairingApprovalDelegation
    }

    pub const fn review(&self) -> &Core00DelegationSigningReview {
        self.prepared_delegation.review()
    }

    pub const fn request_id(&self) -> Digest32 {
        self.request_id
    }
}

/// One exact public continuity event included in a pairing response package.
#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct DevicePairingPublicEvent {
    pub kind: String,
    pub event_id: String,
    pub predecessor_event_id: Option<String>,
    pub bytes: Vec<u8>,
}

/// Closed CLI-compatible `pairing-response.json` metadata. Authority derives
/// only from the accompanying exact signed events and fresh reconstruction.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct DevicePairingResponseMetadata {
    pub delegation_event_id: String,
    pub delegation_path: String,
    pub device_key_id: String,
    pub device_public_key_hex: String,
    pub identity_id: String,
    pub request_id: String,
    pub schema_version: String,
    pub status: String,
    pub warning: String,
}

/// Vault-free public response material retained until A's replacement vault
/// has been safely applied. This type is deliberately transport-neutral.
pub struct DevicePairingResponse {
    metadata: DevicePairingResponseMetadata,
    events: Vec<DevicePairingPublicEvent>,
}

impl DevicePairingResponse {
    pub const fn metadata(&self) -> &DevicePairingResponseMetadata {
        &self.metadata
    }

    pub fn public_events(&self) -> &[DevicePairingPublicEvent] {
        &self.events
    }
}

/// A pairing-specific storage candidate. The public response is not released
/// from the engine's transaction until the caller proves the current vault is
/// still the authenticated original.
pub struct DevicePairingCommit {
    commit: ClientCommit,
    response: DevicePairingResponse,
}

impl DevicePairingCommit {
    pub const fn expected_original_vault_sha256(&self) -> Digest32 {
        self.commit.expected_original_vault_sha256()
    }

    pub const fn resulting_snapshot(&self) -> &ClientSnapshot {
        self.commit.resulting_snapshot()
    }

    pub fn validate_for_application(
        self,
        current_vault_bytes: &[u8],
    ) -> Result<ValidatedDevicePairingReplacement, ClientError> {
        let replacement = self.commit.validate_for_application(current_vault_bytes)?;
        Ok(ValidatedDevicePairingReplacement {
            replacement,
            response: self.response,
        })
    }
}

/// Validated root-vault replacement and its still-vault-free public response.
pub struct ValidatedDevicePairingReplacement {
    replacement: ValidatedClientReplacement,
    response: DevicePairingResponse,
}

impl ValidatedDevicePairingReplacement {
    pub const fn expected_original_vault_sha256(&self) -> Digest32 {
        self.replacement.expected_original_vault_sha256()
    }

    pub fn replacement_vault_bytes(&self) -> &[u8] {
        self.replacement.replacement_vault_bytes()
    }

    pub fn signed_event_bytes(&self) -> &[u8] {
        self.replacement.signed_event_bytes()
    }

    pub const fn signed_event_id(&self) -> Digest32 {
        self.replacement.signed_event_id()
    }

    pub const fn resulting_snapshot(&self) -> &ClientSnapshot {
        self.replacement.resulting_snapshot()
    }

    pub const fn response(&self) -> &DevicePairingResponse {
        &self.response
    }

    /// Call only after the native adapter has durably replaced A's vault. The
    /// caller must then publish the response and report publication uncertainty
    /// without presenting the root transition as rejected or safely retryable.
    pub fn into_parts(self) -> (ClientSnapshot, DevicePairingResponse) {
        (self.replacement.into_resulting_snapshot(), self.response)
    }
}

/// Installation B's authenticated device-only custody candidate. It contains
/// no root seed and implements neither `Debug` nor `Serialize`.
pub struct CompletedDevicePairing {
    sealed_vault: Zeroizing<Vec<u8>>,
    snapshot: ClientSnapshot,
}

impl CompletedDevicePairing {
    pub fn sealed_vault_bytes(&self) -> &[u8] {
        self.sealed_vault.as_slice()
    }

    pub const fn snapshot(&self) -> &ClientSnapshot {
        &self.snapshot
    }

    pub fn into_snapshot(self) -> ClientSnapshot {
        self.snapshot
    }
}

/// Human-readable target and root-chain fields accompanying the exact Core01
/// byte review for ordinary device revocation.
#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct DeviceRevocationSemantics {
    pub issuer_identity: Digest32,
    pub signing_key_ref: Digest32,
    pub signer_sequence: u64,
    pub signer_previous: Option<Digest32>,
    pub target_delegation_event_id: Digest32,
    pub target_device_key_id: Digest32,
    pub accepted_device_head: Option<Digest32>,
    pub authored_at_ms: u64,
}

/// Human-readable profile fields accompanying Core's exact byte review.
#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct ProfileUpdateSemantics {
    pub expected_previous: Option<Digest32>,
    pub display_name: String,
    pub biography: Option<String>,
    pub avatar_manifest: Option<Digest32>,
    pub authored_at_ms: u64,
}

/// Unsigned, session-bound ordinary root revocation. It exposes both Core's
/// exact bytes/digests and separately rederived semantic target fields.
pub struct PreparedDeviceRevocation {
    prepared_event: Core01PreparedEvent,
    session_revision: Digest32,
    semantics: DeviceRevocationSemantics,
}

impl PreparedDeviceRevocation {
    pub const fn operation(&self) -> ClientSigningOperation {
        ClientSigningOperation::DeviceRevocation
    }

    pub const fn review(&self) -> &Core01SigningReview {
        self.prepared_event.review()
    }

    pub const fn semantics(&self) -> &DeviceRevocationSemantics {
        &self.semantics
    }
}

/// An unsigned, session-bound profile mutation. Only its exact Core-produced
/// review is public; the prepared draft and bytes cannot be replaced by a
/// platform shell between review and confirmation.
pub struct PreparedProfileUpdate {
    prepared_event: Core01PreparedEvent,
    session_revision: Digest32,
    device_key_id: Digest32,
    delegation_event_id: Digest32,
    semantics: ProfileUpdateSemantics,
}

impl PreparedProfileUpdate {
    pub const fn operation(&self) -> ClientSigningOperation {
        ClientSigningOperation::ProfileUpdate
    }

    pub const fn review(&self) -> &Core01SigningReview {
        self.prepared_event.review()
    }

    pub const fn semantics(&self) -> &ProfileUpdateSemantics {
        &self.semantics
    }
}

/// An unsigned, session-bound public text record. The nonce and text are
/// captured inside the prepared Core event so a shell cannot substitute either
/// between review and confirmation.
pub struct PreparedTextPublication {
    prepared_event: Core01PreparedEvent,
    session_revision: Digest32,
    device_key_id: Digest32,
    delegation_event_id: Digest32,
    record_key: Digest32,
    text: String,
}

impl PreparedTextPublication {
    pub const fn operation(&self) -> ClientSigningOperation {
        ClientSigningOperation::TextPublication
    }

    pub const fn review(&self) -> &Core01SigningReview {
        self.prepared_event.review()
    }

    pub const fn record_key(&self) -> Digest32 {
        self.record_key
    }

    pub fn text(&self) -> &str {
        &self.text
    }
}

/// Public facts for the exact metadata-free PNG authored by an image flow.
/// The digest covers `normalized_png_bytes()`, which is also the only preview
/// surface a platform shell may expose for this preparation.
#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ImageAssetSnapshot {
    pub blob_digest: String,
    pub blob_length: usize,
    pub media_type: &'static str,
    pub pixel_width: u16,
    pub pixel_height: u16,
    pub alt_text: String,
}

struct NormalizedPng {
    bytes: Vec<u8>,
    digest: Digest32,
    width: u16,
    height: u16,
}

/// First opaque stage of one image-backed text publication. Hostile source
/// bytes have already been fully decoded and replaced by a bounded RGBA PNG,
/// but no event has been signed and no vault mutation exists yet.
pub struct PreparedImagePublication {
    prepared_manifest: Core01PreparedEvent,
    session_revision: Digest32,
    device_key_id: Digest32,
    delegation_event_id: Digest32,
    manifest_signer_sequence: u64,
    manifest_signer_previous: Option<Digest32>,
    normalized_png: NormalizedPng,
    asset: ImageAssetSnapshot,
    text: String,
    text_authored_at_ms: u64,
}

impl PreparedImagePublication {
    pub const fn operation(&self) -> ClientSigningOperation {
        ClientSigningOperation::ImageManifest
    }

    pub const fn manifest_review(&self) -> &Core01SigningReview {
        self.prepared_manifest.review()
    }

    pub const fn asset(&self) -> &ImageAssetSnapshot {
        &self.asset
    }

    pub const fn blob_digest(&self) -> Digest32 {
        self.normalized_png.digest
    }

    pub fn normalized_png_bytes(&self) -> &[u8] {
        &self.normalized_png.bytes
    }

    pub fn text(&self) -> &str {
        &self.text
    }
}

/// Second opaque stage. The exact manifest is signed only in memory and the
/// text event is bound to its EventId and signer position. Neither event nor
/// the blob is released for persistence until the text review is confirmed.
pub struct PreparedImageTextPublication {
    manifest_review: Core01SigningReview,
    signed_manifest: Core01SignedEvent,
    prepared_text: Core01PreparedEvent,
    session_revision: Digest32,
    device_key_id: Digest32,
    delegation_event_id: Digest32,
    manifest_signer_sequence: u64,
    manifest_signer_previous: Option<Digest32>,
    normalized_png: NormalizedPng,
    asset: ImageAssetSnapshot,
    record_key: Digest32,
    text: String,
}

impl PreparedImageTextPublication {
    pub const fn operation(&self) -> ClientSigningOperation {
        ClientSigningOperation::ImageTextPublication
    }

    pub const fn manifest_review(&self) -> &Core01SigningReview {
        &self.manifest_review
    }

    pub const fn text_review(&self) -> &Core01SigningReview {
        self.prepared_text.review()
    }

    pub const fn asset(&self) -> &ImageAssetSnapshot {
        &self.asset
    }

    pub const fn blob_digest(&self) -> Digest32 {
        self.normalized_png.digest
    }

    pub fn normalized_png_bytes(&self) -> &[u8] {
        &self.normalized_png.bytes
    }

    pub const fn manifest_event_id(&self) -> Digest32 {
        self.signed_manifest.event_id
    }

    pub const fn record_key(&self) -> Digest32 {
        self.record_key
    }

    pub fn text(&self) -> &str {
        &self.text
    }
}

fn validate_opaque_preparatory_signing_operation(
    operation: ClientSigningOperation,
    core_kind: Option<&str>,
    core_impact: Option<u8>,
) -> Result<(), ClientError> {
    let descriptor = client_signing_operation_descriptor(operation);
    if !matches!(
        descriptor.class,
        ClientSigningClass::ProofOnly | ClientSigningClass::SelfCertifyingOrigin
    ) || descriptor.control != ClientSigningControl::OpaquePreparatorySignature
        || descriptor.core_kind != core_kind
        || descriptor.core_impact != core_impact
    {
        return Err(ClientError::SigningReviewContractRejected);
    }
    Ok(())
}

fn validate_confirmation_classification(
    operation: ClientSigningOperation,
    kind: &str,
    impact: u8,
) -> Result<(), ClientError> {
    let descriptor = client_signing_operation_descriptor(operation);
    if descriptor.control != ClientSigningControl::ExactSummaryIdConfirmation
        || descriptor.class == ClientSigningClass::ProofOnly
        || descriptor.core_kind != Some(kind)
        || descriptor.core_impact != Some(impact)
        || matches!(
            descriptor.class,
            ClientSigningClass::HighImpactAuthorityChanging
        ) != (impact == 1)
    {
        return Err(ClientError::SigningReviewContractRejected);
    }
    Ok(())
}

fn validate_core_0_0_signing_preparation(
    operation: ClientSigningOperation,
    prepared: &Core00PreparedDelegation,
) -> Result<(), ClientError> {
    let review = prepared.review();
    validate_confirmation_classification(operation, &review.kind, review.impact)?;
    let payload = decode_lower_hex_vec(&review.payload_hex)
        .map_err(|_| ClientError::SigningReviewContractRejected)?;
    let signature_structure = decode_lower_hex_vec(&review.signature_structure_hex)
        .map_err(|_| ClientError::SigningReviewContractRejected)?;
    if payload != prepared.payload_bytes()
        || signature_structure != prepared.signature_structure_bytes()
        || sha256(&payload) != review.payload_sha256
        || sha256(&signature_structure) != review.signature_structure_sha256
    {
        return Err(ClientError::SigningReviewContractRejected);
    }
    Ok(())
}

fn validate_core_0_1_signing_preparation(
    operation: ClientSigningOperation,
    prepared: &Core01PreparedEvent,
) -> Result<(), ClientError> {
    let review = prepared.review();
    validate_confirmation_classification(operation, &review.kind, review.impact)?;
    let payload = decode_lower_hex_vec(&review.payload_hex)
        .map_err(|_| ClientError::SigningReviewContractRejected)?;
    let signature_structure = decode_lower_hex_vec(&review.signature_structure_hex)
        .map_err(|_| ClientError::SigningReviewContractRejected)?;
    if payload != prepared.payload_bytes()
        || signature_structure != prepared.signature_structure_bytes()
        || sha256(&payload) != review.payload_sha256
        || sha256(&signature_structure) != review.signature_structure_sha256
    {
        return Err(ClientError::SigningReviewContractRejected);
    }
    Ok(())
}

fn validate_core_0_0_confirmation(
    operation: ClientSigningOperation,
    prepared: &Core00PreparedDelegation,
    session_revisions: Option<(Digest32, Digest32)>,
    confirmed_summary_id: Digest32,
) -> Result<(), ClientError> {
    if session_revisions
        .is_some_and(|(prepared_revision, current_revision)| prepared_revision != current_revision)
    {
        return Err(ClientError::StalePreparedState);
    }
    validate_core_0_0_signing_preparation(operation, prepared)?;
    if confirmed_summary_id != prepared.review().summary_id {
        return Err(ClientError::ReviewConfirmationMismatch);
    }
    Ok(())
}

fn validate_core_0_1_confirmation(
    operation: ClientSigningOperation,
    prepared: &Core01PreparedEvent,
    prepared_session_revision: Digest32,
    current_session_revision: Digest32,
    confirmed_summary_id: Digest32,
) -> Result<(), ClientError> {
    if prepared_session_revision != current_session_revision {
        return Err(ClientError::StalePreparedState);
    }
    validate_core_0_1_signing_preparation(operation, prepared)?;
    if confirmed_summary_id != prepared.review().summary_id {
        return Err(ClientError::ReviewConfirmationMismatch);
    }
    Ok(())
}

/// One inert storage candidate containing the two exact signed events and the
/// one normalized authored blob. It is deliberately separate from the
/// single-event `ClientCommit`, so adapters cannot accidentally persist only
/// half of the image publication.
pub struct ImagePublicationCommit {
    expected_original_vault_sha256: Digest32,
    replacement_vault: Zeroizing<Vec<u8>>,
    normalized_png: Vec<u8>,
    blob_digest: Digest32,
    asset: ImageAssetSnapshot,
    manifest_event_bytes: Vec<u8>,
    manifest_event_id: Digest32,
    publication_event_bytes: Vec<u8>,
    publication_event_id: Digest32,
    record_key: Digest32,
    resulting_snapshot: ClientSnapshot,
}

/// Consuming handoff released only for the exact vault revision authenticated
/// by the session. Native storage still owns the atomic multi-file protocol.
pub struct ValidatedImagePublicationReplacement {
    expected_original_vault_sha256: Digest32,
    replacement_vault: Zeroizing<Vec<u8>>,
    normalized_png: Vec<u8>,
    blob_digest: Digest32,
    asset: ImageAssetSnapshot,
    manifest_event_bytes: Vec<u8>,
    manifest_event_id: Digest32,
    publication_event_bytes: Vec<u8>,
    publication_event_id: Digest32,
    record_key: Digest32,
    resulting_snapshot: ClientSnapshot,
}

/// A storage candidate produced without mutating the opened session. This type
/// is deliberately neither `Debug` nor `Serialize`: the replacement vault is
/// encrypted but still sensitive custody material. A storage adapter must
/// compare `expected_original_vault_sha256` before atomically replacing bytes.
pub struct ClientCommit {
    expected_original_vault_sha256: Digest32,
    replacement_vault: Zeroizing<Vec<u8>>,
    signed_event_bytes: Vec<u8>,
    signed_event_id: Digest32,
    resulting_snapshot: ClientSnapshot,
}

/// A consuming, storage-neutral handoff produced only when the caller-supplied
/// current vault bytes match the commit's original digest. It does not claim
/// that any filesystem path is still unchanged. Native adapters must retain
/// their lock/no-follow identity check through atomic replacement.
pub struct ValidatedClientReplacement {
    expected_original_vault_sha256: Digest32,
    replacement_vault: Zeroizing<Vec<u8>>,
    signed_event_bytes: Vec<u8>,
    signed_event_id: Digest32,
    resulting_snapshot: ClientSnapshot,
}

impl ClientCommit {
    pub const fn expected_original_vault_sha256(&self) -> Digest32 {
        self.expected_original_vault_sha256
    }

    pub fn signed_event_bytes(&self) -> &[u8] {
        &self.signed_event_bytes
    }

    pub const fn signed_event_id(&self) -> Digest32 {
        self.signed_event_id
    }

    pub const fn resulting_snapshot(&self) -> &ClientSnapshot {
        &self.resulting_snapshot
    }

    /// Consumes the commit and releases its replacement bytes only when the
    /// bounded current vault snapshot is exactly the one this session opened.
    /// A mismatch destroys the inert replacement rather than permitting retry
    /// against a different state.
    pub fn validate_for_application(
        self,
        current_vault_bytes: &[u8],
    ) -> Result<ValidatedClientReplacement, ClientError> {
        if current_vault_bytes.is_empty() || current_vault_bytes.len() > MAX_CONTAINER_BYTES {
            return Err(ClientError::CurrentVaultRejected);
        }
        if sha256(current_vault_bytes) != self.expected_original_vault_sha256 {
            return Err(ClientError::StaleOriginalVault);
        }
        Ok(ValidatedClientReplacement {
            expected_original_vault_sha256: self.expected_original_vault_sha256,
            replacement_vault: self.replacement_vault,
            signed_event_bytes: self.signed_event_bytes,
            signed_event_id: self.signed_event_id,
            resulting_snapshot: self.resulting_snapshot,
        })
    }
}

impl ValidatedClientReplacement {
    pub const fn expected_original_vault_sha256(&self) -> Digest32 {
        self.expected_original_vault_sha256
    }

    pub fn replacement_vault_bytes(&self) -> &[u8] {
        self.replacement_vault.as_slice()
    }

    pub fn signed_event_bytes(&self) -> &[u8] {
        &self.signed_event_bytes
    }

    pub const fn signed_event_id(&self) -> Digest32 {
        self.signed_event_id
    }

    pub const fn resulting_snapshot(&self) -> &ClientSnapshot {
        &self.resulting_snapshot
    }

    /// Call only after the native storage adapter has completed its atomic
    /// replacement and directory sync. This is the sole frontend-safe result.
    pub fn into_resulting_snapshot(self) -> ClientSnapshot {
        self.resulting_snapshot
    }
}

impl ImagePublicationCommit {
    pub const fn expected_original_vault_sha256(&self) -> Digest32 {
        self.expected_original_vault_sha256
    }

    pub fn normalized_png_bytes(&self) -> &[u8] {
        &self.normalized_png
    }

    pub const fn asset(&self) -> &ImageAssetSnapshot {
        &self.asset
    }

    pub const fn blob_digest(&self) -> Digest32 {
        self.blob_digest
    }

    pub fn manifest_event_bytes(&self) -> &[u8] {
        &self.manifest_event_bytes
    }

    pub const fn manifest_event_id(&self) -> Digest32 {
        self.manifest_event_id
    }

    pub fn publication_event_bytes(&self) -> &[u8] {
        &self.publication_event_bytes
    }

    pub const fn publication_event_id(&self) -> Digest32 {
        self.publication_event_id
    }

    pub const fn record_key(&self) -> Digest32 {
        self.record_key
    }

    pub const fn resulting_snapshot(&self) -> &ClientSnapshot {
        &self.resulting_snapshot
    }

    /// Releases the whole image transaction only when the caller's bounded
    /// vault bytes still match the exact authenticated session revision.
    pub fn validate_for_application(
        self,
        current_vault_bytes: &[u8],
    ) -> Result<ValidatedImagePublicationReplacement, ClientError> {
        if current_vault_bytes.is_empty() || current_vault_bytes.len() > MAX_CONTAINER_BYTES {
            return Err(ClientError::CurrentVaultRejected);
        }
        if sha256(current_vault_bytes) != self.expected_original_vault_sha256 {
            return Err(ClientError::StaleOriginalVault);
        }
        Ok(ValidatedImagePublicationReplacement {
            expected_original_vault_sha256: self.expected_original_vault_sha256,
            replacement_vault: self.replacement_vault,
            normalized_png: self.normalized_png,
            blob_digest: self.blob_digest,
            asset: self.asset,
            manifest_event_bytes: self.manifest_event_bytes,
            manifest_event_id: self.manifest_event_id,
            publication_event_bytes: self.publication_event_bytes,
            publication_event_id: self.publication_event_id,
            record_key: self.record_key,
            resulting_snapshot: self.resulting_snapshot,
        })
    }
}

impl ValidatedImagePublicationReplacement {
    pub const fn expected_original_vault_sha256(&self) -> Digest32 {
        self.expected_original_vault_sha256
    }

    pub fn replacement_vault_bytes(&self) -> &[u8] {
        self.replacement_vault.as_slice()
    }

    pub fn normalized_png_bytes(&self) -> &[u8] {
        &self.normalized_png
    }

    pub const fn asset(&self) -> &ImageAssetSnapshot {
        &self.asset
    }

    pub const fn blob_digest(&self) -> Digest32 {
        self.blob_digest
    }

    pub fn manifest_event_bytes(&self) -> &[u8] {
        &self.manifest_event_bytes
    }

    pub const fn manifest_event_id(&self) -> Digest32 {
        self.manifest_event_id
    }

    pub fn publication_event_bytes(&self) -> &[u8] {
        &self.publication_event_bytes
    }

    pub const fn publication_event_id(&self) -> Digest32 {
        self.publication_event_id
    }

    pub const fn record_key(&self) -> Digest32 {
        self.record_key
    }

    pub const fn resulting_snapshot(&self) -> &ClientSnapshot {
        &self.resulting_snapshot
    }

    /// Call only after the native adapter has durably replaced the vault and
    /// installed both exact event files plus the normalized blob as one
    /// recoverable transaction.
    pub fn into_resulting_snapshot(self) -> ClientSnapshot {
        self.resulting_snapshot
    }
}

impl ClientSession {
    pub fn snapshot(&self) -> &ClientSnapshot {
        &self.snapshot
    }

    /// Exact public continuity bytes are safe to export for catastrophic exit.
    /// They contain no local key seeds or vault credentials.
    pub fn export_public_continuity(&self) -> Vec<Vec<u8>> {
        self.continuity_events.clone()
    }

    pub fn reconstruction(&self) -> &Core01Reconstruction {
        &self.reconstruction
    }

    pub fn locally_held_key_count(&self) -> usize {
        self.plaintext.keys().len()
    }

    /// Verify installation B's exact possession request and prepare a direct
    /// Core 0.0 delegation without accessing or signing with the root seed.
    pub fn prepare_device_pairing_request(
        &self,
        request: &DevicePairingRequest,
        authored_at_ms: u64,
    ) -> Result<PreparedDeviceDelegation, ClientError> {
        let request = verify_device_pairing_request(request)?;
        let identity = self.identity()?;
        if identity.status != Core01SubjectStatus::Settled {
            return Err(ClientError::IdentityNotSettled);
        }
        if identity.identity_id != request.identity_id {
            return Err(ClientError::PairingIdentityMismatch);
        }
        if identity.devices.iter().any(|device| {
            device.key_id == request.device_key_id || device.public_key == request.device_public_key
        }) {
            return Err(ClientError::PairingDeviceAlreadyDelegated);
        }
        let authority = self.root_authority(identity)?;
        let prepared_delegation = prepare_core_0_0_delegation(
            &Core00DelegationDraft {
                issuer_identity: authority.identity_id,
                root_key_ref: authority.root_key_id,
                signer_sequence: authority.next_sequence,
                signer_previous: authority.root_head,
                authored_at_ms,
                device_public_key: request.device_public_key,
                permitted_event_kinds: request.permitted_event_kinds,
                scope: None,
                expires_at_ms: None,
            },
            &authority.root_public_key,
        )
        .map_err(|_| ClientError::CorePreparationRejected)?;
        validate_core_0_0_signing_preparation(
            ClientSigningOperation::PairingApprovalDelegation,
            &prepared_delegation,
        )?;
        Ok(PreparedDeviceDelegation {
            prepared_delegation,
            session_revision: self.revision,
            request_id: request.request_id,
        })
    }

    /// Confirm an exact direct-delegation review and construct both A's inert
    /// root-vault replacement and the vault-free response for B. The response
    /// remains withheld behind `validate_for_application`.
    pub fn confirm_device_pairing_request(
        &self,
        prepared: &PreparedDeviceDelegation,
        confirmed_summary_id: Digest32,
    ) -> Result<DevicePairingCommit, ClientError> {
        validate_core_0_0_confirmation(
            prepared.operation(),
            &prepared.prepared_delegation,
            Some((prepared.session_revision, self.revision)),
            confirmed_summary_id,
        )?;
        let identity = self.identity()?;
        let authority = self.root_authority(identity)?;
        if authority.identity_id != prepared.review().issuer_identity
            || authority.root_key_id != prepared.review().signing_key_ref
            || authority.root_head != prepared.review().signer_previous
            || authority.next_sequence != prepared.review().signer_sequence
        {
            return Err(ClientError::StalePreparedState);
        }
        if identity.devices.iter().any(|device| {
            device.key_id == prepared.review().device_key_id
                || hex_bytes(&device.public_key) == prepared.review().device_public_key_hex
        }) {
            return Err(ClientError::PairingDeviceAlreadyDelegated);
        }
        let delegation = sign_prepared_core_0_0_delegation(
            &prepared.prepared_delegation,
            authority.root_seed,
            confirmed_summary_id,
        )
        .map_err(|_| ClientError::SigningRejected)?;

        let mut updated_events = self.continuity_events.clone();
        updated_events.push(delegation.bytes.clone());
        let updated_reconstruction = reconstruct(&updated_events)?;
        let updated_identity = updated_reconstruction
            .identities
            .iter()
            .find(|candidate| candidate.identity_id == authority.identity_id)
            .ok_or(ClientError::IdentityAbsent)?;
        let device = updated_identity
            .devices
            .iter()
            .find(|device| {
                device.delegation_event_id == delegation.event_id
                    && device.key_id == prepared.review().device_key_id
                    && hex_bytes(&device.public_key) == prepared.review().device_public_key_hex
            })
            .ok_or(ClientError::ResultingPairingRejected)?;
        if updated_identity.status != Core01SubjectStatus::Settled
            || device.authority_status != Core01SubjectStatus::Settled
            || !device.authoritative
            || device.revoked
        {
            return Err(ClientError::ResultingPairingRejected);
        }

        let replacement_plaintext = Plaintext::new(
            *self.plaintext.identity_id(),
            clone_keys(self.plaintext.keys()),
            updated_events.clone(),
        )
        .map_err(|_| ClientError::ReplacementVaultRejected)?;
        let resulting_snapshot = snapshot(
            updated_identity,
            &updated_reconstruction,
            &replacement_plaintext,
        );
        let replacement_vault = seal(
            &replacement_plaintext,
            &self.credential,
            KdfParams::PROFILE_FLOOR,
        )
        .map_err(|_| ClientError::ReplacementVaultRejected)?;
        let metadata = DevicePairingResponseMetadata {
            delegation_event_id: delegation.event_id.to_string(),
            delegation_path: format!("events/{}.cbor", delegation.event_id),
            device_key_id: prepared.review().device_key_id.to_string(),
            device_public_key_hex: prepared.review().device_public_key_hex.clone(),
            identity_id: authority.identity_id.to_string(),
            request_id: prepared.request_id.to_string(),
            schema_version: PAIRING_RESPONSE_SCHEMA.to_owned(),
            status: PAIRING_STATUS.to_owned(),
            warning: PAIRING_RESPONSE_WARNING.to_owned(),
        };
        let response = DevicePairingResponse {
            metadata,
            events: pairing_public_events(&updated_events, &updated_reconstruction)?,
        };
        Ok(DevicePairingCommit {
            commit: ClientCommit {
                expected_original_vault_sha256: self.original_vault_sha256,
                replacement_vault: Zeroizing::new(replacement_vault),
                signed_event_bytes: delegation.bytes,
                signed_event_id: delegation.event_id,
                resulting_snapshot,
            },
            response,
        })
    }

    /// Prepare a root-authorised ordinary revocation for one exact active
    /// device. The provisional client safety policy refuses to remove the last
    /// active device; Core semantics themselves remain unchanged.
    pub fn prepare_device_revocation(
        &self,
        target_delegation_event_id: Digest32,
        authored_at_ms: u64,
    ) -> Result<PreparedDeviceRevocation, ClientError> {
        let identity = self.identity()?;
        if identity.status != Core01SubjectStatus::Settled {
            return Err(ClientError::IdentityNotSettled);
        }
        let target = identity
            .devices
            .iter()
            .find(|device| device.delegation_event_id == target_delegation_event_id)
            .ok_or(ClientError::RevocationTargetUnknown)?;
        if target.revoked {
            return Err(ClientError::RevocationTargetAlreadyRevoked);
        }
        if !target.authoritative || target.authority_status != Core01SubjectStatus::Settled {
            return Err(ClientError::RevocationTargetNotActive);
        }
        let active_device_count = identity
            .devices
            .iter()
            .filter(|device| {
                device.authoritative
                    && !device.revoked
                    && device.authority_status == Core01SubjectStatus::Settled
            })
            .count();
        if active_device_count <= 1 {
            return Err(ClientError::LastActiveDeviceRevocationRejected);
        }
        let accepted_device_head = match target.observed_head_event_ids.as_slice() {
            [] => None,
            [head] => Some(*head),
            _ => return Err(ClientError::RevocationTargetHeadConflicting),
        };
        let authority = self.root_authority(identity)?;
        let semantics = DeviceRevocationSemantics {
            issuer_identity: authority.identity_id,
            signing_key_ref: authority.root_key_id,
            signer_sequence: authority.next_sequence,
            signer_previous: Some(authority.root_head),
            target_delegation_event_id: target.delegation_event_id,
            target_device_key_id: target.key_id,
            accepted_device_head,
            authored_at_ms,
        };
        let draft = Core01Draft {
            issuer_identity: semantics.issuer_identity,
            signing_key_ref: semantics.signing_key_ref,
            signer_sequence: semantics.signer_sequence,
            signer_previous: semantics.signer_previous,
            authored_at_ms,
            capability_proofs: Vec::new(),
            body: Core01Body::KeyRevoke {
                delegation_event_id: semantics.target_delegation_event_id,
                device_key_id: semantics.target_device_key_id,
                accepted_device_head,
            },
        };
        let prepared_event = prepare_core_0_1_event(&draft, &authority.root_public_key)
            .map_err(|_| ClientError::CorePreparationRejected)?;
        validate_core_0_1_signing_preparation(
            ClientSigningOperation::DeviceRevocation,
            &prepared_event,
        )?;
        Ok(PreparedDeviceRevocation {
            prepared_event,
            session_revision: self.revision,
            semantics,
        })
    }

    /// Confirm the exact high-impact revocation review and return an inert
    /// storage commit. Review/session checks precede root-seed access.
    pub fn confirm_device_revocation(
        &self,
        prepared: &PreparedDeviceRevocation,
        confirmed_summary_id: Digest32,
    ) -> Result<ClientCommit, ClientError> {
        validate_core_0_1_confirmation(
            prepared.operation(),
            &prepared.prepared_event,
            prepared.session_revision,
            self.revision,
            confirmed_summary_id,
        )?;
        let identity = self.identity()?;
        let authority = self.root_authority(identity)?;
        if authority.identity_id != prepared.semantics.issuer_identity
            || authority.root_key_id != prepared.semantics.signing_key_ref
            || Some(authority.root_head) != prepared.semantics.signer_previous
            || authority.next_sequence != prepared.semantics.signer_sequence
        {
            return Err(ClientError::StalePreparedState);
        }
        let target = identity
            .devices
            .iter()
            .find(|device| {
                device.delegation_event_id == prepared.semantics.target_delegation_event_id
                    && device.key_id == prepared.semantics.target_device_key_id
            })
            .ok_or(ClientError::RevocationTargetUnknown)?;
        if target.revoked {
            return Err(ClientError::RevocationTargetAlreadyRevoked);
        }
        let signed = sign_prepared_core_0_1_event(
            &prepared.prepared_event,
            authority.root_seed,
            confirmed_summary_id,
        )
        .map_err(|_| ClientError::SigningRejected)?;

        let mut updated_events = self.continuity_events.clone();
        updated_events.push(signed.bytes.clone());
        let updated_reconstruction = reconstruct(&updated_events)?;
        let updated_identity = updated_reconstruction
            .identities
            .iter()
            .find(|candidate| candidate.identity_id == authority.identity_id)
            .ok_or(ClientError::IdentityAbsent)?;
        let updated_target = updated_identity
            .devices
            .iter()
            .find(|device| {
                device.delegation_event_id == prepared.semantics.target_delegation_event_id
                    && device.key_id == prepared.semantics.target_device_key_id
            })
            .ok_or(ClientError::ResultingRevocationRejected)?;
        if updated_identity.status != Core01SubjectStatus::Settled
            || !updated_target.revoked
            || !updated_target.authoritative
            || updated_target.accepted_head != prepared.semantics.accepted_device_head
        {
            return Err(ClientError::ResultingRevocationRejected);
        }
        let replacement_plaintext = Plaintext::new(
            *self.plaintext.identity_id(),
            clone_keys(self.plaintext.keys()),
            updated_events,
        )
        .map_err(|_| ClientError::ReplacementVaultRejected)?;
        let resulting_snapshot = snapshot(
            updated_identity,
            &updated_reconstruction,
            &replacement_plaintext,
        );
        let replacement_vault = seal(
            &replacement_plaintext,
            &self.credential,
            KdfParams::PROFILE_FLOOR,
        )
        .map_err(|_| ClientError::ReplacementVaultRejected)?;
        Ok(ClientCommit {
            expected_original_vault_sha256: self.original_vault_sha256,
            replacement_vault: Zeroizing::new(replacement_vault),
            signed_event_bytes: signed.bytes,
            signed_event_id: signed.event_id,
            resulting_snapshot,
        })
    }

    /// Prepare an exact profile successor without accessing a private seed or
    /// changing session state. The returned object is bound to this session's
    /// authenticated vault and complete admitted continuity inventory.
    pub fn prepare_profile_update(
        &self,
        display_name: String,
        biography: Option<String>,
        authored_at_ms: u64,
    ) -> Result<PreparedProfileUpdate, ClientError> {
        let identity = self.identity()?;
        if identity.status != Core01SubjectStatus::Settled {
            return Err(ClientError::IdentityNotSettled);
        }
        if !matches!(
            identity.profile.status,
            Core01SubjectStatus::Absent | Core01SubjectStatus::Settled
        ) {
            return Err(ClientError::ProfileStateNotUpdatable);
        }
        let device = self.one_local_active_device(identity)?;
        if !device
            .permitted_kinds
            .iter()
            .any(|kind| kind == "profile.update")
        {
            return Err(ClientError::ActionNotPermitted);
        }
        let (signer_sequence, signer_previous) = self.next_device_slot(device)?;
        let semantics = ProfileUpdateSemantics {
            expected_previous: identity.profile.event_id,
            display_name: display_name.clone(),
            biography: biography.clone(),
            avatar_manifest: identity.profile.avatar_manifest,
            authored_at_ms,
        };
        let draft = Core01Draft {
            issuer_identity: identity.identity_id,
            signing_key_ref: device.key_id,
            signer_sequence,
            signer_previous,
            authored_at_ms,
            capability_proofs: vec![device.delegation_event_id],
            body: Core01Body::ProfileUpdate {
                expected_previous: identity.profile.event_id,
                display_name: Some(display_name),
                biography,
                avatar_manifest: identity.profile.avatar_manifest,
            },
        };
        let prepared_event = prepare_core_0_1_event(&draft, &device.public_key)
            .map_err(|_| ClientError::CorePreparationRejected)?;
        validate_core_0_1_signing_preparation(
            ClientSigningOperation::ProfileUpdate,
            &prepared_event,
        )?;
        Ok(PreparedProfileUpdate {
            prepared_event,
            session_revision: self.revision,
            device_key_id: device.key_id,
            delegation_event_id: device.delegation_event_id,
            semantics,
        })
    }

    /// Confirm and build a replacement-vault commit without mutating this
    /// session. Session and SummaryId checks deliberately precede private-key
    /// access, signing, reconstruction, key cloning, and vault sealing.
    pub fn confirm_profile_update(
        &self,
        prepared: &PreparedProfileUpdate,
        confirmed_summary_id: Digest32,
    ) -> Result<ClientCommit, ClientError> {
        validate_core_0_1_confirmation(
            prepared.operation(),
            &prepared.prepared_event,
            prepared.session_revision,
            self.revision,
            confirmed_summary_id,
        )?;

        let identity = self.identity()?;
        if identity.profile.event_id != prepared.semantics.expected_previous {
            return Err(ClientError::StalePreparedState);
        }

        let signing_secret = self
            .plaintext
            .keys()
            .iter()
            .find(|secret| {
                secret.role() == KeyRole::Device
                    && Digest32::new(*secret.key_id()) == prepared.device_key_id
                    && secret.delegation_event_id().copied()
                        == Some(prepared.delegation_event_id.into_bytes())
            })
            .ok_or(ClientError::LocalAuthoritativeDeviceRequired)?;
        let signed = sign_prepared_core_0_1_event(
            &prepared.prepared_event,
            signing_secret.seed(),
            confirmed_summary_id,
        )
        .map_err(|_| ClientError::SigningRejected)?;

        let mut updated_events = self.continuity_events.clone();
        updated_events.push(signed.bytes.clone());
        let updated_reconstruction = reconstruct(&updated_events)?;
        let identity_id = Digest32::new(*self.plaintext.identity_id());
        let updated_identity = updated_reconstruction
            .identities
            .iter()
            .find(|candidate| candidate.identity_id == identity_id)
            .ok_or(ClientError::IdentityAbsent)?;
        if updated_identity.status != Core01SubjectStatus::Settled
            || updated_identity.profile.status != Core01SubjectStatus::Settled
            || updated_identity.profile.event_id != Some(signed.event_id)
            || updated_identity.profile.display_name.as_ref()
                != Some(&prepared.semantics.display_name)
            || updated_identity.profile.biography != prepared.semantics.biography
            || updated_identity.profile.avatar_manifest != prepared.semantics.avatar_manifest
        {
            return Err(ClientError::ResultingProfileRejected);
        }

        let replacement_plaintext = Plaintext::new(
            *self.plaintext.identity_id(),
            clone_keys(self.plaintext.keys()),
            updated_events,
        )
        .map_err(|_| ClientError::ReplacementVaultRejected)?;
        let resulting_snapshot = snapshot(
            updated_identity,
            &updated_reconstruction,
            &replacement_plaintext,
        );
        let replacement_vault = seal(
            &replacement_plaintext,
            &self.credential,
            KdfParams::PROFILE_FLOOR,
        )
        .map_err(|_| ClientError::ReplacementVaultRejected)?;

        Ok(ClientCommit {
            expected_original_vault_sha256: self.original_vault_sha256,
            replacement_vault: Zeroizing::new(replacement_vault),
            signed_event_bytes: signed.bytes,
            signed_event_id: signed.event_id,
            resulting_snapshot,
        })
    }

    /// Prepare one provider-independent public text record. Text is bounded by
    /// UTF-8 bytes, the record nonce comes from the operating system CSPRNG,
    /// and no provider identifier or delivery intent enters the signed body.
    pub fn prepare_text_publication(
        &self,
        text: String,
        authored_at_ms: u64,
    ) -> Result<PreparedTextPublication, ClientError> {
        if text.is_empty() || text.len() > MAX_PUBLIC_TEXT_BYTES {
            return Err(ClientError::PublicTextRejected);
        }
        let identity = self.identity()?;
        if identity.status != Core01SubjectStatus::Settled {
            return Err(ClientError::IdentityNotSettled);
        }
        let device = self.one_local_active_device(identity)?;
        if !device
            .permitted_kinds
            .iter()
            .any(|kind| kind == "content.text.publish")
        {
            return Err(ClientError::ActionNotPermitted);
        }
        let (signer_sequence, signer_previous) = self.next_device_slot(device)?;
        let mut record_nonce = [0_u8; 32];
        getrandom::fill(&mut record_nonce).map_err(|_| ClientError::RandomnessUnavailable)?;
        let record_key = core_0_1_record_key(identity.identity_id, &record_nonce);
        let draft = Core01Draft {
            issuer_identity: identity.identity_id,
            signing_key_ref: device.key_id,
            signer_sequence,
            signer_previous,
            authored_at_ms,
            capability_proofs: vec![device.delegation_event_id],
            body: Core01Body::ContentTextPublish {
                record_nonce,
                text: text.clone(),
                image_manifests: Vec::new(),
            },
        };
        let prepared_event = prepare_core_0_1_event(&draft, &device.public_key)
            .map_err(|_| ClientError::CorePreparationRejected)?;
        validate_core_0_1_signing_preparation(
            ClientSigningOperation::TextPublication,
            &prepared_event,
        )?;
        Ok(PreparedTextPublication {
            prepared_event,
            session_revision: self.revision,
            device_key_id: device.key_id,
            delegation_event_id: device.delegation_event_id,
            record_key,
            text,
        })
    }

    /// Confirm the exact review and build an inert replacement-vault commit.
    /// The result is accepted only if reconstruction exposes the exact text as
    /// the settled current publication for the CSPRNG-derived record key.
    pub fn confirm_text_publication(
        &self,
        prepared: &PreparedTextPublication,
        confirmed_summary_id: Digest32,
    ) -> Result<ClientCommit, ClientError> {
        validate_core_0_1_confirmation(
            prepared.operation(),
            &prepared.prepared_event,
            prepared.session_revision,
            self.revision,
            confirmed_summary_id,
        )?;

        let signing_secret = self
            .plaintext
            .keys()
            .iter()
            .find(|secret| {
                secret.role() == KeyRole::Device
                    && Digest32::new(*secret.key_id()) == prepared.device_key_id
                    && secret.delegation_event_id().copied()
                        == Some(prepared.delegation_event_id.into_bytes())
            })
            .ok_or(ClientError::LocalAuthoritativeDeviceRequired)?;
        let signed = sign_prepared_core_0_1_event(
            &prepared.prepared_event,
            signing_secret.seed(),
            confirmed_summary_id,
        )
        .map_err(|_| ClientError::SigningRejected)?;

        let mut updated_events = self.continuity_events.clone();
        updated_events.push(signed.bytes.clone());
        let updated_reconstruction = reconstruct(&updated_events)?;
        let identity_id = Digest32::new(*self.plaintext.identity_id());
        let updated_identity = updated_reconstruction
            .identities
            .iter()
            .find(|candidate| candidate.identity_id == identity_id)
            .ok_or(ClientError::IdentityAbsent)?;
        let resulting_record = updated_identity
            .records
            .iter()
            .find(|record| record.record_key == prepared.record_key)
            .ok_or(ClientError::ResultingPublicationRejected)?;
        let resulting_publication = resulting_record
            .publications
            .iter()
            .find(|publication| publication.event_id == signed.event_id);
        if updated_identity.status != Core01SubjectStatus::Settled
            || resulting_record.status != Core01SubjectStatus::Settled
            || resulting_record.current_publication != Some(signed.event_id)
            || !resulting_publication.is_some_and(|publication| {
                publication.text == prepared.text && publication.image_manifests.is_empty()
            })
        {
            return Err(ClientError::ResultingPublicationRejected);
        }

        let replacement_plaintext = Plaintext::new(
            *self.plaintext.identity_id(),
            clone_keys(self.plaintext.keys()),
            updated_events,
        )
        .map_err(|_| ClientError::ReplacementVaultRejected)?;
        let resulting_snapshot = snapshot(
            updated_identity,
            &updated_reconstruction,
            &replacement_plaintext,
        );
        let replacement_vault = seal(
            &replacement_plaintext,
            &self.credential,
            KdfParams::PROFILE_FLOOR,
        )
        .map_err(|_| ClientError::ReplacementVaultRejected)?;

        Ok(ClientCommit {
            expected_original_vault_sha256: self.original_vault_sha256,
            replacement_vault: Zeroizing::new(replacement_vault),
            signed_event_bytes: signed.bytes,
            signed_event_id: signed.event_id,
            resulting_snapshot,
        })
    }

    /// Fully decode one hostile static PNG, discard all source encoding and
    /// metadata, and prepare the exact manifest review for its bounded RGBA8
    /// replacement. The normalized bytes are both the authored blob and the
    /// only safe preview bytes exposed by this flow.
    pub fn prepare_image_publication(
        &self,
        source_png: &[u8],
        alt_text: String,
        text: String,
        manifest_authored_at_ms: u64,
        text_authored_at_ms: u64,
    ) -> Result<PreparedImagePublication, ClientError> {
        if text.is_empty() || text.len() > MAX_PUBLIC_TEXT_BYTES {
            return Err(ClientError::PublicTextRejected);
        }
        if alt_text.trim().is_empty() || alt_text.len() > MAX_IMAGE_ALT_TEXT_BYTES {
            return Err(ClientError::ImageAltTextRejected);
        }
        let normalized_png = normalize_static_png(source_png)?;
        let identity = self.identity()?;
        if identity.status != Core01SubjectStatus::Settled {
            return Err(ClientError::IdentityNotSettled);
        }
        let device = self.one_local_active_device(identity)?;
        if !["content.image.manifest", "content.text.publish"]
            .iter()
            .all(|required| device.permitted_kinds.iter().any(|kind| kind == required))
        {
            return Err(ClientError::ActionNotPermitted);
        }
        let (signer_sequence, signer_previous) = self.next_device_slot(device)?;
        let asset = ImageAssetSnapshot {
            blob_digest: normalized_png.digest.to_string(),
            blob_length: normalized_png.bytes.len(),
            media_type: IMAGE_MEDIA_TYPE,
            pixel_width: normalized_png.width,
            pixel_height: normalized_png.height,
            alt_text,
        };
        let draft = Core01Draft {
            issuer_identity: identity.identity_id,
            signing_key_ref: device.key_id,
            signer_sequence,
            signer_previous,
            authored_at_ms: manifest_authored_at_ms,
            capability_proofs: vec![device.delegation_event_id],
            body: Core01Body::ContentImageManifest {
                blob_digest: normalized_png.digest,
                blob_length: normalized_png.bytes.len() as u64,
                media_type: IMAGE_MEDIA_TYPE.to_owned(),
                pixel_width: normalized_png.width,
                pixel_height: normalized_png.height,
                alt_text: asset.alt_text.clone(),
            },
        };
        let prepared_manifest = prepare_core_0_1_event(&draft, &device.public_key)
            .map_err(|_| ClientError::CorePreparationRejected)?;
        validate_core_0_1_signing_preparation(
            ClientSigningOperation::ImageManifest,
            &prepared_manifest,
        )?;
        Ok(PreparedImagePublication {
            prepared_manifest,
            session_revision: self.revision,
            device_key_id: device.key_id,
            delegation_event_id: device.delegation_event_id,
            manifest_signer_sequence: signer_sequence,
            manifest_signer_previous: signer_previous,
            normalized_png,
            asset,
            text,
            text_authored_at_ms,
        })
    }

    /// Confirm the manifest SummaryId, sign it only in memory, verify its
    /// exact blob through Core reconstruction, then prepare a text review that
    /// references that manifest EventId and immediately follows its signer
    /// position. No persistence candidate is released at this stage.
    pub fn confirm_image_manifest(
        &self,
        prepared: &PreparedImagePublication,
        confirmed_summary_id: Digest32,
    ) -> Result<PreparedImageTextPublication, ClientError> {
        validate_core_0_1_confirmation(
            prepared.operation(),
            &prepared.prepared_manifest,
            prepared.session_revision,
            self.revision,
            confirmed_summary_id,
        )?;
        let identity = self.identity()?;
        let device = self.one_local_active_device(identity)?;
        let (current_sequence, current_previous) = self.next_device_slot(device)?;
        if device.key_id != prepared.device_key_id
            || device.delegation_event_id != prepared.delegation_event_id
            || current_sequence != prepared.manifest_signer_sequence
            || current_previous != prepared.manifest_signer_previous
        {
            return Err(ClientError::StalePreparedState);
        }
        let signing_secret =
            self.local_device_signing_secret(prepared.device_key_id, prepared.delegation_event_id)?;
        let signed_manifest = sign_prepared_core_0_1_event(
            &prepared.prepared_manifest,
            signing_secret.seed(),
            confirmed_summary_id,
        )
        .map_err(|_| ClientError::SigningRejected)?;

        let mut manifest_events = self.continuity_events.clone();
        manifest_events.push(signed_manifest.bytes.clone());
        let manifest_reconstruction =
            reconstruct_with_png(&manifest_events, &prepared.normalized_png, &prepared.asset)?;
        verify_available_image(
            &manifest_reconstruction,
            identity.identity_id,
            signed_manifest.event_id,
            &prepared.normalized_png,
            &prepared.asset,
        )?;

        let signer_sequence = prepared
            .manifest_signer_sequence
            .checked_add(1)
            .ok_or(ClientError::SignerHeadRejected)?;
        let mut record_nonce = [0_u8; 32];
        getrandom::fill(&mut record_nonce).map_err(|_| ClientError::RandomnessUnavailable)?;
        let record_key = core_0_1_record_key(identity.identity_id, &record_nonce);
        let text_draft = Core01Draft {
            issuer_identity: identity.identity_id,
            signing_key_ref: device.key_id,
            signer_sequence,
            signer_previous: Some(signed_manifest.event_id),
            authored_at_ms: prepared.text_authored_at_ms,
            capability_proofs: vec![device.delegation_event_id],
            body: Core01Body::ContentTextPublish {
                record_nonce,
                text: prepared.text.clone(),
                image_manifests: vec![signed_manifest.event_id],
            },
        };
        let prepared_text = prepare_core_0_1_event(&text_draft, &device.public_key)
            .map_err(|_| ClientError::CorePreparationRejected)?;
        validate_core_0_1_signing_preparation(
            ClientSigningOperation::ImageTextPublication,
            &prepared_text,
        )?;
        Ok(PreparedImageTextPublication {
            manifest_review: prepared.manifest_review().clone(),
            signed_manifest,
            prepared_text,
            session_revision: self.revision,
            device_key_id: device.key_id,
            delegation_event_id: device.delegation_event_id,
            manifest_signer_sequence: prepared.manifest_signer_sequence,
            manifest_signer_previous: prepared.manifest_signer_previous,
            normalized_png: NormalizedPng {
                bytes: prepared.normalized_png.bytes.clone(),
                digest: prepared.normalized_png.digest,
                width: prepared.normalized_png.width,
                height: prepared.normalized_png.height,
            },
            asset: prepared.asset.clone(),
            record_key,
            text: prepared.text.clone(),
        })
    }

    /// Confirm the dependent text review and return one all-or-nothing storage
    /// candidate. Core must freshly reconstruct the manifest blob as available
    /// and the text as the exact settled current publication before any vault,
    /// event, or blob bytes are released to native storage.
    pub fn confirm_image_publication(
        &self,
        prepared: &PreparedImageTextPublication,
        confirmed_summary_id: Digest32,
    ) -> Result<ImagePublicationCommit, ClientError> {
        validate_core_0_1_confirmation(
            prepared.operation(),
            &prepared.prepared_text,
            prepared.session_revision,
            self.revision,
            confirmed_summary_id,
        )?;
        let identity = self.identity()?;
        let device = self.one_local_active_device(identity)?;
        let (current_sequence, current_previous) = self.next_device_slot(device)?;
        if device.key_id != prepared.device_key_id
            || device.delegation_event_id != prepared.delegation_event_id
            || current_sequence != prepared.manifest_signer_sequence
            || current_previous != prepared.manifest_signer_previous
        {
            return Err(ClientError::StalePreparedState);
        }
        let signing_secret =
            self.local_device_signing_secret(prepared.device_key_id, prepared.delegation_event_id)?;
        let signed_publication = sign_prepared_core_0_1_event(
            &prepared.prepared_text,
            signing_secret.seed(),
            confirmed_summary_id,
        )
        .map_err(|_| ClientError::SigningRejected)?;

        let mut updated_events = self.continuity_events.clone();
        updated_events.push(prepared.signed_manifest.bytes.clone());
        updated_events.push(signed_publication.bytes.clone());
        let updated_reconstruction =
            reconstruct_with_png(&updated_events, &prepared.normalized_png, &prepared.asset)?;
        verify_available_image(
            &updated_reconstruction,
            identity.identity_id,
            prepared.signed_manifest.event_id,
            &prepared.normalized_png,
            &prepared.asset,
        )?;
        let updated_identity = updated_reconstruction
            .identities
            .iter()
            .find(|candidate| candidate.identity_id == identity.identity_id)
            .ok_or(ClientError::IdentityAbsent)?;
        let resulting_record = updated_identity
            .records
            .iter()
            .find(|record| record.record_key == prepared.record_key)
            .ok_or(ClientError::ResultingImagePublicationRejected)?;
        let resulting_publication = resulting_record
            .publications
            .iter()
            .find(|publication| publication.event_id == signed_publication.event_id);
        if updated_identity.status != Core01SubjectStatus::Settled
            || resulting_record.status != Core01SubjectStatus::Settled
            || resulting_record.current_publication != Some(signed_publication.event_id)
            || !resulting_publication.is_some_and(|publication| {
                publication.text == prepared.text
                    && publication.image_manifests == vec![prepared.signed_manifest.event_id]
            })
        {
            return Err(ClientError::ResultingImagePublicationRejected);
        }

        let replacement_plaintext = Plaintext::new(
            *self.plaintext.identity_id(),
            clone_keys(self.plaintext.keys()),
            updated_events,
        )
        .map_err(|_| ClientError::ReplacementVaultRejected)?;
        let resulting_snapshot = snapshot(
            updated_identity,
            &updated_reconstruction,
            &replacement_plaintext,
        );
        let replacement_vault = seal(
            &replacement_plaintext,
            &self.credential,
            KdfParams::PROFILE_FLOOR,
        )
        .map_err(|_| ClientError::ReplacementVaultRejected)?;
        Ok(ImagePublicationCommit {
            expected_original_vault_sha256: self.original_vault_sha256,
            replacement_vault: Zeroizing::new(replacement_vault),
            normalized_png: prepared.normalized_png.bytes.clone(),
            blob_digest: prepared.normalized_png.digest,
            asset: prepared.asset.clone(),
            manifest_event_bytes: prepared.signed_manifest.bytes.clone(),
            manifest_event_id: prepared.signed_manifest.event_id,
            publication_event_bytes: signed_publication.bytes,
            publication_event_id: signed_publication.event_id,
            record_key: prepared.record_key,
            resulting_snapshot,
        })
    }

    fn local_device_signing_secret(
        &self,
        device_key_id: Digest32,
        delegation_event_id: Digest32,
    ) -> Result<&KeySecret, ClientError> {
        self.plaintext
            .keys()
            .iter()
            .find(|secret| {
                secret.role() == KeyRole::Device
                    && Digest32::new(*secret.key_id()) == device_key_id
                    && secret.delegation_event_id().copied()
                        == Some(delegation_event_id.into_bytes())
            })
            .ok_or(ClientError::LocalAuthoritativeDeviceRequired)
    }

    fn identity(&self) -> Result<&Core01IdentityProjection, ClientError> {
        let identity_id = Digest32::new(*self.plaintext.identity_id());
        self.reconstruction
            .identities
            .iter()
            .find(|candidate| candidate.identity_id == identity_id)
            .ok_or(ClientError::IdentityAbsent)
    }

    fn root_authority<'a>(
        &'a self,
        identity: &Core01IdentityProjection,
    ) -> Result<RootAuthority<'a>, ClientError> {
        if identity.status != Core01SubjectStatus::Settled {
            return Err(ClientError::IdentityNotSettled);
        }
        let root_secrets: Vec<_> = self
            .plaintext
            .keys()
            .iter()
            .filter(|secret| secret.role() == KeyRole::Root)
            .collect();
        let [root_secret] = root_secrets.as_slice() else {
            return Err(ClientError::LocalCurrentRootRequired);
        };
        let root_key_id = Digest32::new(*root_secret.key_id());
        if identity.current_root_key_id != Some(root_key_id) {
            return Err(ClientError::LocalCurrentRootRequired);
        }
        let root_events: Vec<_> = self
            .reconstruction
            .event_results
            .iter()
            .filter(|result| {
                result.identity_id == Some(identity.identity_id)
                    && result.signing_key_ref == Some(root_key_id)
                    && result.event_id.is_some()
                    && result.signer_sequence.is_some()
                    && result.authoritative
                    && result.status == Core01SubjectStatus::Settled
            })
            .collect();
        let root_ids: BTreeSet<_> = root_events
            .iter()
            .filter_map(|result| result.event_id)
            .collect();
        let root_predecessors: BTreeSet<_> = root_events
            .iter()
            .filter_map(|result| result.signer_previous)
            .filter(|previous| root_ids.contains(previous))
            .collect();
        let root_heads: Vec<_> = root_ids.difference(&root_predecessors).copied().collect();
        let [root_head] = root_heads.as_slice() else {
            return Err(ClientError::RootSignerHeadRejected);
        };
        let next_sequence = root_events
            .iter()
            .find(|result| result.event_id == Some(*root_head))
            .and_then(|result| result.signer_sequence)
            .and_then(|value| value.checked_add(1))
            .ok_or(ClientError::RootSignerHeadRejected)?;
        let root_public_key = SigningKey::from_bytes(root_secret.seed())
            .verifying_key()
            .to_bytes();
        Ok(RootAuthority {
            identity_id: identity.identity_id,
            root_key_id,
            root_public_key,
            root_seed: root_secret.seed(),
            root_head: *root_head,
            next_sequence,
        })
    }

    fn one_local_active_device<'a>(
        &self,
        identity: &'a Core01IdentityProjection,
    ) -> Result<&'a Core01DeviceProjection, ClientError> {
        let local_devices: Vec<_> = identity
            .devices
            .iter()
            .filter(|device| {
                device.authoritative
                    && !device.revoked
                    && device.authority_status == Core01SubjectStatus::Settled
            })
            .filter(|device| {
                self.plaintext.keys().iter().any(|secret| {
                    secret.role() == KeyRole::Device
                        && Digest32::new(*secret.key_id()) == device.key_id
                        && secret.delegation_event_id().copied()
                            == Some(device.delegation_event_id.into_bytes())
                })
            })
            .collect();
        let [device] = local_devices.as_slice() else {
            return Err(ClientError::LocalAuthoritativeDeviceRequired);
        };
        Ok(*device)
    }

    fn next_device_slot(
        &self,
        device: &Core01DeviceProjection,
    ) -> Result<(u64, Option<Digest32>), ClientError> {
        match device.observed_head_event_ids.as_slice() {
            [] => Ok((0, None)),
            [head] => {
                let result = self
                    .reconstruction
                    .event_results
                    .iter()
                    .find(|result| result.event_id == Some(*head))
                    .filter(|result| {
                        result.signing_key_ref == Some(device.key_id)
                            && result.authoritative
                            && result.status == Core01SubjectStatus::Settled
                    })
                    .ok_or(ClientError::SignerHeadRejected)?;
                let sequence = result
                    .signer_sequence
                    .and_then(|value| value.checked_add(1))
                    .ok_or(ClientError::SignerHeadRejected)?;
                Ok((sequence, Some(*head)))
            }
            _ => Err(ClientError::SignerHeadConflicting),
        }
    }
}

const PNG_SIGNATURE: &[u8; 8] = b"\x89PNG\r\n\x1a\n";
const PNG_DECODER_INTERNAL_LIMIT_BYTES: usize = 8 * 1024 * 1024;

fn normalize_static_png(source: &[u8]) -> Result<NormalizedPng, ClientError> {
    if source.is_empty() || source.len() > MAX_IMAGE_SOURCE_BYTES {
        return Err(ClientError::ImageSourceRejected);
    }
    let (declared_width, declared_height) = inspect_static_png_container(source)?;
    let declared_pixels = image_pixel_count(declared_width, declared_height)?;
    if declared_pixels
        .checked_mul(4)
        .is_none_or(|bytes| bytes > MAX_IMAGE_RGBA_BYTES)
    {
        return Err(ClientError::ImageBoundsRejected);
    }

    let limits = png::Limits {
        bytes: PNG_DECODER_INTERNAL_LIMIT_BYTES,
    };
    let mut decoder = png::Decoder::new_with_limits(Cursor::new(source), limits);
    decoder.set_transformations(png::Transformations::normalize_to_color8());
    let mut reader = decoder
        .read_info()
        .map_err(|_| ClientError::ImageNormalizationRejected)?;
    let output_buffer_size = reader
        .output_buffer_size()
        .ok_or(ClientError::ImageBoundsRejected)?;
    let rgba_capacity = declared_pixels
        .checked_mul(4)
        .ok_or(ClientError::ImageBoundsRejected)?;
    if reader.info().animation_control.is_some()
        || reader.info().width != declared_width
        || reader.info().height != declared_height
        || output_buffer_size > rgba_capacity
    {
        return Err(ClientError::ImageBoundsRejected);
    }
    // Allocate the final RGBA capacity once. Smaller RGB/gray decoder output
    // is expanded backwards inside this same allocation after full decode.
    let mut rgba = Vec::with_capacity(rgba_capacity);
    rgba.resize(output_buffer_size, 0);
    let output = reader
        .next_frame(&mut rgba)
        .map_err(|_| ClientError::ImageNormalizationRejected)?;
    let output_width = output.width;
    let output_height = output.height;
    let output_color_type = output.color_type;
    let output_bit_depth = output.bit_depth;
    let output_size = output.buffer_size();
    if output_width != declared_width
        || output_height != declared_height
        || output_bit_depth != png::BitDepth::Eight
        || output_size > rgba.len()
    {
        return Err(ClientError::ImageNormalizationRejected);
    }
    reader
        .finish()
        .map_err(|_| ClientError::ImageNormalizationRejected)?;
    rgba.truncate(output_size);
    expand_decoded_to_rgba_in_place(&mut rgba, output_color_type, declared_pixels)?;
    let bytes = encode_bounded_rgba_png(declared_width, declared_height, &rgba)?;
    Ok(NormalizedPng {
        digest: sha256(&bytes),
        bytes,
        width: u16::try_from(declared_width).map_err(|_| ClientError::ImageBoundsRejected)?,
        height: u16::try_from(declared_height).map_err(|_| ClientError::ImageBoundsRejected)?,
    })
}

fn expand_decoded_to_rgba_in_place(
    bytes: &mut Vec<u8>,
    color_type: png::ColorType,
    pixels: usize,
) -> Result<(), ClientError> {
    let rgba_length = pixels
        .checked_mul(4)
        .filter(|length| *length <= MAX_IMAGE_RGBA_BYTES)
        .ok_or(ClientError::ImageBoundsRejected)?;
    let source_samples = match color_type {
        png::ColorType::Grayscale => 1,
        png::ColorType::GrayscaleAlpha => 2,
        png::ColorType::Rgb => 3,
        png::ColorType::Rgba => 4,
        png::ColorType::Indexed => return Err(ClientError::ImageNormalizationRejected),
    };
    let source_length = pixels
        .checked_mul(source_samples)
        .ok_or(ClientError::ImageBoundsRejected)?;
    if bytes.len() != source_length || bytes.capacity() < rgba_length {
        return Err(ClientError::ImageNormalizationRejected);
    }
    if color_type == png::ColorType::Rgba {
        return Ok(());
    }

    bytes.resize(rgba_length, 0);
    for pixel_index in (0..pixels).rev() {
        let source = pixel_index * source_samples;
        let destination = pixel_index * 4;
        match color_type {
            png::ColorType::Rgb => {
                let red = bytes[source];
                let green = bytes[source + 1];
                let blue = bytes[source + 2];
                bytes[destination..destination + 4].copy_from_slice(&[red, green, blue, u8::MAX]);
            }
            png::ColorType::GrayscaleAlpha => {
                let value = bytes[source];
                let alpha = bytes[source + 1];
                bytes[destination..destination + 4].copy_from_slice(&[value, value, value, alpha]);
            }
            png::ColorType::Grayscale => {
                let value = bytes[source];
                bytes[destination..destination + 4].copy_from_slice(&[
                    value,
                    value,
                    value,
                    u8::MAX,
                ]);
            }
            png::ColorType::Rgba | png::ColorType::Indexed => unreachable!(),
        }
    }
    Ok(())
}

fn image_pixel_count(width: u32, height: u32) -> Result<usize, ClientError> {
    if width == 0 || height == 0 || width > MAX_IMAGE_DIMENSION || height > MAX_IMAGE_DIMENSION {
        return Err(ClientError::ImageBoundsRejected);
    }
    let pixels = usize::try_from(width)
        .ok()
        .and_then(|width| {
            usize::try_from(height)
                .ok()
                .and_then(|height| width.checked_mul(height))
        })
        .ok_or(ClientError::ImageBoundsRejected)?;
    if pixels > MAX_IMAGE_PIXELS {
        return Err(ClientError::ImageBoundsRejected);
    }
    Ok(pixels)
}

/// Performs a complete structural walk before the decoder can allocate from
/// attacker-controlled dimensions. The decoder subsequently validates every
/// chunk CRC and compressed scanline; this pass additionally rejects APNG and
/// trailing bytes after the unique IEND.
fn inspect_static_png_container(source: &[u8]) -> Result<(u32, u32), ClientError> {
    if source.get(..PNG_SIGNATURE.len()) != Some(PNG_SIGNATURE) {
        return Err(ClientError::ImageSourceRejected);
    }
    let mut offset = PNG_SIGNATURE.len();
    let mut chunk_index = 0_usize;
    let mut dimensions = None;
    let mut saw_idat = false;
    let mut saw_iend = false;
    while offset < source.len() {
        let header_end = offset
            .checked_add(8)
            .ok_or(ClientError::ImageSourceRejected)?;
        let header = source
            .get(offset..header_end)
            .ok_or(ClientError::ImageSourceRejected)?;
        let length = u32::from_be_bytes(
            header[..4]
                .try_into()
                .map_err(|_| ClientError::ImageSourceRejected)?,
        ) as usize;
        let chunk_type: [u8; 4] = header[4..]
            .try_into()
            .map_err(|_| ClientError::ImageSourceRejected)?;
        let chunk_end = header_end
            .checked_add(length)
            .and_then(|value| value.checked_add(4))
            .ok_or(ClientError::ImageSourceRejected)?;
        let data = source
            .get(header_end..header_end.saturating_add(length))
            .filter(|_| chunk_end <= source.len())
            .ok_or(ClientError::ImageSourceRejected)?;
        let expected_crc = u32::from_be_bytes(
            source[header_end + length..chunk_end]
                .try_into()
                .map_err(|_| ClientError::ImageSourceRejected)?,
        );
        let mut crc = crc32fast::Hasher::new();
        crc.update(&chunk_type);
        crc.update(data);
        if crc.finalize() != expected_crc {
            return Err(ClientError::ImageSourceRejected);
        }
        if chunk_index == 0 && chunk_type != *b"IHDR" {
            return Err(ClientError::ImageSourceRejected);
        }
        match &chunk_type {
            b"IHDR" => {
                if chunk_index != 0 || dimensions.is_some() || length != 13 {
                    return Err(ClientError::ImageSourceRejected);
                }
                let width = u32::from_be_bytes(
                    data[..4]
                        .try_into()
                        .map_err(|_| ClientError::ImageSourceRejected)?,
                );
                let height = u32::from_be_bytes(
                    data[4..8]
                        .try_into()
                        .map_err(|_| ClientError::ImageSourceRejected)?,
                );
                image_pixel_count(width, height)?;
                dimensions = Some((width, height));
            }
            b"acTL" | b"fcTL" | b"fdAT" => return Err(ClientError::ImageSourceRejected),
            b"IDAT" => {
                if dimensions.is_none() || saw_iend {
                    return Err(ClientError::ImageSourceRejected);
                }
                saw_idat = true;
            }
            b"IEND" => {
                if length != 0 || !saw_idat || saw_iend || chunk_end != source.len() {
                    return Err(ClientError::ImageSourceRejected);
                }
                saw_iend = true;
            }
            _ => {
                if saw_iend {
                    return Err(ClientError::ImageSourceRejected);
                }
            }
        }
        offset = chunk_end;
        chunk_index = chunk_index
            .checked_add(1)
            .ok_or(ClientError::ImageSourceRejected)?;
    }
    if !saw_iend {
        return Err(ClientError::ImageSourceRejected);
    }
    dimensions.ok_or(ClientError::ImageSourceRejected)
}

struct BoundedPngWriter {
    bytes: Vec<u8>,
}

impl Write for BoundedPngWriter {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        if self
            .bytes
            .len()
            .checked_add(bytes.len())
            .is_none_or(|length| length > MAX_IMAGE_NORMALIZED_BYTES)
        {
            return Err(io::Error::other("normalized PNG exceeds client bound"));
        }
        self.bytes.extend_from_slice(bytes);
        Ok(bytes.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

fn encode_bounded_rgba_png(width: u32, height: u32, rgba: &[u8]) -> Result<Vec<u8>, ClientError> {
    let mut output = BoundedPngWriter { bytes: Vec::new() };
    {
        let mut encoder = png::Encoder::new(&mut output, width, height);
        encoder.set_color(png::ColorType::Rgba);
        encoder.set_depth(png::BitDepth::Eight);
        encoder.set_compression(png::Compression::High);
        encoder.set_filter(png::Filter::Paeth);
        let mut writer = encoder.write_header().map_err(map_png_encoding_error)?;
        writer
            .write_image_data(rgba)
            .map_err(map_png_encoding_error)?;
        writer.finish().map_err(map_png_encoding_error)?;
    }
    if output.bytes.is_empty() || output.bytes.len() > MAX_IMAGE_NORMALIZED_BYTES {
        return Err(ClientError::ImageNormalizedTooLarge);
    }
    Ok(output.bytes)
}

fn map_png_encoding_error(error: png::EncodingError) -> ClientError {
    if error.to_string().contains("client bound") {
        ClientError::ImageNormalizedTooLarge
    } else {
        ClientError::ImageNormalizationRejected
    }
}

fn reconstruct_with_png(
    events: &[Vec<u8>],
    normalized_png: &NormalizedPng,
    asset: &ImageAssetSnapshot,
) -> Result<Core01Reconstruction, ClientError> {
    let labels: Vec<String> = (0..events.len())
        .map(|index| format!("client-engine-image-{index}"))
        .collect();
    let evidence: Vec<_> = events
        .iter()
        .zip(&labels)
        .map(|(bytes, label)| Core01Evidence { label, bytes })
        .collect();
    let blob = [Core01BlobEvidence {
        claimed_digest: normalized_png.digest,
        bytes: &normalized_png.bytes,
        media_type: IMAGE_MEDIA_TYPE,
        pixel_width: asset.pixel_width,
        pixel_height: asset.pixel_height,
    }];
    reconstruct_core_0_1(&evidence, &blob, &[]).map_err(|_| ClientError::ReconstructionRejected)
}

fn verify_available_image(
    reconstruction: &Core01Reconstruction,
    identity_id: Digest32,
    manifest_event_id: Digest32,
    normalized_png: &NormalizedPng,
    asset: &ImageAssetSnapshot,
) -> Result<(), ClientError> {
    let image = reconstruction
        .identities
        .iter()
        .find(|identity| identity.identity_id == identity_id)
        .and_then(|identity| {
            identity
                .images
                .iter()
                .find(|image| image.event_id == manifest_event_id)
        })
        .ok_or(ClientError::ResultingImagePublicationRejected)?;
    if image.blob_digest != normalized_png.digest
        || image.blob_length != normalized_png.bytes.len() as u64
        || image.media_type != IMAGE_MEDIA_TYPE
        || image.pixel_width != asset.pixel_width
        || image.pixel_height != asset.pixel_height
        || image.alt_text != asset.alt_text
        || image.blob_status != Core01BlobStatus::Available
    {
        return Err(ClientError::ResultingImagePublicationRejected);
    }
    Ok(())
}

#[derive(Debug, Error, Eq, PartialEq)]
pub enum ClientError {
    #[error("the operating-system cryptographic randomness source failed")]
    RandomnessUnavailable,
    #[error("Ion Core rejected local identity preparation")]
    IdentityPreparationRejected,
    #[error("the confirmed identity foundation could not be reconstructed and sealed")]
    IdentityCreationRejected,
    #[error("vault authentication or validation failed")]
    VaultRejected,
    #[error("the current vault snapshot is outside the bounded application contract")]
    CurrentVaultRejected,
    #[error("the current vault no longer matches the commit's authenticated original")]
    StaleOriginalVault,
    #[error("continuity evidence exceeds the bounded client input")]
    EvidenceBounds,
    #[error("continuity evidence contains an invalid complete event")]
    InvalidEvent,
    #[error("the same EventId was supplied with different exact bytes")]
    EventIdCollision,
    #[error("Ion Core reconstruction rejected the admitted evidence")]
    ReconstructionRejected,
    #[error("the authenticated vault identity is absent from reconstructed evidence")]
    IdentityAbsent,
    #[error("the reconstructed identity is not settled")]
    IdentityNotSettled,
    #[error("pairing request is not the exact closed signed request form")]
    PairingRequestRejected,
    #[error("pairing request targets a different identity")]
    PairingIdentityMismatch,
    #[error("pairing request device key already has a direct delegation")]
    PairingDeviceAlreadyDelegated,
    #[error("exactly one locally held current root seed is required")]
    LocalCurrentRootRequired,
    #[error("the current root signer head cannot advance unambiguously")]
    RootSignerHeadRejected,
    #[error("the signed delegation did not reconstruct as the requested active device")]
    ResultingPairingRejected,
    #[error("pairing response is not the exact closed response for pending custody")]
    PairingResponseRejected,
    #[error("pairing response does not match the authenticated pending request")]
    PairingResponseMismatch,
    #[error("pairing completion could not build authenticated device-only custody")]
    PairingCompletionRejected,
    #[error("the selected revocation target is unknown")]
    RevocationTargetUnknown,
    #[error("the selected revocation target is already revoked")]
    RevocationTargetAlreadyRevoked,
    #[error("the selected revocation target is not settled and active")]
    RevocationTargetNotActive,
    #[error("the selected device has conflicting observed signer heads")]
    RevocationTargetHeadConflicting,
    #[error("the provisional client refuses to revoke the last active device")]
    LastActiveDeviceRevocationRejected,
    #[error("the signed event did not reconstruct as the exact revocation")]
    ResultingRevocationRejected,
    #[error("the reconstructed profile is neither absent nor settled")]
    ProfileStateNotUpdatable,
    #[error("exactly one locally held authoritative settled active device is required")]
    LocalAuthoritativeDeviceRequired,
    #[error("the local device grant does not permit this action")]
    ActionNotPermitted,
    #[error("the local device has conflicting signer heads")]
    SignerHeadConflicting,
    #[error("the local device signer head cannot advance authoritatively")]
    SignerHeadRejected,
    #[error("Ion Core rejected the unsigned event preparation")]
    CorePreparationRejected,
    #[error("public text must contain between 1 and 16,384 UTF-8 bytes")]
    PublicTextRejected,
    #[error("image alt text must be non-whitespace and at most 2,048 UTF-8 bytes")]
    ImageAltTextRejected,
    #[error("image source is not one complete static PNG within the 10 MiB input bound")]
    ImageSourceRejected,
    #[error("image dimensions or normalized RGBA pixels exceed the client safety bound")]
    ImageBoundsRejected,
    #[error("image could not be fully decoded and normalized as RGBA8 PNG")]
    ImageNormalizationRejected,
    #[error("the normalized metadata-free PNG exceeds the 10 MiB authored-blob bound")]
    ImageNormalizedTooLarge,
    #[error("the prepared action belongs to a different client session revision")]
    StalePreparedState,
    #[error(
        "the signing operation kind, impact, or exact review bytes violate the client registry"
    )]
    SigningReviewContractRejected,
    #[error("confirmed SummaryId does not match the exact prepared review")]
    ReviewConfirmationMismatch,
    #[error("Ion Core rejected the confirmed signing operation")]
    SigningRejected,
    #[error("the signed profile did not reconstruct as the settled profile head")]
    ResultingProfileRejected,
    #[error("the signed text did not reconstruct as the exact settled publication")]
    ResultingPublicationRejected,
    #[error("the image and text did not reconstruct as one exact available current publication")]
    ResultingImagePublicationRejected,
    #[error("replacement custody could not be validated or sealed")]
    ReplacementVaultRejected,
    #[error("the provider manifest is not the exact bounded signed profile")]
    ProviderManifestRejected,
    #[error("the provider status is not a current exact bounded signed claim")]
    ProviderStatusRejected,
    #[error(
        "the provider admission is not the exact provider, identity, route, and time credential"
    )]
    ProviderAdmissionRejected,
    #[error("the provider negotiation is not the exact requested signed result")]
    ProviderNegotiationRejected,
    #[error("the provider relay receipt does not bind the exact event and provider")]
    ProviderReceiptRejected,
    #[error("the provider chronological page is not the exact bounded attributed form")]
    ProviderChronologicalIndexRejected,
    #[error("the provider identity event index is not the exact bounded selector form")]
    ProviderIdentityIndexRejected,
    #[error("the exact provider feed evidence does not reconstruct to the indexed publication")]
    ProviderFeedEvidenceRejected,
    #[error("the provider submission response is not the exact closed result")]
    ProviderSubmissionRejected,
    #[error("retrieved provider bytes do not exactly match the authored event")]
    ProviderRetrievalRejected,
    #[error("retrieved provider blob does not exactly match the authored content-addressed bytes")]
    ProviderBlobRetrievalRejected,
}

/// Generates root/device seeds and a genesis nonce with the operating system's
/// CSPRNG, signs only the identity genesis, and prepares (but does not sign)
/// the initial device delegation. This crate has no provider or network
/// dependency, so preparation is necessarily local.
pub fn prepare_identity_creation(
    authored_at_ms: u64,
) -> Result<PreparedIdentityCreation, ClientError> {
    let mut entropy = IdentityCreationEntropy {
        root_seed: Zeroizing::new([0_u8; 32]),
        device_seed: Zeroizing::new([0_u8; 32]),
        identity_nonce: [0_u8; 32],
    };
    getrandom::fill(entropy.root_seed.as_mut()).map_err(|_| ClientError::RandomnessUnavailable)?;
    getrandom::fill(entropy.device_seed.as_mut())
        .map_err(|_| ClientError::RandomnessUnavailable)?;
    getrandom::fill(&mut entropy.identity_nonce).map_err(|_| ClientError::RandomnessUnavailable)?;
    prepare_identity_creation_from_entropy(authored_at_ms, entropy)
}

fn prepare_identity_creation_from_entropy(
    authored_at_ms: u64,
    entropy: IdentityCreationEntropy,
) -> Result<PreparedIdentityCreation, ClientError> {
    validate_opaque_preparatory_signing_operation(
        ClientSigningOperation::IdentityGenesis,
        Some("identity.genesis"),
        None,
    )?;
    let root_signing_key = SigningKey::from_bytes(&entropy.root_seed);
    let device_signing_key = SigningKey::from_bytes(&entropy.device_seed);
    let genesis = create_core_0_0_identity(&entropy.root_seed, &entropy.identity_nonce)
        .map_err(|_| ClientError::IdentityPreparationRejected)?;
    let identity_id = identity_id_from_genesis(genesis.event_id);
    let root_key_id = key_id(identity_id, &root_signing_key.verifying_key().to_bytes());
    let prepared_delegation = prepare_core_0_0_delegation(
        &Core00DelegationDraft {
            issuer_identity: identity_id,
            root_key_ref: root_key_id,
            signer_sequence: 1,
            signer_previous: genesis.event_id,
            authored_at_ms,
            device_public_key: device_signing_key.verifying_key().to_bytes(),
            permitted_event_kinds: DEVICE_PERMITTED_KINDS
                .iter()
                .map(ToString::to_string)
                .collect(),
            scope: None,
            expires_at_ms: None,
        },
        &root_signing_key.verifying_key().to_bytes(),
    )
    .map_err(|_| ClientError::IdentityPreparationRejected)?;
    validate_core_0_0_signing_preparation(
        ClientSigningOperation::InitialDeviceDelegation,
        &prepared_delegation,
    )?;
    Ok(PreparedIdentityCreation {
        entropy,
        genesis,
        prepared_delegation,
    })
}

/// Confirms the exact initial delegation review, then signs and seals the
/// portable root-plus-device vault. Credential bytes are immediately moved
/// into a zeroising native type and are never returned with the artifact.
pub fn confirm_identity_creation(
    prepared: PreparedIdentityCreation,
    confirmed_summary_id: Digest32,
    credential_bytes: Vec<u8>,
) -> Result<CreatedIdentity, ClientError> {
    let mut credential_bytes = Zeroizing::new(credential_bytes);
    validate_core_0_0_confirmation(
        prepared.operation(),
        &prepared.prepared_delegation,
        None,
        confirmed_summary_id,
    )?;
    let credential = Credential::new(std::mem::take(&mut *credential_bytes))
        .map_err(|_| ClientError::VaultRejected)?;

    let PreparedIdentityCreation {
        entropy,
        genesis,
        prepared_delegation,
    } = prepared;
    let identity_id = prepared_delegation.review().issuer_identity;
    let root_key_id = prepared_delegation.review().signing_key_ref;
    let device_key_id = prepared_delegation.review().device_key_id;
    let delegation = sign_prepared_core_0_0_delegation(
        &prepared_delegation,
        &entropy.root_seed,
        confirmed_summary_id,
    )
    .map_err(|_| ClientError::IdentityCreationRejected)?;
    let delegation_event_id = delegation.event_id;
    let continuity_events = vec![genesis.bytes, delegation.bytes];
    let plaintext = Plaintext::new(
        identity_id.into_bytes(),
        vec![
            KeySecret::new(
                root_key_id.into_bytes(),
                KeyRole::Root,
                *entropy.root_seed,
                None,
            ),
            KeySecret::new(
                device_key_id.into_bytes(),
                KeyRole::Device,
                *entropy.device_seed,
                Some(delegation_event_id.into_bytes()),
            ),
        ],
        continuity_events.clone(),
    )
    .map_err(|_| ClientError::IdentityCreationRejected)?;
    let reconstruction = reconstruct(&continuity_events)?;
    let identity = reconstruction
        .identities
        .iter()
        .find(|candidate| candidate.identity_id == identity_id)
        .ok_or(ClientError::IdentityCreationRejected)?;
    let device = identity
        .devices
        .iter()
        .find(|candidate| {
            candidate.key_id == device_key_id
                && candidate.delegation_event_id == delegation_event_id
        })
        .ok_or(ClientError::IdentityCreationRejected)?;
    if identity.status != Core01SubjectStatus::Settled
        || device.authority_status != Core01SubjectStatus::Settled
        || !device.authoritative
        || device.revoked
    {
        return Err(ClientError::IdentityCreationRejected);
    }
    let snapshot = snapshot(identity, &reconstruction, &plaintext);
    let sealed_vault = seal(&plaintext, &credential, KdfParams::PROFILE_FLOOR)
        .map_err(|_| ClientError::IdentityCreationRejected)?;
    Ok(CreatedIdentity {
        sealed_vault: Zeroizing::new(sealed_vault),
        snapshot,
    })
}

/// Installation B generates a fresh device key and possession proof from
/// settled public continuity only. Its seed is sealed immediately under the
/// supplied opaque credential; the returned request is secret-free.
pub fn prepare_device_pairing(
    identity_id: Digest32,
    public_evidence: &[EvidenceInput<'_>],
    credential_bytes: Vec<u8>,
) -> Result<PreparedDevicePairing, ClientError> {
    let mut credential_bytes = Zeroizing::new(credential_bytes);
    let continuity_events = merge_evidence(&[], public_evidence)?;
    let reconstruction = reconstruct(&continuity_events)?;
    let identity = reconstruction
        .identities
        .iter()
        .find(|candidate| candidate.identity_id == identity_id)
        .ok_or(ClientError::IdentityAbsent)?;
    if identity.status != Core01SubjectStatus::Settled {
        return Err(ClientError::IdentityNotSettled);
    }

    let mut device_seed = Zeroizing::new([0_u8; 32]);
    let mut request_nonce = [0_u8; 32];
    getrandom::fill(device_seed.as_mut()).map_err(|_| ClientError::RandomnessUnavailable)?;
    getrandom::fill(&mut request_nonce).map_err(|_| ClientError::RandomnessUnavailable)?;
    let signing_key = SigningKey::from_bytes(&device_seed);
    let device_public_key = signing_key.verifying_key().to_bytes();
    let device_key_id = key_id(identity_id, &device_public_key);
    if identity
        .devices
        .iter()
        .any(|device| device.key_id == device_key_id || device.public_key == device_public_key)
    {
        return Err(ClientError::PairingDeviceAlreadyDelegated);
    }

    let body = DevicePairingRequestBody {
        device_key_id: device_key_id.to_string(),
        device_public_key_hex: hex_bytes(&device_public_key),
        expires_at_ms: None,
        identity_id: identity_id.to_string(),
        permitted_event_kinds: DEVICE_PERMITTED_KINDS
            .iter()
            .map(ToString::to_string)
            .collect(),
        request_nonce_hex: hex_bytes(&request_nonce),
        scope: None,
    };
    let body_bytes = serde_json::to_vec(&body).map_err(|_| ClientError::PairingRequestRejected)?;
    let mut signed_payload =
        Vec::with_capacity(PAIRING_REQUEST_SIGNATURE_DOMAIN.len() + body_bytes.len());
    signed_payload.extend_from_slice(PAIRING_REQUEST_SIGNATURE_DOMAIN);
    signed_payload.extend_from_slice(&body_bytes);
    validate_opaque_preparatory_signing_operation(
        ClientSigningOperation::PairingPossessionProof,
        None,
        None,
    )?;
    let signature = signing_key.sign(&signed_payload).to_bytes();
    let request_id = digest_parts(&[
        PAIRING_REQUEST_ID_DOMAIN,
        signed_payload.as_slice(),
        signature.as_slice(),
    ]);
    let request = DevicePairingRequest {
        body,
        request_id: request_id.to_string(),
        schema_version: PAIRING_REQUEST_SCHEMA.to_owned(),
        signature_hex: hex_bytes(&signature),
        signed_payload_hex: hex_bytes(&signed_payload),
        status: PAIRING_STATUS.to_owned(),
        warning: PAIRING_REQUEST_WARNING.to_owned(),
    };
    let pending = PendingDeviceSecret::new(
        identity_id.into_bytes(),
        *device_seed,
        request_nonce,
        request_id.into_bytes(),
        continuity_events,
    )
    .map_err(|_| ClientError::PairingCompletionRejected)?;
    let credential = Credential::new(std::mem::take(&mut *credential_bytes))
        .map_err(|_| ClientError::VaultRejected)?;
    let sealed_pending = seal_pending_device(&pending, &credential, KdfParams::PROFILE_FLOOR)
        .map_err(|_| ClientError::PairingCompletionRejected)?;
    Ok(PreparedDevicePairing {
        request,
        sealed_pending: Zeroizing::new(sealed_pending),
    })
}

/// Verify the exact closed request, canonical JSON body, possession signature,
/// and request identifier without granting any authority.
pub fn validate_device_pairing_request(request: &DevicePairingRequest) -> Result<(), ClientError> {
    verify_device_pairing_request(request).map(|_| ())
}

/// Parse a bounded response directory's already-read exact event bytes into a
/// transport-neutral package. Every identifier and active delegation is
/// rederived; the response JSON alone is never authority.
pub fn parse_device_pairing_response(
    metadata: DevicePairingResponseMetadata,
    event_bytes: Vec<Vec<u8>>,
) -> Result<DevicePairingResponse, ClientError> {
    validate_pairing_response_metadata(&metadata)?;
    if event_bytes.is_empty() || event_bytes.len() > MAX_EVENTS {
        return Err(ClientError::EvidenceBounds);
    }
    let labels: Vec<String> = (0..event_bytes.len())
        .map(|index| format!("pairing-response-{index}"))
        .collect();
    let inputs: Vec<_> = event_bytes
        .iter()
        .zip(&labels)
        .map(|(bytes, label)| EvidenceInput { label, bytes })
        .collect();
    let events = merge_evidence(&[], &inputs)?;
    let reconstruction = reconstruct(&events)?;
    let identity_id = parse_lower_digest(&metadata.identity_id)?;
    let device_key_id = parse_lower_digest(&metadata.device_key_id)?;
    let delegation_event_id = parse_lower_digest(&metadata.delegation_event_id)?;
    let device_public_key = decode_lower_hex::<32>(&metadata.device_public_key_hex)?;
    let identity = reconstruction
        .identities
        .iter()
        .find(|candidate| candidate.identity_id == identity_id)
        .ok_or(ClientError::PairingResponseRejected)?;
    let device = identity
        .devices
        .iter()
        .find(|device| {
            device.delegation_event_id == delegation_event_id
                && device.key_id == device_key_id
                && device.public_key == device_public_key
        })
        .ok_or(ClientError::PairingResponseRejected)?;
    if identity.status != Core01SubjectStatus::Settled
        || device.authority_status != Core01SubjectStatus::Settled
        || !device.authoritative
        || device.revoked
    {
        return Err(ClientError::PairingResponseRejected);
    }
    Ok(DevicePairingResponse {
        metadata,
        events: pairing_public_events(&events, &reconstruction)?,
    })
}

/// Installation B authenticates its pending custody, verifies the exact public
/// response and reconstructs a device-only vault. Reusing a copied pending
/// container can reproduce equivalent local custody and remains a native
/// lifecycle concern; it cannot create a second delegation or new authority.
pub fn complete_device_pairing(
    pending_container: &[u8],
    credential_bytes: Vec<u8>,
    response: &DevicePairingResponse,
) -> Result<CompletedDevicePairing, ClientError> {
    if pending_container.is_empty() || pending_container.len() > MAX_CONTAINER_BYTES {
        return Err(ClientError::CurrentVaultRejected);
    }
    let mut credential_bytes = Zeroizing::new(credential_bytes);
    let credential = Credential::new(std::mem::take(&mut *credential_bytes))
        .map_err(|_| ClientError::VaultRejected)?;
    let pending = open_pending_device(pending_container, &credential)
        .map_err(|_| ClientError::VaultRejected)?;
    validate_pairing_response_metadata(response.metadata())?;

    let identity_id = Digest32::new(*pending.identity_id());
    let request_id = Digest32::new(*pending.request_id());
    let device_public_key = SigningKey::from_bytes(pending.device_seed())
        .verifying_key()
        .to_bytes();
    let device_key_id = key_id(identity_id, &device_public_key);
    let metadata = response.metadata();
    if parse_lower_digest(&metadata.identity_id)? != identity_id
        || parse_lower_digest(&metadata.request_id)? != request_id
        || parse_lower_digest(&metadata.device_key_id)? != device_key_id
        || decode_lower_hex::<32>(&metadata.device_public_key_hex)? != device_public_key
    {
        return Err(ClientError::PairingResponseMismatch);
    }
    let delegation_event_id = parse_lower_digest(&metadata.delegation_event_id)?;
    let response_labels: Vec<String> = (0..response.events.len())
        .map(|index| format!("pairing-completion-{index}"))
        .collect();
    let response_inputs: Vec<_> = response
        .events
        .iter()
        .zip(&response_labels)
        .map(|(event, label)| EvidenceInput {
            label,
            bytes: event.bytes.as_slice(),
        })
        .collect();
    let events = merge_evidence(pending.continuity_events(), &response_inputs)?;
    let reconstruction = reconstruct(&events)?;
    let identity = reconstruction
        .identities
        .iter()
        .find(|candidate| candidate.identity_id == identity_id)
        .ok_or(ClientError::PairingCompletionRejected)?;
    let device = identity
        .devices
        .iter()
        .find(|device| {
            device.delegation_event_id == delegation_event_id
                && device.key_id == device_key_id
                && device.public_key == device_public_key
        })
        .ok_or(ClientError::PairingCompletionRejected)?;
    if identity.status != Core01SubjectStatus::Settled
        || device.authority_status != Core01SubjectStatus::Settled
        || !device.authoritative
        || device.revoked
    {
        return Err(ClientError::PairingCompletionRejected);
    }
    let plaintext = Plaintext::new(
        identity_id.into_bytes(),
        vec![KeySecret::new(
            device_key_id.into_bytes(),
            KeyRole::Device,
            *pending.device_seed(),
            Some(delegation_event_id.into_bytes()),
        )],
        events,
    )
    .map_err(|_| ClientError::PairingCompletionRejected)?;
    let snapshot = snapshot(identity, &reconstruction, &plaintext);
    let sealed_vault = seal(&plaintext, &credential, KdfParams::PROFILE_FLOOR)
        .map_err(|_| ClientError::PairingCompletionRejected)?;
    Ok(CompletedDevicePairing {
        sealed_vault: Zeroizing::new(sealed_vault),
        snapshot,
    })
}

/// Opens one encrypted vault and reconstructs only caller-supplied exact
/// continuity. Provider rows, domains, directory results, and UI cache state
/// are never accepted as identity or authority inputs.
pub fn open_session(
    vault_container: &[u8],
    mut credential_bytes: Vec<u8>,
    additional_evidence: &[EvidenceInput<'_>],
) -> Result<ClientSession, ClientError> {
    let original_vault_sha256 = sha256(vault_container);
    let credential = match Credential::new(std::mem::take(&mut credential_bytes)) {
        Ok(value) => value,
        Err(_) => {
            credential_bytes.zeroize();
            return Err(ClientError::VaultRejected);
        }
    };
    let plaintext = open(vault_container, &credential).map_err(|_| ClientError::VaultRejected)?;
    let continuity_events = merge_evidence(plaintext.continuity_events(), additional_evidence)?;
    let reconstruction = reconstruct(&continuity_events)?;
    let identity_id = Digest32::new(*plaintext.identity_id());
    let identity = reconstruction
        .identities
        .iter()
        .find(|candidate| candidate.identity_id == identity_id)
        .ok_or(ClientError::IdentityAbsent)?;
    let snapshot = snapshot(identity, &reconstruction, &plaintext);
    let revision = session_revision(original_vault_sha256, &continuity_events);
    Ok(ClientSession {
        plaintext,
        credential,
        continuity_events,
        reconstruction,
        snapshot,
        original_vault_sha256,
        revision,
    })
}

pub fn client_capabilities() -> Vec<ClientCapability> {
    use CapabilityState::{Available, SyntheticOnly};
    vec![
        ClientCapability {
            id: "identity.recover",
            label: "Recover identity",
            state: Available,
        },
        ClientCapability {
            id: "identity.create",
            label: "Create identity",
            state: Available,
        },
        ClientCapability {
            id: "device.list",
            label: "Inspect devices",
            state: Available,
        },
        ClientCapability {
            id: "device.pair",
            label: "Link a distinct device",
            state: Available,
        },
        ClientCapability {
            id: "device.revoke",
            label: "Revoke a device",
            state: Available,
        },
        ClientCapability {
            id: "profile.update",
            label: "Update profile",
            state: Available,
        },
        ClientCapability {
            id: "content.publish",
            label: "Sign and queue public text or PNG image",
            state: Available,
        },
        ClientCapability {
            id: "community.invitation.accept",
            label: "Join a community",
            state: SyntheticOnly {
                reason_code: "preview_participation_semantics_on_hold",
            },
        },
        ClientCapability {
            id: "community.feed",
            label: "Chronological community feed",
            state: Available,
        },
        ClientCapability {
            id: "sync.offline_queue",
            label: "Offline queue",
            state: Available,
        },
        ClientCapability {
            id: "provider.switch",
            label: "Switch one reviewed local provider target",
            state: Available,
        },
        ClientCapability {
            id: "continuity.export",
            label: "Export public continuity",
            state: Available,
        },
    ]
}

fn sha256(bytes: &[u8]) -> Digest32 {
    Digest32::new(Sha256::digest(bytes).into())
}

fn digest_parts(parts: &[&[u8]]) -> Digest32 {
    let mut digest = Sha256::new();
    for part in parts {
        digest.update(part);
    }
    Digest32::new(digest.finalize().into())
}

fn verify_device_pairing_request(
    request: &DevicePairingRequest,
) -> Result<VerifiedDevicePairingRequest, ClientError> {
    let encoded = serde_json::to_vec(request).map_err(|_| ClientError::PairingRequestRejected)?;
    if encoded.len() > MAX_PAIRING_JSON_BYTES
        || request.schema_version != PAIRING_REQUEST_SCHEMA
        || request.status != PAIRING_STATUS
        || request.warning != PAIRING_REQUEST_WARNING
        || request.body.scope.is_some()
        || request.body.expires_at_ms.is_some()
        || request.body.permitted_event_kinds
            != DEVICE_PERMITTED_KINDS
                .iter()
                .map(ToString::to_string)
                .collect::<Vec<_>>()
    {
        return Err(ClientError::PairingRequestRejected);
    }
    let identity_id = parse_lower_digest(&request.body.identity_id)?;
    let device_key_id = parse_lower_digest(&request.body.device_key_id)?;
    let request_id = parse_lower_digest(&request.request_id)?;
    let device_public_key = decode_lower_hex::<32>(&request.body.device_public_key_hex)?;
    let _request_nonce = decode_lower_hex::<32>(&request.body.request_nonce_hex)?;
    VerifyingKey::from_bytes(&device_public_key)
        .map_err(|_| ClientError::PairingRequestRejected)?;
    if key_id(identity_id, &device_public_key) != device_key_id {
        return Err(ClientError::PairingRequestRejected);
    }
    let body_bytes =
        serde_json::to_vec(&request.body).map_err(|_| ClientError::PairingRequestRejected)?;
    let mut expected_payload =
        Vec::with_capacity(PAIRING_REQUEST_SIGNATURE_DOMAIN.len() + body_bytes.len());
    expected_payload.extend_from_slice(PAIRING_REQUEST_SIGNATURE_DOMAIN);
    expected_payload.extend_from_slice(&body_bytes);
    let signed_payload = decode_lower_hex_vec(&request.signed_payload_hex)?;
    if signed_payload != expected_payload {
        return Err(ClientError::PairingRequestRejected);
    }
    let signature_bytes = decode_lower_hex::<64>(&request.signature_hex)?;
    VerifyingKey::from_bytes(&device_public_key)
        .map_err(|_| ClientError::PairingRequestRejected)?
        .verify_strict(&expected_payload, &Signature::from_bytes(&signature_bytes))
        .map_err(|_| ClientError::PairingRequestRejected)?;
    if digest_parts(&[
        PAIRING_REQUEST_ID_DOMAIN,
        expected_payload.as_slice(),
        signature_bytes.as_slice(),
    ]) != request_id
    {
        return Err(ClientError::PairingRequestRejected);
    }
    Ok(VerifiedDevicePairingRequest {
        identity_id,
        device_public_key,
        device_key_id,
        request_id,
        permitted_event_kinds: request.body.permitted_event_kinds.clone(),
    })
}

fn validate_pairing_response_metadata(
    metadata: &DevicePairingResponseMetadata,
) -> Result<(), ClientError> {
    let encoded = serde_json::to_vec(metadata).map_err(|_| ClientError::PairingResponseRejected)?;
    if encoded.len() > MAX_PAIRING_JSON_BYTES
        || metadata.schema_version != PAIRING_RESPONSE_SCHEMA
        || metadata.status != PAIRING_STATUS
        || metadata.warning != PAIRING_RESPONSE_WARNING
    {
        return Err(ClientError::PairingResponseRejected);
    }
    let identity_id = parse_lower_digest(&metadata.identity_id)
        .map_err(|_| ClientError::PairingResponseRejected)?;
    let device_key_id = parse_lower_digest(&metadata.device_key_id)
        .map_err(|_| ClientError::PairingResponseRejected)?;
    let delegation_event_id = parse_lower_digest(&metadata.delegation_event_id)
        .map_err(|_| ClientError::PairingResponseRejected)?;
    parse_lower_digest(&metadata.request_id).map_err(|_| ClientError::PairingResponseRejected)?;
    let public_key = decode_lower_hex::<32>(&metadata.device_public_key_hex)
        .map_err(|_| ClientError::PairingResponseRejected)?;
    VerifyingKey::from_bytes(&public_key).map_err(|_| ClientError::PairingResponseRejected)?;
    if key_id(identity_id, &public_key) != device_key_id
        || metadata.delegation_path != format!("events/{delegation_event_id}.cbor")
    {
        return Err(ClientError::PairingResponseRejected);
    }
    Ok(())
}

fn pairing_public_events(
    events: &[Vec<u8>],
    reconstruction: &Core01Reconstruction,
) -> Result<Vec<DevicePairingPublicEvent>, ClientError> {
    events
        .iter()
        .map(|bytes| {
            let event_id = event_id_from_complete_bytes(bytes).ok_or(ClientError::InvalidEvent)?;
            let result = reconstruction
                .event_results
                .iter()
                .find(|result| result.event_id == Some(event_id))
                .ok_or(ClientError::InvalidEvent)?;
            let kind = result.kind.clone().ok_or(ClientError::InvalidEvent)?;
            Ok(DevicePairingPublicEvent {
                kind,
                event_id: event_id.to_string(),
                predecessor_event_id: result.signer_previous.map(|value| value.to_string()),
                bytes: bytes.clone(),
            })
        })
        .collect()
}

fn parse_lower_digest(value: &str) -> Result<Digest32, ClientError> {
    decode_lower_hex::<32>(value).map(Digest32::new)
}

fn decode_lower_hex<const N: usize>(value: &str) -> Result<[u8; N], ClientError> {
    if value.len() != N.saturating_mul(2) {
        return Err(ClientError::PairingRequestRejected);
    }
    let mut output = [0_u8; N];
    for (index, pair) in value.as_bytes().chunks_exact(2).enumerate() {
        let high = lower_hex_nibble(pair[0]).ok_or(ClientError::PairingRequestRejected)?;
        let low = lower_hex_nibble(pair[1]).ok_or(ClientError::PairingRequestRejected)?;
        output[index] = (high << 4) | low;
    }
    Ok(output)
}

fn decode_lower_hex_vec(value: &str) -> Result<Vec<u8>, ClientError> {
    if value.len() % 2 != 0 || value.len() > MAX_PAIRING_JSON_BYTES.saturating_mul(2) {
        return Err(ClientError::PairingRequestRejected);
    }
    value
        .as_bytes()
        .chunks_exact(2)
        .map(|pair| {
            let high = lower_hex_nibble(pair[0]).ok_or(ClientError::PairingRequestRejected)?;
            let low = lower_hex_nibble(pair[1]).ok_or(ClientError::PairingRequestRejected)?;
            Ok((high << 4) | low)
        })
        .collect()
}

const fn lower_hex_nibble(byte: u8) -> Option<u8> {
    match byte {
        b'0'..=b'9' => Some(byte - b'0'),
        b'a'..=b'f' => Some(byte - b'a' + 10),
        _ => None,
    }
}

fn session_revision(vault_sha256: Digest32, events: &[Vec<u8>]) -> Digest32 {
    let mut digest = Sha256::new();
    digest.update(CLIENT_SESSION_REVISION_DOMAIN);
    digest.update(vault_sha256.as_bytes());
    digest.update((events.len() as u64).to_be_bytes());
    for event in events {
        digest.update((event.len() as u64).to_be_bytes());
        digest.update(event);
    }
    Digest32::new(digest.finalize().into())
}

fn clone_keys(keys: &[KeySecret]) -> Vec<KeySecret> {
    keys.iter()
        .map(|secret| {
            KeySecret::new(
                *secret.key_id(),
                secret.role(),
                *secret.seed(),
                secret.delegation_event_id().copied(),
            )
        })
        .collect()
}

fn merge_evidence(
    vault_events: &[Vec<u8>],
    additional: &[EvidenceInput<'_>],
) -> Result<Vec<Vec<u8>>, ClientError> {
    if vault_events.len().saturating_add(additional.len()) > MAX_EVENTS {
        return Err(ClientError::EvidenceBounds);
    }
    let mut by_id: BTreeMap<Digest32, Vec<u8>> = BTreeMap::new();
    let mut order = Vec::new();
    for bytes in vault_events {
        admit_event(bytes, &mut by_id, &mut order)?;
    }
    for input in additional {
        if input.label.is_empty()
            || input.label.len() > 128
            || input.bytes.is_empty()
            || input.bytes.len() > MAX_EVIDENCE_EVENT_BYTES
        {
            return Err(ClientError::EvidenceBounds);
        }
        admit_event(input.bytes, &mut by_id, &mut order)?;
    }
    order
        .into_iter()
        .map(|event_id| by_id.remove(&event_id).ok_or(ClientError::InvalidEvent))
        .collect()
}

fn admit_event(
    bytes: &[u8],
    by_id: &mut BTreeMap<Digest32, Vec<u8>>,
    order: &mut Vec<Digest32>,
) -> Result<(), ClientError> {
    if bytes.is_empty() || bytes.len() > MAX_EVIDENCE_EVENT_BYTES {
        return Err(ClientError::EvidenceBounds);
    }
    let event_id = event_id_from_complete_bytes(bytes).ok_or(ClientError::InvalidEvent)?;
    if let Some(existing) = by_id.get(&event_id) {
        if existing != bytes {
            return Err(ClientError::EventIdCollision);
        }
        return Ok(());
    }
    by_id.insert(event_id, bytes.to_vec());
    order.push(event_id);
    Ok(())
}

fn reconstruct(events: &[Vec<u8>]) -> Result<Core01Reconstruction, ClientError> {
    let labels: Vec<String> = (0..events.len())
        .map(|index| format!("client-engine-{index}"))
        .collect();
    let evidence: Vec<_> = events
        .iter()
        .zip(&labels)
        .map(|(bytes, label)| Core01Evidence { label, bytes })
        .collect();
    reconstruct_core_0_1(&evidence, &[], &[]).map_err(|_| ClientError::ReconstructionRejected)
}

fn snapshot(
    identity: &Core01IdentityProjection,
    reconstruction: &Core01Reconstruction,
    plaintext: &Plaintext,
) -> ClientSnapshot {
    let local_keys: BTreeSet<Digest32> = plaintext
        .keys()
        .iter()
        .filter(|key| key.role() == KeyRole::Device)
        .map(|key| Digest32::new(*key.key_id()))
        .collect();
    let devices = identity
        .devices
        .iter()
        .map(|device| DeviceSnapshot {
            delegation_event_id: device.delegation_event_id.to_string(),
            key_id: device.key_id.to_string(),
            public_key_hex: hex_bytes(&device.public_key),
            permitted_event_kinds: device.permitted_kinds.clone(),
            scope: device.scope.map(|value| value.to_string()),
            expires_at_ms: device.expires_at_ms,
            state: device_state(
                device.authority_status,
                device.authoritative,
                device.revoked,
            ),
            authoritative: device.authoritative && !device.revoked,
            revoked: device.revoked,
            secret_present_on_this_installation: local_keys.contains(&device.key_id),
            accepted_head: device.accepted_head.map(|value| value.to_string()),
            observed_heads: device
                .observed_head_event_ids
                .iter()
                .map(ToString::to_string)
                .collect(),
        })
        .collect();
    let records = identity
        .records
        .iter()
        .map(|record| RecordSnapshot {
            record_key: record.record_key.to_string(),
            state: diagnostic_state(record.status),
            current_publication: record.current_publication.map(|value| value.to_string()),
            retraction_event_id: record.retraction_event_id.map(|value| value.to_string()),
            publications: record
                .publications
                .iter()
                .map(|publication| PublicationSnapshot {
                    event_id: publication.event_id.to_string(),
                    text: publication.text.clone(),
                    image_manifests: publication
                        .image_manifests
                        .iter()
                        .map(ToString::to_string)
                        .collect(),
                })
                .collect(),
            missing_dependencies: record
                .missing_dependencies
                .iter()
                .map(ToString::to_string)
                .collect(),
        })
        .collect();
    ClientSnapshot {
        schema_version: CLIENT_ENGINE_SCHEMA,
        identity_id: identity.identity_id.to_string(),
        root_secret_present_on_this_installation: plaintext
            .keys()
            .iter()
            .any(|key| key.role() == KeyRole::Root),
        reconstruction_state: diagnostic_state(reconstruction.status),
        evidence_event_count: reconstruction.evidence_event_ids.len(),
        profile: ProfileSnapshot {
            state: diagnostic_state(identity.profile.status),
            event_id: identity.profile.event_id.map(|value| value.to_string()),
            display_name: identity.profile.display_name.clone(),
            biography: identity.profile.biography.clone(),
            avatar_manifest: identity
                .profile
                .avatar_manifest
                .map(|value| value.to_string()),
        },
        devices,
        records,
        capabilities: client_capabilities(),
        operation_limitations: reconstruction.operation_limitations.clone(),
    }
}

fn device_state(
    status: Core01SubjectStatus,
    authoritative: bool,
    revoked: bool,
) -> DiagnosticState {
    if status == Core01SubjectStatus::Conflicting {
        return DiagnosticState::Conflicting;
    }
    if status == Core01SubjectStatus::Unsupported {
        return DiagnosticState::Unsupported;
    }
    if status == Core01SubjectStatus::Unverified {
        return DiagnosticState::Unverified;
    }
    if revoked || !authoritative {
        return DiagnosticState::ValidNonAuthoritative;
    }
    DiagnosticState::AuthoritativeWithinScope
}

fn diagnostic_state(status: Core01SubjectStatus) -> DiagnosticState {
    match status {
        Core01SubjectStatus::Settled => DiagnosticState::AuthoritativeWithinScope,
        Core01SubjectStatus::Conflicting => DiagnosticState::Conflicting,
        Core01SubjectStatus::Unsupported => DiagnosticState::Unsupported,
        Core01SubjectStatus::Unverified => DiagnosticState::Unverified,
        Core01SubjectStatus::Absent => DiagnosticState::Unobserved,
        Core01SubjectStatus::Retracted => DiagnosticState::ValidNonAuthoritative,
    }
}

fn hex_bytes(bytes: &[u8]) -> String {
    const TABLE: &[u8; 16] = b"0123456789abcdef";
    let mut output = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        output.push(TABLE[(byte >> 4) as usize] as char);
        output.push(TABLE[(byte & 0x0f) as usize] as char);
    }
    output
}

#[cfg(test)]
mod tests {
    use super::*;
    use ion_core::{
        Core00DelegationDraft, create_core_0_0_delegation, create_core_0_0_identity,
        identity_id_from_genesis, key_id,
    };
    use ion_vault::{KdfParams, KeySecret, seal};

    fn fixture() -> (Vec<u8>, Vec<u8>, Digest32, Digest32) {
        let root_seed = [0x11; 32];
        let device_seed = [0x22; 32];
        let genesis = create_core_0_0_identity(&root_seed, &[0x33; 32]).expect("genesis");
        let identity_id = identity_id_from_genesis(genesis.event_id);
        let root_key_id = key_id(
            identity_id,
            &SigningKey::from_bytes(&root_seed)
                .verifying_key()
                .to_bytes(),
        );
        let device_public = SigningKey::from_bytes(&device_seed)
            .verifying_key()
            .to_bytes();
        let device_key_id = key_id(identity_id, &device_public);
        let delegation = create_core_0_0_delegation(
            &Core00DelegationDraft {
                issuer_identity: identity_id,
                root_key_ref: root_key_id,
                signer_sequence: 1,
                signer_previous: genesis.event_id,
                authored_at_ms: 1,
                device_public_key: device_public,
                permitted_event_kinds: vec![
                    "content.image.manifest".to_owned(),
                    "content.text.publish".to_owned(),
                    "profile.update".to_owned(),
                ],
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
        let credential = b"test-only credential".to_vec();
        let container = seal(
            &plaintext,
            &Credential::new(credential.clone()).expect("credential"),
            KdfParams::PROFILE_FLOOR,
        )
        .expect("seal");
        (container, credential, identity_id, device_key_id)
    }

    fn source_png(include_text_metadata: bool, animated: bool) -> Vec<u8> {
        let mut bytes = Vec::new();
        {
            let mut encoder = png::Encoder::new(&mut bytes, 2, 1);
            encoder.set_color(png::ColorType::Rgb);
            encoder.set_depth(png::BitDepth::Eight);
            if include_text_metadata {
                encoder
                    .add_text_chunk("Comment".to_owned(), "must disappear".to_owned())
                    .expect("text chunk");
            }
            if animated {
                encoder.set_animated(1, 0).expect("APNG control");
            }
            let mut writer = encoder.write_header().expect("PNG header");
            writer
                .write_image_data(&[255, 0, 0, 0, 96, 255])
                .expect("PNG pixels");
        }
        bytes
    }

    fn png_chunk_types(bytes: &[u8]) -> Vec<[u8; 4]> {
        let mut offset = PNG_SIGNATURE.len();
        let mut types = Vec::new();
        while offset < bytes.len() {
            let length = u32::from_be_bytes(bytes[offset..offset + 4].try_into().unwrap()) as usize;
            types.push(bytes[offset + 4..offset + 8].try_into().unwrap());
            offset += 12 + length;
        }
        types
    }

    fn mutate_first_idat_byte(bytes: &mut [u8]) {
        let mut offset = PNG_SIGNATURE.len();
        loop {
            let length = u32::from_be_bytes(bytes[offset..offset + 4].try_into().unwrap()) as usize;
            if &bytes[offset + 4..offset + 8] == b"IDAT" && length > 0 {
                bytes[offset + 8] ^= 1;
                return;
            }
            offset += 12 + length;
        }
    }

    fn repair_ihdr_crc(bytes: &mut [u8]) {
        let mut crc = crc32fast::Hasher::new();
        crc.update(&bytes[12..16]);
        crc.update(&bytes[16..29]);
        bytes[29..33].copy_from_slice(&crc.finalize().to_be_bytes());
    }

    #[test]
    fn reviewed_identity_creation_builds_a_settled_secret_free_portable_vault() {
        let credential = b"new-identity-test-credential".to_vec();
        let prepared = prepare_identity_creation(7).expect("prepare identity");
        assert_eq!(prepared.review().kind, "key.delegate");
        assert_eq!(prepared.review().impact, 1);
        assert_eq!(prepared.review().signer_sequence, 1);
        assert_eq!(prepared.review().permitted_event_kinds.len(), 5);
        assert!(!prepared.review().payload_hex.is_empty());
        assert!(!prepared.review().signature_structure_hex.is_empty());
        let summary_id = prepared.review().summary_id;

        let created = confirm_identity_creation(prepared, summary_id, credential.clone())
            .expect("confirm identity");
        assert_eq!(created.snapshot().evidence_event_count, 2);
        assert_eq!(
            created.snapshot().reconstruction_state,
            DiagnosticState::AuthoritativeWithinScope
        );
        assert_eq!(
            created.snapshot().profile.state,
            DiagnosticState::Unobserved
        );
        assert_eq!(created.snapshot().devices.len(), 1);
        assert!(created.snapshot().root_secret_present_on_this_installation);
        assert!(created.snapshot().devices[0].authoritative);
        assert!(created.snapshot().devices[0].secret_present_on_this_installation);
        assert!(matches!(
            created
                .snapshot()
                .capabilities
                .iter()
                .find(|capability| capability.id == "identity.create")
                .map(|capability| &capability.state),
            Some(CapabilityState::Available)
        ));
        let snapshot_json = serde_json::to_string(created.snapshot()).expect("snapshot");
        assert!(!snapshot_json.contains("new-identity-test-credential"));

        let reopened = open_session(created.sealed_vault_bytes(), credential, &[])
            .expect("open created vault");
        assert_eq!(reopened.snapshot(), created.snapshot());
        assert_eq!(reopened.locally_held_key_count(), 2);
    }

    #[test]
    fn capability_registry_exposes_feed_offline_queue_and_bounded_provider_switching() {
        let capabilities = client_capabilities();
        for available_id in ["community.feed", "sync.offline_queue", "provider.switch"] {
            assert!(matches!(
                capabilities
                    .iter()
                    .find(|capability| capability.id == available_id)
                    .map(|capability| &capability.state),
                Some(CapabilityState::Available)
            ));
        }
    }

    #[test]
    fn signing_registry_is_exhaustive_and_rejects_impact_or_kind_downgrade() {
        let registry = client_signing_operation_registry();
        assert_eq!(registry.len(), ClientSigningOperation::ALL.len());
        assert_eq!(
            registry
                .iter()
                .map(|descriptor| descriptor.operation)
                .collect::<BTreeSet<_>>(),
            ClientSigningOperation::ALL.into_iter().collect()
        );

        let high_impact: BTreeSet<_> = registry
            .iter()
            .filter(|descriptor| {
                descriptor.class == ClientSigningClass::HighImpactAuthorityChanging
            })
            .map(|descriptor| descriptor.operation)
            .collect();
        assert_eq!(
            high_impact,
            [
                ClientSigningOperation::InitialDeviceDelegation,
                ClientSigningOperation::PairingApprovalDelegation,
                ClientSigningOperation::DeviceRevocation,
            ]
            .into_iter()
            .collect()
        );
        assert_eq!(
            client_signing_operation_descriptor(ClientSigningOperation::IdentityGenesis).class,
            ClientSigningClass::SelfCertifyingOrigin
        );
        assert_eq!(
            client_signing_operation_descriptor(ClientSigningOperation::PairingPossessionProof)
                .class,
            ClientSigningClass::ProofOnly
        );
        assert_eq!(
            UNEXPOSED_CORE_HIGH_IMPACT_SIGNING_KINDS,
            ["content.retract", "key.rotate", "software.release"]
        );

        for descriptor in registry {
            match descriptor.control {
                ClientSigningControl::ExactSummaryIdConfirmation => {
                    let kind = descriptor.core_kind.expect("confirmed Core kind");
                    let impact = descriptor.core_impact.expect("confirmed Core impact");
                    assert_eq!(
                        validate_confirmation_classification(descriptor.operation, kind, impact),
                        Ok(())
                    );
                    assert_eq!(
                        validate_confirmation_classification(
                            descriptor.operation,
                            kind,
                            impact ^ 1
                        ),
                        Err(ClientError::SigningReviewContractRejected)
                    );
                    assert_eq!(
                        validate_confirmation_classification(
                            descriptor.operation,
                            "unknown.operation",
                            impact
                        ),
                        Err(ClientError::SigningReviewContractRejected)
                    );
                    assert_eq!(
                        validate_confirmation_classification(descriptor.operation, kind, 2),
                        Err(ClientError::SigningReviewContractRejected)
                    );
                }
                ClientSigningControl::OpaquePreparatorySignature => {
                    assert_eq!(
                        validate_opaque_preparatory_signing_operation(
                            descriptor.operation,
                            descriptor.core_kind,
                            descriptor.core_impact,
                        ),
                        Ok(())
                    );
                    assert_eq!(
                        validate_confirmation_classification(
                            descriptor.operation,
                            descriptor.core_kind.unwrap_or("pairing.possession"),
                            descriptor.core_impact.unwrap_or(0),
                        ),
                        Err(ClientError::SigningReviewContractRejected)
                    );
                }
            }
        }
    }

    #[test]
    fn production_signing_seams_remain_closed_and_registered() {
        let production_source = include_str!("lib.rs")
            .split("#[cfg(test)]")
            .next()
            .expect("production source");
        assert_eq!(
            production_source
                .matches("create_core_0_0_identity(")
                .count(),
            1
        );
        assert_eq!(
            production_source
                .matches("sign_prepared_core_0_0_delegation(")
                .count(),
            2
        );
        assert_eq!(
            production_source
                .matches("sign_prepared_core_0_1_event(")
                .count(),
            5
        );
        assert_eq!(
            production_source.matches(".sign(&signed_payload)").count(),
            1
        );
        assert!(!production_source.contains("create_core_0_0_delegation("));
        assert!(!production_source.contains("sign_core_0_1_event("));
    }

    #[test]
    fn centralized_confirmation_preconditions_refuse_stale_or_wrong_review_without_a_key() {
        let wrong = Digest32::new([0_u8; 32]);
        let initial = prepare_identity_creation(7).expect("prepare identity");
        assert_ne!(initial.review().summary_id, wrong);
        assert_eq!(
            validate_core_0_0_confirmation(
                initial.operation(),
                &initial.prepared_delegation,
                Some((Digest32::new([1_u8; 32]), Digest32::new([2_u8; 32]))),
                initial.review().summary_id,
            ),
            Err(ClientError::StalePreparedState)
        );
        assert_eq!(
            validate_core_0_0_confirmation(
                initial.operation(),
                &initial.prepared_delegation,
                None,
                wrong,
            ),
            Err(ClientError::ReviewConfirmationMismatch)
        );

        let (container, credential, _, _) = fixture();
        let session = open_session(&container, credential, &[]).expect("open session");
        let profile = session
            .prepare_profile_update("Review gate".to_owned(), None, 2)
            .expect("prepare profile");
        assert_ne!(profile.review().summary_id, wrong);
        assert_eq!(
            validate_core_0_1_confirmation(
                profile.operation(),
                &profile.prepared_event,
                Digest32::new([1_u8; 32]),
                Digest32::new([2_u8; 32]),
                profile.review().summary_id,
            ),
            Err(ClientError::StalePreparedState)
        );
        assert_eq!(
            validate_core_0_1_confirmation(
                profile.operation(),
                &profile.prepared_event,
                profile.session_revision,
                profile.session_revision,
                wrong,
            ),
            Err(ClientError::ReviewConfirmationMismatch)
        );
    }

    #[test]
    fn wrong_identity_confirmation_returns_no_sealed_artifact() {
        let prepared = prepare_identity_creation(7).expect("prepare identity");
        let wrong_summary_id = Digest32::new([0_u8; 32]);
        assert_ne!(prepared.review().summary_id, wrong_summary_id);

        let error = confirm_identity_creation(
            prepared,
            wrong_summary_id,
            b"unused-on-review-mismatch".to_vec(),
        )
        .err()
        .expect("wrong review must not create a vault");
        assert_eq!(error, ClientError::ReviewConfirmationMismatch);
    }

    #[test]
    fn session_snapshot_is_secret_free_and_reports_local_device() {
        let (container, credential, identity_id, device_key_id) = fixture();
        let session = open_session(&container, credential, &[]).expect("open session");
        assert_eq!(session.snapshot().identity_id, identity_id.to_string());
        assert_eq!(session.snapshot().devices.len(), 1);
        assert_eq!(
            session.snapshot().devices[0].key_id,
            device_key_id.to_string()
        );
        assert!(session.snapshot().devices[0].secret_present_on_this_installation);
        assert!(session.snapshot().root_secret_present_on_this_installation);
        let json = serde_json::to_string(session.snapshot()).expect("serialize snapshot");
        assert!(!json.contains(&"11".repeat(32)));
        assert!(!json.contains(&"22".repeat(32)));
        assert!(!json.contains("test-only credential"));
    }

    #[test]
    fn wrong_credential_is_not_a_diagnostic_oracle() {
        let (container, _, _, _) = fixture();
        let error = open_session(&container, b"wrong credential".to_vec(), &[])
            .err()
            .expect("must reject");
        assert_eq!(error, ClientError::VaultRejected);
    }

    #[test]
    fn duplicate_exact_continuity_is_idempotent() {
        let (container, credential, _, _) = fixture();
        let opened = open(&container, &Credential::new(credential.clone()).unwrap()).unwrap();
        let duplicate = EvidenceInput {
            label: "portable-copy",
            bytes: &opened.continuity_events()[0],
        };
        let session = open_session(&container, credential, &[duplicate]).expect("deduplicate");
        assert_eq!(session.snapshot().evidence_event_count, 2);
    }

    #[test]
    fn profile_prepare_exposes_review_without_mutating_session() {
        let (container, credential, _, _) = fixture();
        let session = open_session(&container, credential, &[]).expect("open session");
        let before_snapshot = session.snapshot().clone();
        let before_continuity = session.export_public_continuity();

        let prepared = session
            .prepare_profile_update(
                "Prepared name".to_owned(),
                Some("Prepared biography".to_owned()),
                2,
            )
            .expect("prepare profile");

        assert_eq!(prepared.review().kind, "profile.update");
        assert_eq!(prepared.review().impact, 0);
        assert!(!prepared.review().payload_hex.is_empty());
        assert!(!prepared.review().signature_structure_hex.is_empty());
        assert_eq!(prepared.semantics().expected_previous, None);
        assert_eq!(prepared.semantics().display_name, "Prepared name");
        assert_eq!(
            prepared.semantics().biography.as_deref(),
            Some("Prepared biography")
        );
        assert_eq!(prepared.semantics().avatar_manifest, None);
        assert_eq!(prepared.semantics().authored_at_ms, 2);
        assert_eq!(session.snapshot(), &before_snapshot);
        assert_eq!(session.export_public_continuity(), before_continuity);
    }

    #[test]
    fn conflicting_profile_status_rejects_before_preparation() {
        let (container, credential, _, _) = fixture();
        let mut session = open_session(&container, credential, &[]).expect("open session");
        let identity = session
            .reconstruction
            .identities
            .first_mut()
            .expect("fixture identity");
        assert_eq!(identity.status, Core01SubjectStatus::Settled);
        identity.profile.status = Core01SubjectStatus::Conflicting;
        let before_snapshot = session.snapshot().clone();
        let before_continuity = session.export_public_continuity();

        let error = session
            .prepare_profile_update("Must not prepare".to_owned(), None, 2)
            .err()
            .expect("conflicting profile must reject");
        assert_eq!(error, ClientError::ProfileStateNotUpdatable);
        assert_eq!(session.snapshot(), &before_snapshot);
        assert_eq!(session.export_public_continuity(), before_continuity);
    }

    #[test]
    fn wrong_profile_confirmation_returns_no_commit_or_session_mutation() {
        let (container, credential, _, _) = fixture();
        let session = open_session(&container, credential, &[]).expect("open session");
        let before_snapshot = session.snapshot().clone();
        let before_continuity = session.export_public_continuity();
        let prepared = session
            .prepare_profile_update("Confirmed only exactly".to_owned(), None, 2)
            .expect("prepare profile");
        let wrong_summary_id = Digest32::new([0_u8; 32]);
        assert_ne!(prepared.review().summary_id, wrong_summary_id);

        let error = session
            .confirm_profile_update(&prepared, wrong_summary_id)
            .err()
            .expect("wrong confirmation must not return a commit");
        assert_eq!(error, ClientError::ReviewConfirmationMismatch);
        assert_eq!(session.snapshot(), &before_snapshot);
        assert_eq!(session.export_public_continuity(), before_continuity);
    }

    #[test]
    fn exact_text_confirmation_reconstructs_and_reopens_the_same_public_bytes() {
        let (container, credential, _, _) = fixture();
        let session = open_session(&container, credential.clone(), &[]).expect("open session");
        let text = "A portable hello from Ion. \u{1f30f}".to_owned();
        let prepared = session
            .prepare_text_publication(text.clone(), 2)
            .expect("prepare text");
        assert_eq!(prepared.review().kind, "content.text.publish");
        assert_eq!(prepared.review().impact, 0);
        assert_eq!(prepared.text(), text);
        let record_key = prepared.record_key().to_string();
        let commit = session
            .confirm_text_publication(&prepared, prepared.review().summary_id)
            .expect("confirm text");
        let event_digest = commit.signed_event_id();
        let event_id = event_digest.to_string();
        let record = commit
            .resulting_snapshot()
            .records
            .iter()
            .find(|record| record.record_key == record_key)
            .expect("record snapshot");
        assert_eq!(
            record.current_publication.as_deref(),
            Some(event_id.as_str())
        );
        assert_eq!(record.publications.len(), 1);
        assert_eq!(record.publications[0].text, text);
        assert!(record.publications[0].image_manifests.is_empty());

        let replacement = commit
            .validate_for_application(&container)
            .expect("original vault digest matches");
        let reopened = open_session(replacement.replacement_vault_bytes(), credential, &[])
            .expect("open replacement");
        assert_eq!(reopened.snapshot(), replacement.resulting_snapshot());
        assert!(
            reopened
                .export_public_continuity()
                .iter()
                .any(|bytes| event_id_from_complete_bytes(bytes) == Some(event_digest))
        );
    }

    #[test]
    fn text_bounds_and_wrong_summary_fail_before_any_commit() {
        let (container, credential, _, _) = fixture();
        let session = open_session(&container, credential, &[]).expect("open session");
        assert_eq!(
            session
                .prepare_text_publication(String::new(), 2)
                .err()
                .expect("empty text must reject"),
            ClientError::PublicTextRejected
        );
        assert_eq!(
            session
                .prepare_text_publication("x".repeat(MAX_PUBLIC_TEXT_BYTES + 1), 2)
                .err()
                .expect("oversize text must reject"),
            ClientError::PublicTextRejected
        );

        let before_snapshot = session.snapshot().clone();
        let before_continuity = session.export_public_continuity();
        let prepared = session
            .prepare_text_publication("Review me exactly".to_owned(), 2)
            .expect("prepare text");
        let wrong = Digest32::new([0_u8; 32]);
        assert_ne!(prepared.review().summary_id, wrong);
        assert_eq!(
            session
                .confirm_text_publication(&prepared, wrong)
                .err()
                .expect("wrong summary must reject"),
            ClientError::ReviewConfirmationMismatch
        );
        assert_eq!(session.snapshot(), &before_snapshot);
        assert_eq!(session.export_public_continuity(), before_continuity);
    }

    #[test]
    fn image_flow_sanitizes_then_atomically_commits_exact_available_publication() {
        let (container, credential, identity_id, _) = fixture();
        let session = open_session(&container, credential.clone(), &[]).expect("open session");
        let source = source_png(true, false);
        assert!(png_chunk_types(&source).contains(b"tEXt"));

        let prepared = session
            .prepare_image_publication(
                &source,
                "A red square beside a blue square.".to_owned(),
                "Two colours, one portable record.".to_owned(),
                2,
                3,
            )
            .expect("prepare bounded image manifest");
        assert_eq!(prepared.manifest_review().kind, "content.image.manifest");
        assert_ne!(prepared.normalized_png_bytes(), source);
        assert_eq!(prepared.asset().media_type, IMAGE_MEDIA_TYPE);
        assert_eq!(prepared.asset().pixel_width, 2);
        assert_eq!(prepared.asset().pixel_height, 1);
        assert_eq!(
            prepared.asset().blob_length,
            prepared.normalized_png_bytes().len()
        );
        assert_eq!(
            prepared.asset().blob_digest,
            sha256(prepared.normalized_png_bytes()).to_string()
        );
        let normalized_chunks = png_chunk_types(prepared.normalized_png_bytes());
        assert_eq!(normalized_chunks.first(), Some(b"IHDR"));
        assert_eq!(normalized_chunks.last(), Some(b"IEND"));
        assert!(normalized_chunks.contains(b"IDAT"));
        assert!(
            normalized_chunks
                .iter()
                .all(|kind| matches!(kind, b"IHDR" | b"IDAT" | b"IEND"))
        );

        let prepared_text = session
            .confirm_image_manifest(&prepared, prepared.manifest_review().summary_id)
            .expect("confirm exact manifest review");
        assert_eq!(prepared_text.text_review().kind, "content.text.publish");
        assert_eq!(
            prepared_text.asset().blob_digest,
            prepared.asset().blob_digest
        );
        let manifest_event_id = prepared_text.manifest_event_id();
        let record_key = prepared_text.record_key();
        let commit = session
            .confirm_image_publication(&prepared_text, prepared_text.text_review().summary_id)
            .expect("confirm exact dependent text review");
        assert_eq!(commit.manifest_event_id(), manifest_event_id);
        assert_eq!(commit.record_key(), record_key);
        assert_eq!(
            event_id_from_complete_bytes(commit.manifest_event_bytes()),
            Some(commit.manifest_event_id())
        );
        assert_eq!(
            event_id_from_complete_bytes(commit.publication_event_bytes()),
            Some(commit.publication_event_id())
        );
        assert_eq!(
            verify_exact_provider_blob_retrieval(
                commit.normalized_png_bytes(),
                prepared.normalized_png_bytes(),
                parse_lower_digest(&commit.asset().blob_digest).expect("blob digest"),
            ),
            Ok(())
        );
        let record = commit
            .resulting_snapshot()
            .records
            .iter()
            .find(|candidate| candidate.record_key == record_key.to_string())
            .expect("image record");
        assert_eq!(
            record.current_publication.as_deref(),
            Some(commit.publication_event_id().to_string().as_str())
        );
        assert_eq!(record.publications.len(), 1);
        assert_eq!(
            record.publications[0].image_manifests,
            vec![manifest_event_id.to_string()]
        );

        let replacement = commit
            .validate_for_application(&container)
            .expect("validate whole image transaction");
        assert_eq!(
            replacement.resulting_snapshot().identity_id,
            identity_id.to_string()
        );
        assert_eq!(replacement.manifest_event_id(), manifest_event_id);
        let reopened = open_session(replacement.replacement_vault_bytes(), credential, &[])
            .expect("reopen two-event replacement");
        assert_eq!(reopened.snapshot(), replacement.resulting_snapshot());
        assert_eq!(reopened.snapshot().evidence_event_count, 4);
    }

    #[test]
    fn image_flow_rejects_blank_alt_wrong_reviews_and_stale_session() {
        let (container, credential, _, _) = fixture();
        let session = open_session(&container, credential.clone(), &[]).expect("open session");
        let source = source_png(false, false);
        assert_eq!(
            session
                .prepare_image_publication(&source, " \n\t".to_owned(), "text".to_owned(), 2, 3)
                .err()
                .expect("blank alt text rejects"),
            ClientError::ImageAltTextRejected
        );
        let prepared = session
            .prepare_image_publication(
                &source,
                "Two coloured pixels.".to_owned(),
                "Reviewed twice.".to_owned(),
                2,
                3,
            )
            .expect("prepare image");
        let wrong = Digest32::new([0_u8; 32]);
        assert_ne!(prepared.manifest_review().summary_id, wrong);
        assert_eq!(
            session
                .confirm_image_manifest(&prepared, wrong)
                .err()
                .expect("wrong manifest review rejects"),
            ClientError::ReviewConfirmationMismatch
        );
        let prepared_text = session
            .confirm_image_manifest(&prepared, prepared.manifest_review().summary_id)
            .expect("confirm manifest");
        assert_ne!(prepared_text.text_review().summary_id, wrong);
        assert_eq!(
            session
                .confirm_image_publication(&prepared_text, wrong)
                .err()
                .expect("wrong text review rejects"),
            ClientError::ReviewConfirmationMismatch
        );

        let ordinary = session
            .prepare_text_publication("Advance the session.".to_owned(), 4)
            .expect("prepare competing successor");
        let ordinary_commit = session
            .confirm_text_publication(&ordinary, ordinary.review().summary_id)
            .expect("confirm competing successor");
        let later_vault = ordinary_commit
            .validate_for_application(&container)
            .expect("validate later vault")
            .replacement_vault_bytes()
            .to_vec();
        let later = open_session(&later_vault, credential, &[]).expect("open later session");
        assert_eq!(
            later
                .confirm_image_manifest(&prepared, prepared.manifest_review().summary_id)
                .err()
                .expect("stale manifest stage rejects"),
            ClientError::StalePreparedState
        );
        assert_eq!(
            later
                .confirm_image_publication(&prepared_text, prepared_text.text_review().summary_id,)
                .err()
                .expect("stale text stage rejects"),
            ClientError::StalePreparedState
        );
    }

    #[test]
    fn decoded_rgb_expands_backwards_inside_one_rgba_bounded_allocation() {
        let mut pixels = Vec::with_capacity(12);
        pixels.extend_from_slice(&[1, 2, 3, 4, 5, 6, 7, 8, 9]);
        let allocation = pixels.as_ptr();
        let capacity = pixels.capacity();
        expand_decoded_to_rgba_in_place(&mut pixels, png::ColorType::Rgb, 3)
            .expect("in-place RGB expansion");
        assert_eq!(pixels.as_ptr(), allocation);
        assert_eq!(pixels.capacity(), capacity);
        assert_eq!(pixels, [1, 2, 3, 255, 4, 5, 6, 255, 7, 8, 9, 255]);

        let mut insufficient = Vec::from([1, 2, 3, 4, 5, 6]);
        assert!(insufficient.capacity() < 8);
        assert_eq!(
            expand_decoded_to_rgba_in_place(&mut insufficient, png::ColorType::Rgb, 2)
                .expect_err("a second allocation is not permitted"),
            ClientError::ImageNormalizationRejected
        );
    }

    #[test]
    fn hostile_png_crc_truncation_apng_and_bomb_dimensions_reject() {
        let valid = source_png(false, false);
        assert!(normalize_static_png(&valid).is_ok());

        let mut bad_crc = valid.clone();
        mutate_first_idat_byte(&mut bad_crc);
        assert_eq!(
            normalize_static_png(&bad_crc)
                .err()
                .expect("bad CRC rejects"),
            ClientError::ImageSourceRejected
        );
        let truncated = &valid[..valid.len() - 5];
        assert_eq!(
            normalize_static_png(truncated)
                .err()
                .expect("truncated IEND rejects"),
            ClientError::ImageSourceRejected
        );
        let mut trailing = valid.clone();
        trailing.push(0);
        assert_eq!(
            normalize_static_png(&trailing)
                .err()
                .expect("trailing byte rejects"),
            ClientError::ImageSourceRejected
        );
        assert_eq!(
            normalize_static_png(&source_png(false, true))
                .err()
                .expect("APNG rejects"),
            ClientError::ImageSourceRejected
        );
        assert_eq!(
            normalize_static_png(&vec![0_u8; MAX_IMAGE_SOURCE_BYTES + 1])
                .err()
                .expect("oversize source rejects"),
            ClientError::ImageSourceRejected
        );

        // Rewrite only the untrusted IHDR dimensions. The structural pre-pass
        // must refuse the allocation before CRC or decompression is attempted.
        let mut dimension_bomb = valid.clone();
        dimension_bomb[16..20].copy_from_slice(&(MAX_IMAGE_DIMENSION + 1).to_be_bytes());
        repair_ihdr_crc(&mut dimension_bomb);
        assert_eq!(
            normalize_static_png(&dimension_bomb)
                .err()
                .expect("dimension bomb rejects before decode"),
            ClientError::ImageBoundsRejected
        );
        let mut pixel_bomb = valid;
        pixel_bomb[16..20].copy_from_slice(&5_000_u32.to_be_bytes());
        pixel_bomb[20..24].copy_from_slice(&5_000_u32.to_be_bytes());
        repair_ihdr_crc(&mut pixel_bomb);
        assert_eq!(
            normalize_static_png(&pixel_bomb)
                .err()
                .expect("pixel bomb rejects before decode"),
            ClientError::ImageBoundsRejected
        );
    }

    #[test]
    fn normalized_blob_writer_and_exact_reconstruction_fail_closed_on_mutation() {
        let mut bounded = BoundedPngWriter { bytes: Vec::new() };
        bounded
            .write_all(&vec![0_u8; MAX_IMAGE_NORMALIZED_BYTES])
            .expect("exact output bound accepted");
        assert!(bounded.write_all(&[0]).is_err());
        assert_eq!(bounded.bytes.len(), MAX_IMAGE_NORMALIZED_BYTES);

        let (container, credential, identity_id, _) = fixture();
        let session = open_session(&container, credential, &[]).expect("open session");
        let prepared = session
            .prepare_image_publication(
                &source_png(false, false),
                "Two coloured pixels.".to_owned(),
                "Mutations must fail.".to_owned(),
                2,
                3,
            )
            .expect("prepare image");
        let prepared_text = session
            .confirm_image_manifest(&prepared, prepared.manifest_review().summary_id)
            .expect("confirm manifest");
        let mut mutated = NormalizedPng {
            bytes: prepared_text.normalized_png.bytes.clone(),
            digest: prepared_text.normalized_png.digest,
            width: prepared_text.normalized_png.width,
            height: prepared_text.normalized_png.height,
        };
        let mutation_index = mutated.bytes.len() / 2;
        mutated.bytes[mutation_index] ^= 1;
        let mut events = session.export_public_continuity();
        events.push(prepared_text.signed_manifest.bytes.clone());
        let reconstruction = reconstruct_with_png(&events, &mutated, prepared_text.asset())
            .expect("Core retains mismatched blob evidence");
        assert_eq!(
            verify_available_image(
                &reconstruction,
                identity_id,
                prepared_text.manifest_event_id(),
                &mutated,
                prepared_text.asset(),
            )
            .expect_err("mutated authored blob is not available"),
            ClientError::ResultingImagePublicationRejected
        );
        assert_eq!(
            verify_exact_provider_blob_retrieval(
                &mutated.bytes,
                prepared_text.normalized_png_bytes(),
                prepared_text.normalized_png.digest,
            )
            .expect_err("mutated provider retrieval rejects"),
            ClientError::ProviderBlobRetrievalRejected
        );
    }

    #[test]
    fn profile_prepare_requires_one_locally_held_active_device() {
        let (container, credential, _, _) = fixture();
        let opened = open(
            &container,
            &Credential::new(credential.clone()).expect("credential"),
        )
        .expect("open fixture");
        let root = opened
            .keys()
            .iter()
            .find(|secret| secret.role() == KeyRole::Root)
            .expect("root secret");
        let root_only = Plaintext::new(
            *opened.identity_id(),
            vec![KeySecret::new(
                *root.key_id(),
                root.role(),
                *root.seed(),
                None,
            )],
            opened.continuity_events().to_vec(),
        )
        .expect("root-only plaintext");
        let root_only_container = seal(
            &root_only,
            &Credential::new(credential.clone()).expect("credential"),
            KdfParams::PROFILE_FLOOR,
        )
        .expect("seal root-only vault");
        let session =
            open_session(&root_only_container, credential, &[]).expect("open root-only session");

        let error = session
            .prepare_profile_update("Must not sign".to_owned(), None, 2)
            .err()
            .expect("missing local device must reject");
        assert_eq!(error, ClientError::LocalAuthoritativeDeviceRequired);
    }

    #[test]
    fn exact_profile_confirmation_reconstructs_secret_free_replacement() {
        let (container, credential, identity_id, _) = fixture();
        let session = open_session(&container, credential.clone(), &[]).expect("open session");
        let before_snapshot = session.snapshot().clone();
        let prepared = session
            .prepare_profile_update(
                "Settled profile".to_owned(),
                Some("One shared engine.".to_owned()),
                2,
            )
            .expect("prepare profile");
        let commit = session
            .confirm_profile_update(&prepared, prepared.review().summary_id)
            .expect("confirm profile");

        assert_eq!(commit.expected_original_vault_sha256(), sha256(&container));
        assert_eq!(
            event_id_from_complete_bytes(commit.signed_event_bytes()),
            Some(commit.signed_event_id())
        );
        assert_eq!(
            commit.resulting_snapshot().identity_id,
            identity_id.to_string()
        );
        assert_eq!(
            commit.resulting_snapshot().profile.display_name.as_deref(),
            Some("Settled profile")
        );
        assert_eq!(
            commit.resulting_snapshot().profile.biography.as_deref(),
            Some("One shared engine.")
        );
        let signed_event_id = commit.signed_event_id().to_string();
        assert_eq!(
            commit.resulting_snapshot().profile.event_id.as_deref(),
            Some(signed_event_id.as_str())
        );
        assert_eq!(session.snapshot(), &before_snapshot);

        let replacement = commit
            .validate_for_application(&container)
            .expect("original vault digest matches");
        let reopened = open_session(replacement.replacement_vault_bytes(), credential, &[])
            .expect("open replacement vault");
        assert_eq!(reopened.snapshot(), replacement.resulting_snapshot());
        assert_eq!(reopened.snapshot().evidence_event_count, 3);
        let snapshot_json =
            serde_json::to_string(replacement.resulting_snapshot()).expect("snapshot");
        assert!(!snapshot_json.contains(&"11".repeat(32)));
        assert!(!snapshot_json.contains(&"22".repeat(32)));
        assert!(!snapshot_json.contains("test-only credential"));
    }

    #[test]
    fn changed_current_vault_rejects_and_consumes_the_commit() {
        let (container, credential, _, _) = fixture();
        let session = open_session(&container, credential, &[]).expect("open session");
        let prepared = session
            .prepare_profile_update("Never overwrite newer state".to_owned(), None, 2)
            .expect("prepare profile");
        let commit = session
            .confirm_profile_update(&prepared, prepared.review().summary_id)
            .expect("confirm profile");
        let mut changed_current = container.clone();
        changed_current[0] ^= 1;

        let error = commit
            .validate_for_application(&changed_current)
            .err()
            .expect("changed current vault must not release replacement bytes");
        assert_eq!(error, ClientError::StaleOriginalVault);
    }

    #[test]
    fn prepared_profile_rejects_a_later_session_revision() {
        let (container, credential, _, _) = fixture();
        let original =
            open_session(&container, credential.clone(), &[]).expect("open original session");
        let prepared = original
            .prepare_profile_update("First successor".to_owned(), None, 2)
            .expect("prepare profile");
        let first_commit = original
            .confirm_profile_update(&prepared, prepared.review().summary_id)
            .expect("first commit");
        let first_replacement = first_commit
            .validate_for_application(&container)
            .expect("original vault digest matches");
        let later = open_session(first_replacement.replacement_vault_bytes(), credential, &[])
            .expect("open later session");
        let later_snapshot = later.snapshot().clone();

        let error = later
            .confirm_profile_update(&prepared, prepared.review().summary_id)
            .err()
            .expect("stale preparation must not return a commit");
        assert_eq!(error, ClientError::StalePreparedState);
        assert_eq!(later.snapshot(), &later_snapshot);
    }

    #[test]
    fn distinct_device_pairing_confirms_exact_review_and_reopens_device_only_custody() {
        let (container, credential, identity_id, _) = fixture();
        let opened = open(
            &container,
            &Credential::new(credential.clone()).expect("credential"),
        )
        .expect("open fixture");
        let labels: Vec<String> = (0..opened.continuity_events().len())
            .map(|index| format!("public-{index}"))
            .collect();
        let public_evidence: Vec<_> = opened
            .continuity_events()
            .iter()
            .zip(&labels)
            .map(|(bytes, label)| EvidenceInput { label, bytes })
            .collect();
        let pending_credential = b"installation-b-pending-credential".to_vec();
        let pending =
            prepare_device_pairing(identity_id, &public_evidence, pending_credential.clone())
                .expect("prepare B");
        validate_device_pairing_request(pending.request()).expect("valid possession request");
        assert_eq!(pending.request().schema_version, PAIRING_REQUEST_SCHEMA);
        assert_eq!(pending.request().body.scope, None);
        assert_eq!(pending.request().body.expires_at_ms, None);
        let pending_container = pending.sealed_pending_bytes().to_vec();
        let request = pending.request().clone();
        let mut tampered_request = request.clone();
        let replacement_prefix = if tampered_request.signature_hex.starts_with("00") {
            "01"
        } else {
            "00"
        };
        tampered_request
            .signature_hex
            .replace_range(0..2, replacement_prefix);
        assert_eq!(
            validate_device_pairing_request(&tampered_request)
                .expect_err("tampered possession signature rejects"),
            ClientError::PairingRequestRejected
        );

        let a = open_session(&container, credential.clone(), &[]).expect("open A");
        let prepared = a
            .prepare_device_pairing_request(&request, 2)
            .expect("prepare exact delegation");
        assert_eq!(prepared.review().kind, "key.delegate");
        assert_eq!(prepared.review().impact, 1);
        let wrong_summary = Digest32::new([0_u8; 32]);
        assert_ne!(prepared.review().summary_id, wrong_summary);
        assert_eq!(
            a.confirm_device_pairing_request(&prepared, wrong_summary)
                .err()
                .expect("wrong confirmation rejects"),
            ClientError::ReviewConfirmationMismatch
        );
        let commit = a
            .confirm_device_pairing_request(&prepared, prepared.review().summary_id)
            .expect("confirm pairing");
        let replacement = commit
            .validate_for_application(&container)
            .expect("validate A replacement");
        assert_eq!(replacement.resulting_snapshot().devices.len(), 2);
        let a_reopened = open_session(
            replacement.replacement_vault_bytes(),
            credential.clone(),
            &[],
        )
        .expect("reopen A");
        assert_eq!(a_reopened.snapshot(), replacement.resulting_snapshot());
        assert_eq!(
            a_reopened
                .prepare_device_pairing_request(&request, 3)
                .err()
                .expect("consumed request cannot be delegated twice"),
            ClientError::PairingDeviceAlreadyDelegated
        );

        let response_event_bytes = replacement
            .response()
            .public_events()
            .iter()
            .map(|event| event.bytes.clone())
            .collect();
        let parsed_response = parse_device_pairing_response(
            replacement.response().metadata().clone(),
            response_event_bytes,
        )
        .expect("parse adapter response");
        let completed = complete_device_pairing(
            &pending_container,
            pending_credential.clone(),
            &parsed_response,
        )
        .expect("complete B");
        assert!(
            !completed
                .snapshot()
                .root_secret_present_on_this_installation
        );
        assert_eq!(completed.snapshot().devices.len(), 2);
        assert_eq!(
            completed
                .snapshot()
                .devices
                .iter()
                .filter(|device| device.secret_present_on_this_installation)
                .count(),
            1
        );
        let b_reopened = open_session(completed.sealed_vault_bytes(), pending_credential, &[])
            .expect("reopen B device-only vault");
        assert_eq!(b_reopened.snapshot(), completed.snapshot());
        assert_eq!(b_reopened.locally_held_key_count(), 1);

        let mut mismatched_metadata = parsed_response.metadata().clone();
        mismatched_metadata.request_id = "00".repeat(32);
        let mismatched_response = parse_device_pairing_response(
            mismatched_metadata,
            parsed_response
                .public_events()
                .iter()
                .map(|event| event.bytes.clone())
                .collect(),
        )
        .expect("public response can be parsed before pending binding");
        assert_eq!(
            complete_device_pairing(
                &pending_container,
                b"installation-b-pending-credential".to_vec(),
                &mismatched_response,
            )
            .err()
            .expect("request mismatch rejects"),
            ClientError::PairingResponseMismatch
        );
    }

    #[test]
    fn root_revocation_is_exact_and_refuses_unknown_already_revoked_or_last_device() {
        let (container, credential, identity_id, local_device_key_id) = fixture();
        let opened = open(
            &container,
            &Credential::new(credential.clone()).expect("credential"),
        )
        .expect("open fixture");
        let local_delegation_event_id = open_session(&container, credential.clone(), &[])
            .expect("open session")
            .reconstruction()
            .identities[0]
            .devices
            .iter()
            .find(|device| device.key_id == local_device_key_id)
            .expect("local device")
            .delegation_event_id;
        let labels: Vec<String> = (0..opened.continuity_events().len())
            .map(|index| format!("revoke-public-{index}"))
            .collect();
        let evidence: Vec<_> = opened
            .continuity_events()
            .iter()
            .zip(&labels)
            .map(|(bytes, label)| EvidenceInput { label, bytes })
            .collect();
        let b_credential = b"revocation-pairing-credential".to_vec();
        let pending =
            prepare_device_pairing(identity_id, &evidence, b_credential).expect("prepare B");
        let request = pending.request().clone();
        let a = open_session(&container, credential.clone(), &[]).expect("open A");
        let pairing = a
            .prepare_device_pairing_request(&request, 2)
            .expect("prepare delegation");
        let pairing_commit = a
            .confirm_device_pairing_request(&pairing, pairing.review().summary_id)
            .expect("confirm delegation");
        let paired = pairing_commit
            .validate_for_application(&container)
            .expect("validate paired A");
        let paired_container = paired.replacement_vault_bytes().to_vec();
        let paired_session =
            open_session(&paired_container, credential.clone(), &[]).expect("open paired A");

        let prepared = paired_session
            .prepare_device_revocation(local_delegation_event_id, 3)
            .expect("prepare local-device revocation while B remains active");
        assert_eq!(prepared.review().kind, "key.revoke");
        assert_eq!(prepared.review().impact, 1);
        assert_eq!(
            prepared.semantics().target_delegation_event_id,
            local_delegation_event_id
        );
        assert_eq!(
            prepared.semantics().target_device_key_id,
            local_device_key_id
        );
        assert_eq!(prepared.semantics().accepted_device_head, None);
        let wrong_summary = Digest32::new([0_u8; 32]);
        assert_eq!(
            paired_session
                .confirm_device_revocation(&prepared, wrong_summary)
                .err()
                .expect("wrong revocation confirmation rejects"),
            ClientError::ReviewConfirmationMismatch
        );
        let commit = paired_session
            .confirm_device_revocation(&prepared, prepared.review().summary_id)
            .expect("confirm revocation");
        let replacement = commit
            .validate_for_application(&paired_container)
            .expect("validate revocation replacement");
        let reopened = open_session(
            replacement.replacement_vault_bytes(),
            credential.clone(),
            &[],
        )
        .expect("reopen revoked A");
        let revoked = reopened
            .snapshot()
            .devices
            .iter()
            .find(|device| device.delegation_event_id == local_delegation_event_id.to_string())
            .expect("revoked target remains visible");
        assert!(revoked.revoked);
        assert!(!revoked.authoritative);
        assert!(revoked.secret_present_on_this_installation);
        assert_eq!(
            reopened
                .prepare_device_revocation(local_delegation_event_id, 4)
                .err()
                .expect("already revoked rejects"),
            ClientError::RevocationTargetAlreadyRevoked
        );
        assert_eq!(
            reopened
                .prepare_device_revocation(Digest32::new([0x99; 32]), 4)
                .err()
                .expect("unknown target rejects"),
            ClientError::RevocationTargetUnknown
        );

        let single = open_session(&container, credential, &[]).expect("open single-device A");
        assert_eq!(
            single
                .prepare_device_revocation(local_delegation_event_id, 2)
                .err()
                .expect("last active device rejects"),
            ClientError::LastActiveDeviceRevocationRejected
        );
    }
}
