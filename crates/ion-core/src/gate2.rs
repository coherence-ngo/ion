//! Executable, still-unratified `ion.core@0.1` personal-record vertical.
//!
//! This module deliberately reuses the Preview 0 verifier for canonical CBOR,
//! strict Ed25519 verification, signer links, genesis, and direct delegation.
//! It adds the cross-event authority and state rules proposed by the Gate 2
//! profile.  It is a local pure reducer: provider rows, arrival order, clocks,
//! and EventId ordering never choose a winner.

use std::collections::{BTreeMap, BTreeSet};

use ed25519_dalek::{Signer, SigningKey, VerifyingKey};
use minicbor::Encoder;
use serde::Serialize;
use sha2::{Digest, Sha256};
use thiserror::Error;

use crate::cbor::{
    Budget, Limits, Value, decode_canonical_with_budget, encode_canonical, map_get_u64,
};
use crate::model::{
    CryptographyState, Digest32, Disposition, EvidenceViewId, InputLabel, Predecessor,
    PrimaryVerdict, Projection, RawEventInput, ResolvedSigner, SemanticsState, SyntaxState,
    VerificationContext,
};
use crate::{
    EVENT_ID_DOMAIN, GATE1_MAX_INPUT_BYTES, GATE1_MAX_INPUT_OBJECTS, evidence_view_id_from_inputs,
    key_id, signature_structure, verify_event,
};

pub const CORE_0_1_RECORD_KEY_DOMAIN: &[u8] = b"ion:record:key:v0.1\0";
pub const CORE_0_1_SIGNING_SUMMARY_ID_DOMAIN: &[u8] = b"ion:signing-summary:id:v0.1\0";
pub const CORE_0_1_ROTATION_ACCEPT_DOMAIN: &str = "ion:key-rotation:accept:v0.1";

const MAX_EVENT_BYTES: usize = 65_536;
const MAX_BODY_BYTES: usize = 32_768;
const MAX_SAFE_UINT: u64 = 9_007_199_254_740_991;
const PROTECTED_ED25519: &[u8] = &[0xa1, 0x01, 0x27];

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Core00SignedEvent {
    pub bytes: Vec<u8>,
    pub event_id: Digest32,
}

/// Exact review material produced before a proposed Core 0.0 direct device
/// delegation is signed. Hex fields are complete byte strings, not previews.
#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct Core00DelegationSigningReview {
    pub impact: u8,
    pub kind: String,
    pub issuer_identity: Digest32,
    pub signing_key_ref: Digest32,
    pub signer_sequence: u64,
    pub signer_previous: Digest32,
    pub device_key_id: Digest32,
    pub device_public_key_hex: String,
    pub permitted_event_kinds: Vec<String>,
    pub scope: Option<Digest32>,
    pub expires_at_ms: Option<u64>,
    pub authored_at_ms: u64,
    pub body_hex: String,
    pub payload_hex: String,
    pub payload_sha256: Digest32,
    pub signature_structure_hex: String,
    pub signature_structure_sha256: Digest32,
    pub summary_id: Digest32,
}

/// An immutable, validated delegation preparation. Its private fields prevent a
/// caller from changing signed bytes between review and confirmation.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Core00PreparedDelegation {
    review: Core00DelegationSigningReview,
    draft: Core00DelegationDraft,
    root_public_key: [u8; 32],
    payload: Vec<u8>,
    signature_structure: Vec<u8>,
}

impl Core00PreparedDelegation {
    pub const fn review(&self) -> &Core00DelegationSigningReview {
        &self.review
    }

    pub fn payload_bytes(&self) -> &[u8] {
        &self.payload
    }

    pub fn signature_structure_bytes(&self) -> &[u8] {
        &self.signature_structure
    }
}

#[derive(Clone, Debug, Error, Eq, PartialEq)]
pub enum Core00BuildError {
    #[error("root seed does not derive the declared root key")]
    RootKeyMismatch,
    #[error("signer sequence and predecessor are inconsistent")]
    SignerLinkInvalid,
    #[error("delegation kinds must be 1..128 sorted unique bounded identifiers")]
    DelegationKindsInvalid,
    #[error("authored or expiry time exceeds the safe unsigned range")]
    TimeInvalid,
    #[error("encoded event exceeds the Preview 0 bound")]
    EncodedBoundExceeded,
    #[error("the completed foundation event failed strict self-verification")]
    SelfVerificationFailed,
    #[error("confirmed SummaryId does not match the exact prepared delegation review")]
    ReviewConfirmationMismatch,
}

fn digest(parts: &[&[u8]]) -> Digest32 {
    let mut hasher = Sha256::new();
    for part in parts {
        hasher.update(part);
    }
    Digest32::new(hasher.finalize().into())
}

fn event_id(bytes: &[u8]) -> Digest32 {
    digest(&[EVENT_ID_DOMAIN, bytes])
}

fn evidence_view_for_bytes(bytes: &[u8]) -> EvidenceViewId {
    let input = [RawEventInput::new(
        InputLabel::new("gate2/event").expect("static input label is valid"),
        bytes,
    )];
    evidence_view_id_from_inputs(&input).expect("one admitted event has an evidence view")
}

/// State words fixed by the proposed profile.  They describe local evidence,
/// not global completeness.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Core01SubjectStatus {
    Settled,
    Conflicting,
    Unverified,
    Unsupported,
    Retracted,
    Absent,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Core01BlobStatus {
    Available,
    Missing,
    Mismatch,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Core01Evidence<'a> {
    pub label: &'a str,
    pub bytes: &'a [u8],
}

/// Blob facts are deliberately supplied separately from an event.  The digest,
/// bytes, media type, and dimensions are all checked before status becomes
/// `available`.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Core01BlobEvidence<'a> {
    pub claimed_digest: Digest32,
    pub bytes: &'a [u8],
    pub media_type: &'a str,
    pub pixel_width: u16,
    pub pixel_height: u16,
}

#[derive(Clone, Debug, Eq, PartialEq, Ord, PartialOrd, Serialize)]
pub struct Core01ReleaseTrust {
    pub project_id: String,
    pub identity_id: Digest32,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum Core01Body {
    ProfileUpdate {
        expected_previous: Option<Digest32>,
        display_name: Option<String>,
        biography: Option<String>,
        avatar_manifest: Option<Digest32>,
    },
    ContentTextPublish {
        record_nonce: [u8; 32],
        text: String,
        image_manifests: Vec<Digest32>,
    },
    ContentImageManifest {
        blob_digest: Digest32,
        blob_length: u64,
        media_type: String,
        pixel_width: u16,
        pixel_height: u16,
        alt_text: String,
    },
    ContentSupersede {
        record_key: Digest32,
        expected_current: Digest32,
        replacement: Digest32,
    },
    ContentRetract {
        record_key: Digest32,
        expected_current: Digest32,
    },
    KeyRevoke {
        delegation_event_id: Digest32,
        device_key_id: Digest32,
        accepted_device_head: Option<Digest32>,
    },
    KeyRotate {
        new_root_public_key: [u8; 32],
        rotation_nonce: [u8; 32],
        successor_proof: [u8; 64],
    },
    SoftwareRelease {
        project_id: String,
        release_label: String,
        source_tree_digest: Digest32,
        artifacts: Vec<Core01ReleaseArtifact>,
        previous_release: Option<Digest32>,
        advisory_ids: Vec<String>,
    },
}

impl Core01Body {
    pub const fn kind(&self) -> &'static str {
        match self {
            Self::ProfileUpdate { .. } => "profile.update",
            Self::ContentTextPublish { .. } => "content.text.publish",
            Self::ContentImageManifest { .. } => "content.image.manifest",
            Self::ContentSupersede { .. } => "content.supersede",
            Self::ContentRetract { .. } => "content.retract",
            Self::KeyRevoke { .. } => "key.revoke",
            Self::KeyRotate { .. } => "key.rotate",
            Self::SoftwareRelease { .. } => "software.release",
        }
    }

    const fn is_root_only(&self) -> bool {
        matches!(
            self,
            Self::KeyRevoke { .. } | Self::KeyRotate { .. } | Self::SoftwareRelease { .. }
        )
    }

    const fn is_high_impact(&self) -> bool {
        matches!(
            self,
            Self::ContentRetract { .. }
                | Self::KeyRevoke { .. }
                | Self::KeyRotate { .. }
                | Self::SoftwareRelease { .. }
        )
    }
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct Core01ReleaseArtifact {
    pub artifact_name: String,
    pub target_id: String,
    pub byte_length: u64,
    pub sha256: Digest32,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Core01Draft {
    pub issuer_identity: Digest32,
    pub signing_key_ref: Digest32,
    pub signer_sequence: u64,
    pub signer_previous: Option<Digest32>,
    pub authored_at_ms: u64,
    pub capability_proofs: Vec<Digest32>,
    pub body: Core01Body,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct Core01SigningReview {
    pub impact: u8,
    pub kind: String,
    pub payload_hex: String,
    pub payload_sha256: Digest32,
    pub signature_structure_hex: String,
    pub signature_structure_sha256: Digest32,
    pub summary_id: Digest32,
}

/// An immutable, validated Core 0.1 event preparation. Its private fields bind
/// the review to the exact payload and signature-structure bytes that may be
/// signed after an explicit SummaryId confirmation.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Core01PreparedEvent {
    review: Core01SigningReview,
    draft: Core01Draft,
    signer_public_key: [u8; 32],
    payload: Vec<u8>,
    signature_structure: Vec<u8>,
}

impl Core01PreparedEvent {
    pub const fn review(&self) -> &Core01SigningReview {
        &self.review
    }

    pub fn payload_bytes(&self) -> &[u8] {
        &self.payload
    }

    pub fn signature_structure_bytes(&self) -> &[u8] {
        &self.signature_structure
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Core01SignedEvent {
    pub bytes: Vec<u8>,
    pub event_id: Digest32,
    pub review: Core01SigningReview,
}

#[derive(Clone, Debug, Error, Eq, PartialEq)]
pub enum Core01BuildError {
    #[error("signing key does not derive the declared signing_key_ref")]
    SigningKeyMismatch,
    #[error("signer sequence and predecessor are inconsistent")]
    SignerLinkInvalid,
    #[error("root events require no capability proof; device events require exactly one")]
    CapabilityProofInvalid,
    #[error("event body violates ion.core@0.1 bounds or set ordering: {0}")]
    BodyInvalid(&'static str),
    #[error("authored_at_ms exceeds the safe unsigned range")]
    AuthoredTimeInvalid,
    #[error("encoded payload or event exceeds the Preview 0 bound")]
    EncodedBoundExceeded,
    #[error("the completed event failed local canonical/signature/profile self-verification")]
    SelfVerificationFailed,
    #[error("confirmed SummaryId does not match the exact prepared event review")]
    ReviewConfirmationMismatch,
}

fn encode_digest(encoder: &mut Encoder<Vec<u8>>, value: Digest32) {
    encoder
        .bytes(value.as_bytes())
        .expect("Vec writes are infallible");
}

fn encode_optional_digest(encoder: &mut Encoder<Vec<u8>>, value: Option<Digest32>) {
    if let Some(value) = value {
        encode_digest(encoder, value);
    } else {
        encoder.null().expect("Vec writes are infallible");
    }
}

fn encode_descriptor(encoder: &mut Encoder<Vec<u8>>, public_key: &[u8; 32]) {
    encoder.map(4).expect("Vec writes are infallible");
    encoder.u8(1).expect("Vec writes are infallible");
    encoder.u8(1).expect("Vec writes are infallible");
    encoder.u8(3).expect("Vec writes are infallible");
    encoder.i8(-8).expect("Vec writes are infallible");
    encoder.i8(-1).expect("Vec writes are infallible");
    encoder.u8(6).expect("Vec writes are infallible");
    encoder.i8(-2).expect("Vec writes are infallible");
    encoder
        .bytes(public_key)
        .expect("Vec writes are infallible");
}

fn encode_sha256_ref(encoder: &mut Encoder<Vec<u8>>, value: Digest32) {
    encoder.array(2).expect("Vec writes are infallible");
    encoder.u8(1).expect("Vec writes are infallible");
    encode_digest(encoder, value);
}

struct FoundationPayload<'a> {
    kind: &'a str,
    issuer: Option<Digest32>,
    signing_key_ref: Option<Digest32>,
    signer_sequence: u64,
    signer_previous: Option<Digest32>,
    scope: Option<Digest32>,
    authored_at_ms: u64,
    body: &'a [u8],
}

fn encode_foundation_payload(input: FoundationPayload<'_>) -> Vec<u8> {
    let mut encoder = Encoder::new(Vec::new());
    encoder.map(14).expect("Vec writes are infallible");
    encoder.u8(0).expect("Vec writes are infallible");
    encoder.array(2).expect("Vec writes are infallible");
    encoder.u8(0).expect("Vec writes are infallible");
    encoder.u8(0).expect("Vec writes are infallible");
    encoder.u8(1).expect("Vec writes are infallible");
    encoder.array(3).expect("Vec writes are infallible");
    encoder.str("ion.core").expect("Vec writes are infallible");
    encoder.u8(0).expect("Vec writes are infallible");
    encoder.u8(0).expect("Vec writes are infallible");
    encoder.u8(2).expect("Vec writes are infallible");
    encoder.str(input.kind).expect("Vec writes are infallible");
    encoder.u8(3).expect("Vec writes are infallible");
    encode_optional_digest(&mut encoder, input.issuer);
    encoder.u8(4).expect("Vec writes are infallible");
    encode_optional_digest(&mut encoder, input.signing_key_ref);
    encoder.u8(5).expect("Vec writes are infallible");
    encoder
        .u64(input.signer_sequence)
        .expect("Vec writes are infallible");
    encoder.u8(6).expect("Vec writes are infallible");
    encode_optional_digest(&mut encoder, input.signer_previous);
    encoder.u8(7).expect("Vec writes are infallible");
    encode_optional_digest(&mut encoder, input.scope);
    encoder.u8(8).expect("Vec writes are infallible");
    encoder
        .u64(input.authored_at_ms)
        .expect("Vec writes are infallible");
    encoder.u8(9).expect("Vec writes are infallible");
    encoder
        .bytes(input.body)
        .expect("Vec writes are infallible");
    for key in 10..=13 {
        encoder.u8(key).expect("Vec writes are infallible");
        encoder.array(0).expect("Vec writes are infallible");
    }
    encoder.into_writer()
}

fn complete_signed_event(payload: &[u8], signing_key: &SigningKey) -> Vec<u8> {
    let signature = signing_key.sign(&signature_structure(payload)).to_bytes();
    let mut encoder = Encoder::new(Vec::new());
    encoder
        .tag(minicbor::data::Tag::new(18))
        .expect("Vec writes are infallible");
    encoder.array(4).expect("Vec writes are infallible");
    encoder
        .bytes(PROTECTED_ED25519)
        .expect("Vec writes are infallible");
    encoder.map(0).expect("Vec writes are infallible");
    encoder.bytes(payload).expect("Vec writes are infallible");
    encoder
        .bytes(&signature)
        .expect("Vec writes are infallible");
    encoder.into_writer()
}

/// Creates the exact `ion.core@0.0` foundation event needed to begin a Gate 2
/// identity. The caller supplies random nonce bytes and retains the seed.
pub fn create_core_0_0_identity(
    root_seed: &[u8; 32],
    identity_nonce: &[u8; 32],
) -> Result<Core00SignedEvent, Core00BuildError> {
    let signing_key = SigningKey::from_bytes(root_seed);
    let mut body = Encoder::new(Vec::new());
    body.map(2).expect("Vec writes are infallible");
    body.u8(0).expect("Vec writes are infallible");
    encode_descriptor(&mut body, &signing_key.verifying_key().to_bytes());
    body.u8(1).expect("Vec writes are infallible");
    body.bytes(identity_nonce)
        .expect("Vec writes are infallible");
    let body = body.into_writer();
    let payload = encode_foundation_payload(FoundationPayload {
        kind: "identity.genesis",
        issuer: None,
        signing_key_ref: None,
        signer_sequence: 0,
        signer_previous: None,
        scope: None,
        authored_at_ms: 0,
        body: &body,
    });
    let bytes = complete_signed_event(&payload, &signing_key);
    if bytes.len() > MAX_EVENT_BYTES {
        return Err(Core00BuildError::EncodedBoundExceeded);
    }
    let report = verify_event(
        &bytes,
        &VerificationContext::default(),
        evidence_view_for_bytes(&bytes),
    );
    if !matches!(report.projection, Some(Projection::IdentityGenesis(_))) {
        return Err(Core00BuildError::SelfVerificationFailed);
    }
    Ok(Core00SignedEvent {
        event_id: event_id(&bytes),
        bytes,
    })
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Core00DelegationDraft {
    pub issuer_identity: Digest32,
    pub root_key_ref: Digest32,
    pub signer_sequence: u64,
    pub signer_previous: Digest32,
    pub authored_at_ms: u64,
    pub device_public_key: [u8; 32],
    pub permitted_event_kinds: Vec<String>,
    pub scope: Option<Digest32>,
    pub expires_at_ms: Option<u64>,
}

fn encode_core_0_0_delegation_body(draft: &Core00DelegationDraft) -> Vec<u8> {
    let mut body = Encoder::new(Vec::new());
    body.map(3).expect("Vec writes are infallible");
    body.u8(0).expect("Vec writes are infallible");
    encode_descriptor(&mut body, &draft.device_public_key);
    body.u8(1).expect("Vec writes are infallible");
    body.array(draft.permitted_event_kinds.len() as u64)
        .expect("Vec writes are infallible");
    for kind in &draft.permitted_event_kinds {
        body.str(kind).expect("Vec writes are infallible");
    }
    body.u8(2).expect("Vec writes are infallible");
    if let Some(expires) = draft.expires_at_ms {
        body.u64(expires).expect("Vec writes are infallible");
    } else {
        body.null().expect("Vec writes are infallible");
    }
    body.into_writer()
}

fn core_0_0_delegation_review(
    draft: &Core00DelegationDraft,
    body: &[u8],
    payload: &[u8],
) -> (Core00DelegationSigningReview, Vec<u8>) {
    let signature_structure = signature_structure(payload);
    let mut encoder = Encoder::new(Vec::new());
    encoder.map(12).expect("Vec writes are infallible");
    encoder.u8(0).expect("Vec writes are infallible");
    encoder.array(3).expect("Vec writes are infallible");
    encoder
        .str("ion.signing-summary")
        .expect("Vec writes are infallible");
    encoder.u8(0).expect("Vec writes are infallible");
    encoder.u8(1).expect("Vec writes are infallible");
    encoder.u8(1).expect("Vec writes are infallible");
    encoder.u8(1).expect("Vec writes are infallible");
    encoder.u8(2).expect("Vec writes are infallible");
    encoder
        .str("key.delegate")
        .expect("Vec writes are infallible");
    encoder.u8(3).expect("Vec writes are infallible");
    encode_digest(&mut encoder, draft.issuer_identity);
    encoder.u8(4).expect("Vec writes are infallible");
    encode_digest(&mut encoder, draft.root_key_ref);
    encoder.u8(5).expect("Vec writes are infallible");
    encode_optional_digest(&mut encoder, draft.scope);
    encoder.u8(6).expect("Vec writes are infallible");
    encoder
        .u64(draft.authored_at_ms)
        .expect("Vec writes are infallible");
    encoder.u8(7).expect("Vec writes are infallible");
    encoder.bytes(body).expect("Vec writes are infallible");
    encoder.u8(8).expect("Vec writes are infallible");
    encoder.array(0).expect("Vec writes are infallible");
    encoder.u8(9).expect("Vec writes are infallible");
    encoder.array(0).expect("Vec writes are infallible");
    encoder.u8(10).expect("Vec writes are infallible");
    encoder.bytes(payload).expect("Vec writes are infallible");
    encoder.u8(11).expect("Vec writes are infallible");
    encoder
        .bytes(&signature_structure)
        .expect("Vec writes are infallible");
    let summary_bytes = encoder.into_writer();
    let device_key_id = key_id(draft.issuer_identity, &draft.device_public_key);
    (
        Core00DelegationSigningReview {
            impact: 1,
            kind: "key.delegate".to_owned(),
            issuer_identity: draft.issuer_identity,
            signing_key_ref: draft.root_key_ref,
            signer_sequence: draft.signer_sequence,
            signer_previous: draft.signer_previous,
            device_key_id,
            device_public_key_hex: hex::encode(draft.device_public_key),
            permitted_event_kinds: draft.permitted_event_kinds.clone(),
            scope: draft.scope,
            expires_at_ms: draft.expires_at_ms,
            authored_at_ms: draft.authored_at_ms,
            body_hex: hex::encode(body),
            payload_hex: hex::encode(payload),
            payload_sha256: digest(&[payload]),
            signature_structure_hex: hex::encode(&signature_structure),
            signature_structure_sha256: digest(&[&signature_structure]),
            summary_id: digest(&[CORE_0_1_SIGNING_SUMMARY_ID_DOMAIN, &summary_bytes]),
        },
        signature_structure,
    )
}

/// Validates and constructs the exact proposed Core 0.0 delegation review
/// without accepting a private key or creating a signature.
pub fn prepare_core_0_0_delegation(
    draft: &Core00DelegationDraft,
    root_public_key: &[u8; 32],
) -> Result<Core00PreparedDelegation, Core00BuildError> {
    if draft.signer_sequence == 0 {
        return Err(Core00BuildError::SignerLinkInvalid);
    }
    if draft.authored_at_ms > MAX_SAFE_UINT
        || draft
            .expires_at_ms
            .is_some_and(|value| value > MAX_SAFE_UINT)
    {
        return Err(Core00BuildError::TimeInvalid);
    }
    if draft.permitted_event_kinds.is_empty()
        || draft.permitted_event_kinds.len() > 128
        || !strictly_sorted(&draft.permitted_event_kinds)
        || draft
            .permitted_event_kinds
            .iter()
            .any(|kind| !lowercase_token(kind, 1, 64))
    {
        return Err(Core00BuildError::DelegationKindsInvalid);
    }
    if key_id(draft.issuer_identity, root_public_key) != draft.root_key_ref {
        return Err(Core00BuildError::RootKeyMismatch);
    }
    let body = encode_core_0_0_delegation_body(draft);
    let payload = encode_foundation_payload(FoundationPayload {
        kind: "key.delegate",
        issuer: Some(draft.issuer_identity),
        signing_key_ref: Some(draft.root_key_ref),
        signer_sequence: draft.signer_sequence,
        signer_previous: Some(draft.signer_previous),
        scope: draft.scope,
        authored_at_ms: draft.authored_at_ms,
        body: &body,
    });
    if payload.is_empty() || payload.len() > 61_440 {
        return Err(Core00BuildError::EncodedBoundExceeded);
    }
    let (review, signature_structure) = core_0_0_delegation_review(draft, &body, &payload);
    Ok(Core00PreparedDelegation {
        review,
        draft: draft.clone(),
        root_public_key: *root_public_key,
        payload,
        signature_structure,
    })
}

/// Signs only the immutable prepared bytes after an exact SummaryId
/// confirmation, then strictly self-verifies the completed event.
pub fn sign_prepared_core_0_0_delegation(
    prepared: &Core00PreparedDelegation,
    root_seed: &[u8; 32],
    confirmed_summary_id: Digest32,
) -> Result<Core00SignedEvent, Core00BuildError> {
    if confirmed_summary_id != prepared.review().summary_id {
        return Err(Core00BuildError::ReviewConfirmationMismatch);
    }
    let signing_key = SigningKey::from_bytes(root_seed);
    if signing_key.verifying_key().to_bytes() != prepared.root_public_key {
        return Err(Core00BuildError::RootKeyMismatch);
    }
    let signature = signing_key.sign(&prepared.signature_structure).to_bytes();
    let mut encoder = Encoder::new(Vec::new());
    encoder
        .tag(minicbor::data::Tag::new(18))
        .expect("Vec writes are infallible");
    encoder.array(4).expect("Vec writes are infallible");
    encoder
        .bytes(PROTECTED_ED25519)
        .expect("Vec writes are infallible");
    encoder.map(0).expect("Vec writes are infallible");
    encoder
        .bytes(&prepared.payload)
        .expect("Vec writes are infallible");
    encoder
        .bytes(&signature)
        .expect("Vec writes are infallible");
    let bytes = encoder.into_writer();
    if bytes.len() > MAX_EVENT_BYTES {
        return Err(Core00BuildError::EncodedBoundExceeded);
    }
    let draft = &prepared.draft;
    let context = VerificationContext {
        signer: Some(ResolvedSigner {
            identity_id: draft.issuer_identity,
            key_id: draft.root_key_ref,
            public_key: prepared.root_public_key,
        }),
        predecessor: Some(Predecessor {
            event_id: draft.signer_previous,
            identity_id: draft.issuer_identity,
            key_id: draft.root_key_ref,
            signer_sequence: draft.signer_sequence - 1,
        }),
        input_label: None,
        evidence_view_id: None,
    };
    let report = verify_event(&bytes, &context, evidence_view_for_bytes(&bytes));
    if !matches!(report.projection, Some(Projection::KeyDelegation(_))) {
        return Err(Core00BuildError::SelfVerificationFailed);
    }
    Ok(Core00SignedEvent {
        event_id: event_id(&bytes),
        bytes,
    })
}

/// Compatibility builder for non-interactive callers. Interactive clients MUST
/// use `prepare_core_0_0_delegation` and `sign_prepared_core_0_0_delegation` so
/// confirmation occurs before the root signature.
pub fn create_core_0_0_delegation(
    draft: &Core00DelegationDraft,
    root_seed: &[u8; 32],
) -> Result<Core00SignedEvent, Core00BuildError> {
    let signing_key = SigningKey::from_bytes(root_seed);
    let prepared = prepare_core_0_0_delegation(draft, &signing_key.verifying_key().to_bytes())?;
    let summary_id = prepared.review().summary_id;
    sign_prepared_core_0_0_delegation(&prepared, root_seed, summary_id)
}

fn printable_ascii(value: &str, min: usize, max: usize) -> bool {
    (min..=max).contains(&value.len()) && value.bytes().all(|byte| (0x20..=0x7e).contains(&byte))
}

fn lowercase_token(value: &str, min: usize, max: usize) -> bool {
    (min..=max).contains(&value.len())
        && value.bytes().all(|byte| {
            byte.is_ascii_lowercase() || byte.is_ascii_digit() || matches!(byte, b'.' | b'_' | b'-')
        })
}

fn strictly_sorted<T: Ord>(values: &[T]) -> bool {
    values.windows(2).all(|pair| pair[0] < pair[1])
}

fn validate_body(body: &Core01Body) -> Result<(), Core01BuildError> {
    let invalid = |detail| Err(Core01BuildError::BodyInvalid(detail));
    match body {
        Core01Body::ProfileUpdate {
            display_name,
            biography,
            ..
        } => {
            if display_name
                .as_ref()
                .is_some_and(|value| !(1..=128).contains(&value.len()))
                || biography.as_ref().is_some_and(|value| value.len() > 2_048)
            {
                return invalid("profile text length");
            }
        }
        Core01Body::ContentTextPublish {
            text,
            image_manifests,
            ..
        } => {
            if !(1..=16_384).contains(&text.len()) {
                return invalid("public text length");
            }
            if image_manifests.len() > 8 || !strictly_sorted(image_manifests) {
                return invalid("image references must be sorted and unique");
            }
        }
        Core01Body::ContentImageManifest {
            blob_length,
            media_type,
            pixel_width,
            pixel_height,
            alt_text,
            ..
        } => {
            if !(1..=10_485_760).contains(blob_length)
                || !(1..=16_384).contains(pixel_width)
                || !(1..=16_384).contains(pixel_height)
                || alt_text.len() > 2_048
                || !matches!(
                    media_type.as_str(),
                    "image/avif" | "image/gif" | "image/jpeg" | "image/png" | "image/webp"
                )
            {
                return invalid("image manifest bounds or media type");
            }
        }
        Core01Body::ContentSupersede { .. }
        | Core01Body::ContentRetract { .. }
        | Core01Body::KeyRevoke { .. } => {}
        Core01Body::KeyRotate {
            new_root_public_key,
            ..
        } => {
            VerifyingKey::from_bytes(new_root_public_key)
                .map_err(|_| Core01BuildError::BodyInvalid("new root public key"))?;
        }
        Core01Body::SoftwareRelease {
            project_id,
            release_label,
            artifacts,
            advisory_ids,
            ..
        } => {
            if !lowercase_token(project_id, 3, 64)
                || !printable_ascii(release_label, 1, 64)
                || !(1..=32).contains(&artifacts.len())
                || advisory_ids.len() > 32
                || !strictly_sorted(advisory_ids)
                || advisory_ids
                    .iter()
                    .any(|value| !printable_ascii(value, 1, 96))
            {
                return invalid("release metadata bounds or ordering");
            }
            let mut encoded_artifacts = Vec::with_capacity(artifacts.len());
            for artifact in artifacts {
                if !printable_ascii(&artifact.artifact_name, 1, 128)
                    || !lowercase_token(&artifact.target_id, 1, 96)
                    || !(1..=MAX_SAFE_UINT).contains(&artifact.byte_length)
                {
                    return invalid("release artifact bounds");
                }
                encoded_artifacts.push(encode_artifact(artifact));
            }
            if !strictly_sorted(&encoded_artifacts) {
                return invalid("release artifacts must be canonically sorted and unique");
            }
        }
    }
    Ok(())
}

fn encode_artifact(artifact: &Core01ReleaseArtifact) -> Vec<u8> {
    let mut encoder = Encoder::new(Vec::new());
    encoder.map(4).expect("Vec writes are infallible");
    encoder.u8(0).expect("Vec writes are infallible");
    encoder
        .str(&artifact.artifact_name)
        .expect("Vec writes are infallible");
    encoder.u8(1).expect("Vec writes are infallible");
    encoder
        .str(&artifact.target_id)
        .expect("Vec writes are infallible");
    encoder.u8(2).expect("Vec writes are infallible");
    encoder
        .u64(artifact.byte_length)
        .expect("Vec writes are infallible");
    encoder.u8(3).expect("Vec writes are infallible");
    encode_sha256_ref(&mut encoder, artifact.sha256);
    encoder.into_writer()
}

fn encode_body(body: &Core01Body) -> Vec<u8> {
    let mut encoder = Encoder::new(Vec::new());
    match body {
        Core01Body::ProfileUpdate {
            expected_previous,
            display_name,
            biography,
            avatar_manifest,
        } => {
            encoder.map(4).expect("Vec writes are infallible");
            encoder.u8(0).expect("Vec writes are infallible");
            encode_optional_digest(&mut encoder, *expected_previous);
            encoder.u8(1).expect("Vec writes are infallible");
            if let Some(value) = display_name {
                encoder.str(value).expect("Vec writes are infallible");
            } else {
                encoder.null().expect("Vec writes are infallible");
            }
            encoder.u8(2).expect("Vec writes are infallible");
            if let Some(value) = biography {
                encoder.str(value).expect("Vec writes are infallible");
            } else {
                encoder.null().expect("Vec writes are infallible");
            }
            encoder.u8(3).expect("Vec writes are infallible");
            encode_optional_digest(&mut encoder, *avatar_manifest);
        }
        Core01Body::ContentTextPublish {
            record_nonce,
            text,
            image_manifests,
        } => {
            encoder.map(3).expect("Vec writes are infallible");
            encoder.u8(0).expect("Vec writes are infallible");
            encoder
                .bytes(record_nonce)
                .expect("Vec writes are infallible");
            encoder.u8(1).expect("Vec writes are infallible");
            encoder.str(text).expect("Vec writes are infallible");
            encoder.u8(2).expect("Vec writes are infallible");
            encoder
                .array(image_manifests.len() as u64)
                .expect("Vec writes are infallible");
            for reference in image_manifests {
                encode_digest(&mut encoder, *reference);
            }
        }
        Core01Body::ContentImageManifest {
            blob_digest,
            blob_length,
            media_type,
            pixel_width,
            pixel_height,
            alt_text,
        } => {
            encoder.map(6).expect("Vec writes are infallible");
            encoder.u8(0).expect("Vec writes are infallible");
            encode_sha256_ref(&mut encoder, *blob_digest);
            encoder.u8(1).expect("Vec writes are infallible");
            encoder
                .u64(*blob_length)
                .expect("Vec writes are infallible");
            encoder.u8(2).expect("Vec writes are infallible");
            encoder.str(media_type).expect("Vec writes are infallible");
            encoder.u8(3).expect("Vec writes are infallible");
            encoder
                .u16(*pixel_width)
                .expect("Vec writes are infallible");
            encoder.u8(4).expect("Vec writes are infallible");
            encoder
                .u16(*pixel_height)
                .expect("Vec writes are infallible");
            encoder.u8(5).expect("Vec writes are infallible");
            encoder.str(alt_text).expect("Vec writes are infallible");
        }
        Core01Body::ContentSupersede {
            record_key,
            expected_current,
            replacement,
        } => {
            encoder.map(3).expect("Vec writes are infallible");
            encoder.u8(0).expect("Vec writes are infallible");
            encode_digest(&mut encoder, *record_key);
            encoder.u8(1).expect("Vec writes are infallible");
            encode_digest(&mut encoder, *expected_current);
            encoder.u8(2).expect("Vec writes are infallible");
            encode_digest(&mut encoder, *replacement);
        }
        Core01Body::ContentRetract {
            record_key,
            expected_current,
        } => {
            encoder.map(2).expect("Vec writes are infallible");
            encoder.u8(0).expect("Vec writes are infallible");
            encode_digest(&mut encoder, *record_key);
            encoder.u8(1).expect("Vec writes are infallible");
            encode_digest(&mut encoder, *expected_current);
        }
        Core01Body::KeyRevoke {
            delegation_event_id,
            device_key_id,
            accepted_device_head,
        } => {
            encoder.map(3).expect("Vec writes are infallible");
            encoder.u8(0).expect("Vec writes are infallible");
            encode_digest(&mut encoder, *delegation_event_id);
            encoder.u8(1).expect("Vec writes are infallible");
            encode_digest(&mut encoder, *device_key_id);
            encoder.u8(2).expect("Vec writes are infallible");
            encode_optional_digest(&mut encoder, *accepted_device_head);
        }
        Core01Body::KeyRotate {
            new_root_public_key,
            rotation_nonce,
            successor_proof,
        } => {
            encoder.map(3).expect("Vec writes are infallible");
            encoder.u8(0).expect("Vec writes are infallible");
            encode_descriptor(&mut encoder, new_root_public_key);
            encoder.u8(1).expect("Vec writes are infallible");
            encoder
                .bytes(rotation_nonce)
                .expect("Vec writes are infallible");
            encoder.u8(2).expect("Vec writes are infallible");
            encoder
                .bytes(successor_proof)
                .expect("Vec writes are infallible");
        }
        Core01Body::SoftwareRelease {
            project_id,
            release_label,
            source_tree_digest,
            artifacts,
            previous_release,
            advisory_ids,
        } => {
            encoder.map(6).expect("Vec writes are infallible");
            encoder.u8(0).expect("Vec writes are infallible");
            encoder.str(project_id).expect("Vec writes are infallible");
            encoder.u8(1).expect("Vec writes are infallible");
            encoder
                .str(release_label)
                .expect("Vec writes are infallible");
            encoder.u8(2).expect("Vec writes are infallible");
            encode_sha256_ref(&mut encoder, *source_tree_digest);
            encoder.u8(3).expect("Vec writes are infallible");
            encoder
                .array(artifacts.len() as u64)
                .expect("Vec writes are infallible");
            for artifact in artifacts {
                let bytes = encode_artifact(artifact);
                let value = decode_canonical_with_budget(
                    &bytes,
                    0,
                    Limits::ion_value(),
                    &mut Budget::default(),
                )
                .expect("validated artifact encoding is canonical");
                encoder
                    .writer_mut()
                    .extend_from_slice(&encode_canonical(&value));
            }
            encoder.u8(4).expect("Vec writes are infallible");
            encode_optional_digest(&mut encoder, *previous_release);
            encoder.u8(5).expect("Vec writes are infallible");
            encoder
                .array(advisory_ids.len() as u64)
                .expect("Vec writes are infallible");
            for advisory in advisory_ids {
                encoder.str(advisory).expect("Vec writes are infallible");
            }
        }
    }
    encoder.into_writer()
}

fn encode_payload(draft: &Core01Draft, body_bytes: &[u8]) -> Vec<u8> {
    let mut encoder = Encoder::new(Vec::new());
    encoder.map(14).expect("Vec writes are infallible");
    encoder.u8(0).expect("Vec writes are infallible");
    encoder.array(2).expect("Vec writes are infallible");
    encoder.u8(0).expect("Vec writes are infallible");
    encoder.u8(0).expect("Vec writes are infallible");
    encoder.u8(1).expect("Vec writes are infallible");
    encoder.array(3).expect("Vec writes are infallible");
    encoder.str("ion.core").expect("Vec writes are infallible");
    encoder.u8(0).expect("Vec writes are infallible");
    encoder.u8(1).expect("Vec writes are infallible");
    encoder.u8(2).expect("Vec writes are infallible");
    encoder
        .str(draft.body.kind())
        .expect("Vec writes are infallible");
    encoder.u8(3).expect("Vec writes are infallible");
    encode_digest(&mut encoder, draft.issuer_identity);
    encoder.u8(4).expect("Vec writes are infallible");
    encode_digest(&mut encoder, draft.signing_key_ref);
    encoder.u8(5).expect("Vec writes are infallible");
    encoder
        .u64(draft.signer_sequence)
        .expect("Vec writes are infallible");
    encoder.u8(6).expect("Vec writes are infallible");
    encode_optional_digest(&mut encoder, draft.signer_previous);
    encoder.u8(7).expect("Vec writes are infallible");
    encoder.null().expect("Vec writes are infallible");
    encoder.u8(8).expect("Vec writes are infallible");
    encoder
        .u64(draft.authored_at_ms)
        .expect("Vec writes are infallible");
    encoder.u8(9).expect("Vec writes are infallible");
    encoder
        .bytes(body_bytes)
        .expect("Vec writes are infallible");
    encoder.u8(10).expect("Vec writes are infallible");
    encoder.array(0).expect("Vec writes are infallible");
    encoder.u8(11).expect("Vec writes are infallible");
    encoder
        .array(draft.capability_proofs.len() as u64)
        .expect("Vec writes are infallible");
    for proof in &draft.capability_proofs {
        encode_digest(&mut encoder, *proof);
    }
    encoder.u8(12).expect("Vec writes are infallible");
    encoder.array(0).expect("Vec writes are infallible");
    encoder.u8(13).expect("Vec writes are infallible");
    encoder.array(0).expect("Vec writes are infallible");
    encoder.into_writer()
}

fn signing_review(
    draft: &Core01Draft,
    body_bytes: &[u8],
    payload_bytes: &[u8],
    signature_structure_bytes: &[u8],
) -> Core01SigningReview {
    let mut encoder = Encoder::new(Vec::new());
    encoder.map(12).expect("Vec writes are infallible");
    encoder.u8(0).expect("Vec writes are infallible");
    encoder.array(3).expect("Vec writes are infallible");
    encoder
        .str("ion.signing-summary")
        .expect("Vec writes are infallible");
    encoder.u8(0).expect("Vec writes are infallible");
    encoder.u8(1).expect("Vec writes are infallible");
    encoder.u8(1).expect("Vec writes are infallible");
    encoder
        .u8(u8::from(draft.body.is_high_impact()))
        .expect("Vec writes are infallible");
    encoder.u8(2).expect("Vec writes are infallible");
    encoder
        .str(draft.body.kind())
        .expect("Vec writes are infallible");
    encoder.u8(3).expect("Vec writes are infallible");
    encode_digest(&mut encoder, draft.issuer_identity);
    encoder.u8(4).expect("Vec writes are infallible");
    encode_digest(&mut encoder, draft.signing_key_ref);
    encoder.u8(5).expect("Vec writes are infallible");
    encoder.null().expect("Vec writes are infallible");
    encoder.u8(6).expect("Vec writes are infallible");
    encoder
        .u64(draft.authored_at_ms)
        .expect("Vec writes are infallible");
    encoder.u8(7).expect("Vec writes are infallible");
    encoder
        .bytes(body_bytes)
        .expect("Vec writes are infallible");
    encoder.u8(8).expect("Vec writes are infallible");
    encoder.array(0).expect("Vec writes are infallible");
    encoder.u8(9).expect("Vec writes are infallible");
    encoder
        .array(draft.capability_proofs.len() as u64)
        .expect("Vec writes are infallible");
    for proof in &draft.capability_proofs {
        encode_digest(&mut encoder, *proof);
    }
    encoder.u8(10).expect("Vec writes are infallible");
    encoder
        .bytes(payload_bytes)
        .expect("Vec writes are infallible");
    encoder.u8(11).expect("Vec writes are infallible");
    encoder
        .bytes(signature_structure_bytes)
        .expect("Vec writes are infallible");
    let summary_bytes = encoder.into_writer();
    Core01SigningReview {
        impact: u8::from(draft.body.is_high_impact()),
        kind: draft.body.kind().to_owned(),
        payload_hex: hex::encode(payload_bytes),
        payload_sha256: digest(&[payload_bytes]),
        signature_structure_hex: hex::encode(signature_structure_bytes),
        signature_structure_sha256: digest(&[signature_structure_bytes]),
        summary_id: digest(&[CORE_0_1_SIGNING_SUMMARY_ID_DOMAIN, &summary_bytes]),
    }
}

/// Constructs the exact acceptance message the proposed successor root signs.
pub fn core_0_1_rotation_acceptance_bytes(
    issuer_identity: Digest32,
    current_root_key_id: Digest32,
    new_root_public_key: &[u8; 32],
    rotation_nonce: &[u8; 32],
) -> Vec<u8> {
    let mut encoder = Encoder::new(Vec::new());
    encoder.array(5).expect("Vec writes are infallible");
    encoder
        .str(CORE_0_1_ROTATION_ACCEPT_DOMAIN)
        .expect("Vec writes are infallible");
    encode_digest(&mut encoder, issuer_identity);
    encode_digest(&mut encoder, current_root_key_id);
    encode_descriptor(&mut encoder, new_root_public_key);
    encoder
        .bytes(rotation_nonce)
        .expect("Vec writes are infallible");
    encoder.into_writer()
}

pub fn core_0_1_rotation_successor_proof(
    issuer_identity: Digest32,
    current_root_key_id: Digest32,
    successor: &SigningKey,
    rotation_nonce: &[u8; 32],
) -> [u8; 64] {
    successor
        .sign(&core_0_1_rotation_acceptance_bytes(
            issuer_identity,
            current_root_key_id,
            &successor.verifying_key().to_bytes(),
            rotation_nonce,
        ))
        .to_bytes()
}

/// Validates and constructs the exact proposed Core 0.1 review without
/// accepting a private key or creating a signature.
pub fn prepare_core_0_1_event(
    draft: &Core01Draft,
    signer_public_key: &[u8; 32],
) -> Result<Core01PreparedEvent, Core01BuildError> {
    if draft.authored_at_ms > MAX_SAFE_UINT {
        return Err(Core01BuildError::AuthoredTimeInvalid);
    }
    if (draft.signer_sequence == 0) != draft.signer_previous.is_none() {
        return Err(Core01BuildError::SignerLinkInvalid);
    }
    if (draft.body.is_root_only() && !draft.capability_proofs.is_empty())
        || (!draft.body.is_root_only() && draft.capability_proofs.len() != 1)
        || !strictly_sorted(&draft.capability_proofs)
    {
        return Err(Core01BuildError::CapabilityProofInvalid);
    }
    validate_body(&draft.body)?;
    if key_id(draft.issuer_identity, signer_public_key) != draft.signing_key_ref {
        return Err(Core01BuildError::SigningKeyMismatch);
    }
    if let Core01Body::KeyRotate {
        new_root_public_key,
        rotation_nonce,
        successor_proof,
    } = &draft.body
    {
        let key = VerifyingKey::from_bytes(new_root_public_key)
            .map_err(|_| Core01BuildError::BodyInvalid("new root public key"))?;
        let signature = ed25519_dalek::Signature::from_bytes(successor_proof);
        key.verify_strict(
            &core_0_1_rotation_acceptance_bytes(
                draft.issuer_identity,
                draft.signing_key_ref,
                new_root_public_key,
                rotation_nonce,
            ),
            &signature,
        )
        .map_err(|_| Core01BuildError::BodyInvalid("successor proof"))?;
    }
    let body_bytes = encode_body(&draft.body);
    if body_bytes.is_empty() || body_bytes.len() > MAX_BODY_BYTES {
        return Err(Core01BuildError::EncodedBoundExceeded);
    }
    let payload_bytes = encode_payload(draft, &body_bytes);
    if payload_bytes.is_empty() || payload_bytes.len() > 61_440 {
        return Err(Core01BuildError::EncodedBoundExceeded);
    }
    let signature_structure = signature_structure(&payload_bytes);
    let review = signing_review(draft, &body_bytes, &payload_bytes, &signature_structure);
    Ok(Core01PreparedEvent {
        review,
        draft: draft.clone(),
        signer_public_key: *signer_public_key,
        payload: payload_bytes,
        signature_structure,
    })
}

/// Signs only the immutable prepared bytes after an exact SummaryId
/// confirmation, then strictly self-verifies the completed event.
pub fn sign_prepared_core_0_1_event(
    prepared: &Core01PreparedEvent,
    signing_seed: &[u8; 32],
    confirmed_summary_id: Digest32,
) -> Result<Core01SignedEvent, Core01BuildError> {
    if confirmed_summary_id != prepared.review().summary_id {
        return Err(Core01BuildError::ReviewConfirmationMismatch);
    }
    let signing_key = SigningKey::from_bytes(signing_seed);
    if signing_key.verifying_key().to_bytes() != prepared.signer_public_key {
        return Err(Core01BuildError::SigningKeyMismatch);
    }
    let signature = signing_key.sign(&prepared.signature_structure).to_bytes();
    let mut encoder = Encoder::new(Vec::new());
    encoder
        .tag(minicbor::data::Tag::new(18))
        .expect("Vec writes are infallible");
    encoder.array(4).expect("Vec writes are infallible");
    encoder
        .bytes(PROTECTED_ED25519)
        .expect("Vec writes are infallible");
    encoder.map(0).expect("Vec writes are infallible");
    encoder
        .bytes(&prepared.payload)
        .expect("Vec writes are infallible");
    encoder
        .bytes(&signature)
        .expect("Vec writes are infallible");
    let bytes = encoder.into_writer();
    if bytes.len() > MAX_EVENT_BYTES {
        return Err(Core01BuildError::EncodedBoundExceeded);
    }
    let parsed_input = Core01Evidence {
        label: "self-verify",
        bytes: &bytes,
    };
    parse_event(&parsed_input).map_err(|_| Core01BuildError::SelfVerificationFailed)?;
    let signer = ResolvedSigner {
        identity_id: prepared.draft.issuer_identity,
        key_id: prepared.draft.signing_key_ref,
        public_key: prepared.signer_public_key,
    };
    let predecessor = prepared.draft.signer_previous.map(|event_id| Predecessor {
        event_id,
        identity_id: prepared.draft.issuer_identity,
        key_id: prepared.draft.signing_key_ref,
        signer_sequence: prepared.draft.signer_sequence - 1,
    });
    let context = VerificationContext {
        signer: Some(signer),
        predecessor,
        input_label: None,
        evidence_view_id: None,
    };
    let evidence_view_id = evidence_view_for_bytes(&bytes);
    let report = verify_event(&bytes, &context, evidence_view_id);
    if report.syntax.state != SyntaxState::Canonical
        || report.cryptography.state != CryptographyState::Valid
        || report.semantics.state != SemanticsState::Unsupported
        || report.primary_verdict != PrimaryVerdict::UnsupportedProfile
    {
        return Err(Core01BuildError::SelfVerificationFailed);
    }
    Ok(Core01SignedEvent {
        event_id: event_id(&bytes),
        bytes,
        review: prepared.review.clone(),
    })
}

/// Compatibility builder for non-interactive callers. Interactive clients MUST
/// use `prepare_core_0_1_event` and `sign_prepared_core_0_1_event` so exact
/// review confirmation occurs before any signature is created.
pub fn sign_core_0_1_event(
    draft: &Core01Draft,
    signing_seed: &[u8; 32],
) -> Result<Core01SignedEvent, Core01BuildError> {
    let signing_key = SigningKey::from_bytes(signing_seed);
    let prepared = prepare_core_0_1_event(draft, &signing_key.verifying_key().to_bytes())?;
    let summary_id = prepared.review().summary_id;
    sign_prepared_core_0_1_event(&prepared, signing_seed, summary_id)
}

pub fn core_0_1_record_key(identity_id: Digest32, nonce: &[u8; 32]) -> Digest32 {
    digest(&[CORE_0_1_RECORD_KEY_DOMAIN, identity_id.as_bytes(), nonce])
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct Core01EventResult {
    pub input_label: String,
    pub event_id: Option<Digest32>,
    pub authored_at_ms: Option<u64>,
    pub identity_id: Option<Digest32>,
    pub signing_key_ref: Option<Digest32>,
    pub signer_sequence: Option<u64>,
    pub signer_previous: Option<Digest32>,
    pub kind: Option<String>,
    pub status: Core01SubjectStatus,
    pub authoritative: bool,
    pub disposition: Disposition,
    pub details: Vec<String>,
    pub missing_dependencies: Vec<Digest32>,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct Core01ProfileProjection {
    pub status: Core01SubjectStatus,
    pub event_id: Option<Digest32>,
    pub display_name: Option<String>,
    pub biography: Option<String>,
    pub avatar_manifest: Option<Digest32>,
    pub contributing_event_ids: Vec<Digest32>,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct Core01ImageProjection {
    pub event_id: Digest32,
    pub blob_digest: Digest32,
    pub blob_length: u64,
    pub media_type: String,
    pub pixel_width: u16,
    pub pixel_height: u16,
    pub alt_text: String,
    pub blob_status: Core01BlobStatus,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct Core01TextProjection {
    pub event_id: Digest32,
    pub text: String,
    pub image_manifests: Vec<Digest32>,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct Core01RecordProjection {
    pub record_key: Digest32,
    pub status: Core01SubjectStatus,
    pub current_publication: Option<Digest32>,
    pub retraction_event_id: Option<Digest32>,
    pub publications: Vec<Core01TextProjection>,
    pub contributing_event_ids: Vec<Digest32>,
    pub missing_dependencies: Vec<Digest32>,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct Core01DeviceProjection {
    pub delegation_event_id: Digest32,
    pub key_id: Digest32,
    pub public_key: [u8; 32],
    pub permitted_kinds: Vec<String>,
    pub scope: Option<Digest32>,
    pub expires_at_ms: Option<u64>,
    pub authoritative: bool,
    pub authority_status: Core01SubjectStatus,
    pub revoked: bool,
    pub accepted_head: Option<Digest32>,
    pub observed_head_event_ids: Vec<Digest32>,
    pub authoritative_event_ids: Vec<Digest32>,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct Core01RootProjection {
    pub key_id: Digest32,
    pub public_key: [u8; 32],
    pub authority_event: Digest32,
    pub current: bool,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct Core01ReleaseProjection {
    pub event_id: Digest32,
    pub project_id: String,
    pub release_label: String,
    pub source_tree_digest: Digest32,
    pub artifacts: Vec<Core01ReleaseArtifact>,
    pub previous_release: Option<Digest32>,
    pub advisory_ids: Vec<String>,
    pub trusted_update: bool,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct Core01ReleaseProjectProjection {
    pub project_id: String,
    pub status: Core01SubjectStatus,
    pub current_release: Option<Digest32>,
    pub releases: Vec<Core01ReleaseProjection>,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct Core01IdentityProjection {
    pub identity_id: Digest32,
    pub genesis_event_id: Digest32,
    pub status: Core01SubjectStatus,
    pub current_root_key_id: Option<Digest32>,
    pub roots: Vec<Core01RootProjection>,
    pub devices: Vec<Core01DeviceProjection>,
    pub profile: Core01ProfileProjection,
    pub images: Vec<Core01ImageProjection>,
    pub records: Vec<Core01RecordProjection>,
    pub release_projects: Vec<Core01ReleaseProjectProjection>,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct Core01Reconstruction {
    pub profile: String,
    pub status: Core01SubjectStatus,
    pub evidence_event_ids: Vec<Digest32>,
    pub identities: Vec<Core01IdentityProjection>,
    pub event_results: Vec<Core01EventResult>,
    pub operation_limitations: Vec<String>,
}

#[derive(Clone, Debug, Error, Eq, PartialEq)]
pub enum Core01ReconstructionError {
    #[error("evidence exceeds the 1,024-event Preview 0 bound")]
    EventCountBoundExceeded,
    #[error("evidence exceeds the 16,777,216-byte Preview 0 bound")]
    AggregateByteBoundExceeded,
}

#[derive(Clone, Debug)]
enum ParsedBody {
    Genesis { identity_nonce: Digest32 },
    Delegation { scope: Option<Digest32> },
    Core01(Core01Body),
    Unsupported,
}

#[derive(Clone, Debug)]
struct ParsedEvent<'a> {
    label: String,
    bytes: &'a [u8],
    event_id: Digest32,
    authored_at_ms: u64,
    kind: String,
    issuer_identity: Option<Digest32>,
    signing_key_ref: Option<Digest32>,
    signer_sequence: u64,
    signer_previous: Option<Digest32>,
    capability_proofs: Vec<Digest32>,
    body: ParsedBody,
}

#[derive(Clone, Copy, Debug)]
struct ParseFailure(&'static str);

fn required_map<'a>(
    value: &'a Value<'a>,
    expected_len: usize,
    maximum_key: u64,
) -> Result<&'a [(Value<'a>, Value<'a>)], ParseFailure> {
    let pairs = value.as_map().ok_or(ParseFailure("body must be a map"))?;
    if pairs.len() != expected_len
        || pairs
            .iter()
            .any(|(key, _)| !matches!(key.as_u64(), Some(value) if value <= maximum_key))
    {
        return Err(ParseFailure("body has an unexpected or missing field"));
    }
    for key in 0..=maximum_key {
        if map_get_u64(pairs, key).is_none() {
            return Err(ParseFailure("body has an unexpected or missing field"));
        }
    }
    Ok(pairs)
}

fn value_digest(value: &Value<'_>) -> Result<Digest32, ParseFailure> {
    value
        .as_bytes()
        .and_then(|bytes| <[u8; 32]>::try_from(bytes).ok())
        .map(Digest32::new)
        .ok_or(ParseFailure("expected a 32-byte digest"))
}

fn optional_value_digest(value: &Value<'_>) -> Result<Option<Digest32>, ParseFailure> {
    if matches!(value, Value::Null) {
        Ok(None)
    } else {
        value_digest(value).map(Some)
    }
}

fn optional_text(value: &Value<'_>) -> Result<Option<String>, ParseFailure> {
    if matches!(value, Value::Null) {
        Ok(None)
    } else {
        value
            .as_text()
            .map(str::to_owned)
            .map(Some)
            .ok_or(ParseFailure("expected text or null"))
    }
}

fn parse_sha256_ref(value: &Value<'_>) -> Result<Digest32, ParseFailure> {
    let fields = value
        .as_array()
        .filter(|fields| fields.len() == 2)
        .ok_or(ParseFailure("invalid SHA-256 reference"))?;
    if fields[0].as_u64() != Some(1) {
        return Err(ParseFailure("unsupported digest algorithm"));
    }
    value_digest(&fields[1])
}

fn parse_descriptor(value: &Value<'_>) -> Result<[u8; 32], ParseFailure> {
    let pairs = value
        .as_map()
        .filter(|pairs| pairs.len() == 4)
        .ok_or(ParseFailure("invalid Ed25519 COSE key"))?;
    let signed = |wanted: i64| {
        pairs
            .iter()
            .find_map(|(key, value)| (key.as_i64() == Some(wanted)).then_some(value))
    };
    if signed(1).and_then(Value::as_u64) != Some(1)
        || signed(3).and_then(Value::as_i64) != Some(-8)
        || signed(-1).and_then(Value::as_u64) != Some(6)
    {
        return Err(ParseFailure("invalid Ed25519 COSE key"));
    }
    let public_key = signed(-2)
        .and_then(Value::as_bytes)
        .and_then(|bytes| <[u8; 32]>::try_from(bytes).ok())
        .ok_or(ParseFailure("invalid Ed25519 COSE key"))?;
    VerifyingKey::from_bytes(&public_key).map_err(|_| ParseFailure("invalid Ed25519 key"))?;
    let mut canonical = Encoder::new(Vec::new());
    encode_descriptor(&mut canonical, &public_key);
    if canonical.into_writer() != encode_canonical(value) {
        return Err(ParseFailure("noncanonical Ed25519 COSE key"));
    }
    Ok(public_key)
}

fn parse_core_0_0_genesis_body(value: &Value<'_>) -> Result<Digest32, ParseFailure> {
    let fields = required_map(value, 2, 1)?;
    parse_descriptor(
        map_get_u64(fields, 0).ok_or(ParseFailure("missing identity root descriptor"))?,
    )?;
    value_digest(map_get_u64(fields, 1).ok_or(ParseFailure("missing identity nonce"))?)
}

fn parse_core_0_0_delegation_body(value: &Value<'_>) -> Result<(), ParseFailure> {
    let fields = required_map(value, 3, 2)?;
    let device_public_key = parse_descriptor(
        map_get_u64(fields, 0).ok_or(ParseFailure("missing delegated key descriptor"))?,
    )?;
    let key = VerifyingKey::from_bytes(&device_public_key)
        .map_err(|_| ParseFailure("invalid delegated key"))?;
    if key.is_weak() {
        return Err(ParseFailure("invalid delegated key"));
    }
    let kinds = map_get_u64(fields, 1)
        .and_then(Value::as_array)
        .filter(|values| (1..=128).contains(&values.len()))
        .ok_or(ParseFailure("invalid delegated event kinds"))?;
    let kinds = kinds
        .iter()
        .map(|value| {
            value
                .as_text()
                .filter(|kind| lowercase_token(kind, 3, 64))
                .ok_or(ParseFailure("invalid delegated event kind"))
        })
        .collect::<Result<Vec<_>, _>>()?;
    if !strictly_sorted(&kinds)
        || kinds.iter().any(|kind| {
            matches!(
                *kind,
                "identity.genesis"
                    | "key.delegate"
                    | "key.revoke"
                    | "key.rotate"
                    | "identity.retire"
            )
        })
    {
        return Err(ParseFailure("invalid delegated event kinds"));
    }
    match map_get_u64(fields, 2) {
        Some(Value::Null) => {}
        Some(value) if value.as_u64().is_some_and(|value| value <= MAX_SAFE_UINT) => {}
        _ => return Err(ParseFailure("invalid delegation expiry")),
    }
    Ok(())
}

fn parse_artifact(value: &Value<'_>) -> Result<Core01ReleaseArtifact, ParseFailure> {
    let fields = required_map(value, 4, 3)?;
    let artifact = Core01ReleaseArtifact {
        artifact_name: map_get_u64(fields, 0)
            .and_then(Value::as_text)
            .ok_or(ParseFailure("invalid artifact name"))?
            .to_owned(),
        target_id: map_get_u64(fields, 1)
            .and_then(Value::as_text)
            .ok_or(ParseFailure("invalid artifact target"))?
            .to_owned(),
        byte_length: map_get_u64(fields, 2)
            .and_then(Value::as_u64)
            .ok_or(ParseFailure("invalid artifact length"))?,
        sha256: parse_sha256_ref(
            map_get_u64(fields, 3).ok_or(ParseFailure("missing artifact digest"))?,
        )?,
    };
    Ok(artifact)
}

fn parse_core_0_1_body(kind: &str, value: &Value<'_>) -> Result<Core01Body, ParseFailure> {
    let body = match kind {
        "profile.update" => {
            let fields = required_map(value, 4, 3)?;
            Core01Body::ProfileUpdate {
                expected_previous: optional_value_digest(
                    map_get_u64(fields, 0).ok_or(ParseFailure("missing profile predecessor"))?,
                )?,
                display_name: optional_text(
                    map_get_u64(fields, 1).ok_or(ParseFailure("missing display name"))?,
                )?,
                biography: optional_text(
                    map_get_u64(fields, 2).ok_or(ParseFailure("missing biography"))?,
                )?,
                avatar_manifest: optional_value_digest(
                    map_get_u64(fields, 3).ok_or(ParseFailure("missing avatar reference"))?,
                )?,
            }
        }
        "content.text.publish" => {
            let fields = required_map(value, 3, 2)?;
            let record_nonce = map_get_u64(fields, 0)
                .and_then(Value::as_bytes)
                .and_then(|bytes| <[u8; 32]>::try_from(bytes).ok())
                .ok_or(ParseFailure("invalid record nonce"))?;
            let text = map_get_u64(fields, 1)
                .and_then(Value::as_text)
                .ok_or(ParseFailure("invalid public text"))?
                .to_owned();
            let references = map_get_u64(fields, 2)
                .and_then(Value::as_array)
                .ok_or(ParseFailure("invalid image references"))?;
            let image_manifests = references
                .iter()
                .map(value_digest)
                .collect::<Result<Vec<_>, _>>()?;
            Core01Body::ContentTextPublish {
                record_nonce,
                text,
                image_manifests,
            }
        }
        "content.image.manifest" => {
            let fields = required_map(value, 6, 5)?;
            Core01Body::ContentImageManifest {
                blob_digest: parse_sha256_ref(
                    map_get_u64(fields, 0).ok_or(ParseFailure("missing blob digest"))?,
                )?,
                blob_length: map_get_u64(fields, 1)
                    .and_then(Value::as_u64)
                    .ok_or(ParseFailure("invalid blob length"))?,
                media_type: map_get_u64(fields, 2)
                    .and_then(Value::as_text)
                    .ok_or(ParseFailure("invalid image media type"))?
                    .to_owned(),
                pixel_width: map_get_u64(fields, 3)
                    .and_then(Value::as_u64)
                    .and_then(|value| u16::try_from(value).ok())
                    .ok_or(ParseFailure("invalid image width"))?,
                pixel_height: map_get_u64(fields, 4)
                    .and_then(Value::as_u64)
                    .and_then(|value| u16::try_from(value).ok())
                    .ok_or(ParseFailure("invalid image height"))?,
                alt_text: map_get_u64(fields, 5)
                    .and_then(Value::as_text)
                    .ok_or(ParseFailure("invalid image alt text"))?
                    .to_owned(),
            }
        }
        "content.supersede" => {
            let fields = required_map(value, 3, 2)?;
            Core01Body::ContentSupersede {
                record_key: value_digest(
                    map_get_u64(fields, 0).ok_or(ParseFailure("missing record key"))?,
                )?,
                expected_current: value_digest(
                    map_get_u64(fields, 1).ok_or(ParseFailure("missing current publication"))?,
                )?,
                replacement: value_digest(
                    map_get_u64(fields, 2).ok_or(ParseFailure("missing replacement"))?,
                )?,
            }
        }
        "content.retract" => {
            let fields = required_map(value, 2, 1)?;
            Core01Body::ContentRetract {
                record_key: value_digest(
                    map_get_u64(fields, 0).ok_or(ParseFailure("missing record key"))?,
                )?,
                expected_current: value_digest(
                    map_get_u64(fields, 1).ok_or(ParseFailure("missing current publication"))?,
                )?,
            }
        }
        "key.revoke" => {
            let fields = required_map(value, 3, 2)?;
            Core01Body::KeyRevoke {
                delegation_event_id: value_digest(
                    map_get_u64(fields, 0).ok_or(ParseFailure("missing delegation reference"))?,
                )?,
                device_key_id: value_digest(
                    map_get_u64(fields, 1).ok_or(ParseFailure("missing device key ID"))?,
                )?,
                accepted_device_head: optional_value_digest(
                    map_get_u64(fields, 2).ok_or(ParseFailure("missing accepted device head"))?,
                )?,
            }
        }
        "key.rotate" => {
            let fields = required_map(value, 3, 2)?;
            Core01Body::KeyRotate {
                new_root_public_key: parse_descriptor(
                    map_get_u64(fields, 0).ok_or(ParseFailure("missing successor root"))?,
                )?,
                rotation_nonce: map_get_u64(fields, 1)
                    .and_then(Value::as_bytes)
                    .and_then(|bytes| <[u8; 32]>::try_from(bytes).ok())
                    .ok_or(ParseFailure("invalid rotation nonce"))?,
                successor_proof: map_get_u64(fields, 2)
                    .and_then(Value::as_bytes)
                    .and_then(|bytes| <[u8; 64]>::try_from(bytes).ok())
                    .ok_or(ParseFailure("invalid successor proof"))?,
            }
        }
        "software.release" => {
            let fields = required_map(value, 6, 5)?;
            let artifacts = map_get_u64(fields, 3)
                .and_then(Value::as_array)
                .ok_or(ParseFailure("invalid release artifacts"))?
                .iter()
                .map(parse_artifact)
                .collect::<Result<Vec<_>, _>>()?;
            let advisory_ids = map_get_u64(fields, 5)
                .and_then(Value::as_array)
                .ok_or(ParseFailure("invalid advisory IDs"))?
                .iter()
                .map(|value| {
                    value
                        .as_text()
                        .map(str::to_owned)
                        .ok_or(ParseFailure("invalid advisory ID"))
                })
                .collect::<Result<Vec<_>, _>>()?;
            Core01Body::SoftwareRelease {
                project_id: map_get_u64(fields, 0)
                    .and_then(Value::as_text)
                    .ok_or(ParseFailure("invalid project ID"))?
                    .to_owned(),
                release_label: map_get_u64(fields, 1)
                    .and_then(Value::as_text)
                    .ok_or(ParseFailure("invalid release label"))?
                    .to_owned(),
                source_tree_digest: parse_sha256_ref(
                    map_get_u64(fields, 2).ok_or(ParseFailure("missing source tree digest"))?,
                )?,
                artifacts,
                previous_release: optional_value_digest(
                    map_get_u64(fields, 4).ok_or(ParseFailure("missing previous release"))?,
                )?,
                advisory_ids,
            }
        }
        _ => return Err(ParseFailure("unsupported ion.core@0.1 event kind")),
    };
    validate_body(&body).map_err(|_| ParseFailure("event body violates profile bounds"))?;
    Ok(body)
}

fn parse_event<'a>(input: &Core01Evidence<'a>) -> Result<ParsedEvent<'a>, ParseFailure> {
    if input.bytes.len() > MAX_EVENT_BYTES {
        return Err(ParseFailure("event exceeds 65,536 bytes"));
    }
    let mut budget = Budget::default();
    let outer = decode_canonical_with_budget(input.bytes, 0, Limits::envelope(), &mut budget)
        .map_err(|_| ParseFailure("event is malformed or noncanonical"))?;
    let Value::Tag(18, tagged) = outer else {
        return Err(ParseFailure("event is not a COSE_Sign1 tag"));
    };
    let envelope = tagged
        .as_array()
        .filter(|values| values.len() == 4)
        .ok_or(ParseFailure("invalid COSE_Sign1 envelope"))?;
    if envelope[0].as_bytes() != Some(PROTECTED_ED25519)
        || !envelope[1].as_map().is_some_and(<[_]>::is_empty)
        || envelope[3].as_bytes().is_none_or(|bytes| bytes.len() != 64)
    {
        return Err(ParseFailure("unsupported COSE envelope"));
    }
    let payload_bytes = envelope[2]
        .as_bytes()
        .filter(|bytes| !bytes.is_empty() && bytes.len() <= 61_440)
        .ok_or(ParseFailure("invalid payload bytes"))?;
    let payload = decode_canonical_with_budget(payload_bytes, 2, Limits::payload(), &mut budget)
        .map_err(|_| ParseFailure("payload is malformed or noncanonical"))?;
    let fields = required_map(&payload, 14, 13)?;
    let wire = map_get_u64(fields, 0)
        .and_then(Value::as_array)
        .filter(|value| value.len() == 2)
        .ok_or(ParseFailure("invalid wire version"))?;
    if wire[0].as_u64() != Some(0) || wire[1].as_u64() != Some(0) {
        return Err(ParseFailure("unsupported wire version"));
    }
    let profile = map_get_u64(fields, 1)
        .and_then(Value::as_array)
        .filter(|value| value.len() == 3)
        .ok_or(ParseFailure("invalid profile declaration"))?;
    if profile[0].as_text() != Some("ion.core") || profile[1].as_u64() != Some(0) {
        return Err(ParseFailure("unsupported profile"));
    }
    let profile_minor = profile[2]
        .as_u64()
        .and_then(|value| u16::try_from(value).ok())
        .ok_or(ParseFailure("invalid profile version"))?;
    let kind = map_get_u64(fields, 2)
        .and_then(Value::as_text)
        .ok_or(ParseFailure("invalid event kind"))?
        .to_owned();
    let issuer_identity =
        optional_value_digest(map_get_u64(fields, 3).ok_or(ParseFailure("missing issuer"))?)?;
    let signing_key_ref =
        optional_value_digest(map_get_u64(fields, 4).ok_or(ParseFailure("missing signer"))?)?;
    let signer_sequence = map_get_u64(fields, 5)
        .and_then(Value::as_u64)
        .filter(|value| *value <= MAX_SAFE_UINT)
        .ok_or(ParseFailure("invalid signer sequence"))?;
    let signer_previous = optional_value_digest(
        map_get_u64(fields, 6).ok_or(ParseFailure("missing signer predecessor"))?,
    )?;
    if (signer_sequence == 0) != signer_previous.is_none() {
        return Err(ParseFailure("inconsistent signer predecessor"));
    }
    let scope =
        optional_value_digest(map_get_u64(fields, 7).ok_or(ParseFailure("missing scope"))?)?;
    let authored_at_ms = map_get_u64(fields, 8)
        .and_then(Value::as_u64)
        .filter(|value| *value <= MAX_SAFE_UINT)
        .ok_or(ParseFailure("invalid authored time"))?;
    let body_bytes = map_get_u64(fields, 9)
        .and_then(Value::as_bytes)
        .filter(|bytes| !bytes.is_empty() && bytes.len() <= MAX_BODY_BYTES)
        .ok_or(ParseFailure("invalid body bytes"))?;
    let body_value = decode_canonical_with_budget(body_bytes, 3, Limits::ion_value(), &mut budget)
        .map_err(|_| ParseFailure("body is malformed or noncanonical"))?;
    let relationships = map_get_u64(fields, 10)
        .and_then(Value::as_array)
        .ok_or(ParseFailure("invalid relationships"))?;
    let proof_values = map_get_u64(fields, 11)
        .and_then(Value::as_array)
        .ok_or(ParseFailure("invalid capability proofs"))?;
    let capability_proofs = proof_values
        .iter()
        .map(value_digest)
        .collect::<Result<Vec<_>, _>>()?;
    let critical = map_get_u64(fields, 12)
        .and_then(Value::as_array)
        .ok_or(ParseFailure("invalid critical extensions"))?;
    map_get_u64(fields, 13)
        .and_then(Value::as_array)
        .ok_or(ParseFailure("invalid optional extensions"))?;

    let body = match (profile_minor, kind.as_str()) {
        (0, "identity.genesis") => {
            if issuer_identity.is_some()
                || signing_key_ref.is_some()
                || signer_sequence != 0
                || signer_previous.is_some()
                || scope.is_some()
                || !relationships.is_empty()
                || !capability_proofs.is_empty()
                || !critical.is_empty()
            {
                return Err(ParseFailure(
                    "ion.core@0.0 genesis cross-field rule violated",
                ));
            }
            ParsedBody::Genesis {
                identity_nonce: parse_core_0_0_genesis_body(&body_value)?,
            }
        }
        (0, "key.delegate") => {
            if issuer_identity.is_none()
                || signing_key_ref.is_none()
                || signer_sequence == 0
                || signer_previous.is_none()
                || !relationships.is_empty()
                || !capability_proofs.is_empty()
                || !critical.is_empty()
            {
                return Err(ParseFailure(
                    "ion.core@0.0 delegation cross-field rule violated",
                ));
            }
            parse_core_0_0_delegation_body(&body_value)?;
            ParsedBody::Delegation { scope }
        }
        (0, _) => ParsedBody::Unsupported,
        (1, _) => {
            if issuer_identity.is_none()
                || signing_key_ref.is_none()
                || scope.is_some()
                || !relationships.is_empty()
                || !critical.is_empty()
            {
                return Err(ParseFailure("ion.core@0.1 cross-field rule violated"));
            }
            let body = parse_core_0_1_body(&kind, &body_value)?;
            if (body.is_root_only() && !capability_proofs.is_empty())
                || (!body.is_root_only() && capability_proofs.len() != 1)
            {
                return Err(ParseFailure(
                    "root events require no capability proof; device events require exactly one",
                ));
            }
            ParsedBody::Core01(body)
        }
        _ => ParsedBody::Unsupported,
    };
    Ok(ParsedEvent {
        label: if input.label.is_empty() || input.label.len() > 128 {
            "input".to_owned()
        } else {
            input.label.to_owned()
        },
        bytes: input.bytes,
        event_id: event_id(input.bytes),
        authored_at_ms,
        kind,
        issuer_identity,
        signing_key_ref,
        signer_sequence,
        signer_previous,
        capability_proofs,
        body,
    })
}

pub(crate) fn inspect_core_profile_references(
    input_label: &str,
    bytes: &[u8],
) -> Option<crate::ProfileReferenceInspection> {
    let event = parse_event(&Core01Evidence {
        label: input_label,
        bytes,
    })
    .ok()?;
    let profile = match &event.body {
        ParsedBody::Genesis { .. } | ParsedBody::Delegation { .. } => "ion.core@0.0",
        ParsedBody::Core01(_) => "ion.core@0.1",
        ParsedBody::Unsupported => return None,
    };
    let mut inspection = crate::references::inspection_base(crate::references::InspectionBase {
        input_label,
        event_id: event.event_id,
        profile,
        kind: event.kind,
        issuer_identity_id: event.issuer_identity,
        signing_key_id: event.signing_key_ref,
        signer_sequence: event.signer_sequence,
        signer_predecessor_event_id: event.signer_previous,
        capability_proof_event_ids: event.capability_proofs,
    });
    let mut semantic = |relation: &str, event_id: Digest32| {
        inspection
            .semantic_event_refs
            .push(crate::ProfileSemanticEventReference {
                relation: relation.to_owned(),
                event_id,
            });
    };
    match event.body {
        ParsedBody::Genesis { identity_nonce } => {
            inspection
                .opaque_digest_refs
                .push(crate::ProfileOpaqueDigestReference {
                    relation: "identity_nonce".to_owned(),
                    digest: identity_nonce,
                })
        }
        ParsedBody::Delegation { scope } => {
            if let Some(digest) = scope {
                inspection
                    .opaque_digest_refs
                    .push(crate::ProfileOpaqueDigestReference {
                        relation: "delegation_scope".to_owned(),
                        digest,
                    });
            }
        }
        ParsedBody::Core01(body) => match body {
            Core01Body::ProfileUpdate {
                expected_previous,
                avatar_manifest,
                ..
            } => {
                if let Some(event_id) = expected_previous {
                    semantic("expected_previous_profile", event_id);
                }
                if let Some(event_id) = avatar_manifest {
                    semantic("avatar_manifest", event_id);
                }
            }
            Core01Body::ContentTextPublish {
                record_nonce,
                image_manifests,
                ..
            } => {
                for event_id in image_manifests {
                    semantic("image_manifest", event_id);
                }
                inspection
                    .opaque_digest_refs
                    .push(crate::ProfileOpaqueDigestReference {
                        relation: "record_nonce".to_owned(),
                        digest: Digest32::new(record_nonce),
                    });
            }
            Core01Body::ContentImageManifest {
                blob_digest,
                blob_length,
                ..
            } => inspection.object_refs.push(crate::ProfileObjectReference {
                relation: "image_blob".to_owned(),
                object_kind: crate::ProfileObjectReferenceKind::Blob,
                object_id: blob_digest,
                byte_length: Some(blob_length),
            }),
            Core01Body::ContentSupersede {
                record_key,
                expected_current,
                replacement,
            } => {
                semantic("expected_current", expected_current);
                semantic("replacement", replacement);
                inspection
                    .opaque_digest_refs
                    .push(crate::ProfileOpaqueDigestReference {
                        relation: "record_key".to_owned(),
                        digest: record_key,
                    });
            }
            Core01Body::ContentRetract {
                record_key,
                expected_current,
            } => {
                semantic("expected_current", expected_current);
                inspection
                    .opaque_digest_refs
                    .push(crate::ProfileOpaqueDigestReference {
                        relation: "record_key".to_owned(),
                        digest: record_key,
                    });
            }
            Core01Body::KeyRevoke {
                delegation_event_id,
                accepted_device_head,
                ..
            } => {
                semantic("delegation", delegation_event_id);
                if let Some(event_id) = accepted_device_head {
                    semantic("accepted_device_head", event_id);
                }
            }
            Core01Body::KeyRotate { rotation_nonce, .. } => {
                inspection
                    .opaque_digest_refs
                    .push(crate::ProfileOpaqueDigestReference {
                        relation: "rotation_nonce".to_owned(),
                        digest: Digest32::new(rotation_nonce),
                    })
            }
            Core01Body::SoftwareRelease {
                source_tree_digest,
                artifacts,
                previous_release,
                ..
            } => {
                if let Some(event_id) = previous_release {
                    semantic("previous_release", event_id);
                }
                inspection
                    .opaque_digest_refs
                    .push(crate::ProfileOpaqueDigestReference {
                        relation: "source_tree".to_owned(),
                        digest: source_tree_digest,
                    });
                inspection
                    .opaque_digest_refs
                    .extend(artifacts.into_iter().map(|artifact| {
                        crate::ProfileOpaqueDigestReference {
                            relation: "release_artifact".to_owned(),
                            digest: artifact.sha256,
                        }
                    }));
            }
        },
        ParsedBody::Unsupported => return None,
    }
    Some(inspection)
}

#[derive(Clone, Copy, Debug)]
struct ChainFact {
    identity_id: Digest32,
    key_id: Digest32,
    sequence: u64,
    previous: Option<Digest32>,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum SignerRole {
    Root,
    Device,
}

#[derive(Clone, Copy, Debug)]
struct SignerFact {
    identity_id: Digest32,
    key_id: Digest32,
    public_key: [u8; 32],
    role: SignerRole,
}

#[derive(Clone, Debug)]
struct AcceptedCore01 {
    input_index: usize,
    identity_id: Digest32,
    signing_key_ref: Digest32,
    event_id: Digest32,
    authored_at_ms: u64,
    signer_previous: Option<Digest32>,
    capability_proofs: Vec<Digest32>,
    body: Core01Body,
}

fn chain_contains(
    ancestor: Digest32,
    descendant: Digest32,
    identity_id: Digest32,
    key_id: Digest32,
    chains: &BTreeMap<Digest32, ChainFact>,
) -> bool {
    let mut cursor = Some(descendant);
    let mut visited = BTreeSet::new();
    while let Some(event_id) = cursor {
        if !visited.insert(event_id) {
            return false;
        }
        let Some(fact) = chains.get(&event_id) else {
            return false;
        };
        if fact.identity_id != identity_id || fact.key_id != key_id {
            return false;
        }
        if event_id == ancestor {
            return true;
        }
        cursor = fact.previous;
    }
    false
}

fn root_event_is_authoritative(
    identity_id: Digest32,
    signing_key_ref: Digest32,
    event_id: Digest32,
    authoritative_roots: &BTreeMap<Digest32, BTreeSet<Digest32>>,
    retirement_boundaries: &BTreeMap<(Digest32, Digest32), Vec<Digest32>>,
    invalid_root_events: &BTreeSet<Digest32>,
    chains: &BTreeMap<Digest32, ChainFact>,
) -> bool {
    if invalid_root_events.contains(&event_id)
        || !authoritative_roots
            .get(&identity_id)
            .is_some_and(|roots| roots.contains(&signing_key_ref))
    {
        return false;
    }
    retirement_boundaries
        .get(&(identity_id, signing_key_ref))
        .is_none_or(|boundaries| {
            boundaries.iter().all(|boundary| {
                chain_contains(event_id, *boundary, identity_id, signing_key_ref, chains)
            })
        })
}

fn signer_heads(
    identity_id: Digest32,
    key_id: Digest32,
    chains: &BTreeMap<Digest32, ChainFact>,
) -> Vec<Digest32> {
    let event_ids: BTreeSet<_> = chains
        .iter()
        .filter_map(|(event_id, fact)| {
            (fact.identity_id == identity_id && fact.key_id == key_id).then_some(*event_id)
        })
        .collect();
    let predecessors: BTreeSet<_> = event_ids
        .iter()
        .filter_map(|event_id| chains.get(event_id).and_then(|fact| fact.previous))
        .filter(|previous| event_ids.contains(previous))
        .collect();
    event_ids.difference(&predecessors).copied().collect()
}

#[allow(clippy::too_many_arguments)]
fn event_result(
    input_label: String,
    event_id: Option<Digest32>,
    authored_at_ms: Option<u64>,
    kind: Option<String>,
    status: Core01SubjectStatus,
    authoritative: bool,
    disposition: Disposition,
    detail: impl Into<String>,
    missing_dependencies: Vec<Digest32>,
) -> Core01EventResult {
    Core01EventResult {
        input_label,
        event_id,
        authored_at_ms,
        identity_id: None,
        signing_key_ref: None,
        signer_sequence: None,
        signer_previous: None,
        kind,
        status,
        authoritative,
        disposition,
        details: vec![detail.into()],
        missing_dependencies,
    }
}

fn for_identity(identity_id: Digest32, mut result: Core01EventResult) -> Core01EventResult {
    result.identity_id = Some(identity_id);
    result
}

fn verify_with_signer(
    event: &ParsedEvent<'_>,
    signer: SignerFact,
    predecessor: Option<ChainFact>,
) -> bool {
    let context = VerificationContext {
        signer: Some(ResolvedSigner {
            identity_id: signer.identity_id,
            key_id: signer.key_id,
            public_key: signer.public_key,
        }),
        predecessor: predecessor.map(|fact| Predecessor {
            event_id: event
                .signer_previous
                .expect("a predecessor fact is used only for a linked event"),
            identity_id: fact.identity_id,
            key_id: fact.key_id,
            signer_sequence: fact.sequence,
        }),
        input_label: None,
        evidence_view_id: None,
    };
    let report = verify_event(event.bytes, &context, evidence_view_for_bytes(event.bytes));
    report.syntax.state == SyntaxState::Canonical
        && report.cryptography.state == CryptographyState::Valid
        && (report.semantics.state == SemanticsState::Valid
            || report.primary_verdict == PrimaryVerdict::UnsupportedProfile)
}

fn blob_status(
    digest_value: Digest32,
    length: u64,
    media_type: &str,
    width: u16,
    height: u16,
    blobs: &[Core01BlobEvidence<'_>],
) -> Core01BlobStatus {
    let Some(blob) = blobs
        .iter()
        .find(|candidate| candidate.claimed_digest == digest_value)
    else {
        return Core01BlobStatus::Missing;
    };
    let computed = digest(&[blob.bytes]);
    if computed == digest_value
        && blob.bytes.len() as u64 == length
        && blob.media_type == media_type
        && blob.pixel_width == width
        && blob.pixel_height == height
    {
        Core01BlobStatus::Available
    } else {
        Core01BlobStatus::Mismatch
    }
}

fn empty_profile() -> Core01ProfileProjection {
    Core01ProfileProjection {
        status: Core01SubjectStatus::Absent,
        event_id: None,
        display_name: None,
        biography: None,
        avatar_manifest: None,
        contributing_event_ids: Vec::new(),
    }
}

fn settle_profile(
    identity_id: Digest32,
    events: &[&AcceptedCore01],
    authoritative: &BTreeSet<Digest32>,
    image_ids: &BTreeSet<Digest32>,
) -> Core01ProfileProjection {
    let candidates: Vec<_> = events
        .iter()
        .copied()
        .filter(|event| {
            event.identity_id == identity_id
                && authoritative.contains(&event.event_id)
                && matches!(event.body, Core01Body::ProfileUpdate { .. })
        })
        .collect();
    if candidates.is_empty() {
        return empty_profile();
    }
    let mut current = None;
    let mut contributing = Vec::new();
    loop {
        let children: Vec<_> = candidates
            .iter()
            .copied()
            .filter(|event| {
                matches!(
                    &event.body,
                    Core01Body::ProfileUpdate { expected_previous, .. }
                        if *expected_previous == current
                )
            })
            .collect();
        match children.as_slice() {
            [] => break,
            [only] => {
                current = Some(only.event_id);
                contributing.push(only.event_id);
            }
            _ => {
                contributing.extend(children.iter().map(|event| event.event_id));
                contributing.sort();
                contributing.dedup();
                return Core01ProfileProjection {
                    status: Core01SubjectStatus::Conflicting,
                    event_id: current,
                    display_name: None,
                    biography: None,
                    avatar_manifest: None,
                    contributing_event_ids: contributing,
                };
            }
        }
    }
    let Some(current_id) = current else {
        return Core01ProfileProjection {
            status: Core01SubjectStatus::Unverified,
            event_id: None,
            display_name: None,
            biography: None,
            avatar_manifest: None,
            contributing_event_ids: candidates.iter().map(|event| event.event_id).collect(),
        };
    };
    let current_event = candidates
        .iter()
        .find(|event| event.event_id == current_id)
        .expect("current profile came from candidates");
    let Core01Body::ProfileUpdate {
        display_name,
        biography,
        avatar_manifest,
        ..
    } = &current_event.body
    else {
        unreachable!("filtered profile candidate")
    };
    Core01ProfileProjection {
        status: if avatar_manifest.is_none_or(|id| image_ids.contains(&id)) {
            Core01SubjectStatus::Settled
        } else {
            Core01SubjectStatus::Unverified
        },
        event_id: Some(current_id),
        display_name: display_name.clone(),
        biography: biography.clone(),
        avatar_manifest: *avatar_manifest,
        contributing_event_ids: contributing,
    }
}

fn settle_release_project(
    project_id: &str,
    releases: Vec<Core01ReleaseProjection>,
) -> Core01ReleaseProjectProjection {
    let mut current = None;
    let mut status = Core01SubjectStatus::Settled;
    loop {
        let children: Vec<_> = releases
            .iter()
            .filter(|release| release.previous_release == current)
            .collect();
        match children.as_slice() {
            [] => break,
            [only] => current = Some(only.event_id),
            _ => {
                status = Core01SubjectStatus::Conflicting;
                current = None;
                break;
            }
        }
    }
    if releases.iter().all(|release| !release.trusted_update) {
        status = Core01SubjectStatus::Unverified;
    }
    Core01ReleaseProjectProjection {
        project_id: project_id.to_owned(),
        status,
        current_release: current,
        releases,
    }
}

/// Reconstructs the proposed personal-record state from exact event and blob
/// evidence. The result is independent of input order and provider storage.
/// Unsupported or unresolved evidence is retained without granting authority.
pub fn reconstruct_core_0_1(
    evidence: &[Core01Evidence<'_>],
    blobs: &[Core01BlobEvidence<'_>],
    release_trust: &[Core01ReleaseTrust],
) -> Result<Core01Reconstruction, Core01ReconstructionError> {
    if evidence.len() > GATE1_MAX_INPUT_OBJECTS {
        return Err(Core01ReconstructionError::EventCountBoundExceeded);
    }
    let total_bytes = evidence
        .iter()
        .try_fold(0_usize, |total, item| total.checked_add(item.bytes.len()));
    if total_bytes.is_none_or(|total| total as u64 > GATE1_MAX_INPUT_BYTES) {
        return Err(Core01ReconstructionError::AggregateByteBoundExceeded);
    }

    let mut parsed = Vec::new();
    let mut results: Vec<Option<Core01EventResult>> = vec![None; evidence.len()];
    let mut seen = BTreeSet::new();
    for (index, input) in evidence.iter().enumerate() {
        match parse_event(input) {
            Ok(event) if seen.insert(event.event_id) => parsed.push((index, event)),
            Ok(event) => {
                results[index] = Some(event_result(
                    event.label,
                    Some(event.event_id),
                    Some(event.authored_at_ms),
                    Some(event.kind),
                    Core01SubjectStatus::Settled,
                    false,
                    Disposition::PreservePendingEvidence,
                    "duplicate bytes deduplicated",
                    Vec::new(),
                ));
            }
            Err(failure) => {
                results[index] = Some(event_result(
                    if input.label.is_empty() {
                        "input"
                    } else {
                        input.label
                    }
                    .to_owned(),
                    None,
                    None,
                    None,
                    Core01SubjectStatus::Unverified,
                    false,
                    Disposition::Reject,
                    failure.0,
                    Vec::new(),
                ));
            }
        }
    }

    let mut genesis_by_identity = BTreeMap::new();
    let mut signers: BTreeMap<(Digest32, Digest32), SignerFact> = BTreeMap::new();
    let mut chains: BTreeMap<Digest32, ChainFact> = BTreeMap::new();
    let mut roots_by_identity: BTreeMap<Digest32, Vec<Core01RootProjection>> = BTreeMap::new();
    for (index, event) in &parsed {
        if !matches!(event.body, ParsedBody::Genesis { .. }) {
            continue;
        }
        let report = verify_event(
            event.bytes,
            &VerificationContext::default(),
            evidence_view_for_bytes(event.bytes),
        );
        let Some(Projection::IdentityGenesis(genesis)) = report.projection else {
            results[*index] = Some(event_result(
                event.label.clone(),
                Some(event.event_id),
                Some(event.authored_at_ms),
                Some(event.kind.clone()),
                Core01SubjectStatus::Unverified,
                false,
                Disposition::Reject,
                "genesis failed strict Core verification",
                Vec::new(),
            ));
            continue;
        };
        let signer = SignerFact {
            identity_id: genesis.identity_id,
            key_id: genesis.root_key_id,
            public_key: genesis.root_public_key,
            role: SignerRole::Root,
        };
        signers.insert((signer.identity_id, signer.key_id), signer);
        chains.insert(
            genesis.genesis_event_id,
            ChainFact {
                identity_id: signer.identity_id,
                key_id: signer.key_id,
                sequence: 0,
                previous: None,
            },
        );
        roots_by_identity
            .entry(genesis.identity_id)
            .or_default()
            .push(Core01RootProjection {
                key_id: genesis.root_key_id,
                public_key: genesis.root_public_key,
                authority_event: genesis.genesis_event_id,
                current: true,
            });
        genesis_by_identity.insert(genesis.identity_id, genesis.clone());
        results[*index] = Some(for_identity(
            genesis.identity_id,
            event_result(
                event.label.clone(),
                Some(event.event_id),
                Some(event.authored_at_ms),
                Some(event.kind.clone()),
                Core01SubjectStatus::Settled,
                true,
                Disposition::AcceptAuthorityWithinScope,
                "verified identity genesis",
                Vec::new(),
            ),
        ));
    }

    let mut delegations: BTreeMap<Digest32, crate::model::DelegationProjection> = BTreeMap::new();
    let mut core_events = Vec::new();
    let mut pending: BTreeSet<usize> = parsed
        .iter()
        .enumerate()
        .filter_map(|(position, (_, event))| {
            matches!(
                event.body,
                ParsedBody::Delegation { .. } | ParsedBody::Core01(_)
            )
            .then_some(position)
        })
        .collect();
    loop {
        let mut progressed = false;
        for position in pending.clone() {
            let (input_index, event) = &parsed[position];
            let (Some(identity_id), Some(signing_key_ref)) =
                (event.issuer_identity, event.signing_key_ref)
            else {
                pending.remove(&position);
                continue;
            };
            let Some(signer) = signers.get(&(identity_id, signing_key_ref)).copied() else {
                continue;
            };
            let role_collision = match &event.body {
                ParsedBody::Delegation { .. } => signer.role != SignerRole::Root,
                ParsedBody::Core01(body) => {
                    (body.is_root_only() && signer.role != SignerRole::Root)
                        || (!body.is_root_only() && signer.role != SignerRole::Device)
                }
                ParsedBody::Genesis { .. } | ParsedBody::Unsupported => false,
            };
            if role_collision {
                results[*input_index] = Some(for_identity(
                    identity_id,
                    event_result(
                        event.label.clone(),
                        Some(event.event_id),
                        Some(event.authored_at_ms),
                        Some(event.kind.clone()),
                        Core01SubjectStatus::Unverified,
                        false,
                        Disposition::Reject,
                        "event kind is forbidden for this signer role",
                        Vec::new(),
                    ),
                ));
                pending.remove(&position);
                progressed = true;
                continue;
            }
            let predecessor = match event.signer_previous {
                Some(previous) => {
                    let Some(fact) = chains.get(&previous).copied() else {
                        continue;
                    };
                    Some(fact)
                }
                None => None,
            };
            if !verify_with_signer(event, signer, predecessor) {
                results[*input_index] = Some(event_result(
                    event.label.clone(),
                    Some(event.event_id),
                    Some(event.authored_at_ms),
                    Some(event.kind.clone()),
                    Core01SubjectStatus::Unverified,
                    false,
                    Disposition::Reject,
                    "signature, signer, or predecessor verification failed",
                    event.signer_previous.into_iter().collect(),
                ));
                pending.remove(&position);
                progressed = true;
                continue;
            }
            match &event.body {
                ParsedBody::Delegation { .. } => {
                    let context = VerificationContext {
                        signer: Some(ResolvedSigner {
                            identity_id,
                            key_id: signing_key_ref,
                            public_key: signer.public_key,
                        }),
                        predecessor: predecessor.map(|fact| Predecessor {
                            event_id: event.signer_previous.expect("linked delegation"),
                            identity_id: fact.identity_id,
                            key_id: fact.key_id,
                            signer_sequence: fact.sequence,
                        }),
                        input_label: None,
                        evidence_view_id: None,
                    };
                    let report =
                        verify_event(event.bytes, &context, evidence_view_for_bytes(event.bytes));
                    if let Some(Projection::KeyDelegation(delegation)) = report.projection {
                        let delegation_identity = delegation.identity_id;
                        chains.insert(
                            event.event_id,
                            ChainFact {
                                identity_id,
                                key_id: signing_key_ref,
                                sequence: event.signer_sequence,
                                previous: event.signer_previous,
                            },
                        );
                        signers.insert(
                            (delegation.identity_id, delegation.device_key_id),
                            SignerFact {
                                identity_id: delegation.identity_id,
                                key_id: delegation.device_key_id,
                                public_key: delegation.device_public_key,
                                role: SignerRole::Device,
                            },
                        );
                        delegations.insert(event.event_id, delegation);
                        results[*input_index] = Some(for_identity(
                            delegation_identity,
                            event_result(
                                event.label.clone(),
                                Some(event.event_id),
                                Some(event.authored_at_ms),
                                Some(event.kind.clone()),
                                Core01SubjectStatus::Settled,
                                true,
                                Disposition::AcceptAuthorityWithinScope,
                                "verified direct delegation",
                                Vec::new(),
                            ),
                        ));
                    } else {
                        results[*input_index] = Some(for_identity(
                            identity_id,
                            event_result(
                                event.label.clone(),
                                Some(event.event_id),
                                Some(event.authored_at_ms),
                                Some(event.kind.clone()),
                                Core01SubjectStatus::Unverified,
                                false,
                                Disposition::Reject,
                                "direct delegation failed strict Core verification",
                                Vec::new(),
                            ),
                        ));
                    }
                }
                ParsedBody::Core01(body) => {
                    if let Core01Body::KeyRotate {
                        new_root_public_key,
                        rotation_nonce,
                        successor_proof,
                    } = body
                    {
                        let successor = VerifyingKey::from_bytes(new_root_public_key).ok();
                        let signature = ed25519_dalek::Signature::from_bytes(successor_proof);
                        if successor.is_none_or(|key| {
                            key.verify_strict(
                                &core_0_1_rotation_acceptance_bytes(
                                    identity_id,
                                    signing_key_ref,
                                    new_root_public_key,
                                    rotation_nonce,
                                ),
                                &signature,
                            )
                            .is_err()
                        }) {
                            results[*input_index] = Some(for_identity(
                                identity_id,
                                event_result(
                                    event.label.clone(),
                                    Some(event.event_id),
                                    Some(event.authored_at_ms),
                                    Some(event.kind.clone()),
                                    Core01SubjectStatus::Unverified,
                                    false,
                                    Disposition::Reject,
                                    "invalid successor-root acceptance proof",
                                    Vec::new(),
                                ),
                            ));
                            pending.remove(&position);
                            progressed = true;
                            continue;
                        }
                        let new_key_id = key_id(identity_id, new_root_public_key);
                        if signer.role == SignerRole::Root {
                            signers
                                .entry((identity_id, new_key_id))
                                .or_insert(SignerFact {
                                    identity_id,
                                    key_id: new_key_id,
                                    public_key: *new_root_public_key,
                                    role: SignerRole::Root,
                                });
                        }
                    }
                    chains.insert(
                        event.event_id,
                        ChainFact {
                            identity_id,
                            key_id: signing_key_ref,
                            sequence: event.signer_sequence,
                            previous: event.signer_previous,
                        },
                    );
                    core_events.push(AcceptedCore01 {
                        input_index: *input_index,
                        identity_id,
                        signing_key_ref,
                        event_id: event.event_id,
                        authored_at_ms: event.authored_at_ms,
                        signer_previous: event.signer_previous,
                        capability_proofs: event.capability_proofs.clone(),
                        body: body.clone(),
                    });
                }
                ParsedBody::Genesis { .. } | ParsedBody::Unsupported => {}
            }
            pending.remove(&position);
            progressed = true;
        }
        if !progressed {
            break;
        }
    }

    for position in pending {
        let (input_index, event) = &parsed[position];
        let mut missing: Vec<_> = event.signer_previous.into_iter().collect();
        if let Some(key) = event.signing_key_ref {
            if !signers
                .contains_key(&(event.issuer_identity.unwrap_or(Digest32::new([0; 32])), key))
            {
                missing.push(key);
            }
        }
        missing.sort();
        missing.dedup();
        results[*input_index] = Some(event_result(
            event.label.clone(),
            Some(event.event_id),
            Some(event.authored_at_ms),
            Some(event.kind.clone()),
            Core01SubjectStatus::Unverified,
            false,
            Disposition::PreservePendingEvidence,
            "signer or predecessor evidence is missing",
            missing,
        ));
    }
    for (input_index, event) in &parsed {
        if results[*input_index].is_none() && matches!(event.body, ParsedBody::Unsupported) {
            results[*input_index] = Some(event_result(
                event.label.clone(),
                Some(event.event_id),
                Some(event.authored_at_ms),
                Some(event.kind.clone()),
                Core01SubjectStatus::Unsupported,
                false,
                Disposition::PreserveWithoutSemanticClaim,
                "event semantics are outside ion.core@0.1",
                Vec::new(),
            ));
        }
    }

    // Settle the root path without using evidence order or timestamps. Exactly
    // one valid rotation may leave each current root edge; siblings are a
    // conflict. Each retired root retains authority only for the causal prefix
    // ending at its accepted rotation edge. It cannot keep signing after that
    // edge or authorise a sibling branch.
    let mut authoritative_roots: BTreeMap<Digest32, BTreeSet<Digest32>> = BTreeMap::new();
    let mut retirement_boundaries: BTreeMap<(Digest32, Digest32), Vec<Digest32>> = BTreeMap::new();
    let mut invalid_root_events = BTreeSet::new();
    let mut conflicting_root_events = BTreeSet::new();
    let mut semantically_invalid_root_events = BTreeSet::new();
    let mut identity_conflicts = BTreeSet::new();
    for (identity_id, genesis) in &genesis_by_identity {
        let mut current = genesis.root_key_id;
        authoritative_roots
            .entry(*identity_id)
            .or_default()
            .insert(current);
        loop {
            let heads = signer_heads(*identity_id, current, &chains);
            if heads.len() > 1 {
                for (event_id, fact) in &chains {
                    if fact.identity_id == *identity_id
                        && fact.key_id == current
                        && !heads.iter().all(|head| {
                            chain_contains(*event_id, *head, *identity_id, current, &chains)
                        })
                    {
                        invalid_root_events.insert(*event_id);
                        conflicting_root_events.insert(*event_id);
                    }
                }
                identity_conflicts.insert(*identity_id);
                break;
            }
            let rotations: Vec<_> = core_events
                .iter()
                .filter(|event| {
                    event.identity_id == *identity_id
                        && event.signing_key_ref == current
                        && matches!(event.body, Core01Body::KeyRotate { .. })
                })
                .collect();
            let mut valid_rotations = Vec::new();
            for rotation in rotations {
                let Core01Body::KeyRotate {
                    new_root_public_key,
                    ..
                } = rotation.body
                else {
                    unreachable!()
                };
                let next = key_id(*identity_id, &new_root_public_key);
                let reuses_root_key = authoritative_roots
                    .get(identity_id)
                    .is_some_and(|roots| roots.contains(&next));
                let reuses_device_key = delegations.iter().any(|(delegation_id, grant)| {
                    grant.identity_id == *identity_id
                        && grant.device_key_id == next
                        && if grant.parent_root_key_id == current {
                            chain_contains(
                                *delegation_id,
                                rotation.event_id,
                                *identity_id,
                                current,
                                &chains,
                            )
                        } else {
                            root_event_is_authoritative(
                                grant.identity_id,
                                grant.parent_root_key_id,
                                *delegation_id,
                                &authoritative_roots,
                                &retirement_boundaries,
                                &invalid_root_events,
                                &chains,
                            )
                        }
                });
                if reuses_root_key || reuses_device_key {
                    let invalid_descendants: Vec<_> = chains
                        .iter()
                        .filter_map(|(event_id, fact)| {
                            (fact.identity_id == *identity_id
                                && fact.key_id == current
                                && chain_contains(
                                    rotation.event_id,
                                    *event_id,
                                    *identity_id,
                                    current,
                                    &chains,
                                ))
                            .then_some(*event_id)
                        })
                        .collect();
                    invalid_root_events.extend(invalid_descendants.iter().copied());
                    semantically_invalid_root_events.extend(invalid_descendants);
                } else {
                    valid_rotations.push((rotation, next, new_root_public_key));
                }
            }
            // A rotation signed after an earlier rotation on the same root
            // chain is post-retirement evidence, not a second competing edge.
            // Only causally earliest rotation candidates can settle or conflict.
            let mut boundary_rotations = Vec::new();
            for candidate in &valid_rotations {
                let has_earlier_rotation = valid_rotations.iter().any(|other| {
                    other.0.event_id != candidate.0.event_id
                        && chain_contains(
                            other.0.event_id,
                            candidate.0.event_id,
                            *identity_id,
                            current,
                            &chains,
                        )
                });
                if has_earlier_rotation {
                    invalid_root_events.insert(candidate.0.event_id);
                } else {
                    boundary_rotations.push(*candidate);
                }
            }
            match boundary_rotations.as_slice() {
                [] => break,
                [(rotation, next, new_root_public_key)] => {
                    retirement_boundaries.insert((*identity_id, current), vec![rotation.event_id]);
                    if let Some(roots) = roots_by_identity.get_mut(identity_id) {
                        if let Some(previous) = roots.iter_mut().find(|root| root.key_id == current)
                        {
                            previous.current = false;
                        }
                        roots.push(Core01RootProjection {
                            key_id: *next,
                            public_key: *new_root_public_key,
                            authority_event: rotation.event_id,
                            current: true,
                        });
                    }
                    authoritative_roots
                        .entry(*identity_id)
                        .or_default()
                        .insert(*next);
                    current = *next;
                }
                _ => {
                    conflicting_root_events.extend(
                        boundary_rotations
                            .iter()
                            .map(|(rotation, _, _)| rotation.event_id),
                    );
                    retirement_boundaries.insert(
                        (*identity_id, current),
                        boundary_rotations
                            .iter()
                            .map(|(rotation, _, _)| rotation.event_id)
                            .collect(),
                    );
                    identity_conflicts.insert(*identity_id);
                    break;
                }
            }
        }
    }

    // A direct grant is usable only when its exact delegation event is on the
    // settled root prefix. Reusing one identity-scoped device key in more than
    // one otherwise-valid grant is preserved as conflict and none of the
    // ambiguous grants can authorise an event.
    let known_root_keys: BTreeSet<_> = roots_by_identity
        .iter()
        .flat_map(|(identity_id, roots)| roots.iter().map(|root| (*identity_id, root.key_id)))
        .collect();
    let mut grants_by_key: BTreeMap<(Digest32, Digest32), Vec<Digest32>> = BTreeMap::new();
    let mut reused_delegations = BTreeSet::new();
    let mut role_reuse_delegations = BTreeSet::new();
    for (delegation_id, grant) in &delegations {
        if root_event_is_authoritative(
            grant.identity_id,
            grant.parent_root_key_id,
            *delegation_id,
            &authoritative_roots,
            &retirement_boundaries,
            &invalid_root_events,
            &chains,
        ) {
            if known_root_keys.contains(&(grant.identity_id, grant.device_key_id)) {
                reused_delegations.insert(*delegation_id);
                role_reuse_delegations.insert(*delegation_id);
                identity_conflicts.insert(grant.identity_id);
            } else {
                grants_by_key
                    .entry((grant.identity_id, grant.device_key_id))
                    .or_default()
                    .push(*delegation_id);
            }
        }
    }
    let mut authoritative_delegations = BTreeSet::new();
    for ((identity_id, _), grant_ids) in grants_by_key {
        if let [grant_id] = grant_ids.as_slice() {
            authoritative_delegations.insert(*grant_id);
        } else {
            identity_conflicts.insert(identity_id);
            reused_delegations.extend(grant_ids);
        }
    }
    for (delegation_id, grant) in &delegations {
        let settled = authoritative_delegations.contains(delegation_id);
        let disposition = if settled {
            Disposition::AcceptAuthorityWithinScope
        } else if semantically_invalid_root_events.contains(delegation_id) {
            Disposition::Reject
        } else if reused_delegations.contains(delegation_id)
            || conflicting_root_events.contains(delegation_id)
        {
            Disposition::PreserveConflict
        } else {
            Disposition::AcceptWithoutAuthority
        };
        let detail = if role_reuse_delegations.contains(delegation_id) {
            "device key material is already a current or historical root key"
        } else if reused_delegations.contains(delegation_id) {
            "device key material appears in multiple direct grants"
        } else if settled {
            "verified direct delegation on the settled root path"
        } else {
            "direct delegation is outside the settled current-root prefix"
        };
        if let Some((input_index, event)) = parsed
            .iter()
            .find(|(_, event)| event.event_id == *delegation_id)
        {
            results[*input_index] = Some(for_identity(
                grant.identity_id,
                event_result(
                    event.label.clone(),
                    Some(*delegation_id),
                    Some(event.authored_at_ms),
                    Some(event.kind.clone()),
                    if settled {
                        Core01SubjectStatus::Settled
                    } else {
                        Core01SubjectStatus::Unverified
                    },
                    settled,
                    disposition,
                    detail,
                    Vec::new(),
                ),
            ));
        }
    }

    // Revocation is a root checkpoint over the complete local evidence set,
    // not an arrival-order switch. Settle all root-authorised revocations
    // before evaluating any device action.
    let mut revocation_candidates: BTreeMap<Digest32, BTreeSet<Option<Digest32>>> = BTreeMap::new();
    for event in &core_events {
        let candidate = {
            let root_authority = root_event_is_authoritative(
                event.identity_id,
                event.signing_key_ref,
                event.event_id,
                &authoritative_roots,
                &retirement_boundaries,
                &invalid_root_events,
                &chains,
            );
            match (&event.body, root_authority) {
                (
                    Core01Body::KeyRevoke {
                        delegation_event_id,
                        device_key_id,
                        accepted_device_head,
                        ..
                    },
                    true,
                ) => delegations
                    .get(delegation_event_id)
                    .filter(|grant| {
                        authoritative_delegations.contains(delegation_event_id)
                            && grant.device_key_id == *device_key_id
                    })
                    .and_then(|grant| {
                        accepted_device_head
                            .is_none_or(|head| {
                                core_events.iter().any(|candidate| {
                                    candidate.event_id == head
                                        && candidate.identity_id == grant.identity_id
                                        && candidate.signing_key_ref == grant.device_key_id
                                })
                            })
                            .then_some((*delegation_event_id, *accepted_device_head))
                    }),
                _ => None,
            }
        };
        if let Some((delegation_id, accepted_head)) = candidate {
            revocation_candidates
                .entry(delegation_id)
                .or_default()
                .insert(accepted_head);
        }
    }
    let mut revocations = BTreeMap::new();
    for (delegation_id, accepted_heads) in revocation_candidates {
        let accepted_head = if accepted_heads.len() == 1 {
            accepted_heads.into_iter().next().flatten()
        } else {
            if let Some(grant) = delegations.get(&delegation_id) {
                identity_conflicts.insert(grant.identity_id);
            }
            None
        };
        revocations.insert(delegation_id, accepted_head);
    }
    let mut accepted_device_history: BTreeMap<Digest32, BTreeSet<Digest32>> = BTreeMap::new();
    for (delegation_id, accepted_head) in &revocations {
        let mut accepted = BTreeSet::new();
        let Some(grant) = delegations.get(delegation_id) else {
            continue;
        };
        let mut cursor = *accepted_head;
        while let Some(event_id) = cursor {
            let Some(event) = core_events.iter().find(|candidate| {
                candidate.event_id == event_id
                    && candidate.identity_id == grant.identity_id
                    && candidate.signing_key_ref == grant.device_key_id
            }) else {
                accepted.clear();
                break;
            };
            if !accepted.insert(event_id) {
                accepted.clear();
                break;
            }
            cursor = event.signer_previous;
        }
        accepted_device_history.insert(*delegation_id, accepted);
    }
    let mut authoritative_events = BTreeSet::new();
    let mut grant_valid_events = BTreeSet::new();
    for event in &core_events {
        let root_authority = root_event_is_authoritative(
            event.identity_id,
            event.signing_key_ref,
            event.event_id,
            &authoritative_roots,
            &retirement_boundaries,
            &invalid_root_events,
            &chains,
        );
        let proof = (!event.body.is_root_only())
            .then(|| event.capability_proofs.first().copied())
            .flatten();
        let presented_grant =
            proof.and_then(|proof| delegations.get(&proof).map(|grant| (proof, grant)));
        let grant_matches_action = presented_grant.is_some_and(|(_, grant)| {
            grant.identity_id == event.identity_id
                && grant.device_key_id == event.signing_key_ref
                && grant.scope.is_none()
                && grant.expires_at_ms.is_none()
                && grant
                    .permitted_event_kinds
                    .iter()
                    .any(|kind| kind == event.body.kind())
        });
        let device_grant = presented_grant.and_then(|(proof, _)| {
            (grant_matches_action && authoritative_delegations.contains(&proof)).then_some(proof)
        });
        let proof_valid = event.body.is_root_only() || device_grant.is_some();
        let authoritative = if event.body.is_root_only() {
            root_authority
        } else {
            if proof_valid {
                grant_valid_events.insert(event.event_id);
            }
            proof_valid
                && device_grant.is_some_and(|grant| {
                    !revocations.contains_key(&grant)
                        || accepted_device_history
                            .get(&grant)
                            .is_some_and(|accepted| accepted.contains(&event.event_id))
                })
        };
        if authoritative {
            authoritative_events.insert(event.event_id);
        }
        let proof_missing = proof.is_some_and(|proof| !delegations.contains_key(&proof));
        let proof_semantically_invalid =
            proof.is_some_and(|proof| semantically_invalid_root_events.contains(&proof));
        let root_event_conflicting = conflicting_root_events.contains(&event.event_id)
            || (event.body.is_root_only()
                && retirement_boundaries
                    .get(&(event.identity_id, event.signing_key_ref))
                    .is_some_and(|boundaries| boundaries.len() > 1));
        let proof_conflicting = presented_grant.is_some_and(|(proof, _)| {
            grant_matches_action
                && !authoritative_delegations.contains(&proof)
                && (reused_delegations.contains(&proof) || conflicting_root_events.contains(&proof))
        });
        let disposition = if authoritative {
            Disposition::AcceptAuthorityWithinScope
        } else if semantically_invalid_root_events.contains(&event.event_id)
            || proof_semantically_invalid
        {
            Disposition::Reject
        } else if root_event_conflicting || proof_conflicting {
            Disposition::PreserveConflict
        } else if proof_missing {
            Disposition::PreservePendingEvidence
        } else if event.body.is_root_only() {
            if root_authority {
                Disposition::AcceptAuthorityWithinScope
            } else {
                Disposition::AcceptWithoutAuthority
            }
        } else if device_grant.is_some() || grant_matches_action {
            Disposition::AcceptWithoutAuthority
        } else {
            Disposition::Reject
        };
        let missing_dependencies = if proof_missing {
            proof.into_iter().collect()
        } else {
            Vec::new()
        };
        results[event.input_index] = Some(for_identity(
            event.identity_id,
            event_result(
                evidence[event.input_index].label.to_owned(),
                Some(event.event_id),
                Some(event.authored_at_ms),
                Some(event.body.kind().to_owned()),
                if authoritative {
                    Core01SubjectStatus::Settled
                } else {
                    Core01SubjectStatus::Unverified
                },
                authoritative,
                disposition,
                if authoritative {
                    "signature, chain, and authority settled"
                } else {
                    "cryptographically valid but authority is unresolved"
                },
                missing_dependencies,
            ),
        ));
    }

    let event_refs: Vec<_> = core_events.iter().collect();
    let mut identities = Vec::new();
    for (identity_id, genesis) in genesis_by_identity {
        let mut images = Vec::new();
        for event in event_refs.iter().copied().filter(|event| {
            event.identity_id == identity_id
                && authoritative_events.contains(&event.event_id)
                && matches!(event.body, Core01Body::ContentImageManifest { .. })
        }) {
            let Core01Body::ContentImageManifest {
                blob_digest,
                blob_length,
                ref media_type,
                pixel_width,
                pixel_height,
                ref alt_text,
            } = event.body
            else {
                unreachable!()
            };
            images.push(Core01ImageProjection {
                event_id: event.event_id,
                blob_digest,
                blob_length,
                media_type: media_type.clone(),
                pixel_width,
                pixel_height,
                alt_text: alt_text.clone(),
                blob_status: blob_status(
                    blob_digest,
                    blob_length,
                    media_type,
                    pixel_width,
                    pixel_height,
                    blobs,
                ),
            });
        }
        images.sort_by_key(|image| image.event_id);
        let image_ids: BTreeSet<_> = images.iter().map(|image| image.event_id).collect();

        let mut publications_by_key: BTreeMap<Digest32, Vec<Core01TextProjection>> =
            BTreeMap::new();
        for event in event_refs.iter().copied().filter(|event| {
            event.identity_id == identity_id
                && authoritative_events.contains(&event.event_id)
                && matches!(event.body, Core01Body::ContentTextPublish { .. })
        }) {
            let Core01Body::ContentTextPublish {
                record_nonce,
                ref text,
                ref image_manifests,
            } = event.body
            else {
                unreachable!()
            };
            publications_by_key
                .entry(core_0_1_record_key(identity_id, &record_nonce))
                .or_default()
                .push(Core01TextProjection {
                    event_id: event.event_id,
                    text: text.clone(),
                    image_manifests: image_manifests.clone(),
                });
        }
        let mut records = Vec::new();
        for (record_key, mut publications) in publications_by_key {
            publications.sort_by_key(|publication| publication.event_id);
            let mut missing: Vec<_> = publications
                .iter()
                .flat_map(|publication| publication.image_manifests.iter().copied())
                .filter(|reference| !image_ids.contains(reference))
                .collect();
            missing.sort();
            missing.dedup();
            let replacement_ids: BTreeSet<_> = event_refs
                .iter()
                .copied()
                .filter_map(|event| match event.body {
                    Core01Body::ContentSupersede {
                        record_key: key,
                        replacement,
                        ..
                    } if event.identity_id == identity_id
                        && key == record_key
                        && authoritative_events.contains(&event.event_id) =>
                    {
                        Some(replacement)
                    }
                    _ => None,
                })
                .collect();
            let initial_publications: Vec<_> = publications
                .iter()
                .filter(|publication| !replacement_ids.contains(&publication.event_id))
                .collect();
            let mut status = if initial_publications.len() == 1 {
                Core01SubjectStatus::Settled
            } else {
                Core01SubjectStatus::Conflicting
            };
            if !missing.is_empty() {
                status = Core01SubjectStatus::Unverified;
            }
            let mut current = initial_publications
                .first()
                .filter(|_| initial_publications.len() == 1)
                .map(|publication| publication.event_id);
            let mut retraction = None;
            let mut contributing: Vec<_> = publications.iter().map(|item| item.event_id).collect();
            if let Some(mut head) = current {
                loop {
                    let transitions: Vec<_> = event_refs
                        .iter()
                        .copied()
                        .filter(|event| {
                            event.identity_id == identity_id
                                && authoritative_events.contains(&event.event_id)
                                && match event.body {
                                    Core01Body::ContentSupersede {
                                        record_key: key,
                                        expected_current,
                                        ..
                                    }
                                    | Core01Body::ContentRetract {
                                        record_key: key,
                                        expected_current,
                                    } => key == record_key && expected_current == head,
                                    _ => false,
                                }
                        })
                        .collect();
                    match transitions.as_slice() {
                        [] => break,
                        [transition] => {
                            contributing.push(transition.event_id);
                            match transition.body {
                                Core01Body::ContentSupersede { replacement, .. } => {
                                    if publications.iter().any(|item| item.event_id == replacement)
                                    {
                                        head = replacement;
                                        current = Some(replacement);
                                    } else {
                                        status = Core01SubjectStatus::Unverified;
                                        missing.push(replacement);
                                        break;
                                    }
                                }
                                Core01Body::ContentRetract { .. } => {
                                    current = None;
                                    retraction = Some(transition.event_id);
                                    status = Core01SubjectStatus::Retracted;
                                    break;
                                }
                                _ => unreachable!(),
                            }
                        }
                        _ => {
                            status = Core01SubjectStatus::Conflicting;
                            current = None;
                            contributing.extend(transitions.iter().map(|event| event.event_id));
                            break;
                        }
                    }
                }
            }
            contributing.sort();
            contributing.dedup();
            missing.sort();
            missing.dedup();
            records.push(Core01RecordProjection {
                record_key,
                status,
                current_publication: current,
                retraction_event_id: retraction,
                publications,
                contributing_event_ids: contributing,
                missing_dependencies: missing,
            });
        }

        let mut devices: Vec<_> = delegations
            .values()
            .filter(|grant| grant.identity_id == identity_id)
            .map(|grant| {
                let revoked = revocations.contains_key(&grant.delegation_event_id);
                let observed_events: Vec<_> = core_events
                    .iter()
                    .filter(|event| {
                        event.identity_id == identity_id
                            && event.signing_key_ref == grant.device_key_id
                            && grant_valid_events.contains(&event.event_id)
                    })
                    .collect();
                let observed_ids: BTreeSet<_> =
                    observed_events.iter().map(|event| event.event_id).collect();
                let predecessors: BTreeSet<_> = observed_events
                    .iter()
                    .filter_map(|event| event.signer_previous)
                    .filter(|previous| observed_ids.contains(previous))
                    .collect();
                let observed_head_event_ids: Vec<_> =
                    observed_ids.difference(&predecessors).copied().collect();
                Core01DeviceProjection {
                    delegation_event_id: grant.delegation_event_id,
                    key_id: grant.device_key_id,
                    public_key: grant.device_public_key,
                    permitted_kinds: grant.permitted_event_kinds.clone(),
                    scope: grant.scope,
                    expires_at_ms: grant.expires_at_ms,
                    authoritative: authoritative_delegations.contains(&grant.delegation_event_id),
                    authority_status: if !authoritative_delegations
                        .contains(&grant.delegation_event_id)
                    {
                        Core01SubjectStatus::Unverified
                    } else if observed_head_event_ids.len() > 1 {
                        Core01SubjectStatus::Conflicting
                    } else if grant.expires_at_ms.is_none() {
                        Core01SubjectStatus::Settled
                    } else {
                        Core01SubjectStatus::Unverified
                    },
                    revoked,
                    accepted_head: revocations
                        .get(&grant.delegation_event_id)
                        .copied()
                        .flatten(),
                    observed_head_event_ids,
                    authoritative_event_ids: core_events
                        .iter()
                        .filter(|event| {
                            event.identity_id == identity_id
                                && event.signing_key_ref == grant.device_key_id
                                && authoritative_events.contains(&event.event_id)
                        })
                        .map(|event| event.event_id)
                        .collect(),
                }
            })
            .collect();
        devices.sort_by_key(|device| device.delegation_event_id);

        let mut releases_by_project: BTreeMap<String, Vec<Core01ReleaseProjection>> =
            BTreeMap::new();
        for event in event_refs.iter().copied().filter(|event| {
            event.identity_id == identity_id
                && authoritative_events.contains(&event.event_id)
                && matches!(event.body, Core01Body::SoftwareRelease { .. })
        }) {
            let Core01Body::SoftwareRelease {
                ref project_id,
                ref release_label,
                source_tree_digest,
                ref artifacts,
                previous_release,
                ref advisory_ids,
            } = event.body
            else {
                unreachable!()
            };
            releases_by_project
                .entry(project_id.clone())
                .or_default()
                .push(Core01ReleaseProjection {
                    event_id: event.event_id,
                    project_id: project_id.clone(),
                    release_label: release_label.clone(),
                    source_tree_digest,
                    artifacts: artifacts.clone(),
                    previous_release,
                    advisory_ids: advisory_ids.clone(),
                    trusted_update: release_trust.iter().any(|trust| {
                        trust.project_id == *project_id && trust.identity_id == identity_id
                    }),
                });
        }
        let release_projects = releases_by_project
            .into_iter()
            .map(|(project, mut releases)| {
                releases.sort_by_key(|release| release.event_id);
                settle_release_project(&project, releases)
            })
            .collect();

        let mut roots = roots_by_identity.remove(&identity_id).unwrap_or_default();
        roots.sort_by_key(|root| root.authority_event);
        let status = if identity_conflicts.contains(&identity_id)
            || devices.iter().any(|device| {
                !device.revoked && device.authority_status == Core01SubjectStatus::Conflicting
            }) {
            Core01SubjectStatus::Conflicting
        } else {
            Core01SubjectStatus::Settled
        };
        let current_root_key_id = roots
            .iter()
            .find(|root| root.current)
            .map(|root| root.key_id);
        identities.push(Core01IdentityProjection {
            identity_id,
            genesis_event_id: genesis.genesis_event_id,
            status,
            current_root_key_id,
            roots,
            devices,
            profile: settle_profile(identity_id, &event_refs, &authoritative_events, &image_ids),
            images,
            records,
            release_projects,
        });
    }
    identities.sort_by_key(|identity| identity.identity_id);

    let mut evidence_event_ids: Vec<_> = seen.into_iter().collect();
    evidence_event_ids.sort();
    for result in results.iter_mut().flatten() {
        if let Some(event_id) = result.event_id {
            if let Some((_, event)) = parsed.iter().find(|(_, event)| event.event_id == event_id) {
                // This is the signed payload's issuer claim. `authoritative`
                // and `disposition` separately decide whether it applies.
                if result.identity_id.is_none() {
                    result.identity_id = event.issuer_identity;
                }
                result.signing_key_ref = event.signing_key_ref;
                result.signer_sequence = event.issuer_identity.map(|_| event.signer_sequence);
                result.signer_previous = event.signer_previous;
            }
        }
    }
    let mut event_results: Vec<_> = results.into_iter().flatten().collect();
    event_results.sort_by(|left, right| {
        (left.event_id, left.input_label.as_str())
            .cmp(&(right.event_id, right.input_label.as_str()))
    });
    let status = if identities.is_empty() {
        Core01SubjectStatus::Unverified
    } else if identities
        .iter()
        .any(|identity| identity.status == Core01SubjectStatus::Conflicting)
    {
        Core01SubjectStatus::Conflicting
    } else {
        Core01SubjectStatus::Settled
    };
    Ok(Core01Reconstruction {
        profile: "ion.core@0.1".to_owned(),
        status,
        evidence_event_ids,
        identities,
        event_results,
        operation_limitations: vec![
            "proposed_unratified_profile".to_owned(),
            "local_evidence_is_not_global_completeness".to_owned(),
            "device_signer_forks_are_preserved_as_observed_heads".to_owned(),
            "revocation_accepts_only_the_named_device_head_and_its_ancestors".to_owned(),
            "competing_revocation_checkpoints_are_identity_conflict_and_accept_no_device_history"
                .to_owned(),
            "root_forks_are_preserved_as_conflict".to_owned(),
        ],
    })
}

#[cfg(test)]
mod gate2_cases {
    use super::*;
    use crate::identity_id_from_genesis;

    struct Foundation {
        root_seed: [u8; 32],
        device_seed: [u8; 32],
        identity_id: Digest32,
        root_key_id: Digest32,
        device_key_id: Digest32,
        genesis: Core00SignedEvent,
        delegation: Core00SignedEvent,
    }

    fn foundation() -> Foundation {
        let root_seed = [7_u8; 32];
        let device_seed = [11_u8; 32];
        let genesis = create_core_0_0_identity(&root_seed, &[3_u8; 32]).expect("genesis");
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
                permitted_event_kinds: vec![
                    "content.image.manifest".to_owned(),
                    "content.retract".to_owned(),
                    "content.supersede".to_owned(),
                    "content.text.publish".to_owned(),
                    "profile.update".to_owned(),
                ],
                scope: None,
                expires_at_ms: None,
            },
            &root_seed,
        )
        .expect("delegation");
        Foundation {
            root_seed,
            device_seed,
            identity_id,
            root_key_id,
            device_key_id,
            genesis,
            delegation,
        }
    }

    fn device_event(
        foundation: &Foundation,
        body: Core01Body,
        sequence: u64,
        previous: Option<Digest32>,
    ) -> Core01SignedEvent {
        sign_core_0_1_event(
            &Core01Draft {
                issuer_identity: foundation.identity_id,
                signing_key_ref: foundation.device_key_id,
                signer_sequence: sequence,
                signer_previous: previous,
                authored_at_ms: sequence + 10,
                capability_proofs: vec![foundation.delegation.event_id],
                body,
            },
            &foundation.device_seed,
        )
        .expect("device event")
    }

    fn root_event(foundation: &Foundation, body: Core01Body) -> Core01SignedEvent {
        sign_core_0_1_event(
            &Core01Draft {
                issuer_identity: foundation.identity_id,
                signing_key_ref: foundation.root_key_id,
                signer_sequence: 2,
                signer_previous: Some(foundation.delegation.event_id),
                authored_at_ms: 20,
                capability_proofs: Vec::new(),
                body,
            },
            &foundation.root_seed,
        )
        .expect("root event")
    }

    fn root_event_at(
        foundation: &Foundation,
        body: Core01Body,
        sequence: u64,
        previous: Option<Digest32>,
        seed: &[u8; 32],
        key_id: Digest32,
    ) -> Core01SignedEvent {
        sign_core_0_1_event(
            &Core01Draft {
                issuer_identity: foundation.identity_id,
                signing_key_ref: key_id,
                signer_sequence: sequence,
                signer_previous: previous,
                authored_at_ms: sequence + 20,
                capability_proofs: Vec::new(),
                body,
            },
            seed,
        )
        .expect("root event")
    }

    fn release(label: &str) -> Core01Body {
        Core01Body::SoftwareRelease {
            project_id: "ion-core".to_owned(),
            release_label: label.to_owned(),
            source_tree_digest: Digest32::new([5_u8; 32]),
            artifacts: vec![Core01ReleaseArtifact {
                artifact_name: "ion-core.wasm".to_owned(),
                target_id: "wasm32-unknown-unknown".to_owned(),
                byte_length: 1,
                sha256: Digest32::new([6_u8; 32]),
            }],
            previous_release: None,
            advisory_ids: Vec::new(),
        }
    }

    fn evidence<'a>(items: &[(&'a str, &'a Core00SignedEvent)]) -> Vec<Core01Evidence<'a>> {
        items
            .iter()
            .map(|(label, event)| Core01Evidence {
                label,
                bytes: &event.bytes,
            })
            .collect()
    }

    fn signed_evidence<'a>(
        foundation: &'a Foundation,
        items: &[(&'a str, &'a Core01SignedEvent)],
    ) -> Vec<Core01Evidence<'a>> {
        let mut inputs = vec![
            Core01Evidence {
                label: "genesis",
                bytes: &foundation.genesis.bytes,
            },
            Core01Evidence {
                label: "delegation",
                bytes: &foundation.delegation.bytes,
            },
        ];
        inputs.extend(items.iter().map(|(label, event)| Core01Evidence {
            label,
            bytes: &event.bytes,
        }));
        inputs
    }

    #[test]
    fn ion_g2_case_01_valid_personal_publication() {
        let foundation = foundation();
        let blob = b"bounded image bytes";
        let blob_digest = digest(&[blob]);
        let image = device_event(
            &foundation,
            Core01Body::ContentImageManifest {
                blob_digest,
                blob_length: blob.len() as u64,
                media_type: "image/png".to_owned(),
                pixel_width: 8,
                pixel_height: 8,
                alt_text: "Ion".to_owned(),
            },
            0,
            None,
        );
        let profile = device_event(
            &foundation,
            Core01Body::ProfileUpdate {
                expected_previous: None,
                display_name: Some("Ion".to_owned()),
                biography: Some("Portable by construction".to_owned()),
                avatar_manifest: Some(image.event_id),
            },
            1,
            Some(image.event_id),
        );
        let text = device_event(
            &foundation,
            Core01Body::ContentTextPublish {
                record_nonce: [4_u8; 32],
                text: "Hello from an identity, not a server.".to_owned(),
                image_manifests: vec![image.event_id],
            },
            2,
            Some(profile.event_id),
        );
        let inputs = signed_evidence(
            &foundation,
            &[("text", &text), ("image", &image), ("profile", &profile)],
        );
        let blobs = [Core01BlobEvidence {
            claimed_digest: blob_digest,
            bytes: blob,
            media_type: "image/png",
            pixel_width: 8,
            pixel_height: 8,
        }];
        let state = reconstruct_core_0_1(&inputs, &blobs, &[]).expect("reconstruct");
        let identity = &state.identities[0];
        assert_eq!(identity.profile.status, Core01SubjectStatus::Settled);
        assert_eq!(identity.images[0].blob_status, Core01BlobStatus::Available);
        assert_eq!(identity.records[0].status, Core01SubjectStatus::Settled);
        assert_eq!(identity.records[0].current_publication, Some(text.event_id));
    }

    #[test]
    fn ion_g2_case_02_supersede_then_retract() {
        let foundation = foundation();
        let nonce = [9_u8; 32];
        let record_key = core_0_1_record_key(foundation.identity_id, &nonce);
        let first = device_event(
            &foundation,
            Core01Body::ContentTextPublish {
                record_nonce: nonce,
                text: "first".to_owned(),
                image_manifests: Vec::new(),
            },
            0,
            None,
        );
        let replacement = device_event(
            &foundation,
            Core01Body::ContentTextPublish {
                record_nonce: nonce,
                text: "replacement".to_owned(),
                image_manifests: Vec::new(),
            },
            1,
            Some(first.event_id),
        );
        let supersede = device_event(
            &foundation,
            Core01Body::ContentSupersede {
                record_key,
                expected_current: first.event_id,
                replacement: replacement.event_id,
            },
            2,
            Some(replacement.event_id),
        );
        let retract = device_event(
            &foundation,
            Core01Body::ContentRetract {
                record_key,
                expected_current: replacement.event_id,
            },
            3,
            Some(supersede.event_id),
        );
        let inputs = signed_evidence(
            &foundation,
            &[
                ("retract", &retract),
                ("first", &first),
                ("supersede", &supersede),
                ("replacement", &replacement),
            ],
        );
        let state = reconstruct_core_0_1(&inputs, &[], &[]).expect("reconstruct");
        let record = &state.identities[0].records[0];
        assert_eq!(record.status, Core01SubjectStatus::Retracted);
        assert_eq!(record.current_publication, None);
        assert_eq!(record.retraction_event_id, Some(retract.event_id));
        assert_eq!(record.publications.len(), 2);
    }

    #[test]
    fn ion_g2_case_03_scope_and_subject_conflict() {
        let foundation = foundation();
        let first = device_event(
            &foundation,
            Core01Body::ProfileUpdate {
                expected_previous: None,
                display_name: Some("first".to_owned()),
                biography: None,
                avatar_manifest: None,
            },
            0,
            None,
        );
        let second = device_event(
            &foundation,
            Core01Body::ProfileUpdate {
                expected_previous: None,
                display_name: Some("second".to_owned()),
                biography: None,
                avatar_manifest: None,
            },
            0,
            None,
        );
        let mut bad_draft = Core01Draft {
            issuer_identity: foundation.identity_id,
            signing_key_ref: foundation.device_key_id,
            signer_sequence: 0,
            signer_previous: None,
            authored_at_ms: 99,
            capability_proofs: vec![Digest32::new([99_u8; 32])],
            body: Core01Body::ProfileUpdate {
                expected_previous: None,
                display_name: Some("unauthorised".to_owned()),
                biography: None,
                avatar_manifest: None,
            },
        };
        let bad = sign_core_0_1_event(&bad_draft, &foundation.device_seed).expect("signed");
        bad_draft.authored_at_ms += 1;
        let inputs = signed_evidence(
            &foundation,
            &[("bad-proof", &bad), ("first", &first), ("second", &second)],
        );
        let state = reconstruct_core_0_1(&inputs, &[], &[]).expect("reconstruct");
        assert_eq!(
            state.identities[0].profile.status,
            Core01SubjectStatus::Conflicting
        );
        assert_eq!(state.status, Core01SubjectStatus::Conflicting);
        assert_eq!(
            state.identities[0].devices[0].authority_status,
            Core01SubjectStatus::Conflicting
        );
        assert_eq!(
            state.identities[0].devices[0].observed_head_event_ids,
            [first.event_id, second.event_id]
                .into_iter()
                .collect::<BTreeSet<_>>()
                .into_iter()
                .collect::<Vec<_>>()
        );
        assert!(state.event_results.iter().any(|result| {
            result.event_id == Some(bad.event_id)
                && result.status == Core01SubjectStatus::Unverified
        }));
    }

    #[test]
    fn event_results_preserve_authored_time_without_using_it_to_select_state() {
        let foundation = foundation();
        let profile_event = |display_name: &str, authored_at_ms: u64| {
            sign_core_0_1_event(
                &Core01Draft {
                    issuer_identity: foundation.identity_id,
                    signing_key_ref: foundation.device_key_id,
                    signer_sequence: 0,
                    signer_previous: None,
                    authored_at_ms,
                    capability_proofs: vec![foundation.delegation.event_id],
                    body: Core01Body::ProfileUpdate {
                        expected_previous: None,
                        display_name: Some(display_name.to_owned()),
                        biography: None,
                        avatar_manifest: None,
                    },
                },
                &foundation.device_seed,
            )
            .expect("profile event")
        };
        let later_claim = profile_event("later claim", 9_000);
        let earlier_claim = profile_event("earlier claim", 1);
        let malformed = [0xff];
        let inputs = [
            Core01Evidence {
                label: "genesis",
                bytes: &foundation.genesis.bytes,
            },
            Core01Evidence {
                label: "delegation",
                bytes: &foundation.delegation.bytes,
            },
            Core01Evidence {
                label: "later",
                bytes: &later_claim.bytes,
            },
            Core01Evidence {
                label: "later-copy",
                bytes: &later_claim.bytes,
            },
            Core01Evidence {
                label: "earlier",
                bytes: &earlier_claim.bytes,
            },
            Core01Evidence {
                label: "malformed",
                bytes: &malformed,
            },
        ];

        let state = reconstruct_core_0_1(&inputs, &[], &[]).expect("reconstruct");

        assert_eq!(
            state.identities[0].profile.status,
            Core01SubjectStatus::Conflicting
        );
        let result = |label: &str| {
            state
                .event_results
                .iter()
                .find(|result| result.input_label == label)
                .expect("labelled result")
        };
        assert_eq!(result("later").authored_at_ms, Some(9_000));
        assert_eq!(result("later-copy").authored_at_ms, Some(9_000));
        assert_eq!(result("earlier").authored_at_ms, Some(1));
        assert_eq!(result("malformed").authored_at_ms, None);
        assert_eq!(
            result("later-copy").disposition,
            Disposition::PreservePendingEvidence
        );
        assert_eq!(result("malformed").disposition, Disposition::Reject);
    }

    #[test]
    fn ion_g2_case_04_missing_material() {
        let foundation = foundation();
        let missing_blob = Digest32::new([41_u8; 32]);
        let image = device_event(
            &foundation,
            Core01Body::ContentImageManifest {
                blob_digest: missing_blob,
                blob_length: 12,
                media_type: "image/webp".to_owned(),
                pixel_width: 4,
                pixel_height: 4,
                alt_text: String::new(),
            },
            0,
            None,
        );
        let text = device_event(
            &foundation,
            Core01Body::ContentTextPublish {
                record_nonce: [42_u8; 32],
                text: "missing manifest".to_owned(),
                image_manifests: vec![Digest32::new([43_u8; 32])],
            },
            1,
            Some(image.event_id),
        );
        let inputs = signed_evidence(&foundation, &[("image", &image), ("text", &text)]);
        let state = reconstruct_core_0_1(&inputs, &[], &[]).expect("reconstruct");
        assert_eq!(
            state.identities[0].images[0].blob_status,
            Core01BlobStatus::Missing
        );
        assert_eq!(
            state.identities[0].records[0].status,
            Core01SubjectStatus::Unverified
        );
    }

    #[test]
    fn ion_g2_case_05_high_impact_review() {
        let foundation = foundation();
        let successor = SigningKey::from_bytes(&[13_u8; 32]);
        let first_nonce = [1_u8; 32];
        let first = root_event(
            &foundation,
            Core01Body::KeyRotate {
                new_root_public_key: successor.verifying_key().to_bytes(),
                rotation_nonce: first_nonce,
                successor_proof: core_0_1_rotation_successor_proof(
                    foundation.identity_id,
                    foundation.root_key_id,
                    &successor,
                    &first_nonce,
                ),
            },
        );
        let second_nonce = [2_u8; 32];
        let second = root_event(
            &foundation,
            Core01Body::KeyRotate {
                new_root_public_key: successor.verifying_key().to_bytes(),
                rotation_nonce: second_nonce,
                successor_proof: core_0_1_rotation_successor_proof(
                    foundation.identity_id,
                    foundation.root_key_id,
                    &successor,
                    &second_nonce,
                ),
            },
        );
        assert_eq!(first.review.impact, 1);
        assert_ne!(first.review.summary_id, second.review.summary_id);
        assert_ne!(first.review.payload_hex, second.review.payload_hex);
    }

    #[test]
    fn core_0_0_delegation_requires_exact_presigning_confirmation() {
        let root_seed = [17_u8; 32];
        let root = SigningKey::from_bytes(&root_seed);
        let genesis = create_core_0_0_identity(&root_seed, &[18_u8; 32]).expect("genesis");
        let identity_id = identity_id_from_genesis(genesis.event_id);
        let draft = Core00DelegationDraft {
            issuer_identity: identity_id,
            root_key_ref: key_id(identity_id, &root.verifying_key().to_bytes()),
            signer_sequence: 1,
            signer_previous: genesis.event_id,
            authored_at_ms: 19,
            device_public_key: SigningKey::from_bytes(&[20_u8; 32])
                .verifying_key()
                .to_bytes(),
            permitted_event_kinds: vec!["profile.update".to_owned()],
            scope: None,
            expires_at_ms: None,
        };
        let prepared = prepare_core_0_0_delegation(&draft, &root.verifying_key().to_bytes())
            .expect("prepare without signing");
        assert_eq!(prepared.review().impact, 1);
        assert_eq!(prepared.review().kind, "key.delegate");
        assert_eq!(
            prepared.review().payload_sha256,
            digest(&[prepared.payload_bytes()])
        );
        assert_eq!(
            prepared.review().payload_sha256.to_string(),
            "840f8cb99dbe23fd97b42c18efe5bb70879a5d083c79f38cc77b825f844d9efc"
        );
        assert_eq!(
            prepared.review().signature_structure_sha256,
            digest(&[prepared.signature_structure_bytes()])
        );
        assert_eq!(
            prepared.review().signature_structure_sha256.to_string(),
            "7905647f60e329048eb481fd78983d965e79f8285e5a783fea3023306386602c"
        );
        assert!(matches!(
            sign_prepared_core_0_0_delegation(&prepared, &root_seed, Digest32::new([0_u8; 32])),
            Err(Core00BuildError::ReviewConfirmationMismatch)
        ));
        let signed =
            sign_prepared_core_0_0_delegation(&prepared, &root_seed, prepared.review().summary_id)
                .expect("exactly confirmed signature");
        assert!(!signed.bytes.is_empty());

        let mut changed = draft;
        changed.expires_at_ms = Some(20);
        let changed = prepare_core_0_0_delegation(&changed, &root.verifying_key().to_bytes())
            .expect("changed review");
        assert_ne!(prepared.review().summary_id, changed.review().summary_id);
        assert_ne!(
            prepared.review().payload_sha256,
            changed.review().payload_sha256
        );
    }

    fn core_0_1_compatibility_vector() -> ([u8; 32], Core01Draft) {
        let signing_seed = [41_u8; 32];
        let identity_id = Digest32::new([42_u8; 32]);
        let signing_key = SigningKey::from_bytes(&signing_seed);
        (
            signing_seed,
            Core01Draft {
                issuer_identity: identity_id,
                signing_key_ref: key_id(identity_id, &signing_key.verifying_key().to_bytes()),
                signer_sequence: 0,
                signer_previous: None,
                authored_at_ms: 1_725_000_000_123,
                capability_proofs: vec![Digest32::new([43_u8; 32])],
                body: Core01Body::ContentTextPublish {
                    record_nonce: [44_u8; 32],
                    text: "Exact review before every shell signs.".to_owned(),
                    image_manifests: Vec::new(),
                },
            },
        )
    }

    #[test]
    fn core_0_1_prepare_confirm_preserves_fixed_compatibility_vector() {
        const EXPECTED_BYTES_HEX: &str = concat!(
            "d28443a10127a058faae00820000018368696f6e2e636f726500010274636f6e74656e742e",
            "746578742e7075626c6973680358202a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a",
            "2a2a2a2a2a2a2a2a2a2a2a2a04582008540a45f6fcaa8bac9ad68d43cbc363bbce6a09b8",
            "41a06547f3d5aaf7eba203050006f607f6081b00000191a203227b09584fa30058202c2c2c2c",
            "2c2c2c2c2c2c2c2c2c2c2c2c2c2c2c2c2c2c2c2c2c2c2c2c2c2c2c2c01782645786163",
            "7420726576696577206265666f7265206576657279207368656c6c207369676e732e02800a80",
            "0b8158202b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b",
            "2b2b0c800d8058401a2bae5a8b1eaa70d6629d67dc599b45e2480009b1ad00419c40fbbefe",
            "4fdd9ee69f09d4bfedace6792e2ea2bb407a6dbb4d1cf04d40967abb092fe7fd02be00",
        );
        let (signing_seed, draft) = core_0_1_compatibility_vector();
        let signing_key = SigningKey::from_bytes(&signing_seed);
        let prepared = prepare_core_0_1_event(&draft, &signing_key.verifying_key().to_bytes())
            .expect("prepare");
        assert_eq!(
            prepared.review().payload_hex,
            hex::encode(prepared.payload_bytes())
        );
        assert_eq!(
            prepared.review().signature_structure_hex,
            hex::encode(prepared.signature_structure_bytes())
        );
        assert_eq!(
            prepared.review().payload_sha256,
            digest(&[prepared.payload_bytes()])
        );
        assert_eq!(
            prepared.review().signature_structure_sha256,
            digest(&[prepared.signature_structure_bytes()])
        );
        let confirmed =
            sign_prepared_core_0_1_event(&prepared, &signing_seed, prepared.review().summary_id)
                .expect("confirmed event");
        let compatibility =
            sign_core_0_1_event(&draft, &signing_seed).expect("compatibility event");
        assert_eq!(confirmed, compatibility);
        let actual_bytes_hex = hex::encode(&confirmed.bytes);
        assert_eq!(actual_bytes_hex.len(), EXPECTED_BYTES_HEX.len());
        assert_eq!(actual_bytes_hex, EXPECTED_BYTES_HEX);
        assert_eq!(
            confirmed.event_id.to_string(),
            "211d41b9655477388887c3e6b54e7f9f013684ceb996c2013d8ef1bd05cc939a"
        );
        assert_eq!(
            confirmed.review.summary_id.to_string(),
            "b3eb78b6269f412c38ca4e5242e1ed32160dee94931e63cae04659930c5a53bf"
        );
    }

    #[test]
    fn core_0_1_wrong_confirmation_rejects_before_signing_key_use() {
        let (signing_seed, draft) = core_0_1_compatibility_vector();
        let signing_key = SigningKey::from_bytes(&signing_seed);
        let prepared = prepare_core_0_1_event(&draft, &signing_key.verifying_key().to_bytes())
            .expect("prepare");
        let wrong_summary_id = Digest32::new([0_u8; 32]);
        assert_ne!(prepared.review().summary_id, wrong_summary_id);

        // The deliberately wrong seed would produce SigningKeyMismatch if it
        // were inspected. Review mismatch wins first, before any signing-key
        // construction or signature operation.
        assert!(matches!(
            sign_prepared_core_0_1_event(&prepared, &[99_u8; 32], wrong_summary_id),
            Err(Core01BuildError::ReviewConfirmationMismatch)
        ));
    }

    #[test]
    fn ion_g2_case_06_shuffled_fresh_reconstruction() {
        let foundation = foundation();
        let profile = device_event(
            &foundation,
            Core01Body::ProfileUpdate {
                expected_previous: None,
                display_name: Some("Order independent".to_owned()),
                biography: None,
                avatar_manifest: None,
            },
            0,
            None,
        );
        let release = root_event(
            &foundation,
            Core01Body::SoftwareRelease {
                project_id: "ion-core".to_owned(),
                release_label: "0.1.0-dev".to_owned(),
                source_tree_digest: Digest32::new([5_u8; 32]),
                artifacts: vec![Core01ReleaseArtifact {
                    artifact_name: "ion-core.wasm".to_owned(),
                    target_id: "wasm32-unknown-unknown".to_owned(),
                    byte_length: 1,
                    sha256: Digest32::new([6_u8; 32]),
                }],
                previous_release: None,
                advisory_ids: Vec::new(),
            },
        );
        let revoke = sign_core_0_1_event(
            &Core01Draft {
                issuer_identity: foundation.identity_id,
                signing_key_ref: foundation.root_key_id,
                signer_sequence: 3,
                signer_previous: Some(release.event_id),
                authored_at_ms: 21,
                capability_proofs: Vec::new(),
                body: Core01Body::KeyRevoke {
                    delegation_event_id: foundation.delegation.event_id,
                    device_key_id: foundation.device_key_id,
                    accepted_device_head: Some(profile.event_id),
                },
            },
            &foundation.root_seed,
        )
        .expect("revocation");
        let trust = [Core01ReleaseTrust {
            project_id: "ion-core".to_owned(),
            identity_id: foundation.identity_id,
        }];
        let first = signed_evidence(
            &foundation,
            &[
                ("profile", &profile),
                ("release", &release),
                ("revoke", &revoke),
            ],
        );
        let second = vec![
            Core01Evidence {
                label: "revoke",
                bytes: &revoke.bytes,
            },
            Core01Evidence {
                label: "release",
                bytes: &release.bytes,
            },
            Core01Evidence {
                label: "delegation",
                bytes: &foundation.delegation.bytes,
            },
            Core01Evidence {
                label: "profile",
                bytes: &profile.bytes,
            },
            Core01Evidence {
                label: "genesis",
                bytes: &foundation.genesis.bytes,
            },
        ];
        let left = reconstruct_core_0_1(&first, &[], &trust).expect("first");
        let right = reconstruct_core_0_1(&second, &[], &trust).expect("second");
        assert_eq!(left, right);
        assert!(left.identities[0].release_projects[0].releases[0].trusted_update);
        assert_eq!(
            left.identities[0].profile.status,
            Core01SubjectStatus::Settled
        );
        assert!(left.identities[0].devices[0].revoked);
        assert_eq!(
            left.identities[0].devices[0].accepted_head,
            Some(profile.event_id)
        );

        let foundation_only = evidence(&[
            ("genesis", &foundation.genesis),
            ("delegation", &foundation.delegation),
        ]);
        assert_eq!(
            reconstruct_core_0_1(&foundation_only, &[], &[])
                .expect("foundation")
                .identities
                .len(),
            1
        );
    }

    #[test]
    fn device_signed_delegation_never_creates_child_authority() {
        let foundation = foundation();
        let predecessor = device_event(
            &foundation,
            Core01Body::ProfileUpdate {
                expected_previous: None,
                display_name: Some("parent".to_owned()),
                biography: None,
                avatar_manifest: None,
            },
            0,
            None,
        );
        let child_seed = [29_u8; 32];
        let child_public_key = SigningKey::from_bytes(&child_seed)
            .verifying_key()
            .to_bytes();
        let forged_grant = create_core_0_0_delegation(
            &Core00DelegationDraft {
                issuer_identity: foundation.identity_id,
                root_key_ref: foundation.device_key_id,
                signer_sequence: 1,
                signer_previous: predecessor.event_id,
                authored_at_ms: 30,
                device_public_key: child_public_key,
                permitted_event_kinds: vec!["profile.update".to_owned()],
                scope: None,
                expires_at_ms: None,
            },
            &foundation.device_seed,
        )
        .expect("cryptographically valid device-signed delegation");
        let child_key_id = key_id(foundation.identity_id, &child_public_key);
        let child_profile = sign_core_0_1_event(
            &Core01Draft {
                issuer_identity: foundation.identity_id,
                signing_key_ref: child_key_id,
                signer_sequence: 0,
                signer_previous: None,
                authored_at_ms: 31,
                capability_proofs: vec![forged_grant.event_id],
                body: Core01Body::ProfileUpdate {
                    expected_previous: Some(predecessor.event_id),
                    display_name: Some("attacker child".to_owned()),
                    biography: None,
                    avatar_manifest: None,
                },
            },
            &child_seed,
        )
        .expect("child event");
        let inputs = vec![
            Core01Evidence {
                label: "genesis",
                bytes: &foundation.genesis.bytes,
            },
            Core01Evidence {
                label: "root-grant",
                bytes: &foundation.delegation.bytes,
            },
            Core01Evidence {
                label: "parent",
                bytes: &predecessor.bytes,
            },
            Core01Evidence {
                label: "forged-grant",
                bytes: &forged_grant.bytes,
            },
            Core01Evidence {
                label: "child",
                bytes: &child_profile.bytes,
            },
        ];
        let state = reconstruct_core_0_1(&inputs, &[], &[]).expect("reconstruct");
        assert_eq!(
            state.identities[0].profile.event_id,
            Some(predecessor.event_id)
        );
        assert!(state.event_results.iter().any(|result| {
            result.event_id == Some(forged_grant.event_id) && !result.authoritative
        }));
        assert!(state.event_results.iter().any(|result| {
            result.event_id == Some(child_profile.event_id) && !result.authoritative
        }));
    }

    #[test]
    fn retired_root_cannot_authorise_post_rotation_release() {
        let foundation = foundation();
        let successor_seed = [31_u8; 32];
        let successor = SigningKey::from_bytes(&successor_seed);
        let nonce = [32_u8; 32];
        let rotation = root_event_at(
            &foundation,
            Core01Body::KeyRotate {
                new_root_public_key: successor.verifying_key().to_bytes(),
                rotation_nonce: nonce,
                successor_proof: core_0_1_rotation_successor_proof(
                    foundation.identity_id,
                    foundation.root_key_id,
                    &successor,
                    &nonce,
                ),
            },
            2,
            Some(foundation.delegation.event_id),
            &foundation.root_seed,
            foundation.root_key_id,
        );
        let stale = root_event_at(
            &foundation,
            release("stale-root"),
            3,
            Some(rotation.event_id),
            &foundation.root_seed,
            foundation.root_key_id,
        );
        let inputs = vec![
            Core01Evidence {
                label: "genesis",
                bytes: &foundation.genesis.bytes,
            },
            Core01Evidence {
                label: "delegation",
                bytes: &foundation.delegation.bytes,
            },
            Core01Evidence {
                label: "rotation",
                bytes: &rotation.bytes,
            },
            Core01Evidence {
                label: "stale",
                bytes: &stale.bytes,
            },
        ];
        let state = reconstruct_core_0_1(&inputs, &[], &[]).expect("reconstruct");
        assert!(state.identities[0].release_projects.is_empty());
        assert!(
            state
                .event_results
                .iter()
                .any(|result| { result.event_id == Some(stale.event_id) && !result.authoritative })
        );
    }

    #[test]
    fn root_sibling_of_rotation_preserves_conflict_without_authority() {
        let foundation = foundation();
        let successor = SigningKey::from_bytes(&[33_u8; 32]);
        let nonce = [34_u8; 32];
        let rotation = root_event_at(
            &foundation,
            Core01Body::KeyRotate {
                new_root_public_key: successor.verifying_key().to_bytes(),
                rotation_nonce: nonce,
                successor_proof: core_0_1_rotation_successor_proof(
                    foundation.identity_id,
                    foundation.root_key_id,
                    &successor,
                    &nonce,
                ),
            },
            2,
            Some(foundation.delegation.event_id),
            &foundation.root_seed,
            foundation.root_key_id,
        );
        let sibling = root_event_at(
            &foundation,
            release("sibling"),
            2,
            Some(foundation.delegation.event_id),
            &foundation.root_seed,
            foundation.root_key_id,
        );
        let inputs = vec![
            Core01Evidence {
                label: "genesis",
                bytes: &foundation.genesis.bytes,
            },
            Core01Evidence {
                label: "delegation",
                bytes: &foundation.delegation.bytes,
            },
            Core01Evidence {
                label: "rotation",
                bytes: &rotation.bytes,
            },
            Core01Evidence {
                label: "sibling",
                bytes: &sibling.bytes,
            },
        ];
        let state = reconstruct_core_0_1(&inputs, &[], &[]).expect("reconstruct");
        assert_eq!(state.status, Core01SubjectStatus::Conflicting);
        assert_eq!(
            state.identities[0].current_root_key_id,
            Some(foundation.root_key_id)
        );
        assert!(state.identities[0].release_projects.is_empty());
        assert!(
            state
                .event_results
                .iter()
                .filter(|result| {
                    result.event_id == Some(rotation.event_id)
                        || result.event_id == Some(sibling.event_id)
                })
                .all(|result| !result.authoritative)
        );
    }

    #[test]
    fn hostile_root_only_proof_is_rejected_before_authority() {
        let foundation = foundation();
        let mut release = root_event(&foundation, release("proof-free"));
        let mut budget = Budget::default();
        let outer =
            decode_canonical_with_budget(&release.bytes, 0, Limits::envelope(), &mut budget)
                .expect("event");
        let Value::Tag(_, tagged) = outer else {
            unreachable!()
        };
        let payload = tagged.as_array().expect("envelope")[2]
            .as_bytes()
            .expect("payload")
            .to_vec();
        let mut budget = Budget::default();
        let mut value = decode_canonical_with_budget(&payload, 0, Limits::payload(), &mut budget)
            .expect("payload");
        let Value::Map(fields) = &mut value else {
            unreachable!()
        };
        fields
            .iter_mut()
            .find(|(key, _)| key.as_u64() == Some(11))
            .unwrap()
            .1 = Value::Array(vec![Value::Bytes(Box::leak(Box::new(
            foundation.delegation.event_id.into_bytes(),
        )))]);
        let payload = encode_canonical(&value);
        let signing_key = SigningKey::from_bytes(&foundation.root_seed);
        release.bytes = complete_signed_event(&payload, &signing_key);
        release.event_id = event_id(&release.bytes);
        let inputs = vec![
            Core01Evidence {
                label: "genesis",
                bytes: &foundation.genesis.bytes,
            },
            Core01Evidence {
                label: "delegation",
                bytes: &foundation.delegation.bytes,
            },
            Core01Evidence {
                label: "hostile",
                bytes: &release.bytes,
            },
        ];
        let state = reconstruct_core_0_1(&inputs, &[], &[]).expect("reconstruct");
        assert!(state.identities[0].release_projects.is_empty());
        assert!(
            state
                .event_results
                .iter()
                .any(|result| { result.event_id.is_none() && !result.authoritative })
        );
    }

    #[test]
    fn reused_device_key_grants_authorise_neither_proof() {
        let foundation = foundation();
        let second_grant = create_core_0_0_delegation(
            &Core00DelegationDraft {
                issuer_identity: foundation.identity_id,
                root_key_ref: foundation.root_key_id,
                signer_sequence: 2,
                signer_previous: foundation.delegation.event_id,
                authored_at_ms: 40,
                device_public_key: SigningKey::from_bytes(&foundation.device_seed)
                    .verifying_key()
                    .to_bytes(),
                permitted_event_kinds: vec!["profile.update".to_owned()],
                scope: None,
                expires_at_ms: None,
            },
            &foundation.root_seed,
        )
        .expect("second grant");
        let profile = sign_core_0_1_event(
            &Core01Draft {
                issuer_identity: foundation.identity_id,
                signing_key_ref: foundation.device_key_id,
                signer_sequence: 0,
                signer_previous: None,
                authored_at_ms: 41,
                capability_proofs: vec![second_grant.event_id],
                body: Core01Body::ProfileUpdate {
                    expected_previous: None,
                    display_name: Some("ambiguous".to_owned()),
                    biography: None,
                    avatar_manifest: None,
                },
            },
            &foundation.device_seed,
        )
        .expect("profile");
        let inputs = vec![
            Core01Evidence {
                label: "genesis",
                bytes: &foundation.genesis.bytes,
            },
            Core01Evidence {
                label: "first-grant",
                bytes: &foundation.delegation.bytes,
            },
            Core01Evidence {
                label: "second-grant",
                bytes: &second_grant.bytes,
            },
            Core01Evidence {
                label: "profile",
                bytes: &profile.bytes,
            },
        ];
        let state = reconstruct_core_0_1(&inputs, &[], &[]).expect("reconstruct");
        assert_eq!(state.status, Core01SubjectStatus::Conflicting);
        assert_eq!(
            state.identities[0].profile.status,
            Core01SubjectStatus::Absent
        );
        assert!(
            state.event_results.iter().any(|result| {
                result.event_id == Some(profile.event_id) && !result.authoritative
            })
        );
        assert!(
            state.identities[0]
                .devices
                .iter()
                .all(|device| { device.authority_status == Core01SubjectStatus::Unverified })
        );
    }

    #[test]
    fn historical_root_key_cannot_be_reintroduced_as_device() {
        let foundation = foundation();
        let successor_seed = [35_u8; 32];
        let successor = SigningKey::from_bytes(&successor_seed);
        let successor_key_id = key_id(
            foundation.identity_id,
            &successor.verifying_key().to_bytes(),
        );
        let nonce = [36_u8; 32];
        let rotation = root_event_at(
            &foundation,
            Core01Body::KeyRotate {
                new_root_public_key: successor.verifying_key().to_bytes(),
                rotation_nonce: nonce,
                successor_proof: core_0_1_rotation_successor_proof(
                    foundation.identity_id,
                    foundation.root_key_id,
                    &successor,
                    &nonce,
                ),
            },
            2,
            Some(foundation.delegation.event_id),
            &foundation.root_seed,
            foundation.root_key_id,
        );
        let root_zero = root_event_at(
            &foundation,
            release("successor-root"),
            0,
            None,
            &successor_seed,
            successor_key_id,
        );
        let reused_root_grant = create_core_0_0_delegation(
            &Core00DelegationDraft {
                issuer_identity: foundation.identity_id,
                root_key_ref: successor_key_id,
                signer_sequence: 1,
                signer_previous: root_zero.event_id,
                authored_at_ms: 45,
                device_public_key: SigningKey::from_bytes(&foundation.root_seed)
                    .verifying_key()
                    .to_bytes(),
                permitted_event_kinds: vec!["profile.update".to_owned()],
                scope: None,
                expires_at_ms: None,
            },
            &successor_seed,
        )
        .expect("cryptographically valid role-reuse grant");
        let profile = sign_core_0_1_event(
            &Core01Draft {
                issuer_identity: foundation.identity_id,
                signing_key_ref: foundation.root_key_id,
                signer_sequence: 0,
                signer_previous: None,
                authored_at_ms: 46,
                capability_proofs: vec![reused_root_grant.event_id],
                body: Core01Body::ProfileUpdate {
                    expected_previous: None,
                    display_name: Some("role collision".to_owned()),
                    biography: None,
                    avatar_manifest: None,
                },
            },
            &foundation.root_seed,
        )
        .expect("profile signed by reused key");
        let inputs = vec![
            Core01Evidence {
                label: "genesis",
                bytes: &foundation.genesis.bytes,
            },
            Core01Evidence {
                label: "initial-grant",
                bytes: &foundation.delegation.bytes,
            },
            Core01Evidence {
                label: "rotation",
                bytes: &rotation.bytes,
            },
            Core01Evidence {
                label: "successor-root",
                bytes: &root_zero.bytes,
            },
            Core01Evidence {
                label: "role-reuse-grant",
                bytes: &reused_root_grant.bytes,
            },
            Core01Evidence {
                label: "profile",
                bytes: &profile.bytes,
            },
        ];
        let state = reconstruct_core_0_1(&inputs, &[], &[]).expect("reconstruct");
        assert_eq!(state.status, Core01SubjectStatus::Conflicting);
        assert_eq!(
            state.identities[0].profile.status,
            Core01SubjectStatus::Absent
        );
        assert!(state.event_results.iter().any(|result| {
            result.event_id == Some(reused_root_grant.event_id) && !result.authoritative
        }));
        assert!(
            state.event_results.iter().any(|result| {
                result.event_id == Some(profile.event_id) && !result.authoritative
            })
        );
    }

    #[test]
    fn invalid_rotation_candidate_neither_authorises_descendant_nor_poisons_device_grant() {
        let foundation = foundation();
        let nonce = [47_u8; 32];
        let device = SigningKey::from_bytes(&foundation.device_seed);
        let invalid_rotation = root_event_at(
            &foundation,
            Core01Body::KeyRotate {
                new_root_public_key: device.verifying_key().to_bytes(),
                rotation_nonce: nonce,
                successor_proof: core_0_1_rotation_successor_proof(
                    foundation.identity_id,
                    foundation.root_key_id,
                    &device,
                    &nonce,
                ),
            },
            2,
            Some(foundation.delegation.event_id),
            &foundation.root_seed,
            foundation.root_key_id,
        );
        let descendant = root_event_at(
            &foundation,
            release("after-invalid-rotation"),
            3,
            Some(invalid_rotation.event_id),
            &foundation.root_seed,
            foundation.root_key_id,
        );
        let profile = device_event(
            &foundation,
            Core01Body::ProfileUpdate {
                expected_previous: None,
                display_name: Some("valid device".to_owned()),
                biography: None,
                avatar_manifest: None,
            },
            0,
            None,
        );
        let inputs = signed_evidence(
            &foundation,
            &[
                ("invalid-rotation", &invalid_rotation),
                ("descendant", &descendant),
                ("profile", &profile),
            ],
        );
        let state = reconstruct_core_0_1(&inputs, &[], &[]).expect("reconstruct");
        assert_eq!(
            state.event_results[0].identity_id,
            Some(foundation.identity_id)
        );
        assert_eq!(state.identities[0].profile.event_id, Some(profile.event_id));
        assert!(state.identities[0].release_projects.is_empty());
        let invalid = state
            .event_results
            .iter()
            .find(|result| result.event_id == Some(invalid_rotation.event_id))
            .expect("invalid rotation result");
        assert_eq!(invalid.disposition, Disposition::Reject);
        let unresolved = state
            .event_results
            .iter()
            .find(|result| result.event_id == Some(descendant.event_id))
            .expect("descendant result");
        assert_eq!(unresolved.disposition, Disposition::Reject);
        assert_eq!(unresolved.missing_dependencies, Vec::<Digest32>::new());
        assert!(state.identities[0].devices[0].authoritative);
    }

    #[test]
    fn pending_successor_root_exposes_claimed_issuer_then_settles_with_history() {
        let foundation = foundation();
        let successor_seed = [49_u8; 32];
        let successor = SigningKey::from_bytes(&successor_seed);
        let successor_key_id = key_id(
            foundation.identity_id,
            &successor.verifying_key().to_bytes(),
        );
        let nonce = [50_u8; 32];
        let rotation = root_event_at(
            &foundation,
            Core01Body::KeyRotate {
                new_root_public_key: successor.verifying_key().to_bytes(),
                rotation_nonce: nonce,
                successor_proof: core_0_1_rotation_successor_proof(
                    foundation.identity_id,
                    foundation.root_key_id,
                    &successor,
                    &nonce,
                ),
            },
            2,
            Some(foundation.delegation.event_id),
            &foundation.root_seed,
            foundation.root_key_id,
        );
        let successor_release = root_event_at(
            &foundation,
            release("successor-release"),
            0,
            None,
            &successor_seed,
            successor_key_id,
        );
        let pending = reconstruct_core_0_1(
            &[Core01Evidence {
                label: "successor-release",
                bytes: &successor_release.bytes,
            }],
            &[],
            &[],
        )
        .expect("pending reconstruction");
        let result = &pending.event_results[0];
        assert_eq!(result.identity_id, Some(foundation.identity_id));
        assert_eq!(result.disposition, Disposition::PreservePendingEvidence);
        assert_eq!(result.missing_dependencies, vec![successor_key_id]);
        assert!(!result.authoritative);

        let complete = reconstruct_core_0_1(
            &[
                Core01Evidence {
                    label: "genesis",
                    bytes: &foundation.genesis.bytes,
                },
                Core01Evidence {
                    label: "delegation",
                    bytes: &foundation.delegation.bytes,
                },
                Core01Evidence {
                    label: "rotation",
                    bytes: &rotation.bytes,
                },
                Core01Evidence {
                    label: "successor-release",
                    bytes: &successor_release.bytes,
                },
            ],
            &[],
            &[],
        )
        .expect("complete reconstruction");
        assert!(complete.event_results.iter().any(|result| {
            result.event_id == Some(successor_release.event_id)
                && result.authoritative
                && result.disposition == Disposition::AcceptAuthorityWithinScope
        }));
    }

    #[test]
    fn post_retirement_grant_and_child_are_valid_history_without_authority() {
        let foundation = foundation();
        let successor = SigningKey::from_bytes(&[51_u8; 32]);
        let nonce = [52_u8; 32];
        let rotation = root_event_at(
            &foundation,
            Core01Body::KeyRotate {
                new_root_public_key: successor.verifying_key().to_bytes(),
                rotation_nonce: nonce,
                successor_proof: core_0_1_rotation_successor_proof(
                    foundation.identity_id,
                    foundation.root_key_id,
                    &successor,
                    &nonce,
                ),
            },
            2,
            Some(foundation.delegation.event_id),
            &foundation.root_seed,
            foundation.root_key_id,
        );
        let child_seed = [53_u8; 32];
        let child = SigningKey::from_bytes(&child_seed);
        let stale_grant = create_core_0_0_delegation(
            &Core00DelegationDraft {
                issuer_identity: foundation.identity_id,
                root_key_ref: foundation.root_key_id,
                signer_sequence: 3,
                signer_previous: rotation.event_id,
                authored_at_ms: 53,
                device_public_key: child.verifying_key().to_bytes(),
                permitted_event_kinds: vec!["profile.update".to_owned()],
                scope: None,
                expires_at_ms: None,
            },
            &foundation.root_seed,
        )
        .expect("post-retirement grant is signed history");
        let child_key_id = key_id(foundation.identity_id, &child.verifying_key().to_bytes());
        let profile = sign_core_0_1_event(
            &Core01Draft {
                issuer_identity: foundation.identity_id,
                signing_key_ref: child_key_id,
                signer_sequence: 0,
                signer_previous: None,
                authored_at_ms: 54,
                capability_proofs: vec![stale_grant.event_id],
                body: Core01Body::ProfileUpdate {
                    expected_previous: None,
                    display_name: Some("stale branch".to_owned()),
                    biography: None,
                    avatar_manifest: None,
                },
            },
            &child_seed,
        )
        .expect("child history");
        let state = reconstruct_core_0_1(
            &[
                Core01Evidence {
                    label: "genesis",
                    bytes: &foundation.genesis.bytes,
                },
                Core01Evidence {
                    label: "delegation",
                    bytes: &foundation.delegation.bytes,
                },
                Core01Evidence {
                    label: "rotation",
                    bytes: &rotation.bytes,
                },
                Core01Evidence {
                    label: "stale-grant",
                    bytes: &stale_grant.bytes,
                },
                Core01Evidence {
                    label: "profile",
                    bytes: &profile.bytes,
                },
            ],
            &[],
            &[],
        )
        .expect("reconstruct");
        assert_eq!(
            state.identities[0].profile.status,
            Core01SubjectStatus::Absent
        );
        for event_id in [stale_grant.event_id, profile.event_id] {
            let result = state
                .event_results
                .iter()
                .find(|result| result.event_id == Some(event_id))
                .expect("history result");
            assert!(!result.authoritative);
            assert_eq!(result.disposition, Disposition::AcceptWithoutAuthority);
        }
    }
}
