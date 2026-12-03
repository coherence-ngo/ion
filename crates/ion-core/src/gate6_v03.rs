//! Proposed, unratified and deliberately bounded ion.dev-namespace@0.3.
//!
//! This module does not reinterpret version 0.2. It verifies raw Core evidence
//! inside the reducer boundary, then evaluates dedicated profile signer chains,
//! attenuating grants, dual-approved controller succession, and conservative
//! revocation without consulting a wall clock.

use std::collections::{BTreeMap, BTreeSet};

use ed25519_dalek::{Signer, SigningKey, VerifyingKey};
use minicbor::Encoder;
use serde::Serialize;
use sha2::{Digest, Sha256};
use thiserror::Error;

use crate::cbor::{Budget, Limits, Value, decode_canonical_with_budget, map_get_u64};
use crate::{
    Core01DeviceProjection, Core01Evidence, Core01Reconstruction, Core01SubjectStatus, Digest32,
    Disposition, EVENT_ID_DOMAIN, event_id_from_complete_bytes, key_id, reconstruct_core_0_1,
    signature_structure,
};

pub const DEV_NAMESPACE_0_3_PROFILE: &str = "ion.dev-namespace@0.3";
pub const DEV_NAMESPACE_0_3_REQUIRED_LABEL: &str =
    "Development or founder-controlled namespace. Not Ion Democratic Community Profile conformant.";
pub const DEV_NAMESPACE_0_3_NAMESPACE_ID_DOMAIN: &[u8] = b"ion:namespace:id:v0.3\0";
pub const DEV_NAMESPACE_0_3_SIGNING_SUMMARY_ID_DOMAIN: &[u8] =
    b"ion:dev-namespace:signing-summary:id:v0.3\0";
pub const DEV_NAMESPACE_0_3_CONTROLLER_ACCEPT_DOMAIN: &str =
    "ion:dev-namespace:controller-accept:v0.3";

const MAX_EVENTS: usize = 256;
const MAX_AGGREGATE_BYTES: usize = 2 * 1024 * 1024;
const MAX_EVENT_BYTES: usize = 65_536;
const MAX_BODY_BYTES: usize = 8_192;
const MAX_SAFE_UINT: u64 = 9_007_199_254_740_991;
const PROTECTED_ED25519: &[u8] = &[0xa1, 0x01, 0x27];
const CONTROLLER_KINDS: &[&str] = &[
    "capability.grant",
    "capability.revoke",
    "namespace.amend",
    "namespace.controller-succeed",
];

#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd, Serialize)]
#[serde(rename_all = "snake_case")]
#[repr(u8)]
pub enum DevNamespace03Action {
    Participate = 0,
    Publish = 1,
    Moderate = 2,
    Sponsor = 3,
}

impl TryFrom<u64> for DevNamespace03Action {
    type Error = ();

    fn try_from(value: u64) -> Result<Self, Self::Error> {
        match value {
            0 => Ok(Self::Participate),
            1 => Ok(Self::Publish),
            2 => Ok(Self::Moderate),
            3 => Ok(Self::Sponsor),
            _ => Err(()),
        }
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum DevNamespace03Body {
    Genesis {
        nonce: [u8; 32],
        constitution_digest: Digest32,
        initial_controller_identity: Digest32,
        initial_controller_key_ref: Digest32,
        controller_attribution: String,
        mandatory_label: String,
    },
    NamespaceAmend {
        expected_previous: Digest32,
        constitution_digest: Digest32,
        controller_state_event_id: Digest32,
    },
    ControllerSucceed {
        expected_controller_state_event_id: Digest32,
        constitution_event_id: Digest32,
        successor_controller_identity: Digest32,
        successor_controller_key_ref: Digest32,
        succession_nonce: [u8; 32],
        successor_attribution: String,
        successor_acceptance: [u8; 64],
    },
    RootGrant {
        grant_nonce: [u8; 32],
        grantee_identity: Digest32,
        grantee_delegation_key_ref: Digest32,
        grantee_exercise_key_ref: Digest32,
        actions: Vec<DevNamespace03Action>,
        scope_path: Vec<String>,
        remaining_depth: u8,
        expires_at_ms: Option<u64>,
        constitution_event_id: Digest32,
        controller_state_event_id: Digest32,
        controller_attribution: String,
    },
    ChildGrant {
        grant_nonce: [u8; 32],
        parent_grant_event_id: Digest32,
        grantee_identity: Digest32,
        grantee_delegation_key_ref: Digest32,
        grantee_exercise_key_ref: Digest32,
        actions: Vec<DevNamespace03Action>,
        scope_path: Vec<String>,
        remaining_depth: u8,
        expires_at_ms: Option<u64>,
    },
    CapabilityRevoke {
        grant_event_id: Digest32,
        controller_state_event_id: Digest32,
    },
    CapabilityExercise {
        grant_event_id: Digest32,
        action: DevNamespace03Action,
        scope_path: Vec<String>,
        subject: Digest32,
    },
}

impl DevNamespace03Body {
    pub const fn kind(&self) -> &'static str {
        match self {
            Self::Genesis { .. } => "namespace.genesis",
            Self::NamespaceAmend { .. } => "namespace.amend",
            Self::ControllerSucceed { .. } => "namespace.controller-succeed",
            Self::RootGrant { .. } | Self::ChildGrant { .. } => "capability.grant",
            Self::CapabilityRevoke { .. } => "capability.revoke",
            Self::CapabilityExercise { .. } => "capability.exercise",
        }
    }

    const fn is_high_impact(&self) -> bool {
        !matches!(self, Self::CapabilityExercise { .. })
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct DevNamespace03Draft {
    pub issuer_identity: Digest32,
    pub signing_key_ref: Digest32,
    pub signer_sequence: u64,
    pub signer_previous: Option<Digest32>,
    pub namespace_id: Option<Digest32>,
    pub authored_at_ms: u64,
    pub capability_proofs: Vec<Digest32>,
    pub body: DevNamespace03Body,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct DevNamespace03SigningReview {
    pub impact: u8,
    pub profile: String,
    pub kind: String,
    pub issuer_identity: Digest32,
    pub signing_key_ref: Digest32,
    pub namespace_id: Option<Digest32>,
    pub capability_proofs: Vec<Digest32>,
    pub body_hex: String,
    pub payload_hex: String,
    pub signature_structure_hex: String,
    pub summary_id: Digest32,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct DevNamespace03SignedEvent {
    pub bytes: Vec<u8>,
    pub event_id: Digest32,
    pub review: DevNamespace03SigningReview,
}

#[derive(Clone, Debug, Error, Eq, PartialEq)]
pub enum DevNamespace03BuildError {
    #[error("signing key does not derive the declared identity-scoped key reference")]
    SigningKeyMismatch,
    #[error("signer sequence and predecessor are inconsistent")]
    SignerLinkInvalid,
    #[error("the event body, scope, or proof set violates ion.dev-namespace@0.3")]
    ProfileInvalid,
    #[error("the encoded event exceeds the profile bound")]
    EncodedBoundExceeded,
    #[error("the completed event failed strict self-verification")]
    SelfVerificationFailed,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct DevNamespace03Evidence<'a> {
    pub label: &'a str,
    pub bytes: &'a [u8],
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum DevNamespace03Reason {
    Applied,
    DuplicateBytes,
    InvalidEvent,
    CoreAuthorityMissing,
    CoreAuthorityRevoked,
    SignerPredecessorMissing,
    SignerChainConflict,
    ForeignNamespace,
    DedicatedKeyReused,
    ControllerMismatch,
    ControllerStateMissing,
    ControllerStateStale,
    ControllerStateConflict,
    ControllerAcceptanceInvalid,
    ConstitutionMissing,
    ConstitutionConflict,
    CapabilityMissing,
    CapabilityMismatch,
    AttenuationActionExpanded,
    AttenuationScopeExpanded,
    AttenuationDepthExpanded,
    AttenuationExpiryExpanded,
    ExpiryUnverified,
    CapabilityRevoked,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct DevNamespace03EventResult {
    pub input_label: String,
    pub event_id: Option<Digest32>,
    pub identity_id: Option<Digest32>,
    pub signing_key_ref: Option<Digest32>,
    pub signer_sequence: Option<u64>,
    pub signer_previous: Option<Digest32>,
    pub namespace_id: Option<Digest32>,
    pub kind: Option<String>,
    pub status: Core01SubjectStatus,
    pub authoritative: bool,
    pub disposition: Disposition,
    pub reason: DevNamespace03Reason,
    pub missing_dependencies: Vec<Digest32>,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct DevNamespace03ConstitutionProjection {
    pub status: Core01SubjectStatus,
    pub current_event_id: Option<Digest32>,
    pub constitution_digest: Option<Digest32>,
    pub contributing_event_ids: Vec<Digest32>,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct DevNamespace03ControllerProjection {
    pub state_event_id: Digest32,
    pub previous_state_event_id: Option<Digest32>,
    pub controller_identity: Digest32,
    pub controller_key_ref: Digest32,
    pub attribution: String,
    pub current: bool,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct DevNamespace03GrantProjection {
    pub grant_event_id: Digest32,
    pub parent_grant_event_id: Option<Digest32>,
    pub grantee_identity: Digest32,
    pub grantee_delegation_key_ref: Digest32,
    pub grantee_exercise_key_ref: Digest32,
    pub actions: Vec<DevNamespace03Action>,
    pub scope_path: Vec<String>,
    pub remaining_depth: u8,
    pub expires_at_ms: Option<u64>,
    pub authority_lineage: Vec<Digest32>,
    pub status: Core01SubjectStatus,
    pub authoritative: bool,
    pub revocation_event_ids: Vec<Digest32>,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct DevNamespace03ExerciseProjection {
    pub event_id: Digest32,
    pub grant_event_id: Digest32,
    pub actor_identity: Digest32,
    pub actor_key_ref: Digest32,
    pub action: DevNamespace03Action,
    pub scope_path: Vec<String>,
    pub subject: Digest32,
    pub authority_lineage: Vec<Digest32>,
    pub status: Core01SubjectStatus,
    pub authoritative: bool,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct DevNamespace03Reconstruction {
    pub profile: String,
    pub status: Core01SubjectStatus,
    pub namespace_id: Option<Digest32>,
    pub founder_identity: Option<Digest32>,
    pub mandatory_label: String,
    pub constitution: DevNamespace03ConstitutionProjection,
    pub controllers: Vec<DevNamespace03ControllerProjection>,
    pub grants: Vec<DevNamespace03GrantProjection>,
    pub exercises: Vec<DevNamespace03ExerciseProjection>,
    pub event_results: Vec<DevNamespace03EventResult>,
    pub operation_limitations: Vec<String>,
}

#[derive(Clone, Debug, Error, Eq, PartialEq)]
pub enum DevNamespace03ReconstructionError {
    #[error("evidence exceeds the 256-event ion.dev-namespace@0.3 bound")]
    EventCountBoundExceeded,
    #[error("evidence exceeds the 2 MiB ion.dev-namespace@0.3 aggregate bound")]
    AggregateByteBoundExceeded,
    #[error("Core authority evidence exceeds the Core 0.1 reconstruction bound")]
    CoreEvidenceBoundExceeded,
}

#[derive(Clone, Copy, Debug, Error, Eq, PartialEq)]
enum ParseError {
    #[error("event envelope is invalid")]
    Envelope,
    #[error("event profile or cross-field rules are invalid")]
    Profile,
    #[error("event body schema is invalid")]
    BodySchema,
}

#[derive(Clone, Debug)]
struct ParsedEvent<'a> {
    input_index: usize,
    label: String,
    payload_bytes: &'a [u8],
    signature: [u8; 64],
    event_id: Digest32,
    issuer_identity: Digest32,
    signing_key_ref: Digest32,
    signer_sequence: u64,
    signer_previous: Option<Digest32>,
    namespace_id: Option<Digest32>,
    capability_proofs: Vec<Digest32>,
    body: DevNamespace03Body,
}

#[derive(Clone, Copy, Debug)]
struct ChainFact {
    identity_id: Digest32,
    key_id: Digest32,
    sequence: u64,
    previous: Option<Digest32>,
}

#[derive(Clone, Debug)]
struct ControllerState {
    event_id: Digest32,
    previous: Option<Digest32>,
    identity: Digest32,
    key_ref: Digest32,
    attribution: String,
}

#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
enum KeyRole {
    Bootstrap,
    Controller,
    Delegation,
    Exercise,
}

fn digest(parts: &[&[u8]]) -> Digest32 {
    let mut hasher = Sha256::new();
    for part in parts {
        hasher.update(part);
    }
    Digest32::new(hasher.finalize().into())
}

pub fn dev_namespace_0_3_namespace_id(genesis_event_id: Digest32) -> Digest32 {
    digest(&[
        DEV_NAMESPACE_0_3_NAMESPACE_ID_DOMAIN,
        genesis_event_id.as_bytes(),
    ])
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

fn encode_expiry(encoder: &mut Encoder<Vec<u8>>, value: Option<u64>) {
    if let Some(value) = value {
        encoder.u64(value).expect("Vec writes are infallible");
    } else {
        encoder.null().expect("Vec writes are infallible");
    }
}

fn valid_path(path: &[String]) -> bool {
    (1..=8).contains(&path.len())
        && path.iter().all(|segment| {
            (1..=64).contains(&segment.len())
                && segment.bytes().all(|byte| {
                    byte.is_ascii_lowercase()
                        || byte.is_ascii_digit()
                        || matches!(byte, b'-' | b'_' | b'.')
                })
        })
}

fn valid_attribution(value: &str) -> bool {
    (1..=128).contains(&value.len())
        && value
            .bytes()
            .all(|byte| byte == b'\n' || byte == b'\r' || byte == b'\t' || byte >= 0x20)
}

fn valid_actions(actions: &[DevNamespace03Action]) -> bool {
    (1..=4).contains(&actions.len()) && actions.windows(2).all(|pair| pair[0] < pair[1])
}

fn validate_body(body: &DevNamespace03Body) -> bool {
    match body {
        DevNamespace03Body::Genesis {
            controller_attribution,
            mandatory_label,
            ..
        } => {
            valid_attribution(controller_attribution)
                && mandatory_label == DEV_NAMESPACE_0_3_REQUIRED_LABEL
        }
        DevNamespace03Body::NamespaceAmend { .. } | DevNamespace03Body::CapabilityRevoke { .. } => {
            true
        }
        DevNamespace03Body::ControllerSucceed {
            successor_attribution,
            ..
        } => valid_attribution(successor_attribution),
        DevNamespace03Body::RootGrant {
            actions,
            scope_path,
            remaining_depth,
            expires_at_ms,
            controller_attribution,
            ..
        } => {
            valid_actions(actions)
                && valid_path(scope_path)
                && *remaining_depth <= 4
                && expires_at_ms.is_none_or(|value| value <= MAX_SAFE_UINT)
                && valid_attribution(controller_attribution)
        }
        DevNamespace03Body::ChildGrant {
            actions,
            scope_path,
            remaining_depth,
            expires_at_ms,
            ..
        } => {
            valid_actions(actions)
                && valid_path(scope_path)
                && *remaining_depth <= 4
                && expires_at_ms.is_none_or(|value| value <= MAX_SAFE_UINT)
        }
        DevNamespace03Body::CapabilityExercise { scope_path, .. } => valid_path(scope_path),
    }
}

fn encode_path(encoder: &mut Encoder<Vec<u8>>, path: &[String]) {
    encoder
        .array(path.len() as u64)
        .expect("Vec writes are infallible");
    for segment in path {
        encoder.str(segment).expect("Vec writes are infallible");
    }
}

fn encode_actions(encoder: &mut Encoder<Vec<u8>>, actions: &[DevNamespace03Action]) {
    encoder
        .array(actions.len() as u64)
        .expect("Vec writes are infallible");
    for action in actions {
        encoder
            .u8(*action as u8)
            .expect("Vec writes are infallible");
    }
}

fn encode_body(body: &DevNamespace03Body) -> Vec<u8> {
    let mut encoder = Encoder::new(Vec::new());
    match body {
        DevNamespace03Body::Genesis {
            nonce,
            constitution_digest,
            initial_controller_identity,
            initial_controller_key_ref,
            controller_attribution,
            mandatory_label,
        } => {
            encoder.map(6).expect("Vec writes are infallible");
            encoder.u8(0).expect("Vec writes are infallible");
            encoder.bytes(nonce).expect("Vec writes are infallible");
            encoder.u8(1).expect("Vec writes are infallible");
            encode_digest(&mut encoder, *constitution_digest);
            encoder.u8(2).expect("Vec writes are infallible");
            encode_digest(&mut encoder, *initial_controller_identity);
            encoder.u8(3).expect("Vec writes are infallible");
            encode_digest(&mut encoder, *initial_controller_key_ref);
            encoder.u8(4).expect("Vec writes are infallible");
            encoder
                .str(controller_attribution)
                .expect("Vec writes are infallible");
            encoder.u8(5).expect("Vec writes are infallible");
            encoder
                .str(mandatory_label)
                .expect("Vec writes are infallible");
        }
        DevNamespace03Body::NamespaceAmend {
            expected_previous,
            constitution_digest,
            controller_state_event_id,
        } => {
            encoder.map(3).expect("Vec writes are infallible");
            encoder.u8(0).expect("Vec writes are infallible");
            encode_digest(&mut encoder, *expected_previous);
            encoder.u8(1).expect("Vec writes are infallible");
            encode_digest(&mut encoder, *constitution_digest);
            encoder.u8(2).expect("Vec writes are infallible");
            encode_digest(&mut encoder, *controller_state_event_id);
        }
        DevNamespace03Body::ControllerSucceed {
            expected_controller_state_event_id,
            constitution_event_id,
            successor_controller_identity,
            successor_controller_key_ref,
            succession_nonce,
            successor_attribution,
            successor_acceptance,
        } => {
            encoder.map(7).expect("Vec writes are infallible");
            encoder.u8(0).expect("Vec writes are infallible");
            encode_digest(&mut encoder, *expected_controller_state_event_id);
            encoder.u8(1).expect("Vec writes are infallible");
            encode_digest(&mut encoder, *constitution_event_id);
            encoder.u8(2).expect("Vec writes are infallible");
            encode_digest(&mut encoder, *successor_controller_identity);
            encoder.u8(3).expect("Vec writes are infallible");
            encode_digest(&mut encoder, *successor_controller_key_ref);
            encoder.u8(4).expect("Vec writes are infallible");
            encoder
                .bytes(succession_nonce)
                .expect("Vec writes are infallible");
            encoder.u8(5).expect("Vec writes are infallible");
            encoder
                .str(successor_attribution)
                .expect("Vec writes are infallible");
            encoder.u8(6).expect("Vec writes are infallible");
            encoder
                .bytes(successor_acceptance)
                .expect("Vec writes are infallible");
        }
        DevNamespace03Body::RootGrant {
            grant_nonce,
            grantee_identity,
            grantee_delegation_key_ref,
            grantee_exercise_key_ref,
            actions,
            scope_path,
            remaining_depth,
            expires_at_ms,
            constitution_event_id,
            controller_state_event_id,
            controller_attribution,
        } => {
            encoder.map(11).expect("Vec writes are infallible");
            encoder.u8(0).expect("Vec writes are infallible");
            encoder
                .bytes(grant_nonce)
                .expect("Vec writes are infallible");
            encoder.u8(1).expect("Vec writes are infallible");
            encode_digest(&mut encoder, *grantee_identity);
            encoder.u8(2).expect("Vec writes are infallible");
            encode_digest(&mut encoder, *grantee_delegation_key_ref);
            encoder.u8(3).expect("Vec writes are infallible");
            encode_digest(&mut encoder, *grantee_exercise_key_ref);
            encoder.u8(4).expect("Vec writes are infallible");
            encode_actions(&mut encoder, actions);
            encoder.u8(5).expect("Vec writes are infallible");
            encode_path(&mut encoder, scope_path);
            encoder.u8(6).expect("Vec writes are infallible");
            encoder
                .u8(*remaining_depth)
                .expect("Vec writes are infallible");
            encoder.u8(7).expect("Vec writes are infallible");
            encode_expiry(&mut encoder, *expires_at_ms);
            encoder.u8(8).expect("Vec writes are infallible");
            encode_digest(&mut encoder, *constitution_event_id);
            encoder.u8(9).expect("Vec writes are infallible");
            encode_digest(&mut encoder, *controller_state_event_id);
            encoder.u8(10).expect("Vec writes are infallible");
            encoder
                .str(controller_attribution)
                .expect("Vec writes are infallible");
        }
        DevNamespace03Body::ChildGrant {
            grant_nonce,
            parent_grant_event_id,
            grantee_identity,
            grantee_delegation_key_ref,
            grantee_exercise_key_ref,
            actions,
            scope_path,
            remaining_depth,
            expires_at_ms,
        } => {
            encoder.map(9).expect("Vec writes are infallible");
            encoder.u8(0).expect("Vec writes are infallible");
            encoder
                .bytes(grant_nonce)
                .expect("Vec writes are infallible");
            encoder.u8(1).expect("Vec writes are infallible");
            encode_digest(&mut encoder, *parent_grant_event_id);
            encoder.u8(2).expect("Vec writes are infallible");
            encode_digest(&mut encoder, *grantee_identity);
            encoder.u8(3).expect("Vec writes are infallible");
            encode_digest(&mut encoder, *grantee_delegation_key_ref);
            encoder.u8(4).expect("Vec writes are infallible");
            encode_digest(&mut encoder, *grantee_exercise_key_ref);
            encoder.u8(5).expect("Vec writes are infallible");
            encode_actions(&mut encoder, actions);
            encoder.u8(6).expect("Vec writes are infallible");
            encode_path(&mut encoder, scope_path);
            encoder.u8(7).expect("Vec writes are infallible");
            encoder
                .u8(*remaining_depth)
                .expect("Vec writes are infallible");
            encoder.u8(8).expect("Vec writes are infallible");
            encode_expiry(&mut encoder, *expires_at_ms);
        }
        DevNamespace03Body::CapabilityRevoke {
            grant_event_id,
            controller_state_event_id,
        } => {
            encoder.map(2).expect("Vec writes are infallible");
            encoder.u8(0).expect("Vec writes are infallible");
            encode_digest(&mut encoder, *grant_event_id);
            encoder.u8(1).expect("Vec writes are infallible");
            encode_digest(&mut encoder, *controller_state_event_id);
        }
        DevNamespace03Body::CapabilityExercise {
            grant_event_id,
            action,
            scope_path,
            subject,
        } => {
            encoder.map(4).expect("Vec writes are infallible");
            encoder.u8(0).expect("Vec writes are infallible");
            encode_digest(&mut encoder, *grant_event_id);
            encoder.u8(1).expect("Vec writes are infallible");
            encoder
                .u8(*action as u8)
                .expect("Vec writes are infallible");
            encoder.u8(2).expect("Vec writes are infallible");
            encode_path(&mut encoder, scope_path);
            encoder.u8(3).expect("Vec writes are infallible");
            encode_digest(&mut encoder, *subject);
        }
    }
    encoder.into_writer()
}

fn encode_payload(draft: &DevNamespace03Draft, body_bytes: &[u8]) -> Vec<u8> {
    let mut encoder = Encoder::new(Vec::new());
    encoder.map(14).expect("Vec writes are infallible");
    encoder.u8(0).expect("Vec writes are infallible");
    encoder.array(2).expect("Vec writes are infallible");
    encoder.u8(0).expect("Vec writes are infallible");
    encoder.u8(0).expect("Vec writes are infallible");
    encoder.u8(1).expect("Vec writes are infallible");
    encoder.array(3).expect("Vec writes are infallible");
    encoder
        .str("ion.dev-namespace")
        .expect("Vec writes are infallible");
    encoder.u8(0).expect("Vec writes are infallible");
    encoder.u8(3).expect("Vec writes are infallible");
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
    encode_optional_digest(&mut encoder, draft.namespace_id);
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

fn event_bytes(payload: &[u8], signing_key: &SigningKey) -> Vec<u8> {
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

fn profile_refs(body: &DevNamespace03Body) -> Vec<Digest32> {
    let mut refs = match body {
        DevNamespace03Body::Genesis { .. } => Vec::new(),
        DevNamespace03Body::NamespaceAmend {
            expected_previous,
            controller_state_event_id,
            ..
        } => vec![*expected_previous, *controller_state_event_id],
        DevNamespace03Body::ControllerSucceed {
            expected_controller_state_event_id,
            constitution_event_id,
            ..
        } => vec![*expected_controller_state_event_id, *constitution_event_id],
        DevNamespace03Body::RootGrant {
            constitution_event_id,
            controller_state_event_id,
            ..
        } => vec![*constitution_event_id, *controller_state_event_id],
        DevNamespace03Body::ChildGrant {
            parent_grant_event_id,
            ..
        } => vec![*parent_grant_event_id],
        DevNamespace03Body::CapabilityRevoke {
            grant_event_id,
            controller_state_event_id,
        } => vec![*grant_event_id, *controller_state_event_id],
        DevNamespace03Body::CapabilityExercise { grant_event_id, .. } => {
            vec![*grant_event_id]
        }
    };
    refs.sort();
    refs.dedup();
    refs
}

fn core_proof_count(body: &DevNamespace03Body) -> usize {
    match body {
        DevNamespace03Body::Genesis { .. }
        | DevNamespace03Body::NamespaceAmend { .. }
        | DevNamespace03Body::CapabilityRevoke { .. }
        | DevNamespace03Body::CapabilityExercise { .. } => 1,
        DevNamespace03Body::ControllerSucceed { .. } => 2,
        DevNamespace03Body::RootGrant { .. } | DevNamespace03Body::ChildGrant { .. } => 3,
    }
}

fn validate_draft(draft: &DevNamespace03Draft) -> bool {
    if draft.authored_at_ms > MAX_SAFE_UINT
        || (draft.signer_sequence == 0) != draft.signer_previous.is_none()
        || !validate_body(&draft.body)
        || !draft
            .capability_proofs
            .windows(2)
            .all(|pair| pair[0] < pair[1])
    {
        return false;
    }
    if matches!(
        &draft.body,
        DevNamespace03Body::Genesis {
            initial_controller_identity,
            ..
        } if *initial_controller_identity != draft.issuer_identity
    ) {
        return false;
    }
    let refs = profile_refs(&draft.body);
    let proofs_are_exact_shape = refs
        .iter()
        .all(|reference| draft.capability_proofs.contains(reference))
        && draft.capability_proofs.len() == refs.len() + core_proof_count(&draft.body);
    match draft.body {
        DevNamespace03Body::Genesis { .. } => {
            draft.namespace_id.is_none() && proofs_are_exact_shape
        }
        _ => draft.namespace_id.is_some() && proofs_are_exact_shape,
    }
}

#[allow(clippy::too_many_arguments)]
pub fn dev_namespace_0_3_controller_acceptance_message(
    namespace_id: Digest32,
    expected_controller_state_event_id: Digest32,
    constitution_event_id: Digest32,
    current_controller_identity: Digest32,
    current_controller_key_ref: Digest32,
    successor_controller_identity: Digest32,
    successor_controller_key_ref: Digest32,
    succession_nonce: [u8; 32],
    successor_attribution: &str,
) -> Vec<u8> {
    let mut encoder = Encoder::new(Vec::new());
    encoder.array(10).expect("Vec writes are infallible");
    encoder
        .str(DEV_NAMESPACE_0_3_CONTROLLER_ACCEPT_DOMAIN)
        .expect("Vec writes are infallible");
    encode_digest(&mut encoder, namespace_id);
    encode_digest(&mut encoder, expected_controller_state_event_id);
    encode_digest(&mut encoder, constitution_event_id);
    encode_digest(&mut encoder, current_controller_identity);
    encode_digest(&mut encoder, current_controller_key_ref);
    encode_digest(&mut encoder, successor_controller_identity);
    encode_digest(&mut encoder, successor_controller_key_ref);
    encoder
        .bytes(&succession_nonce)
        .expect("Vec writes are infallible");
    encoder
        .str(successor_attribution)
        .expect("Vec writes are infallible");
    encoder.into_writer()
}

pub fn sign_dev_namespace_0_3_event(
    draft: &DevNamespace03Draft,
    signing_seed: &[u8; 32],
) -> Result<DevNamespace03SignedEvent, DevNamespace03BuildError> {
    if (draft.signer_sequence == 0) != draft.signer_previous.is_none() {
        return Err(DevNamespace03BuildError::SignerLinkInvalid);
    }
    if !validate_draft(draft) {
        return Err(DevNamespace03BuildError::ProfileInvalid);
    }
    let signing_key = SigningKey::from_bytes(signing_seed);
    if key_id(
        draft.issuer_identity,
        &signing_key.verifying_key().to_bytes(),
    ) != draft.signing_key_ref
    {
        return Err(DevNamespace03BuildError::SigningKeyMismatch);
    }
    let body_bytes = encode_body(&draft.body);
    if body_bytes.is_empty() || body_bytes.len() > MAX_BODY_BYTES {
        return Err(DevNamespace03BuildError::EncodedBoundExceeded);
    }
    let payload = encode_payload(draft, &body_bytes);
    let bytes = event_bytes(&payload, &signing_key);
    if bytes.len() > MAX_EVENT_BYTES {
        return Err(DevNamespace03BuildError::EncodedBoundExceeded);
    }
    let parsed = parse_event(0, "self-verify", &bytes)
        .map_err(|_| DevNamespace03BuildError::SelfVerificationFailed)?;
    if parsed.event_id
        != event_id_from_complete_bytes(&bytes)
            .ok_or(DevNamespace03BuildError::SelfVerificationFailed)?
    {
        return Err(DevNamespace03BuildError::SelfVerificationFailed);
    }
    let sig_structure = signature_structure(&payload);
    let mut summary = Encoder::new(Vec::new());
    summary.map(9).expect("Vec writes are infallible");
    summary.u8(0).expect("Vec writes are infallible");
    summary
        .str(DEV_NAMESPACE_0_3_PROFILE)
        .expect("Vec writes are infallible");
    summary.u8(1).expect("Vec writes are infallible");
    summary
        .str(draft.body.kind())
        .expect("Vec writes are infallible");
    summary.u8(2).expect("Vec writes are infallible");
    encode_digest(&mut summary, draft.issuer_identity);
    summary.u8(3).expect("Vec writes are infallible");
    encode_digest(&mut summary, draft.signing_key_ref);
    summary.u8(4).expect("Vec writes are infallible");
    encode_optional_digest(&mut summary, draft.namespace_id);
    summary.u8(5).expect("Vec writes are infallible");
    summary
        .array(draft.capability_proofs.len() as u64)
        .expect("Vec writes are infallible");
    for proof in &draft.capability_proofs {
        encode_digest(&mut summary, *proof);
    }
    summary.u8(6).expect("Vec writes are infallible");
    summary
        .bytes(&body_bytes)
        .expect("Vec writes are infallible");
    summary.u8(7).expect("Vec writes are infallible");
    summary.bytes(&payload).expect("Vec writes are infallible");
    summary.u8(8).expect("Vec writes are infallible");
    summary
        .bytes(&sig_structure)
        .expect("Vec writes are infallible");
    let summary = summary.into_writer();
    Ok(DevNamespace03SignedEvent {
        event_id: parsed.event_id,
        bytes,
        review: DevNamespace03SigningReview {
            impact: u8::from(draft.body.is_high_impact()),
            profile: DEV_NAMESPACE_0_3_PROFILE.to_owned(),
            kind: draft.body.kind().to_owned(),
            issuer_identity: draft.issuer_identity,
            signing_key_ref: draft.signing_key_ref,
            namespace_id: draft.namespace_id,
            capability_proofs: draft.capability_proofs.clone(),
            body_hex: hex::encode(body_bytes),
            payload_hex: hex::encode(&payload),
            signature_structure_hex: hex::encode(sig_structure),
            summary_id: digest(&[DEV_NAMESPACE_0_3_SIGNING_SUMMARY_ID_DOMAIN, &summary]),
        },
    })
}

fn required_map<'a>(
    value: &'a Value<'a>,
    expected_len: usize,
    maximum_key: u64,
) -> Result<&'a [(Value<'a>, Value<'a>)], ParseError> {
    let pairs = value
        .as_map()
        .filter(|pairs| pairs.len() == expected_len)
        .ok_or(ParseError::BodySchema)?;
    if pairs
        .iter()
        .any(|(key, _)| !matches!(key.as_u64(), Some(value) if value <= maximum_key))
        || (0..=maximum_key).any(|key| map_get_u64(pairs, key).is_none())
    {
        return Err(ParseError::BodySchema);
    }
    Ok(pairs)
}

fn value_digest(value: &Value<'_>) -> Result<Digest32, ParseError> {
    value
        .as_bytes()
        .and_then(|bytes| <[u8; 32]>::try_from(bytes).ok())
        .map(Digest32::new)
        .ok_or(ParseError::BodySchema)
}

fn value_signature(value: &Value<'_>) -> Result<[u8; 64], ParseError> {
    value
        .as_bytes()
        .and_then(|bytes| <[u8; 64]>::try_from(bytes).ok())
        .ok_or(ParseError::BodySchema)
}

fn optional_value_digest(value: &Value<'_>) -> Result<Option<Digest32>, ParseError> {
    if matches!(value, Value::Null) {
        Ok(None)
    } else {
        value_digest(value).map(Some)
    }
}

fn optional_expiry(value: &Value<'_>) -> Result<Option<u64>, ParseError> {
    if matches!(value, Value::Null) {
        Ok(None)
    } else {
        value
            .as_u64()
            .filter(|value| *value <= MAX_SAFE_UINT)
            .map(Some)
            .ok_or(ParseError::BodySchema)
    }
}

fn value_path(value: &Value<'_>) -> Result<Vec<String>, ParseError> {
    let values = value.as_array().ok_or(ParseError::BodySchema)?;
    let path: Vec<_> = values
        .iter()
        .map(|value| {
            value
                .as_text()
                .map(str::to_owned)
                .ok_or(ParseError::BodySchema)
        })
        .collect::<Result<_, _>>()?;
    valid_path(&path)
        .then_some(path)
        .ok_or(ParseError::BodySchema)
}

fn value_actions(value: &Value<'_>) -> Result<Vec<DevNamespace03Action>, ParseError> {
    let values = value.as_array().ok_or(ParseError::BodySchema)?;
    let actions: Vec<_> = values
        .iter()
        .map(|value| {
            DevNamespace03Action::try_from(value.as_u64().ok_or(ParseError::BodySchema)?)
                .map_err(|_| ParseError::BodySchema)
        })
        .collect::<Result<_, _>>()?;
    valid_actions(&actions)
        .then_some(actions)
        .ok_or(ParseError::BodySchema)
}

fn map_digest(fields: &[(Value<'_>, Value<'_>)], key: u64) -> Result<Digest32, ParseError> {
    value_digest(map_get_u64(fields, key).ok_or(ParseError::BodySchema)?)
}

fn map_text(fields: &[(Value<'_>, Value<'_>)], key: u64) -> Result<String, ParseError> {
    map_get_u64(fields, key)
        .and_then(Value::as_text)
        .map(str::to_owned)
        .ok_or(ParseError::BodySchema)
}

fn map_nonce(fields: &[(Value<'_>, Value<'_>)], key: u64) -> Result<[u8; 32], ParseError> {
    map_get_u64(fields, key)
        .and_then(Value::as_bytes)
        .and_then(|bytes| <[u8; 32]>::try_from(bytes).ok())
        .ok_or(ParseError::BodySchema)
}

fn parse_body(kind: &str, value: &Value<'_>) -> Result<DevNamespace03Body, ParseError> {
    let body = match kind {
        "namespace.genesis" => {
            let fields = required_map(value, 6, 5)?;
            DevNamespace03Body::Genesis {
                nonce: map_nonce(fields, 0)?,
                constitution_digest: map_digest(fields, 1)?,
                initial_controller_identity: map_digest(fields, 2)?,
                initial_controller_key_ref: map_digest(fields, 3)?,
                controller_attribution: map_text(fields, 4)?,
                mandatory_label: map_text(fields, 5)?,
            }
        }
        "namespace.amend" => {
            let fields = required_map(value, 3, 2)?;
            DevNamespace03Body::NamespaceAmend {
                expected_previous: map_digest(fields, 0)?,
                constitution_digest: map_digest(fields, 1)?,
                controller_state_event_id: map_digest(fields, 2)?,
            }
        }
        "namespace.controller-succeed" => {
            let fields = required_map(value, 7, 6)?;
            DevNamespace03Body::ControllerSucceed {
                expected_controller_state_event_id: map_digest(fields, 0)?,
                constitution_event_id: map_digest(fields, 1)?,
                successor_controller_identity: map_digest(fields, 2)?,
                successor_controller_key_ref: map_digest(fields, 3)?,
                succession_nonce: map_nonce(fields, 4)?,
                successor_attribution: map_text(fields, 5)?,
                successor_acceptance: value_signature(
                    map_get_u64(fields, 6).ok_or(ParseError::BodySchema)?,
                )?,
            }
        }
        "capability.grant" => {
            let fields = value.as_map().ok_or(ParseError::BodySchema)?;
            match fields.len() {
                11 => {
                    let fields = required_map(value, 11, 10)?;
                    DevNamespace03Body::RootGrant {
                        grant_nonce: map_nonce(fields, 0)?,
                        grantee_identity: map_digest(fields, 1)?,
                        grantee_delegation_key_ref: map_digest(fields, 2)?,
                        grantee_exercise_key_ref: map_digest(fields, 3)?,
                        actions: value_actions(
                            map_get_u64(fields, 4).ok_or(ParseError::BodySchema)?,
                        )?,
                        scope_path: value_path(
                            map_get_u64(fields, 5).ok_or(ParseError::BodySchema)?,
                        )?,
                        remaining_depth: map_get_u64(fields, 6)
                            .and_then(Value::as_u64)
                            .and_then(|value| u8::try_from(value).ok())
                            .filter(|value| *value <= 4)
                            .ok_or(ParseError::BodySchema)?,
                        expires_at_ms: optional_expiry(
                            map_get_u64(fields, 7).ok_or(ParseError::BodySchema)?,
                        )?,
                        constitution_event_id: map_digest(fields, 8)?,
                        controller_state_event_id: map_digest(fields, 9)?,
                        controller_attribution: map_text(fields, 10)?,
                    }
                }
                9 => {
                    let fields = required_map(value, 9, 8)?;
                    DevNamespace03Body::ChildGrant {
                        grant_nonce: map_nonce(fields, 0)?,
                        parent_grant_event_id: map_digest(fields, 1)?,
                        grantee_identity: map_digest(fields, 2)?,
                        grantee_delegation_key_ref: map_digest(fields, 3)?,
                        grantee_exercise_key_ref: map_digest(fields, 4)?,
                        actions: value_actions(
                            map_get_u64(fields, 5).ok_or(ParseError::BodySchema)?,
                        )?,
                        scope_path: value_path(
                            map_get_u64(fields, 6).ok_or(ParseError::BodySchema)?,
                        )?,
                        remaining_depth: map_get_u64(fields, 7)
                            .and_then(Value::as_u64)
                            .and_then(|value| u8::try_from(value).ok())
                            .filter(|value| *value <= 4)
                            .ok_or(ParseError::BodySchema)?,
                        expires_at_ms: optional_expiry(
                            map_get_u64(fields, 8).ok_or(ParseError::BodySchema)?,
                        )?,
                    }
                }
                _ => return Err(ParseError::BodySchema),
            }
        }
        "capability.revoke" => {
            let fields = required_map(value, 2, 1)?;
            DevNamespace03Body::CapabilityRevoke {
                grant_event_id: map_digest(fields, 0)?,
                controller_state_event_id: map_digest(fields, 1)?,
            }
        }
        "capability.exercise" => {
            let fields = required_map(value, 4, 3)?;
            DevNamespace03Body::CapabilityExercise {
                grant_event_id: map_digest(fields, 0)?,
                action: DevNamespace03Action::try_from(
                    map_get_u64(fields, 1)
                        .and_then(Value::as_u64)
                        .ok_or(ParseError::BodySchema)?,
                )
                .map_err(|_| ParseError::BodySchema)?,
                scope_path: value_path(map_get_u64(fields, 2).ok_or(ParseError::BodySchema)?)?,
                subject: map_digest(fields, 3)?,
            }
        }
        _ => return Err(ParseError::Profile),
    };
    validate_body(&body)
        .then_some(body)
        .ok_or(ParseError::BodySchema)
}

fn parse_event<'a>(
    input_index: usize,
    label: &str,
    bytes: &'a [u8],
) -> Result<ParsedEvent<'a>, ParseError> {
    if bytes.is_empty() || bytes.len() > MAX_EVENT_BYTES {
        return Err(ParseError::Envelope);
    }
    let mut budget = Budget::default();
    let outer = decode_canonical_with_budget(bytes, 0, Limits::envelope(), &mut budget)
        .map_err(|_| ParseError::Envelope)?;
    let Value::Tag(18, tagged) = outer else {
        return Err(ParseError::Envelope);
    };
    let envelope = tagged
        .as_array()
        .filter(|values| values.len() == 4)
        .ok_or(ParseError::Envelope)?;
    if envelope[0].as_bytes() != Some(PROTECTED_ED25519)
        || !envelope[1].as_map().is_some_and(<[_]>::is_empty)
    {
        return Err(ParseError::Envelope);
    }
    let payload_bytes = envelope[2]
        .as_bytes()
        .filter(|value| !value.is_empty() && value.len() <= 61_440)
        .ok_or(ParseError::Envelope)?;
    let signature = envelope[3]
        .as_bytes()
        .and_then(|value| <[u8; 64]>::try_from(value).ok())
        .ok_or(ParseError::Envelope)?;
    let payload = decode_canonical_with_budget(payload_bytes, 2, Limits::payload(), &mut budget)
        .map_err(|_| ParseError::Envelope)?;
    let fields = required_map(&payload, 14, 13).map_err(|_| ParseError::Profile)?;
    let wire = map_get_u64(fields, 0)
        .and_then(Value::as_array)
        .filter(|value| value.len() == 2)
        .ok_or(ParseError::Profile)?;
    if wire[0].as_u64() != Some(0) || wire[1].as_u64() != Some(0) {
        return Err(ParseError::Profile);
    }
    let profile = map_get_u64(fields, 1)
        .and_then(Value::as_array)
        .filter(|value| value.len() == 3)
        .ok_or(ParseError::Profile)?;
    if profile[0].as_text() != Some("ion.dev-namespace")
        || profile[1].as_u64() != Some(0)
        || profile[2].as_u64() != Some(3)
    {
        return Err(ParseError::Profile);
    }
    let kind = map_get_u64(fields, 2)
        .and_then(Value::as_text)
        .ok_or(ParseError::Profile)?;
    let issuer_identity = value_digest(map_get_u64(fields, 3).ok_or(ParseError::Profile)?)
        .map_err(|_| ParseError::Profile)?;
    let signing_key_ref = value_digest(map_get_u64(fields, 4).ok_or(ParseError::Profile)?)
        .map_err(|_| ParseError::Profile)?;
    let signer_sequence = map_get_u64(fields, 5)
        .and_then(Value::as_u64)
        .filter(|value| *value <= MAX_SAFE_UINT)
        .ok_or(ParseError::Profile)?;
    let signer_previous = optional_value_digest(map_get_u64(fields, 6).ok_or(ParseError::Profile)?)
        .map_err(|_| ParseError::Profile)?;
    if (signer_sequence == 0) != signer_previous.is_none() {
        return Err(ParseError::Profile);
    }
    let namespace_id = optional_value_digest(map_get_u64(fields, 7).ok_or(ParseError::Profile)?)
        .map_err(|_| ParseError::Profile)?;
    map_get_u64(fields, 8)
        .and_then(Value::as_u64)
        .filter(|value| *value <= MAX_SAFE_UINT)
        .ok_or(ParseError::Profile)?;
    let body_bytes = map_get_u64(fields, 9)
        .and_then(Value::as_bytes)
        .filter(|value| !value.is_empty() && value.len() <= MAX_BODY_BYTES)
        .ok_or(ParseError::Profile)?;
    let body_value = decode_canonical_with_budget(body_bytes, 3, Limits::ion_value(), &mut budget)
        .map_err(|_| ParseError::BodySchema)?;
    if !map_get_u64(fields, 10)
        .and_then(Value::as_array)
        .is_some_and(<[_]>::is_empty)
        || !map_get_u64(fields, 12)
            .and_then(Value::as_array)
            .is_some_and(<[_]>::is_empty)
        || !map_get_u64(fields, 13)
            .and_then(Value::as_array)
            .is_some_and(<[_]>::is_empty)
    {
        return Err(ParseError::Profile);
    }
    let proofs = map_get_u64(fields, 11)
        .and_then(Value::as_array)
        .ok_or(ParseError::Profile)?;
    let capability_proofs: Vec<_> = proofs
        .iter()
        .map(value_digest)
        .collect::<Result<_, _>>()
        .map_err(|_| ParseError::Profile)?;
    let body = parse_body(kind, &body_value)?;
    let draft_shape = DevNamespace03Draft {
        issuer_identity,
        signing_key_ref,
        signer_sequence,
        signer_previous,
        namespace_id,
        authored_at_ms: 0,
        capability_proofs: capability_proofs.clone(),
        body: body.clone(),
    };
    if !validate_draft(&draft_shape) {
        return Err(ParseError::Profile);
    }
    Ok(ParsedEvent {
        input_index,
        label: if label.is_empty() || label.len() > 128 {
            "input".to_owned()
        } else {
            label.to_owned()
        },
        payload_bytes,
        signature,
        event_id: digest(&[EVENT_ID_DOMAIN, bytes]),
        issuer_identity,
        signing_key_ref,
        signer_sequence,
        signer_previous,
        namespace_id,
        capability_proofs,
        body,
    })
}

fn role_kinds(role: KeyRole) -> &'static [&'static str] {
    match role {
        KeyRole::Bootstrap => &["namespace.genesis"],
        KeyRole::Controller => CONTROLLER_KINDS,
        KeyRole::Delegation => &["capability.grant"],
        KeyRole::Exercise => &["capability.exercise"],
    }
}

fn signer_role(body: &DevNamespace03Body) -> KeyRole {
    match body {
        DevNamespace03Body::Genesis { .. } => KeyRole::Bootstrap,
        DevNamespace03Body::NamespaceAmend { .. }
        | DevNamespace03Body::ControllerSucceed { .. }
        | DevNamespace03Body::RootGrant { .. }
        | DevNamespace03Body::CapabilityRevoke { .. } => KeyRole::Controller,
        DevNamespace03Body::ChildGrant { .. } => KeyRole::Delegation,
        DevNamespace03Body::CapabilityExercise { .. } => KeyRole::Exercise,
    }
}

fn devices_for<'a>(
    core: &'a Core01Reconstruction,
    identity_id: Digest32,
    key_ref: Digest32,
    proofs: &[Digest32],
) -> Vec<&'a Core01DeviceProjection> {
    core.identities
        .iter()
        .find(|identity| identity.identity_id == identity_id)
        .into_iter()
        .flat_map(|identity| &identity.devices)
        .filter(|device| device.key_id == key_ref && proofs.contains(&device.delegation_event_id))
        .collect()
}

fn device_matches_role(
    device: &Core01DeviceProjection,
    role: KeyRole,
    namespace_id: Option<Digest32>,
) -> bool {
    device.scope
        == match role {
            KeyRole::Bootstrap => None,
            _ => namespace_id,
        }
        && device
            .permitted_kinds
            .iter()
            .map(String::as_str)
            .eq(role_kinds(role).iter().copied())
}

fn device_authoritative(device: &Core01DeviceProjection) -> bool {
    device.authoritative
        && device.authority_status == Core01SubjectStatus::Settled
        && !device.revoked
        && device.expires_at_ms.is_none()
}

fn referenced_device<'a>(
    core: &'a Core01Reconstruction,
    identity_id: Digest32,
    key_ref: Digest32,
    proofs: &[Digest32],
    role: KeyRole,
    namespace_id: Digest32,
) -> Option<(Digest32, &'a Core01DeviceProjection)> {
    let matching: Vec<_> = devices_for(core, identity_id, key_ref, proofs)
        .into_iter()
        .filter(|device| {
            device_matches_role(device, role, Some(namespace_id)) && device_authoritative(device)
        })
        .collect();
    let [device] = matching.as_slice() else {
        return None;
    };
    Some((device.delegation_event_id, *device))
}

fn verify_signature(event: &ParsedEvent<'_>, device: &Core01DeviceProjection) -> bool {
    let Ok(key) = VerifyingKey::from_bytes(&device.public_key) else {
        return false;
    };
    let signature = ed25519_dalek::Signature::from_bytes(&event.signature);
    key.verify_strict(&signature_structure(event.payload_bytes), &signature)
        .is_ok()
}

fn exact_proofs(
    event: &ParsedEvent<'_>,
    core_proofs: &[Digest32],
    profile_proofs: &[Digest32],
) -> bool {
    let mut expected = core_proofs
        .iter()
        .chain(profile_proofs)
        .copied()
        .collect::<Vec<_>>();
    expected.sort();
    expected.dedup();
    expected == event.capability_proofs
}

fn base_result(event: &ParsedEvent<'_>) -> DevNamespace03EventResult {
    DevNamespace03EventResult {
        input_label: event.label.clone(),
        event_id: Some(event.event_id),
        identity_id: Some(event.issuer_identity),
        signing_key_ref: Some(event.signing_key_ref),
        signer_sequence: Some(event.signer_sequence),
        signer_previous: event.signer_previous,
        namespace_id: event.namespace_id,
        kind: Some(event.body.kind().to_owned()),
        status: Core01SubjectStatus::Unverified,
        authoritative: false,
        disposition: Disposition::PreservePendingEvidence,
        reason: DevNamespace03Reason::CoreAuthorityMissing,
        missing_dependencies: Vec::new(),
    }
}

fn invalid_input_result(label: &str) -> DevNamespace03EventResult {
    DevNamespace03EventResult {
        input_label: if label.is_empty() {
            "input".to_owned()
        } else {
            label.to_owned()
        },
        event_id: None,
        identity_id: None,
        signing_key_ref: None,
        signer_sequence: None,
        signer_previous: None,
        namespace_id: None,
        kind: None,
        status: Core01SubjectStatus::Unverified,
        authoritative: false,
        disposition: Disposition::Reject,
        reason: DevNamespace03Reason::InvalidEvent,
        missing_dependencies: Vec::new(),
    }
}

fn apply_result(result: &mut DevNamespace03EventResult) {
    result.status = Core01SubjectStatus::Settled;
    result.authoritative = true;
    result.disposition = Disposition::AcceptAuthorityWithinScope;
    result.reason = DevNamespace03Reason::Applied;
    result.missing_dependencies.clear();
}

fn reject_result(result: &mut DevNamespace03EventResult) {
    result.status = Core01SubjectStatus::Unverified;
    result.authoritative = false;
    result.disposition = Disposition::Reject;
    result.reason = DevNamespace03Reason::InvalidEvent;
    result.missing_dependencies.clear();
}

fn preserve_conflict(result: &mut DevNamespace03EventResult, reason: DevNamespace03Reason) {
    result.status = Core01SubjectStatus::Conflicting;
    result.authoritative = false;
    result.disposition = Disposition::PreserveConflict;
    result.reason = reason;
}

fn preserve_pending(
    result: &mut DevNamespace03EventResult,
    reason: DevNamespace03Reason,
    missing: Vec<Digest32>,
) {
    result.status = Core01SubjectStatus::Unverified;
    result.authoritative = false;
    result.disposition = Disposition::PreservePendingEvidence;
    result.reason = reason;
    result.missing_dependencies = missing;
}

fn accept_without_authority(result: &mut DevNamespace03EventResult, reason: DevNamespace03Reason) {
    result.status = Core01SubjectStatus::Unverified;
    result.authoritative = false;
    result.disposition = Disposition::AcceptWithoutAuthority;
    result.reason = reason;
    result.missing_dependencies.clear();
}

fn chain_contains(
    ancestor: Digest32,
    descendant: Digest32,
    identity_id: Digest32,
    key_id: Digest32,
    chains: &BTreeMap<Digest32, ChainFact>,
) -> bool {
    let mut cursor = Some(descendant);
    let mut seen = BTreeSet::new();
    while let Some(event_id) = cursor {
        if !seen.insert(event_id) {
            return false;
        }
        if event_id == ancestor {
            return true;
        }
        let Some(fact) = chains.get(&event_id) else {
            return false;
        };
        if fact.identity_id != identity_id || fact.key_id != key_id {
            return false;
        }
        cursor = fact.previous;
    }
    false
}

fn signer_heads(
    identity_id: Digest32,
    key_id: Digest32,
    chains: &BTreeMap<Digest32, ChainFact>,
) -> Vec<Digest32> {
    let ids: BTreeSet<_> = chains
        .iter()
        .filter_map(|(event_id, fact)| {
            (fact.identity_id == identity_id && fact.key_id == key_id).then_some(*event_id)
        })
        .collect();
    let predecessors: BTreeSet<_> = ids
        .iter()
        .filter_map(|event_id| chains.get(event_id).and_then(|fact| fact.previous))
        .filter(|previous| ids.contains(previous))
        .collect();
    ids.difference(&predecessors).copied().collect()
}

fn event_is_on_settled_chain(
    event: &ParsedEvent<'_>,
    chains: &BTreeMap<Digest32, ChainFact>,
) -> bool {
    let heads = signer_heads(event.issuer_identity, event.signing_key_ref, chains);
    !heads.is_empty()
        && heads.iter().all(|head| {
            chain_contains(
                event.event_id,
                *head,
                event.issuer_identity,
                event.signing_key_ref,
                chains,
            )
        })
}

fn path_is_within(parent: &[String], child: &[String]) -> bool {
    child.starts_with(parent)
}

fn controller_event_authorized(
    event: &ParsedEvent<'_>,
    state: &ControllerState,
    successor: Option<Digest32>,
    chains: &BTreeMap<Digest32, ChainFact>,
) -> Result<(), DevNamespace03Reason> {
    if event.issuer_identity != state.identity || event.signing_key_ref != state.key_ref {
        return Err(DevNamespace03Reason::ControllerMismatch);
    }
    if !event_is_on_settled_chain(event, chains) {
        return Err(DevNamespace03Reason::SignerChainConflict);
    }
    if let Some(succession) = successor {
        if event.event_id != succession
            && !chain_contains(
                event.event_id,
                succession,
                state.identity,
                state.key_ref,
                chains,
            )
        {
            return Err(DevNamespace03Reason::ControllerStateStale);
        }
    }
    Ok(())
}

fn verify_controller_acceptance(
    event: &ParsedEvent<'_>,
    namespace_id: Digest32,
    state: &ControllerState,
    successor_device: &Core01DeviceProjection,
) -> bool {
    let DevNamespace03Body::ControllerSucceed {
        expected_controller_state_event_id,
        constitution_event_id,
        successor_controller_identity,
        successor_controller_key_ref,
        succession_nonce,
        successor_attribution,
        successor_acceptance,
    } = &event.body
    else {
        return false;
    };
    let message = dev_namespace_0_3_controller_acceptance_message(
        namespace_id,
        *expected_controller_state_event_id,
        *constitution_event_id,
        state.identity,
        state.key_ref,
        *successor_controller_identity,
        *successor_controller_key_ref,
        *succession_nonce,
        successor_attribution,
    );
    let Ok(key) = VerifyingKey::from_bytes(&successor_device.public_key) else {
        return false;
    };
    key.verify_strict(
        &message,
        &ed25519_dalek::Signature::from_bytes(successor_acceptance),
    )
    .is_ok()
}

/// Reconstructs one bounded version 0.3 namespace from exact profile bytes and
/// exact raw Core evidence. Core reconstruction occurs inside this function;
/// no caller-made authority projection is accepted.
pub fn reconstruct_dev_namespace_0_3(
    evidence: &[DevNamespace03Evidence<'_>],
    core_evidence: &[Core01Evidence<'_>],
) -> Result<DevNamespace03Reconstruction, DevNamespace03ReconstructionError> {
    let core = reconstruct_core_0_1(core_evidence, &[], &[])
        .map_err(|_| DevNamespace03ReconstructionError::CoreEvidenceBoundExceeded)?;
    reconstruct_dev_namespace_0_3_with_core(evidence, &core)
}

fn reconstruct_dev_namespace_0_3_with_core(
    evidence: &[DevNamespace03Evidence<'_>],
    core: &Core01Reconstruction,
) -> Result<DevNamespace03Reconstruction, DevNamespace03ReconstructionError> {
    let baseline = reconstruct_dev_namespace_0_3_pass(evidence, core, None)?;
    let collisions = otherwise_valid_role_collisions(evidence, &baseline);
    if collisions.is_empty() {
        Ok(baseline)
    } else {
        reconstruct_dev_namespace_0_3_pass(evidence, core, Some(&collisions))
    }
}

fn otherwise_valid_role_collisions(
    evidence: &[DevNamespace03Evidence<'_>],
    baseline: &DevNamespace03Reconstruction,
) -> BTreeSet<Digest32> {
    let accepted: BTreeSet<_> = baseline
        .event_results
        .iter()
        .filter(|result| {
            result.authoritative || result.reason == DevNamespace03Reason::ExpiryUnverified
        })
        .filter_map(|result| result.event_id)
        .collect();
    let mut uses = BTreeMap::<Digest32, BTreeSet<(KeyRole, Digest32)>>::new();
    let result_reasons: BTreeMap<_, _> = baseline
        .event_results
        .iter()
        .filter_map(|result| result.event_id.map(|event_id| (event_id, result.reason)))
        .collect();
    for (index, input) in evidence.iter().enumerate() {
        let Ok(event) = parse_event(index, input.label, input.bytes) else {
            continue;
        };
        if accepted.contains(&event.event_id)
            && matches!(event.body, DevNamespace03Body::Genesis { .. })
        {
            uses.entry(event.signing_key_ref)
                .or_default()
                .insert((KeyRole::Bootstrap, event.event_id));
        }
    }
    for state in &baseline.controllers {
        uses.entry(state.controller_key_ref)
            .or_default()
            .insert((KeyRole::Controller, state.state_event_id));
    }
    for grant in &baseline.grants {
        if !result_reasons
            .get(&grant.grant_event_id)
            .is_some_and(|reason| grant_reason_occupies_role(*reason))
        {
            continue;
        }
        uses.entry(grant.grantee_delegation_key_ref)
            .or_default()
            .insert((KeyRole::Delegation, grant.grant_event_id));
        uses.entry(grant.grantee_exercise_key_ref)
            .or_default()
            .insert((KeyRole::Exercise, grant.grant_event_id));
    }
    uses.values()
        .filter(|occurrences| occurrences.len() > 1)
        .flat_map(|occurrences| occurrences.iter().map(|(_, event_id)| *event_id))
        .collect()
}

fn grant_reason_occupies_role(reason: DevNamespace03Reason) -> bool {
    matches!(
        reason,
        DevNamespace03Reason::Applied
            | DevNamespace03Reason::ExpiryUnverified
            | DevNamespace03Reason::CapabilityRevoked
            | DevNamespace03Reason::DedicatedKeyReused
    )
}

fn reconstruct_dev_namespace_0_3_pass(
    evidence: &[DevNamespace03Evidence<'_>],
    core: &Core01Reconstruction,
    collision_events: Option<&BTreeSet<Digest32>>,
) -> Result<DevNamespace03Reconstruction, DevNamespace03ReconstructionError> {
    if evidence.len() > MAX_EVENTS {
        return Err(DevNamespace03ReconstructionError::EventCountBoundExceeded);
    }
    let total = evidence
        .iter()
        .try_fold(0_usize, |sum, item| sum.checked_add(item.bytes.len()));
    if total.is_none_or(|value| value > MAX_AGGREGATE_BYTES) {
        return Err(DevNamespace03ReconstructionError::AggregateByteBoundExceeded);
    }

    let mut parsed = Vec::new();
    let mut results: Vec<Option<DevNamespace03EventResult>> = vec![None; evidence.len()];
    let mut seen = BTreeSet::new();
    for (index, input) in evidence.iter().enumerate() {
        match parse_event(index, input.label, input.bytes) {
            Ok(event) if seen.insert(event.event_id) => parsed.push(event),
            Ok(event) => {
                let mut result = base_result(&event);
                result.status = Core01SubjectStatus::Settled;
                result.reason = DevNamespace03Reason::DuplicateBytes;
                results[index] = Some(result);
            }
            Err(_) => results[index] = Some(invalid_input_result(input.label)),
        }
    }

    // Authenticate every outer event against one exact raw-Core-derived device
    // delegation before any profile authority is considered.
    let mut authenticated = Vec::new();
    let mut signer_core_proofs = BTreeMap::new();
    for event in parsed {
        let mut result = base_result(&event);
        let candidates = devices_for(
            core,
            event.issuer_identity,
            event.signing_key_ref,
            &event.capability_proofs,
        );
        let [device] = candidates.as_slice() else {
            if candidates.len() > 1 {
                preserve_conflict(&mut result, DevNamespace03Reason::CoreAuthorityMissing);
            } else {
                let refs: BTreeSet<_> = profile_refs(&event.body).into_iter().collect();
                result.missing_dependencies = event
                    .capability_proofs
                    .iter()
                    .filter(|proof| !refs.contains(proof))
                    .copied()
                    .collect();
            }
            results[event.input_index] = Some(result);
            continue;
        };
        if !verify_signature(&event, device) {
            reject_result(&mut result);
            results[event.input_index] = Some(result);
            continue;
        }
        let role = signer_role(&event.body);
        if !device_matches_role(device, role, event.namespace_id) {
            accept_without_authority(&mut result, DevNamespace03Reason::CoreAuthorityMissing);
            results[event.input_index] = Some(result);
            continue;
        }
        if device.revoked {
            result.status = Core01SubjectStatus::Retracted;
            result.disposition = Disposition::AcceptWithoutAuthority;
            result.reason = DevNamespace03Reason::CoreAuthorityRevoked;
            results[event.input_index] = Some(result);
            continue;
        }
        if !device_authoritative(device) {
            if device.authority_status == Core01SubjectStatus::Conflicting {
                preserve_conflict(&mut result, DevNamespace03Reason::CoreAuthorityMissing);
            } else {
                preserve_pending(
                    &mut result,
                    DevNamespace03Reason::CoreAuthorityMissing,
                    vec![device.delegation_event_id],
                );
            }
            results[event.input_index] = Some(result);
            continue;
        }
        signer_core_proofs.insert(event.event_id, device.delegation_event_id);
        authenticated.push(event);
    }

    let by_id: BTreeMap<_, _> = authenticated
        .iter()
        .map(|event| (event.event_id, event))
        .collect();
    let mut chains = BTreeMap::new();
    let mut pending: BTreeSet<_> = (0..authenticated.len()).collect();
    loop {
        let mut progressed = false;
        for position in pending.clone() {
            let event = &authenticated[position];
            let predecessor_valid = match event.signer_previous {
                None => event.signer_sequence == 0,
                Some(previous) => chains.get(&previous).is_some_and(|fact: &ChainFact| {
                    fact.identity_id == event.issuer_identity
                        && fact.key_id == event.signing_key_ref
                        && fact.sequence.checked_add(1) == Some(event.signer_sequence)
                }),
            };
            if predecessor_valid {
                chains.insert(
                    event.event_id,
                    ChainFact {
                        identity_id: event.issuer_identity,
                        key_id: event.signing_key_ref,
                        sequence: event.signer_sequence,
                        previous: event.signer_previous,
                    },
                );
                pending.remove(&position);
                progressed = true;
            } else if event.signer_previous.is_some_and(|previous| {
                chains.get(&previous).is_some_and(|fact: &ChainFact| {
                    fact.identity_id != event.issuer_identity
                        || fact.key_id != event.signing_key_ref
                        || fact.sequence.checked_add(1) != Some(event.signer_sequence)
                })
            }) {
                let mut result = base_result(event);
                reject_result(&mut result);
                results[event.input_index] = Some(result);
                pending.remove(&position);
                progressed = true;
            }
        }
        if !progressed {
            break;
        }
    }

    for position in pending {
        let event = &authenticated[position];
        let mut result = base_result(event);
        if event
            .signer_previous
            .is_some_and(|previous| by_id.contains_key(&previous))
        {
            reject_result(&mut result);
        } else {
            preserve_pending(
                &mut result,
                DevNamespace03Reason::SignerPredecessorMissing,
                event.signer_previous.into_iter().collect(),
            );
        }
        results[event.input_index] = Some(result);
    }

    if let Some(collisions) = collision_events {
        for event in &authenticated {
            if results[event.input_index].is_none() && collisions.contains(&event.event_id) {
                let mut result = base_result(event);
                accept_without_authority(&mut result, DevNamespace03Reason::DedicatedKeyReused);
                results[event.input_index] = Some(result);
            }
        }
    }

    let genesis_events: Vec<_> = authenticated
        .iter()
        .filter(|event| {
            results[event.input_index].is_none()
                && chains.contains_key(&event.event_id)
                && matches!(event.body, DevNamespace03Body::Genesis { .. })
        })
        .collect();
    let mut namespace_status = Core01SubjectStatus::Unverified;
    let mut namespace_id = None;
    let mut founder_identity = None;
    let mut constitution = DevNamespace03ConstitutionProjection {
        status: Core01SubjectStatus::Absent,
        current_event_id: None,
        constitution_digest: None,
        contributing_event_ids: Vec::new(),
    };
    let mut states = BTreeMap::<Digest32, ControllerState>::new();
    let mut constitutions = BTreeMap::<Digest32, Digest32>::new();
    let mut genesis_id = None;

    if let [genesis] = genesis_events.as_slice() {
        let DevNamespace03Body::Genesis {
            constitution_digest,
            initial_controller_identity,
            initial_controller_key_ref,
            controller_attribution,
            ..
        } = &genesis.body
        else {
            unreachable!()
        };
        let signer_core = signer_core_proofs[&genesis.event_id];
        if !exact_proofs(genesis, &[signer_core], &[])
            || *initial_controller_identity != genesis.issuer_identity
        {
            let mut result = base_result(genesis);
            reject_result(&mut result);
            results[genesis.input_index] = Some(result);
        } else if genesis.signing_key_ref == *initial_controller_key_ref {
            let mut result = base_result(genesis);
            accept_without_authority(&mut result, DevNamespace03Reason::DedicatedKeyReused);
            results[genesis.input_index] = Some(result);
        } else if !event_is_on_settled_chain(genesis, &chains) {
            let mut result = base_result(genesis);
            preserve_conflict(&mut result, DevNamespace03Reason::SignerChainConflict);
            results[genesis.input_index] = Some(result);
            namespace_status = Core01SubjectStatus::Conflicting;
        } else {
            let derived = dev_namespace_0_3_namespace_id(genesis.event_id);
            let mut result = base_result(genesis);
            apply_result(&mut result);
            results[genesis.input_index] = Some(result);
            namespace_id = Some(derived);
            founder_identity = Some(genesis.issuer_identity);
            genesis_id = Some(genesis.event_id);
            namespace_status = Core01SubjectStatus::Settled;
            constitutions.insert(genesis.event_id, *constitution_digest);
            states.insert(
                genesis.event_id,
                ControllerState {
                    event_id: genesis.event_id,
                    previous: None,
                    identity: *initial_controller_identity,
                    key_ref: *initial_controller_key_ref,
                    attribution: controller_attribution.clone(),
                },
            );
            constitution = DevNamespace03ConstitutionProjection {
                status: Core01SubjectStatus::Settled,
                current_event_id: Some(genesis.event_id),
                constitution_digest: Some(*constitution_digest),
                contributing_event_ids: vec![genesis.event_id],
            };
        }
    } else if genesis_events.len() > 1 {
        namespace_status = Core01SubjectStatus::Conflicting;
        for genesis in genesis_events {
            let mut result = base_result(genesis);
            preserve_conflict(&mut result, DevNamespace03Reason::ConstitutionConflict);
            results[genesis.input_index] = Some(result);
        }
    }

    let Some(settled_namespace) = namespace_id else {
        for event in &authenticated {
            if results[event.input_index].is_none() {
                let mut result = base_result(event);
                preserve_pending(
                    &mut result,
                    DevNamespace03Reason::ControllerStateMissing,
                    genesis_id.into_iter().collect(),
                );
                results[event.input_index] = Some(result);
            }
        }
        return Ok(DevNamespace03Reconstruction {
            profile: DEV_NAMESPACE_0_3_PROFILE.to_owned(),
            status: namespace_status,
            namespace_id,
            founder_identity,
            mandatory_label: DEV_NAMESPACE_0_3_REQUIRED_LABEL.to_owned(),
            constitution,
            controllers: Vec::new(),
            grants: Vec::new(),
            exercises: Vec::new(),
            event_results: results
                .into_iter()
                .enumerate()
                .map(|(index, result)| {
                    result.unwrap_or_else(|| invalid_input_result(evidence[index].label))
                })
                .collect(),
            operation_limitations: limitations(),
        });
    };

    for event in &authenticated {
        if results[event.input_index].is_none()
            && !matches!(event.body, DevNamespace03Body::Genesis { .. })
            && event.namespace_id != Some(settled_namespace)
        {
            let mut result = base_result(event);
            result.disposition = Disposition::Reject;
            result.reason = DevNamespace03Reason::ForeignNamespace;
            results[event.input_index] = Some(result);
        }
    }

    let mut successor_by_state = BTreeMap::<Digest32, Digest32>::new();

    // Constitution and controller state are mutually referenced DAGs rooted in
    // genesis. Every settled frontier is evaluated as a complete CAS group.
    // A group waits for dependencies already present in this evidence view;
    // then exactly one otherwise-valid transition advances, while two or more
    // conflict and none advances. No sequence or EventId chooses a candidate.
    loop {
        let mut progressed = false;

        let mut amendment_groups = BTreeMap::<Digest32, Vec<&ParsedEvent<'_>>>::new();
        for event in &authenticated {
            let DevNamespace03Body::NamespaceAmend {
                expected_previous, ..
            } = event.body
            else {
                continue;
            };
            if results[event.input_index].is_none()
                && constitutions.contains_key(&expected_previous)
            {
                amendment_groups
                    .entry(expected_previous)
                    .or_default()
                    .push(event);
            }
        }
        for candidates in amendment_groups.values() {
            let mut ready = Vec::new();
            let mut unresolved_internal = false;
            for event in candidates {
                let DevNamespace03Body::NamespaceAmend {
                    expected_previous,
                    constitution_digest,
                    controller_state_event_id,
                } = event.body
                else {
                    unreachable!()
                };
                let Some(state) = states.get(&controller_state_event_id) else {
                    if by_id
                        .get(&controller_state_event_id)
                        .is_some_and(|dependency| results[dependency.input_index].is_none())
                    {
                        unresolved_internal = true;
                    } else {
                        let mut result = base_result(event);
                        preserve_pending(
                            &mut result,
                            DevNamespace03Reason::ControllerStateMissing,
                            vec![controller_state_event_id],
                        );
                        results[event.input_index] = Some(result);
                        progressed = true;
                    }
                    continue;
                };
                let mut result = base_result(event);
                let signer_core = signer_core_proofs[&event.event_id];
                if !exact_proofs(
                    event,
                    &[signer_core],
                    &[expected_previous, controller_state_event_id],
                ) {
                    reject_result(&mut result);
                } else if let Err(reason) = controller_event_authorized(
                    event,
                    state,
                    successor_by_state.get(&controller_state_event_id).copied(),
                    &chains,
                ) {
                    if reason == DevNamespace03Reason::SignerChainConflict {
                        preserve_conflict(&mut result, reason);
                    } else {
                        accept_without_authority(&mut result, reason);
                    }
                } else {
                    ready.push((*event, constitution_digest));
                    continue;
                }
                results[event.input_index] = Some(result);
                progressed = true;
            }
            if unresolved_internal {
                continue;
            }
            match ready.as_slice() {
                [] => {}
                [(event, constitution_digest)] => {
                    let mut result = base_result(event);
                    apply_result(&mut result);
                    results[event.input_index] = Some(result);
                    constitutions.insert(event.event_id, *constitution_digest);
                    constitution.current_event_id = Some(event.event_id);
                    constitution.constitution_digest = Some(*constitution_digest);
                    constitution.contributing_event_ids.push(event.event_id);
                    progressed = true;
                }
                _ => {
                    constitution.status = Core01SubjectStatus::Conflicting;
                    namespace_status = Core01SubjectStatus::Conflicting;
                    for (event, _) in ready {
                        let mut result = base_result(event);
                        preserve_conflict(&mut result, DevNamespace03Reason::ConstitutionConflict);
                        results[event.input_index] = Some(result);
                        constitution.contributing_event_ids.push(event.event_id);
                    }
                    progressed = true;
                }
            }
        }

        let mut succession_groups = BTreeMap::<Digest32, Vec<&ParsedEvent<'_>>>::new();
        for event in &authenticated {
            let DevNamespace03Body::ControllerSucceed {
                expected_controller_state_event_id,
                ..
            } = event.body
            else {
                continue;
            };
            if results[event.input_index].is_none()
                && states.contains_key(&expected_controller_state_event_id)
            {
                succession_groups
                    .entry(expected_controller_state_event_id)
                    .or_default()
                    .push(event);
            }
        }
        for candidates in succession_groups.values() {
            let mut ready = Vec::new();
            let mut unresolved_internal = false;
            for event in candidates {
                let DevNamespace03Body::ControllerSucceed {
                    expected_controller_state_event_id,
                    constitution_event_id,
                    successor_controller_identity,
                    successor_controller_key_ref,
                    successor_attribution,
                    ..
                } = &event.body
                else {
                    unreachable!()
                };
                if !constitutions.contains_key(constitution_event_id) {
                    if by_id
                        .get(constitution_event_id)
                        .is_some_and(|dependency| results[dependency.input_index].is_none())
                    {
                        unresolved_internal = true;
                    } else {
                        let mut result = base_result(event);
                        preserve_pending(
                            &mut result,
                            DevNamespace03Reason::ConstitutionMissing,
                            vec![*constitution_event_id],
                        );
                        results[event.input_index] = Some(result);
                        progressed = true;
                    }
                    continue;
                }
                let state = &states[expected_controller_state_event_id];
                let mut result = base_result(event);
                let signer_core = signer_core_proofs[&event.event_id];
                let successor = referenced_device(
                    core,
                    *successor_controller_identity,
                    *successor_controller_key_ref,
                    &event.capability_proofs,
                    KeyRole::Controller,
                    settled_namespace,
                );
                if let Some((successor_core, successor_device)) = successor {
                    if !exact_proofs(
                        event,
                        &[signer_core, successor_core],
                        &[*expected_controller_state_event_id, *constitution_event_id],
                    ) {
                        reject_result(&mut result);
                    } else if event.issuer_identity != state.identity
                        || event.signing_key_ref != state.key_ref
                    {
                        accept_without_authority(
                            &mut result,
                            DevNamespace03Reason::ControllerMismatch,
                        );
                    } else if !event_is_on_settled_chain(event, &chains) {
                        preserve_conflict(&mut result, DevNamespace03Reason::SignerChainConflict);
                    } else if !verify_controller_acceptance(
                        event,
                        settled_namespace,
                        state,
                        successor_device,
                    ) {
                        accept_without_authority(
                            &mut result,
                            DevNamespace03Reason::ControllerAcceptanceInvalid,
                        );
                    } else {
                        ready.push((
                            *event,
                            *successor_controller_identity,
                            *successor_controller_key_ref,
                            successor_attribution.clone(),
                        ));
                        continue;
                    }
                } else {
                    preserve_pending(
                        &mut result,
                        DevNamespace03Reason::CoreAuthorityMissing,
                        Vec::new(),
                    );
                }
                results[event.input_index] = Some(result);
                progressed = true;
            }
            if unresolved_internal {
                continue;
            }
            match ready.as_slice() {
                [] => {}
                [(event, identity, key_ref, attribution)] => {
                    let DevNamespace03Body::ControllerSucceed {
                        expected_controller_state_event_id,
                        ..
                    } = event.body
                    else {
                        unreachable!()
                    };
                    let mut result = base_result(event);
                    apply_result(&mut result);
                    results[event.input_index] = Some(result);
                    successor_by_state.insert(expected_controller_state_event_id, event.event_id);
                    states.insert(
                        event.event_id,
                        ControllerState {
                            event_id: event.event_id,
                            previous: Some(expected_controller_state_event_id),
                            identity: *identity,
                            key_ref: *key_ref,
                            attribution: attribution.clone(),
                        },
                    );
                    progressed = true;
                }
                _ => {
                    namespace_status = Core01SubjectStatus::Conflicting;
                    for (event, _, _, _) in ready {
                        let mut result = base_result(event);
                        preserve_conflict(
                            &mut result,
                            DevNamespace03Reason::ControllerStateConflict,
                        );
                        results[event.input_index] = Some(result);
                    }
                    progressed = true;
                }
            }
        }

        if !progressed {
            break;
        }
    }

    let mut grants_by_id = BTreeMap::<Digest32, DevNamespace03GrantProjection>::new();

    // Root grants are controller acts anchored to exact constitution and
    // controller states. The grantee's two dedicated Core devices are verified
    // from the same raw evidence view.
    for event in &authenticated {
        let DevNamespace03Body::RootGrant {
            grantee_identity,
            grantee_delegation_key_ref,
            grantee_exercise_key_ref,
            ref actions,
            ref scope_path,
            remaining_depth,
            expires_at_ms,
            constitution_event_id,
            controller_state_event_id,
            ref controller_attribution,
            ..
        } = event.body
        else {
            continue;
        };
        if results[event.input_index].is_some() {
            continue;
        }
        let mut result = base_result(event);
        let Some(state) = states.get(&controller_state_event_id) else {
            preserve_pending(
                &mut result,
                DevNamespace03Reason::ControllerStateMissing,
                vec![controller_state_event_id],
            );
            results[event.input_index] = Some(result);
            continue;
        };
        if !constitutions.contains_key(&constitution_event_id) {
            preserve_pending(
                &mut result,
                DevNamespace03Reason::ConstitutionMissing,
                vec![constitution_event_id],
            );
            results[event.input_index] = Some(result);
            continue;
        }
        if grantee_delegation_key_ref == grantee_exercise_key_ref {
            accept_without_authority(&mut result, DevNamespace03Reason::DedicatedKeyReused);
            results[event.input_index] = Some(result);
            continue;
        }
        let delegation_device = referenced_device(
            core,
            grantee_identity,
            grantee_delegation_key_ref,
            &event.capability_proofs,
            KeyRole::Delegation,
            settled_namespace,
        );
        let exercise_device = referenced_device(
            core,
            grantee_identity,
            grantee_exercise_key_ref,
            &event.capability_proofs,
            KeyRole::Exercise,
            settled_namespace,
        );
        let (Some((delegation_core, _)), Some((exercise_core, _))) =
            (delegation_device, exercise_device)
        else {
            preserve_pending(
                &mut result,
                DevNamespace03Reason::CoreAuthorityMissing,
                Vec::new(),
            );
            results[event.input_index] = Some(result);
            continue;
        };
        let signer_core = signer_core_proofs[&event.event_id];
        if !exact_proofs(
            event,
            &[signer_core, delegation_core, exercise_core],
            &[constitution_event_id, controller_state_event_id],
        ) {
            reject_result(&mut result);
        } else if controller_attribution != &state.attribution {
            accept_without_authority(&mut result, DevNamespace03Reason::ControllerMismatch);
        } else if let Err(reason) = controller_event_authorized(
            event,
            state,
            successor_by_state.get(&controller_state_event_id).copied(),
            &chains,
        ) {
            if reason == DevNamespace03Reason::SignerChainConflict {
                preserve_conflict(&mut result, reason);
            } else {
                accept_without_authority(&mut result, reason);
            }
        } else if expires_at_ms.is_some() {
            accept_without_authority(&mut result, DevNamespace03Reason::ExpiryUnverified);
        } else {
            apply_result(&mut result);
        }
        if result.disposition != Disposition::Reject
            && result.reason != DevNamespace03Reason::DedicatedKeyReused
            && result.reason != DevNamespace03Reason::ControllerMismatch
            && result.reason != DevNamespace03Reason::ControllerStateStale
            && result.reason != DevNamespace03Reason::SignerChainConflict
        {
            let mut lineage = vec![
                genesis_id.expect("settled namespace has genesis"),
                controller_state_event_id,
                constitution_event_id,
                event.event_id,
            ];
            let mut seen_lineage = BTreeSet::new();
            lineage.retain(|event_id| seen_lineage.insert(*event_id));
            grants_by_id.insert(
                event.event_id,
                DevNamespace03GrantProjection {
                    grant_event_id: event.event_id,
                    parent_grant_event_id: None,
                    grantee_identity,
                    grantee_delegation_key_ref,
                    grantee_exercise_key_ref,
                    actions: actions.clone(),
                    scope_path: scope_path.clone(),
                    remaining_depth,
                    expires_at_ms,
                    authority_lineage: lineage,
                    status: result.status,
                    authoritative: result.authoritative,
                    revocation_event_ids: Vec::new(),
                },
            );
        }
        results[event.input_index] = Some(result);
    }

    // Child grants form a bounded DAG by exact parent EventId. Iteration is
    // dependency-driven; input order and EventId ordering do not select state.
    loop {
        let mut progressed = false;
        for event in &authenticated {
            let DevNamespace03Body::ChildGrant {
                parent_grant_event_id,
                grantee_identity,
                grantee_delegation_key_ref,
                grantee_exercise_key_ref,
                ref actions,
                ref scope_path,
                remaining_depth,
                expires_at_ms,
                ..
            } = event.body
            else {
                continue;
            };
            if results[event.input_index].is_some() {
                continue;
            }
            let Some(parent) = grants_by_id.get(&parent_grant_event_id).cloned() else {
                continue;
            };
            let mut result = base_result(event);
            if grantee_delegation_key_ref == grantee_exercise_key_ref {
                accept_without_authority(&mut result, DevNamespace03Reason::DedicatedKeyReused);
                results[event.input_index] = Some(result);
                progressed = true;
                continue;
            }
            let delegation_device = referenced_device(
                core,
                grantee_identity,
                grantee_delegation_key_ref,
                &event.capability_proofs,
                KeyRole::Delegation,
                settled_namespace,
            );
            let exercise_device = referenced_device(
                core,
                grantee_identity,
                grantee_exercise_key_ref,
                &event.capability_proofs,
                KeyRole::Exercise,
                settled_namespace,
            );
            let (Some((delegation_core, _)), Some((exercise_core, _))) =
                (delegation_device, exercise_device)
            else {
                preserve_pending(
                    &mut result,
                    DevNamespace03Reason::CoreAuthorityMissing,
                    Vec::new(),
                );
                results[event.input_index] = Some(result);
                progressed = true;
                continue;
            };
            let signer_core = signer_core_proofs[&event.event_id];
            let expiry_expanded = matches!((parent.expires_at_ms, expires_at_ms), (Some(_), None))
                || matches!(
                    (parent.expires_at_ms, expires_at_ms),
                    (Some(parent_expiry), Some(child_expiry)) if child_expiry > parent_expiry
                );
            if !exact_proofs(
                event,
                &[signer_core, delegation_core, exercise_core],
                &[parent_grant_event_id],
            ) {
                reject_result(&mut result);
            } else if event.issuer_identity != parent.grantee_identity
                || event.signing_key_ref != parent.grantee_delegation_key_ref
            {
                accept_without_authority(&mut result, DevNamespace03Reason::CapabilityMismatch);
            } else if !event_is_on_settled_chain(event, &chains) {
                preserve_conflict(&mut result, DevNamespace03Reason::SignerChainConflict);
            } else if !actions.iter().all(|action| parent.actions.contains(action)) {
                accept_without_authority(
                    &mut result,
                    DevNamespace03Reason::AttenuationActionExpanded,
                );
            } else if !path_is_within(&parent.scope_path, scope_path) {
                accept_without_authority(
                    &mut result,
                    DevNamespace03Reason::AttenuationScopeExpanded,
                );
            } else if parent.remaining_depth == 0 || remaining_depth >= parent.remaining_depth {
                accept_without_authority(
                    &mut result,
                    DevNamespace03Reason::AttenuationDepthExpanded,
                );
            } else if expiry_expanded {
                accept_without_authority(
                    &mut result,
                    DevNamespace03Reason::AttenuationExpiryExpanded,
                );
            } else if !parent.authoritative || expires_at_ms.is_some() {
                accept_without_authority(&mut result, DevNamespace03Reason::ExpiryUnverified);
            } else {
                apply_result(&mut result);
            }
            if matches!(
                result.reason,
                DevNamespace03Reason::Applied | DevNamespace03Reason::ExpiryUnverified
            ) {
                let mut lineage = parent.authority_lineage.clone();
                lineage.push(event.event_id);
                grants_by_id.insert(
                    event.event_id,
                    DevNamespace03GrantProjection {
                        grant_event_id: event.event_id,
                        parent_grant_event_id: Some(parent_grant_event_id),
                        grantee_identity,
                        grantee_delegation_key_ref,
                        grantee_exercise_key_ref,
                        actions: actions.clone(),
                        scope_path: scope_path.clone(),
                        remaining_depth,
                        expires_at_ms,
                        authority_lineage: lineage,
                        status: result.status,
                        authoritative: result.authoritative,
                        revocation_event_ids: Vec::new(),
                    },
                );
            }
            results[event.input_index] = Some(result);
            progressed = true;
        }
        if !progressed {
            break;
        }
    }

    // Only structurally accepted grants participate in the one-grant-per-key
    // invariant. A malformed escalation cannot poison an otherwise valid key.
    let mut grant_key_uses = BTreeMap::<Digest32, BTreeSet<Digest32>>::new();
    for grant in grants_by_id.values() {
        grant_key_uses
            .entry(grant.grantee_delegation_key_ref)
            .or_default()
            .insert(grant.grant_event_id);
        grant_key_uses
            .entry(grant.grantee_exercise_key_ref)
            .or_default()
            .insert(grant.grant_event_id);
    }
    let duplicate_grant_keys: BTreeSet<_> = grant_key_uses
        .iter()
        .filter_map(|(key, grants)| (grants.len() > 1).then_some(*key))
        .collect();
    let direct_key_reuse: BTreeSet<_> = grants_by_id
        .values()
        .filter_map(|grant| {
            (duplicate_grant_keys.contains(&grant.grantee_delegation_key_ref)
                || duplicate_grant_keys.contains(&grant.grantee_exercise_key_ref))
            .then_some(grant.grant_event_id)
        })
        .collect();
    let mut invalid_grants = direct_key_reuse.clone();
    loop {
        let before = invalid_grants.len();
        for grant in grants_by_id.values() {
            if grant
                .parent_grant_event_id
                .is_some_and(|parent| invalid_grants.contains(&parent))
            {
                invalid_grants.insert(grant.grant_event_id);
            }
        }
        if invalid_grants.len() == before {
            break;
        }
    }
    for grant_id in invalid_grants {
        let direct = direct_key_reuse.contains(&grant_id);
        let grant = grants_by_id.get_mut(&grant_id).expect("known grant");
        grant.status = Core01SubjectStatus::Unverified;
        grant.authoritative = false;
        if let Some(event) = by_id.get(&grant_id) {
            let mut result = base_result(event);
            accept_without_authority(
                &mut result,
                if direct {
                    DevNamespace03Reason::DedicatedKeyReused
                } else {
                    DevNamespace03Reason::CapabilityMismatch
                },
            );
            results[event.input_index] = Some(result);
        }
    }

    let mut revocations_by_target = BTreeMap::<Digest32, Vec<Digest32>>::new();
    for event in &authenticated {
        let DevNamespace03Body::CapabilityRevoke {
            grant_event_id,
            controller_state_event_id,
        } = event.body
        else {
            continue;
        };
        if results[event.input_index].is_some() {
            continue;
        }
        let mut result = base_result(event);
        let Some(state) = states.get(&controller_state_event_id) else {
            preserve_pending(
                &mut result,
                DevNamespace03Reason::ControllerStateMissing,
                vec![controller_state_event_id],
            );
            results[event.input_index] = Some(result);
            continue;
        };
        if !grants_by_id.contains_key(&grant_event_id) {
            preserve_pending(
                &mut result,
                DevNamespace03Reason::CapabilityMissing,
                vec![grant_event_id],
            );
        } else {
            let signer_core = signer_core_proofs[&event.event_id];
            if !exact_proofs(
                event,
                &[signer_core],
                &[grant_event_id, controller_state_event_id],
            ) {
                reject_result(&mut result);
            } else if let Err(reason) = controller_event_authorized(
                event,
                state,
                successor_by_state.get(&controller_state_event_id).copied(),
                &chains,
            ) {
                if reason == DevNamespace03Reason::SignerChainConflict {
                    preserve_conflict(&mut result, reason);
                } else {
                    accept_without_authority(&mut result, reason);
                }
            } else {
                apply_result(&mut result);
                revocations_by_target
                    .entry(grant_event_id)
                    .or_default()
                    .push(event.event_id);
            }
        }
        results[event.input_index] = Some(result);
    }

    // A revocation on any ancestor retracts the entire subtree without an
    // authored-time or offline-head exception.
    let grant_ids: Vec<_> = grants_by_id.keys().copied().collect();
    for grant_id in grant_ids {
        let mut cursor = Some(grant_id);
        let mut seen_ancestors = BTreeSet::new();
        let mut revocation_ids = Vec::new();
        while let Some(current) = cursor {
            if !seen_ancestors.insert(current) {
                break;
            }
            if let Some(ids) = revocations_by_target.get(&current) {
                revocation_ids.extend(ids);
            }
            cursor = grants_by_id
                .get(&current)
                .and_then(|grant| grant.parent_grant_event_id);
        }
        revocation_ids.sort();
        revocation_ids.dedup();
        if !revocation_ids.is_empty() {
            let grant = grants_by_id.get_mut(&grant_id).expect("known grant");
            grant.status = Core01SubjectStatus::Retracted;
            grant.authoritative = false;
            grant.revocation_event_ids = revocation_ids;
            if let Some(event) = by_id.get(&grant_id) {
                let mut result = base_result(event);
                result.status = Core01SubjectStatus::Retracted;
                result.disposition = Disposition::AcceptWithoutAuthority;
                result.reason = DevNamespace03Reason::CapabilityRevoked;
                results[event.input_index] = Some(result);
            }
        }
    }

    let mut exercises = Vec::new();
    for event in &authenticated {
        let DevNamespace03Body::CapabilityExercise {
            grant_event_id,
            action,
            ref scope_path,
            subject,
        } = event.body
        else {
            continue;
        };
        if results[event.input_index].is_some() {
            continue;
        }
        let mut result = base_result(event);
        let Some(grant) = grants_by_id.get(&grant_event_id) else {
            preserve_pending(
                &mut result,
                DevNamespace03Reason::CapabilityMissing,
                vec![grant_event_id],
            );
            results[event.input_index] = Some(result);
            continue;
        };
        let signer_core = signer_core_proofs[&event.event_id];
        if !exact_proofs(event, &[signer_core], &[grant_event_id]) {
            reject_result(&mut result);
        } else if event.issuer_identity != grant.grantee_identity
            || event.signing_key_ref != grant.grantee_exercise_key_ref
            || !grant.actions.contains(&action)
            || !path_is_within(&grant.scope_path, scope_path)
        {
            accept_without_authority(&mut result, DevNamespace03Reason::CapabilityMismatch);
        } else if !event_is_on_settled_chain(event, &chains) {
            preserve_conflict(&mut result, DevNamespace03Reason::SignerChainConflict);
        } else if grant.status == Core01SubjectStatus::Retracted {
            result.status = Core01SubjectStatus::Retracted;
            result.disposition = Disposition::AcceptWithoutAuthority;
            result.reason = DevNamespace03Reason::CapabilityRevoked;
        } else if !grant.authoritative {
            accept_without_authority(&mut result, DevNamespace03Reason::ExpiryUnverified);
        } else {
            apply_result(&mut result);
        }
        let mut lineage = grant.authority_lineage.clone();
        lineage.push(event.event_id);
        exercises.push(DevNamespace03ExerciseProjection {
            event_id: event.event_id,
            grant_event_id,
            actor_identity: event.issuer_identity,
            actor_key_ref: event.signing_key_ref,
            action,
            scope_path: scope_path.clone(),
            subject,
            authority_lineage: lineage,
            status: result.status,
            authoritative: result.authoritative,
        });
        results[event.input_index] = Some(result);
    }
    exercises.sort_by_key(|exercise| exercise.event_id);
    let grants = grants_by_id.into_values().collect();

    let controllers = controller_projections(
        genesis_id.expect("settled namespace has genesis"),
        &states,
        &successor_by_state,
    );
    for event in &authenticated {
        if results[event.input_index].is_none() {
            let mut result = base_result(event);
            preserve_pending(
                &mut result,
                DevNamespace03Reason::CapabilityMissing,
                profile_refs(&event.body),
            );
            results[event.input_index] = Some(result);
        }
    }
    Ok(DevNamespace03Reconstruction {
        profile: DEV_NAMESPACE_0_3_PROFILE.to_owned(),
        status: namespace_status,
        namespace_id: Some(settled_namespace),
        founder_identity,
        mandatory_label: DEV_NAMESPACE_0_3_REQUIRED_LABEL.to_owned(),
        constitution,
        controllers,
        grants,
        exercises,
        event_results: results
            .into_iter()
            .enumerate()
            .map(|(index, result)| {
                result.unwrap_or_else(|| invalid_input_result(evidence[index].label))
            })
            .collect(),
        operation_limitations: limitations(),
    })
}

fn controller_projections(
    genesis_id: Digest32,
    states: &BTreeMap<Digest32, ControllerState>,
    successor_by_state: &BTreeMap<Digest32, Digest32>,
) -> Vec<DevNamespace03ControllerProjection> {
    let mut projections = Vec::new();
    let mut cursor = Some(genesis_id);
    let mut seen = BTreeSet::new();
    while let Some(event_id) = cursor {
        if !seen.insert(event_id) {
            break;
        }
        let Some(state) = states.get(&event_id) else {
            break;
        };
        projections.push(DevNamespace03ControllerProjection {
            state_event_id: state.event_id,
            previous_state_event_id: state.previous,
            controller_identity: state.identity,
            controller_key_ref: state.key_ref,
            attribution: state.attribution.clone(),
            current: !successor_by_state.contains_key(&event_id),
        });
        cursor = successor_by_state.get(&event_id).copied();
    }
    projections
}

fn limitations() -> Vec<String> {
    vec![
        "proposed_unratified_profile".to_owned(),
        "complete_evidence_not_globally_provable".to_owned(),
        "profile_dedicated_nonexpiring_core_device_keys_required".to_owned(),
        "non_null_expiry_preserved_without_authority".to_owned(),
        "no_offline_descendant_checkpoint".to_owned(),
        "no_threshold_or_total_controller_loss_recovery".to_owned(),
        "no_civic_or_collective_authority".to_owned(),
    ]
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        Core00DelegationDraft, Core00SignedEvent, create_core_0_0_delegation,
        create_core_0_0_identity,
    };

    struct Identity {
        identity_id: Digest32,
        root_seed: [u8; 32],
        root_key_ref: Digest32,
        root_head: Digest32,
        root_sequence: u64,
        nonce: u8,
    }

    fn identity(seed: u8, nonce: u8) -> Identity {
        let root_seed = [seed; 32];
        let genesis = create_core_0_0_identity(&root_seed, &[nonce; 32]).expect("genesis");
        let identity_id = crate::identity_id_from_genesis(genesis.event_id);
        let root_key_ref = key_id(
            identity_id,
            &SigningKey::from_bytes(&root_seed)
                .verifying_key()
                .to_bytes(),
        );
        Identity {
            identity_id,
            root_seed,
            root_key_ref,
            root_head: genesis.event_id,
            root_sequence: 0,
            nonce,
        }
    }

    fn genesis(identity: &Identity) -> Core00SignedEvent {
        create_core_0_0_identity(&identity.root_seed, &[identity.nonce; 32])
            .expect("deterministic genesis")
    }

    fn delegate(
        identity: &mut Identity,
        device_seed: &[u8; 32],
        scope: Option<Digest32>,
        kinds: &[&str],
    ) -> Core00SignedEvent {
        identity.root_sequence += 1;
        let delegation = create_core_0_0_delegation(
            &Core00DelegationDraft {
                issuer_identity: identity.identity_id,
                root_key_ref: identity.root_key_ref,
                signer_sequence: identity.root_sequence,
                signer_previous: identity.root_head,
                authored_at_ms: identity.root_sequence,
                device_public_key: SigningKey::from_bytes(device_seed)
                    .verifying_key()
                    .to_bytes(),
                permitted_event_kinds: kinds.iter().map(|kind| (*kind).to_owned()).collect(),
                scope,
                expires_at_ms: None,
            },
            &identity.root_seed,
        )
        .expect("delegation");
        identity.root_head = delegation.event_id;
        delegation
    }

    fn device_key(identity: Digest32, seed: &[u8; 32]) -> Digest32 {
        key_id(
            identity,
            &SigningKey::from_bytes(seed).verifying_key().to_bytes(),
        )
    }

    fn proofs(mut values: Vec<Digest32>) -> Vec<Digest32> {
        values.sort();
        values.dedup();
        values
    }

    fn input<'a>(
        label: &'a str,
        event: &'a DevNamespace03SignedEvent,
    ) -> DevNamespace03Evidence<'a> {
        DevNamespace03Evidence {
            label,
            bytes: &event.bytes,
        }
    }

    #[test]
    fn bootstrap_key_cannot_also_be_initial_controller_key() {
        let mut founder = identity(1, 2);
        let shared_seed = [3; 32];
        let shared_key = device_key(founder.identity_id, &shared_seed);
        let bootstrap_core = delegate(&mut founder, &shared_seed, None, &["namespace.genesis"]);
        let namespace_genesis = sign_dev_namespace_0_3_event(
            &DevNamespace03Draft {
                issuer_identity: founder.identity_id,
                signing_key_ref: shared_key,
                signer_sequence: 0,
                signer_previous: None,
                namespace_id: None,
                authored_at_ms: 1,
                capability_proofs: vec![bootstrap_core.event_id],
                body: DevNamespace03Body::Genesis {
                    nonce: [4; 32],
                    constitution_digest: Digest32::new([5; 32]),
                    initial_controller_identity: founder.identity_id,
                    initial_controller_key_ref: shared_key,
                    controller_attribution: "Reused key must not establish state".to_owned(),
                    mandatory_label: DEV_NAMESPACE_0_3_REQUIRED_LABEL.to_owned(),
                },
            },
            &shared_seed,
        )
        .expect("namespace genesis");
        let founder_genesis = genesis(&founder);
        let reconstruction = reconstruct_dev_namespace_0_3(
            &[input("namespace-genesis", &namespace_genesis)],
            &[
                Core01Evidence {
                    label: "founder-genesis",
                    bytes: &founder_genesis.bytes,
                },
                Core01Evidence {
                    label: "bootstrap-core",
                    bytes: &bootstrap_core.bytes,
                },
            ],
        )
        .expect("reconstruction");

        assert_eq!(reconstruction.status, Core01SubjectStatus::Unverified);
        assert_eq!(reconstruction.namespace_id, None);
        assert_eq!(reconstruction.founder_identity, None);
        assert_eq!(
            reconstruction.constitution.status,
            Core01SubjectStatus::Absent
        );
        assert!(reconstruction.controllers.is_empty());
        assert!(reconstruction.grants.is_empty());
        assert!(reconstruction.exercises.is_empty());
        assert_eq!(reconstruction.event_results.len(), 1);
        let result = &reconstruction.event_results[0];
        assert_eq!(result.status, Core01SubjectStatus::Unverified);
        assert!(!result.authoritative);
        assert_eq!(result.disposition, Disposition::AcceptWithoutAuthority);
        assert_eq!(result.reason, DevNamespace03Reason::DedicatedKeyReused);
    }

    #[test]
    fn unauthorised_successor_key_reference_cannot_poison_genesis() {
        let mut founder = identity(6, 7);
        let bootstrap_seed = [8; 32];
        let bootstrap_key = device_key(founder.identity_id, &bootstrap_seed);
        let controller_seed = [9; 32];
        let controller_key = device_key(founder.identity_id, &controller_seed);
        let bootstrap_core = delegate(&mut founder, &bootstrap_seed, None, &["namespace.genesis"]);
        let namespace_genesis = sign_dev_namespace_0_3_event(
            &DevNamespace03Draft {
                issuer_identity: founder.identity_id,
                signing_key_ref: bootstrap_key,
                signer_sequence: 0,
                signer_previous: None,
                namespace_id: None,
                authored_at_ms: 1,
                capability_proofs: vec![bootstrap_core.event_id],
                body: DevNamespace03Body::Genesis {
                    nonce: [10; 32],
                    constitution_digest: Digest32::new([11; 32]),
                    initial_controller_identity: founder.identity_id,
                    initial_controller_key_ref: controller_key,
                    controller_attribution: "Founder controller".to_owned(),
                    mandatory_label: DEV_NAMESPACE_0_3_REQUIRED_LABEL.to_owned(),
                },
            },
            &bootstrap_seed,
        )
        .expect("namespace genesis");
        let namespace_id = dev_namespace_0_3_namespace_id(namespace_genesis.event_id);
        let controller_core = delegate(
            &mut founder,
            &controller_seed,
            Some(namespace_id),
            CONTROLLER_KINDS,
        );

        let mut attacker = identity(12, 13);
        let attacker_seed = [14; 32];
        let attacker_key = device_key(attacker.identity_id, &attacker_seed);
        let attacker_core = delegate(
            &mut attacker,
            &attacker_seed,
            Some(namespace_id),
            CONTROLLER_KINDS,
        );
        let poisoning_candidate = sign_dev_namespace_0_3_event(
            &DevNamespace03Draft {
                issuer_identity: attacker.identity_id,
                signing_key_ref: attacker_key,
                signer_sequence: 0,
                signer_previous: None,
                namespace_id: Some(namespace_id),
                authored_at_ms: 2,
                capability_proofs: proofs(vec![
                    attacker_core.event_id,
                    controller_core.event_id,
                    namespace_genesis.event_id,
                ]),
                body: DevNamespace03Body::ControllerSucceed {
                    expected_controller_state_event_id: namespace_genesis.event_id,
                    constitution_event_id: namespace_genesis.event_id,
                    successor_controller_identity: founder.identity_id,
                    successor_controller_key_ref: controller_key,
                    succession_nonce: [15; 32],
                    successor_attribution: "Unauthorised candidate".to_owned(),
                    successor_acceptance: SigningKey::from_bytes(&attacker_seed)
                        .sign(b"not the controller acceptance message")
                        .to_bytes(),
                },
            },
            &attacker_seed,
        )
        .expect("authenticated poisoning candidate");
        let founder_genesis = genesis(&founder);
        let attacker_genesis = genesis(&attacker);
        let reconstruction = reconstruct_dev_namespace_0_3(
            &[
                input("poisoning-candidate", &poisoning_candidate),
                input("namespace-genesis", &namespace_genesis),
            ],
            &[
                Core01Evidence {
                    label: "founder-genesis",
                    bytes: &founder_genesis.bytes,
                },
                Core01Evidence {
                    label: "bootstrap-core",
                    bytes: &bootstrap_core.bytes,
                },
                Core01Evidence {
                    label: "controller-core",
                    bytes: &controller_core.bytes,
                },
                Core01Evidence {
                    label: "attacker-genesis",
                    bytes: &attacker_genesis.bytes,
                },
                Core01Evidence {
                    label: "attacker-core",
                    bytes: &attacker_core.bytes,
                },
            ],
        )
        .expect("reconstruction");

        assert_eq!(reconstruction.status, Core01SubjectStatus::Settled);
        assert_eq!(reconstruction.namespace_id, Some(namespace_id));
        assert_eq!(reconstruction.controllers.len(), 1);
        assert!(reconstruction.controllers[0].current);
        let genesis_result = reconstruction
            .event_results
            .iter()
            .find(|result| result.event_id == Some(namespace_genesis.event_id))
            .expect("genesis result");
        assert!(genesis_result.authoritative);
        assert_eq!(genesis_result.reason, DevNamespace03Reason::Applied);
    }

    #[test]
    fn conflicting_core_role_delegations_cannot_poison_controller_state() {
        let mut founder = identity(40, 41);
        let bootstrap_seed = [42; 32];
        let bootstrap_key = device_key(founder.identity_id, &bootstrap_seed);
        let controller_seed = [43; 32];
        let controller_key = device_key(founder.identity_id, &controller_seed);
        let bootstrap_core = delegate(&mut founder, &bootstrap_seed, None, &["namespace.genesis"]);
        let namespace_genesis = sign_dev_namespace_0_3_event(
            &DevNamespace03Draft {
                issuer_identity: founder.identity_id,
                signing_key_ref: bootstrap_key,
                signer_sequence: 0,
                signer_previous: None,
                namespace_id: None,
                authored_at_ms: 1,
                capability_proofs: vec![bootstrap_core.event_id],
                body: DevNamespace03Body::Genesis {
                    nonce: [44; 32],
                    constitution_digest: Digest32::new([45; 32]),
                    initial_controller_identity: founder.identity_id,
                    initial_controller_key_ref: controller_key,
                    controller_attribution: "Founder controller".to_owned(),
                    mandatory_label: DEV_NAMESPACE_0_3_REQUIRED_LABEL.to_owned(),
                },
            },
            &bootstrap_seed,
        )
        .expect("namespace genesis");
        let namespace_id = dev_namespace_0_3_namespace_id(namespace_genesis.event_id);
        let controller_core = delegate(
            &mut founder,
            &controller_seed,
            Some(namespace_id),
            CONTROLLER_KINDS,
        );
        let reused_delegation_core = delegate(
            &mut founder,
            &controller_seed,
            Some(namespace_id),
            &["capability.grant"],
        );
        let exercise_seed = [46; 32];
        let exercise_key = device_key(founder.identity_id, &exercise_seed);
        let exercise_core = delegate(
            &mut founder,
            &exercise_seed,
            Some(namespace_id),
            &["capability.exercise"],
        );
        let grant = sign_dev_namespace_0_3_event(
            &DevNamespace03Draft {
                issuer_identity: founder.identity_id,
                signing_key_ref: controller_key,
                signer_sequence: 0,
                signer_previous: None,
                namespace_id: Some(namespace_id),
                authored_at_ms: 2,
                capability_proofs: proofs(vec![
                    controller_core.event_id,
                    reused_delegation_core.event_id,
                    exercise_core.event_id,
                    namespace_genesis.event_id,
                ]),
                body: DevNamespace03Body::RootGrant {
                    grant_nonce: [47; 32],
                    grantee_identity: founder.identity_id,
                    grantee_delegation_key_ref: controller_key,
                    grantee_exercise_key_ref: exercise_key,
                    actions: vec![DevNamespace03Action::Publish],
                    scope_path: vec!["public".to_owned()],
                    remaining_depth: 1,
                    expires_at_ms: None,
                    constitution_event_id: namespace_genesis.event_id,
                    controller_state_event_id: namespace_genesis.event_id,
                    controller_attribution: "Founder controller".to_owned(),
                },
            },
            &controller_seed,
        )
        .expect("otherwise-valid colliding grant");
        let founder_genesis = genesis(&founder);
        let core_events = [
            ("founder-genesis", &founder_genesis),
            ("bootstrap-core", &bootstrap_core),
            ("controller-core", &controller_core),
            ("reused-delegation-core", &reused_delegation_core),
            ("exercise-core", &exercise_core),
        ];
        let core_evidence: Vec<_> = core_events
            .iter()
            .map(|(label, event)| Core01Evidence {
                label,
                bytes: &event.bytes,
            })
            .collect();
        let reconstruction = reconstruct_dev_namespace_0_3(
            &[input("grant", &grant), input("genesis", &namespace_genesis)],
            &core_evidence,
        )
        .expect("collision reconstruction");
        let genesis_result = reconstruction
            .event_results
            .iter()
            .find(|result| result.event_id == Some(namespace_genesis.event_id))
            .expect("genesis result");
        assert_eq!(genesis_result.reason, DevNamespace03Reason::Applied);
        assert!(genesis_result.authoritative);
        let grant_result = reconstruction
            .event_results
            .iter()
            .find(|result| result.event_id == Some(grant.event_id))
            .expect("grant result");
        assert_eq!(
            grant_result.reason,
            DevNamespace03Reason::CoreAuthorityMissing
        );
        assert!(!grant_result.authoritative);
        assert_eq!(reconstruction.controllers.len(), 1);
        assert!(reconstruction.grants.is_empty());
    }

    #[test]
    fn invalid_descendant_projection_cannot_poison_valid_grant_key() {
        let valid_id = Digest32::new([51; 32]);
        let invalid_id = Digest32::new([52; 32]);
        let shared_key = Digest32::new([53; 32]);
        let grant = |event_id, exercise_byte, authoritative| DevNamespace03GrantProjection {
            grant_event_id: event_id,
            parent_grant_event_id: None,
            grantee_identity: Digest32::new([54; 32]),
            grantee_delegation_key_ref: shared_key,
            grantee_exercise_key_ref: Digest32::new([exercise_byte; 32]),
            actions: vec![DevNamespace03Action::Publish],
            scope_path: vec!["public".to_owned()],
            remaining_depth: 1,
            expires_at_ms: None,
            authority_lineage: vec![event_id],
            status: Core01SubjectStatus::Unverified,
            authoritative,
            revocation_event_ids: Vec::new(),
        };
        let result = |event_id, reason, authoritative| DevNamespace03EventResult {
            input_label: "synthetic".to_owned(),
            event_id: Some(event_id),
            identity_id: None,
            signing_key_ref: None,
            signer_sequence: None,
            signer_previous: None,
            namespace_id: None,
            kind: Some("capability.grant".to_owned()),
            status: Core01SubjectStatus::Unverified,
            authoritative,
            disposition: Disposition::AcceptWithoutAuthority,
            reason,
            missing_dependencies: Vec::new(),
        };
        let baseline = DevNamespace03Reconstruction {
            profile: DEV_NAMESPACE_0_3_PROFILE.to_owned(),
            status: Core01SubjectStatus::Settled,
            namespace_id: Some(Digest32::new([55; 32])),
            founder_identity: None,
            mandatory_label: DEV_NAMESPACE_0_3_REQUIRED_LABEL.to_owned(),
            constitution: DevNamespace03ConstitutionProjection {
                status: Core01SubjectStatus::Settled,
                current_event_id: None,
                constitution_digest: None,
                contributing_event_ids: Vec::new(),
            },
            controllers: Vec::new(),
            grants: vec![grant(valid_id, 56, true), grant(invalid_id, 57, false)],
            exercises: Vec::new(),
            event_results: vec![
                result(valid_id, DevNamespace03Reason::Applied, true),
                result(invalid_id, DevNamespace03Reason::CapabilityMismatch, false),
            ],
            operation_limitations: Vec::new(),
        };

        assert!(otherwise_valid_role_collisions(&[], &baseline).is_empty());
    }

    #[test]
    fn attenuation_succession_expiry_and_conservative_revocation() {
        let mut founder = identity(10, 11);
        let bootstrap_seed = [12; 32];
        let bootstrap_key = device_key(founder.identity_id, &bootstrap_seed);
        let controller_seed = [13; 32];
        let controller_key = device_key(founder.identity_id, &controller_seed);
        let bootstrap_core = delegate(&mut founder, &bootstrap_seed, None, &["namespace.genesis"]);
        let namespace_genesis = sign_dev_namespace_0_3_event(
            &DevNamespace03Draft {
                issuer_identity: founder.identity_id,
                signing_key_ref: bootstrap_key,
                signer_sequence: 0,
                signer_previous: None,
                namespace_id: None,
                authored_at_ms: 1,
                capability_proofs: vec![bootstrap_core.event_id],
                body: DevNamespace03Body::Genesis {
                    nonce: [14; 32],
                    constitution_digest: Digest32::new([15; 32]),
                    initial_controller_identity: founder.identity_id,
                    initial_controller_key_ref: controller_key,
                    controller_attribution: "Founder controller".to_owned(),
                    mandatory_label: DEV_NAMESPACE_0_3_REQUIRED_LABEL.to_owned(),
                },
            },
            &bootstrap_seed,
        )
        .expect("namespace genesis");
        let namespace_id = dev_namespace_0_3_namespace_id(namespace_genesis.event_id);
        let controller_core = delegate(
            &mut founder,
            &controller_seed,
            Some(namespace_id),
            CONTROLLER_KINDS,
        );

        let mut parent_holder = identity(20, 21);
        let parent_delegation_seed = [22; 32];
        let parent_exercise_seed = [23; 32];
        let parent_delegation_key = device_key(parent_holder.identity_id, &parent_delegation_seed);
        let parent_exercise_key = device_key(parent_holder.identity_id, &parent_exercise_seed);
        let parent_delegation_core = delegate(
            &mut parent_holder,
            &parent_delegation_seed,
            Some(namespace_id),
            &["capability.grant"],
        );
        let parent_exercise_core = delegate(
            &mut parent_holder,
            &parent_exercise_seed,
            Some(namespace_id),
            &["capability.exercise"],
        );

        let root_grant = sign_dev_namespace_0_3_event(
            &DevNamespace03Draft {
                issuer_identity: founder.identity_id,
                signing_key_ref: controller_key,
                signer_sequence: 0,
                signer_previous: None,
                namespace_id: Some(namespace_id),
                authored_at_ms: 2,
                capability_proofs: proofs(vec![
                    controller_core.event_id,
                    parent_delegation_core.event_id,
                    parent_exercise_core.event_id,
                    namespace_genesis.event_id,
                ]),
                body: DevNamespace03Body::RootGrant {
                    grant_nonce: [24; 32],
                    grantee_identity: parent_holder.identity_id,
                    grantee_delegation_key_ref: parent_delegation_key,
                    grantee_exercise_key_ref: parent_exercise_key,
                    actions: vec![
                        DevNamespace03Action::Participate,
                        DevNamespace03Action::Publish,
                    ],
                    scope_path: vec!["public".to_owned()],
                    remaining_depth: 2,
                    expires_at_ms: None,
                    constitution_event_id: namespace_genesis.event_id,
                    controller_state_event_id: namespace_genesis.event_id,
                    controller_attribution: "Founder controller".to_owned(),
                },
            },
            &controller_seed,
        )
        .expect("root grant");

        let mut successor = identity(30, 31);
        let successor_controller_seed = [32; 32];
        let successor_controller_key =
            device_key(successor.identity_id, &successor_controller_seed);
        let successor_controller_core = delegate(
            &mut successor,
            &successor_controller_seed,
            Some(namespace_id),
            CONTROLLER_KINDS,
        );
        let succession_nonce = [33; 32];
        let acceptance_message = dev_namespace_0_3_controller_acceptance_message(
            namespace_id,
            namespace_genesis.event_id,
            namespace_genesis.event_id,
            founder.identity_id,
            controller_key,
            successor.identity_id,
            successor_controller_key,
            succession_nonce,
            "Successor controller",
        );
        let successor_acceptance = SigningKey::from_bytes(&successor_controller_seed)
            .sign(&acceptance_message)
            .to_bytes();
        let succession = sign_dev_namespace_0_3_event(
            &DevNamespace03Draft {
                issuer_identity: founder.identity_id,
                signing_key_ref: controller_key,
                signer_sequence: 1,
                signer_previous: Some(root_grant.event_id),
                namespace_id: Some(namespace_id),
                authored_at_ms: 3,
                capability_proofs: proofs(vec![
                    controller_core.event_id,
                    successor_controller_core.event_id,
                    namespace_genesis.event_id,
                ]),
                body: DevNamespace03Body::ControllerSucceed {
                    expected_controller_state_event_id: namespace_genesis.event_id,
                    constitution_event_id: namespace_genesis.event_id,
                    successor_controller_identity: successor.identity_id,
                    successor_controller_key_ref: successor_controller_key,
                    succession_nonce,
                    successor_attribution: "Successor controller".to_owned(),
                    successor_acceptance,
                },
            },
            &controller_seed,
        )
        .expect("dual-approved succession");

        let mut alternate_successor = identity(34, 35);
        let alternate_controller_seed = [36; 32];
        let alternate_controller_key =
            device_key(alternate_successor.identity_id, &alternate_controller_seed);
        let alternate_controller_core = delegate(
            &mut alternate_successor,
            &alternate_controller_seed,
            Some(namespace_id),
            CONTROLLER_KINDS,
        );
        let alternate_nonce = [37; 32];
        let alternate_acceptance_message = dev_namespace_0_3_controller_acceptance_message(
            namespace_id,
            namespace_genesis.event_id,
            namespace_genesis.event_id,
            founder.identity_id,
            controller_key,
            alternate_successor.identity_id,
            alternate_controller_key,
            alternate_nonce,
            "Alternate controller",
        );
        let alternate_acceptance = SigningKey::from_bytes(&alternate_controller_seed)
            .sign(&alternate_acceptance_message)
            .to_bytes();
        let alternate_succession = sign_dev_namespace_0_3_event(
            &DevNamespace03Draft {
                issuer_identity: founder.identity_id,
                signing_key_ref: controller_key,
                signer_sequence: 2,
                signer_previous: Some(succession.event_id),
                namespace_id: Some(namespace_id),
                authored_at_ms: 4,
                capability_proofs: proofs(vec![
                    controller_core.event_id,
                    alternate_controller_core.event_id,
                    namespace_genesis.event_id,
                ]),
                body: DevNamespace03Body::ControllerSucceed {
                    expected_controller_state_event_id: namespace_genesis.event_id,
                    constitution_event_id: namespace_genesis.event_id,
                    successor_controller_identity: alternate_successor.identity_id,
                    successor_controller_key_ref: alternate_controller_key,
                    succession_nonce: alternate_nonce,
                    successor_attribution: "Alternate controller".to_owned(),
                    successor_acceptance: alternate_acceptance,
                },
            },
            &controller_seed,
        )
        .expect("causally later competing succession");
        let amendment_a = sign_dev_namespace_0_3_event(
            &DevNamespace03Draft {
                issuer_identity: founder.identity_id,
                signing_key_ref: controller_key,
                signer_sequence: 3,
                signer_previous: Some(alternate_succession.event_id),
                namespace_id: Some(namespace_id),
                authored_at_ms: 5,
                capability_proofs: proofs(vec![
                    controller_core.event_id,
                    namespace_genesis.event_id,
                ]),
                body: DevNamespace03Body::NamespaceAmend {
                    expected_previous: namespace_genesis.event_id,
                    constitution_digest: Digest32::new([38; 32]),
                    controller_state_event_id: namespace_genesis.event_id,
                },
            },
            &controller_seed,
        )
        .expect("first competing amendment");
        let amendment_b = sign_dev_namespace_0_3_event(
            &DevNamespace03Draft {
                issuer_identity: founder.identity_id,
                signing_key_ref: controller_key,
                signer_sequence: 4,
                signer_previous: Some(amendment_a.event_id),
                namespace_id: Some(namespace_id),
                authored_at_ms: 6,
                capability_proofs: proofs(vec![
                    controller_core.event_id,
                    namespace_genesis.event_id,
                ]),
                body: DevNamespace03Body::NamespaceAmend {
                    expected_previous: namespace_genesis.event_id,
                    constitution_digest: Digest32::new([39; 32]),
                    controller_state_event_id: namespace_genesis.event_id,
                },
            },
            &controller_seed,
        )
        .expect("second competing amendment");

        let mut child_holder = identity(40, 41);
        let child_delegation_seed = [42; 32];
        let child_exercise_seed = [43; 32];
        let child_delegation_key = device_key(child_holder.identity_id, &child_delegation_seed);
        let child_exercise_key = device_key(child_holder.identity_id, &child_exercise_seed);
        let child_delegation_core = delegate(
            &mut child_holder,
            &child_delegation_seed,
            Some(namespace_id),
            &["capability.grant"],
        );
        let child_exercise_core = delegate(
            &mut child_holder,
            &child_exercise_seed,
            Some(namespace_id),
            &["capability.exercise"],
        );
        let child_grant = sign_dev_namespace_0_3_event(
            &DevNamespace03Draft {
                issuer_identity: parent_holder.identity_id,
                signing_key_ref: parent_delegation_key,
                signer_sequence: 0,
                signer_previous: None,
                namespace_id: Some(namespace_id),
                authored_at_ms: 4,
                capability_proofs: proofs(vec![
                    parent_delegation_core.event_id,
                    root_grant.event_id,
                    child_delegation_core.event_id,
                    child_exercise_core.event_id,
                ]),
                body: DevNamespace03Body::ChildGrant {
                    grant_nonce: [44; 32],
                    parent_grant_event_id: root_grant.event_id,
                    grantee_identity: child_holder.identity_id,
                    grantee_delegation_key_ref: child_delegation_key,
                    grantee_exercise_key_ref: child_exercise_key,
                    actions: vec![DevNamespace03Action::Publish],
                    scope_path: vec!["public".to_owned(), "updates".to_owned()],
                    remaining_depth: 1,
                    expires_at_ms: None,
                },
            },
            &parent_delegation_seed,
        )
        .expect("attenuated child");

        let mut escalation_holder = identity(50, 51);
        let escalation_delegation_seed = [52; 32];
        let escalation_exercise_seed = [53; 32];
        let escalation_delegation_key =
            device_key(escalation_holder.identity_id, &escalation_delegation_seed);
        let escalation_exercise_key =
            device_key(escalation_holder.identity_id, &escalation_exercise_seed);
        let escalation_delegation_core = delegate(
            &mut escalation_holder,
            &escalation_delegation_seed,
            Some(namespace_id),
            &["capability.grant"],
        );
        let escalation_exercise_core = delegate(
            &mut escalation_holder,
            &escalation_exercise_seed,
            Some(namespace_id),
            &["capability.exercise"],
        );
        let escalation = sign_dev_namespace_0_3_event(
            &DevNamespace03Draft {
                issuer_identity: parent_holder.identity_id,
                signing_key_ref: parent_delegation_key,
                signer_sequence: 1,
                signer_previous: Some(child_grant.event_id),
                namespace_id: Some(namespace_id),
                authored_at_ms: 5,
                capability_proofs: proofs(vec![
                    parent_delegation_core.event_id,
                    root_grant.event_id,
                    escalation_delegation_core.event_id,
                    escalation_exercise_core.event_id,
                ]),
                body: DevNamespace03Body::ChildGrant {
                    grant_nonce: [54; 32],
                    parent_grant_event_id: root_grant.event_id,
                    grantee_identity: escalation_holder.identity_id,
                    grantee_delegation_key_ref: escalation_delegation_key,
                    grantee_exercise_key_ref: escalation_exercise_key,
                    actions: vec![DevNamespace03Action::Moderate],
                    scope_path: vec!["public".to_owned()],
                    remaining_depth: 1,
                    expires_at_ms: None,
                },
            },
            &parent_delegation_seed,
        )
        .expect("signed escalation claim");

        let exercise = sign_dev_namespace_0_3_event(
            &DevNamespace03Draft {
                issuer_identity: child_holder.identity_id,
                signing_key_ref: child_exercise_key,
                signer_sequence: 0,
                signer_previous: None,
                namespace_id: Some(namespace_id),
                authored_at_ms: 6,
                capability_proofs: proofs(vec![child_exercise_core.event_id, child_grant.event_id]),
                body: DevNamespace03Body::CapabilityExercise {
                    grant_event_id: child_grant.event_id,
                    action: DevNamespace03Action::Publish,
                    scope_path: vec![
                        "public".to_owned(),
                        "updates".to_owned(),
                        "today".to_owned(),
                    ],
                    subject: Digest32::new([55; 32]),
                },
            },
            &child_exercise_seed,
        )
        .expect("exercise");

        let mut expiring_holder = identity(60, 61);
        let expiring_delegation_seed = [62; 32];
        let expiring_exercise_seed = [63; 32];
        let expiring_delegation_key =
            device_key(expiring_holder.identity_id, &expiring_delegation_seed);
        let expiring_exercise_key =
            device_key(expiring_holder.identity_id, &expiring_exercise_seed);
        let expiring_delegation_core = delegate(
            &mut expiring_holder,
            &expiring_delegation_seed,
            Some(namespace_id),
            &["capability.grant"],
        );
        let expiring_exercise_core = delegate(
            &mut expiring_holder,
            &expiring_exercise_seed,
            Some(namespace_id),
            &["capability.exercise"],
        );
        let expiring_grant = sign_dev_namespace_0_3_event(
            &DevNamespace03Draft {
                issuer_identity: successor.identity_id,
                signing_key_ref: successor_controller_key,
                signer_sequence: 0,
                signer_previous: None,
                namespace_id: Some(namespace_id),
                authored_at_ms: 7,
                capability_proofs: proofs(vec![
                    successor_controller_core.event_id,
                    expiring_delegation_core.event_id,
                    expiring_exercise_core.event_id,
                    namespace_genesis.event_id,
                    succession.event_id,
                ]),
                body: DevNamespace03Body::RootGrant {
                    grant_nonce: [64; 32],
                    grantee_identity: expiring_holder.identity_id,
                    grantee_delegation_key_ref: expiring_delegation_key,
                    grantee_exercise_key_ref: expiring_exercise_key,
                    actions: vec![DevNamespace03Action::Participate],
                    scope_path: vec!["public".to_owned()],
                    remaining_depth: 0,
                    expires_at_ms: Some(9_999_999),
                    constitution_event_id: namespace_genesis.event_id,
                    controller_state_event_id: succession.event_id,
                    controller_attribution: "Successor controller".to_owned(),
                },
            },
            &successor_controller_seed,
        )
        .expect("expiring grant");

        let revoke = sign_dev_namespace_0_3_event(
            &DevNamespace03Draft {
                issuer_identity: successor.identity_id,
                signing_key_ref: successor_controller_key,
                signer_sequence: 1,
                signer_previous: Some(expiring_grant.event_id),
                namespace_id: Some(namespace_id),
                authored_at_ms: 8,
                capability_proofs: proofs(vec![
                    successor_controller_core.event_id,
                    root_grant.event_id,
                    succession.event_id,
                ]),
                body: DevNamespace03Body::CapabilityRevoke {
                    grant_event_id: root_grant.event_id,
                    controller_state_event_id: succession.event_id,
                },
            },
            &successor_controller_seed,
        )
        .expect("ancestor revoke");
        let fork_a = sign_dev_namespace_0_3_event(
            &DevNamespace03Draft {
                issuer_identity: successor.identity_id,
                signing_key_ref: successor_controller_key,
                signer_sequence: 2,
                signer_previous: Some(revoke.event_id),
                namespace_id: Some(namespace_id),
                authored_at_ms: 9,
                capability_proofs: proofs(vec![
                    successor_controller_core.event_id,
                    child_grant.event_id,
                    succession.event_id,
                ]),
                body: DevNamespace03Body::CapabilityRevoke {
                    grant_event_id: child_grant.event_id,
                    controller_state_event_id: succession.event_id,
                },
            },
            &successor_controller_seed,
        )
        .expect("first post-revocation fork");
        let fork_b = sign_dev_namespace_0_3_event(
            &DevNamespace03Draft {
                issuer_identity: successor.identity_id,
                signing_key_ref: successor_controller_key,
                signer_sequence: 2,
                signer_previous: Some(revoke.event_id),
                namespace_id: Some(namespace_id),
                authored_at_ms: 10,
                capability_proofs: proofs(vec![
                    successor_controller_core.event_id,
                    child_grant.event_id,
                    succession.event_id,
                ]),
                body: DevNamespace03Body::CapabilityRevoke {
                    grant_event_id: child_grant.event_id,
                    controller_state_event_id: succession.event_id,
                },
            },
            &successor_controller_seed,
        )
        .expect("second post-revocation fork");

        let founder_genesis = genesis(&founder);
        let successor_genesis = genesis(&successor);
        let alternate_successor_genesis = genesis(&alternate_successor);
        let parent_genesis = genesis(&parent_holder);
        let child_genesis = genesis(&child_holder);
        let escalation_genesis = genesis(&escalation_holder);
        let expiring_genesis = genesis(&expiring_holder);
        let core_evidence = vec![
            Core01Evidence {
                label: "founder-genesis",
                bytes: &founder_genesis.bytes,
            },
            Core01Evidence {
                label: "bootstrap-core",
                bytes: &bootstrap_core.bytes,
            },
            Core01Evidence {
                label: "controller-core",
                bytes: &controller_core.bytes,
            },
            Core01Evidence {
                label: "successor-genesis",
                bytes: &successor_genesis.bytes,
            },
            Core01Evidence {
                label: "successor-controller-core",
                bytes: &successor_controller_core.bytes,
            },
            Core01Evidence {
                label: "alternate-successor-genesis",
                bytes: &alternate_successor_genesis.bytes,
            },
            Core01Evidence {
                label: "alternate-controller-core",
                bytes: &alternate_controller_core.bytes,
            },
            Core01Evidence {
                label: "parent-genesis",
                bytes: &parent_genesis.bytes,
            },
            Core01Evidence {
                label: "parent-delegation-core",
                bytes: &parent_delegation_core.bytes,
            },
            Core01Evidence {
                label: "parent-exercise-core",
                bytes: &parent_exercise_core.bytes,
            },
            Core01Evidence {
                label: "child-genesis",
                bytes: &child_genesis.bytes,
            },
            Core01Evidence {
                label: "child-delegation-core",
                bytes: &child_delegation_core.bytes,
            },
            Core01Evidence {
                label: "child-exercise-core",
                bytes: &child_exercise_core.bytes,
            },
            Core01Evidence {
                label: "escalation-genesis",
                bytes: &escalation_genesis.bytes,
            },
            Core01Evidence {
                label: "escalation-delegation-core",
                bytes: &escalation_delegation_core.bytes,
            },
            Core01Evidence {
                label: "escalation-exercise-core",
                bytes: &escalation_exercise_core.bytes,
            },
            Core01Evidence {
                label: "expiring-genesis",
                bytes: &expiring_genesis.bytes,
            },
            Core01Evidence {
                label: "expiring-delegation-core",
                bytes: &expiring_delegation_core.bytes,
            },
            Core01Evidence {
                label: "expiring-exercise-core",
                bytes: &expiring_exercise_core.bytes,
            },
        ];

        let before_evidence = vec![
            input("exercise", &exercise),
            input("succession", &succession),
            input("escalation", &escalation),
            input("genesis", &namespace_genesis),
            input("expiring", &expiring_grant),
            input("child", &child_grant),
            input("root", &root_grant),
        ];
        let before =
            reconstruct_dev_namespace_0_3(&before_evidence, &core_evidence).expect("before");
        assert_eq!(before.status, Core01SubjectStatus::Settled);
        assert_eq!(before.controllers.len(), 2);
        assert!(before.controllers[1].current);
        assert!(before.exercises[0].authoritative);
        assert!(
            before.grants.iter().any(|grant| {
                grant.grant_event_id == child_grant.event_id && grant.authoritative
            })
        );
        assert!(before.event_results.iter().any(|result| {
            result.event_id == Some(escalation.event_id)
                && result.reason == DevNamespace03Reason::AttenuationActionExpanded
                && !result.authoritative
        }));
        assert!(before.event_results.iter().any(|result| {
            result.event_id == Some(succession.event_id)
                && result.reason == DevNamespace03Reason::Applied
                && result.authoritative
        }));
        assert!(before.event_results.iter().any(|result| {
            result.event_id == Some(expiring_grant.event_id)
                && result.reason == DevNamespace03Reason::ExpiryUnverified
                && result.disposition == Disposition::AcceptWithoutAuthority
        }));

        // CAS settlement is over the complete frontier, not processing order.
        // Two otherwise-valid transitions consuming the same state conflict,
        // even when one appears later on the same signer chain.
        let cas_conflict_evidence = vec![
            input("amendment-b", &amendment_b),
            input("alternate-succession", &alternate_succession),
            input("genesis", &namespace_genesis),
            input("succession", &succession),
            input("amendment-a", &amendment_a),
            input("root", &root_grant),
        ];
        let cas_conflict = reconstruct_dev_namespace_0_3(&cas_conflict_evidence, &core_evidence)
            .expect("conflicting frontiers");
        assert_eq!(cas_conflict.controllers.len(), 1);
        assert!(cas_conflict.controllers[0].current);
        assert_eq!(
            cas_conflict.constitution.current_event_id,
            Some(namespace_genesis.event_id)
        );
        for event_id in [succession.event_id, alternate_succession.event_id] {
            assert!(cas_conflict.event_results.iter().any(|result| {
                result.event_id == Some(event_id)
                    && result.reason == DevNamespace03Reason::ControllerStateConflict
                    && result.disposition == Disposition::PreserveConflict
            }));
        }
        for event_id in [amendment_a.event_id, amendment_b.event_id] {
            assert!(cas_conflict.event_results.iter().any(|result| {
                result.event_id == Some(event_id)
                    && result.reason == DevNamespace03Reason::ConstitutionConflict
                    && result.disposition == Disposition::PreserveConflict
            }));
        }

        let after_evidence = vec![
            input("fork-b", &fork_b),
            input("revoke", &revoke),
            input("child", &child_grant),
            input("exercise", &exercise),
            input("fork-a", &fork_a),
            input("root", &root_grant),
            input("genesis", &namespace_genesis),
            input("succession", &succession),
            input("expiring", &expiring_grant),
            input("escalation", &escalation),
        ];
        let after = reconstruct_dev_namespace_0_3(&after_evidence, &core_evidence).expect("after");
        assert!(after.grants.iter().any(|grant| {
            grant.grant_event_id == root_grant.event_id
                && grant.status == Core01SubjectStatus::Retracted
        }));
        assert!(after.grants.iter().any(|grant| {
            grant.grant_event_id == child_grant.event_id
                && grant.status == Core01SubjectStatus::Retracted
        }));
        assert!(!after.exercises[0].authoritative);
        assert!(after.event_results.iter().any(|result| {
            result.event_id == Some(exercise.event_id)
                && result.reason == DevNamespace03Reason::CapabilityRevoked
                && result.disposition == Disposition::AcceptWithoutAuthority
        }));
        assert!(after.event_results.iter().any(|result| {
            result.event_id == Some(revoke.event_id)
                && result.reason == DevNamespace03Reason::Applied
                && result.authoritative
        }));
        for event_id in [fork_a.event_id, fork_b.event_id] {
            assert!(after.event_results.iter().any(|result| {
                result.event_id == Some(event_id)
                    && result.reason == DevNamespace03Reason::SignerChainConflict
                    && result.disposition == Disposition::PreserveConflict
            }));
        }
    }
}
