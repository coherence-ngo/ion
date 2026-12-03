//! Proposed, unratified `ion.dev-namespace@0.2` shared-envelope vertical.
//!
//! Version 0.2 intentionally does not reinterpret the earlier Gate 6 component
//! bytes. It uses the permanent Ion event envelope and consumes only explicit,
//! machine-readable Core direct-device authority. The profile is deliberately
//! small: one founder-controlled namespace, one named controller key, direct
//! scoped grants, conservative revocation, and attributable exercises.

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

pub const DEV_NAMESPACE_0_2_PROFILE: &str = "ion.dev-namespace@0.2";
pub const DEV_NAMESPACE_0_2_REQUIRED_LABEL: &str =
    "Development or founder-controlled namespace. Not Ion Democratic Community Profile conformant.";
pub const DEV_NAMESPACE_0_2_NAMESPACE_ID_DOMAIN: &[u8] = b"ion:namespace:id:v0.2\0";
pub const DEV_NAMESPACE_0_2_SIGNING_SUMMARY_ID_DOMAIN: &[u8] =
    b"ion:dev-namespace:signing-summary:id:v0.2\0";

const MAX_EVENTS: usize = 256;
const MAX_AGGREGATE_BYTES: usize = 2 * 1024 * 1024;
const MAX_EVENT_BYTES: usize = 65_536;
const MAX_BODY_BYTES: usize = 8_192;
const MAX_SAFE_UINT: u64 = 9_007_199_254_740_991;
const PROTECTED_ED25519: &[u8] = &[0xa1, 0x01, 0x27];

#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd, Serialize)]
#[serde(rename_all = "snake_case")]
#[repr(u8)]
pub enum DevNamespace02Action {
    Participate = 0,
    Publish = 1,
    Moderate = 2,
    Sponsor = 3,
}

impl TryFrom<u64> for DevNamespace02Action {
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
pub enum DevNamespace02Body {
    Genesis {
        nonce: [u8; 32],
        constitution_digest: Digest32,
        controller_key_ref: Digest32,
        controller_attribution: String,
        mandatory_label: String,
    },
    NamespaceAmend {
        expected_previous: Digest32,
        constitution_digest: Digest32,
    },
    CapabilityGrant {
        grant_nonce: [u8; 32],
        grantee_identity: Digest32,
        grantee_key_ref: Digest32,
        action: DevNamespace02Action,
        scope_path: Vec<String>,
        controller_attribution: String,
        constitution_event_id: Digest32,
    },
    CapabilityRevoke {
        grant_event_id: Digest32,
    },
    CapabilityExercise {
        grant_event_id: Digest32,
        action: DevNamespace02Action,
        scope_path: Vec<String>,
        subject: Digest32,
    },
}

impl DevNamespace02Body {
    pub const fn kind(&self) -> &'static str {
        match self {
            Self::Genesis { .. } => "namespace.genesis",
            Self::NamespaceAmend { .. } => "namespace.amend",
            Self::CapabilityGrant { .. } => "capability.grant",
            Self::CapabilityRevoke { .. } => "capability.revoke",
            Self::CapabilityExercise { .. } => "capability.exercise",
        }
    }

    const fn is_high_impact(&self) -> bool {
        !matches!(self, Self::CapabilityExercise { .. })
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct DevNamespace02Draft {
    pub issuer_identity: Digest32,
    pub signing_key_ref: Digest32,
    pub signer_sequence: u64,
    pub signer_previous: Option<Digest32>,
    pub namespace_id: Option<Digest32>,
    pub authored_at_ms: u64,
    pub capability_proofs: Vec<Digest32>,
    pub body: DevNamespace02Body,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct DevNamespace02SigningReview {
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
pub struct DevNamespace02SignedEvent {
    pub bytes: Vec<u8>,
    pub event_id: Digest32,
    pub review: DevNamespace02SigningReview,
}

#[derive(Clone, Debug, Error, Eq, PartialEq)]
pub enum DevNamespace02BuildError {
    #[error("signing key does not derive the declared identity-scoped key reference")]
    SigningKeyMismatch,
    #[error("signer sequence and predecessor are inconsistent")]
    SignerLinkInvalid,
    #[error("the event body, scope, or proof set violates ion.dev-namespace@0.2")]
    ProfileInvalid,
    #[error("the encoded event exceeds the profile bound")]
    EncodedBoundExceeded,
    #[error("the completed event failed strict self-verification")]
    SelfVerificationFailed,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct DevNamespace02Evidence<'a> {
    pub label: &'a str,
    pub bytes: &'a [u8],
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum DevNamespace02Reason {
    Applied,
    DuplicateBytes,
    InvalidEvent,
    CoreAuthorityMissing,
    CoreAuthorityRevoked,
    SignerPredecessorMissing,
    SignerChainConflict,
    ForeignNamespace,
    ControllerMismatch,
    ConstitutionConflict,
    CapabilityMissing,
    CapabilityMismatch,
    CapabilityRevoked,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct DevNamespace02EventResult {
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
    pub reason: DevNamespace02Reason,
    pub missing_dependencies: Vec<Digest32>,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct DevNamespace02ConstitutionProjection {
    pub status: Core01SubjectStatus,
    pub current_event_id: Option<Digest32>,
    pub constitution_digest: Option<Digest32>,
    pub contributing_event_ids: Vec<Digest32>,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct DevNamespace02GrantProjection {
    pub grant_event_id: Digest32,
    pub constitution_event_id: Digest32,
    pub grantee_identity: Digest32,
    pub grantee_key_ref: Digest32,
    pub action: DevNamespace02Action,
    pub scope_path: Vec<String>,
    pub controller_attribution: String,
    pub authority_lineage: Vec<Digest32>,
    pub status: Core01SubjectStatus,
    pub revocation_event_ids: Vec<Digest32>,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct DevNamespace02ExerciseProjection {
    pub event_id: Digest32,
    pub grant_event_id: Digest32,
    pub actor_identity: Digest32,
    pub actor_key_ref: Digest32,
    pub action: DevNamespace02Action,
    pub scope_path: Vec<String>,
    pub subject: Digest32,
    pub authority_lineage: Vec<Digest32>,
    pub status: Core01SubjectStatus,
    pub authoritative: bool,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct DevNamespace02Reconstruction {
    pub profile: String,
    pub status: Core01SubjectStatus,
    pub namespace_id: Option<Digest32>,
    pub founder_identity: Option<Digest32>,
    pub controller_key_ref: Option<Digest32>,
    pub controller_attribution: Option<String>,
    pub mandatory_label: String,
    pub constitution: DevNamespace02ConstitutionProjection,
    pub grants: Vec<DevNamespace02GrantProjection>,
    pub exercises: Vec<DevNamespace02ExerciseProjection>,
    pub event_results: Vec<DevNamespace02EventResult>,
    pub operation_limitations: Vec<String>,
}

#[derive(Clone, Debug, Error, Eq, PartialEq)]
pub enum DevNamespace02ReconstructionError {
    #[error("evidence exceeds the 256-event ion.dev-namespace@0.2 bound")]
    EventCountBoundExceeded,
    #[error("evidence exceeds the 2 MiB ion.dev-namespace@0.2 aggregate bound")]
    AggregateByteBoundExceeded,
    #[error("Core authority evidence exceeds the Core 0.1 reconstruction bound")]
    CoreEvidenceBoundExceeded,
}

#[derive(Clone, Copy, Debug, Error, Eq, PartialEq)]
enum DevNamespace02ParseError {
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
    body: DevNamespace02Body,
}

#[derive(Clone, Copy, Debug)]
struct ChainFact {
    identity_id: Digest32,
    key_id: Digest32,
    sequence: u64,
    previous: Option<Digest32>,
}

fn digest(parts: &[&[u8]]) -> Digest32 {
    let mut hasher = Sha256::new();
    for part in parts {
        hasher.update(part);
    }
    Digest32::new(hasher.finalize().into())
}

pub fn dev_namespace_0_2_namespace_id(genesis_event_id: Digest32) -> Digest32 {
    digest(&[
        DEV_NAMESPACE_0_2_NAMESPACE_ID_DOMAIN,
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

fn validate_body(body: &DevNamespace02Body) -> bool {
    match body {
        DevNamespace02Body::Genesis {
            controller_attribution,
            mandatory_label,
            ..
        } => {
            valid_attribution(controller_attribution)
                && mandatory_label == DEV_NAMESPACE_0_2_REQUIRED_LABEL
        }
        DevNamespace02Body::NamespaceAmend { .. } | DevNamespace02Body::CapabilityRevoke { .. } => {
            true
        }
        DevNamespace02Body::CapabilityGrant {
            scope_path,
            controller_attribution,
            ..
        } => valid_path(scope_path) && valid_attribution(controller_attribution),
        DevNamespace02Body::CapabilityExercise { scope_path, .. } => valid_path(scope_path),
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

fn encode_body(body: &DevNamespace02Body) -> Vec<u8> {
    let mut encoder = Encoder::new(Vec::new());
    match body {
        DevNamespace02Body::Genesis {
            nonce,
            constitution_digest,
            controller_key_ref,
            controller_attribution,
            mandatory_label,
        } => {
            encoder.map(5).expect("Vec writes are infallible");
            encoder.u8(0).expect("Vec writes are infallible");
            encoder.bytes(nonce).expect("Vec writes are infallible");
            encoder.u8(1).expect("Vec writes are infallible");
            encode_digest(&mut encoder, *constitution_digest);
            encoder.u8(2).expect("Vec writes are infallible");
            encode_digest(&mut encoder, *controller_key_ref);
            encoder.u8(3).expect("Vec writes are infallible");
            encoder
                .str(controller_attribution)
                .expect("Vec writes are infallible");
            encoder.u8(4).expect("Vec writes are infallible");
            encoder
                .str(mandatory_label)
                .expect("Vec writes are infallible");
        }
        DevNamespace02Body::NamespaceAmend {
            expected_previous,
            constitution_digest,
        } => {
            encoder.map(2).expect("Vec writes are infallible");
            encoder.u8(0).expect("Vec writes are infallible");
            encode_digest(&mut encoder, *expected_previous);
            encoder.u8(1).expect("Vec writes are infallible");
            encode_digest(&mut encoder, *constitution_digest);
        }
        DevNamespace02Body::CapabilityGrant {
            grant_nonce,
            grantee_identity,
            grantee_key_ref,
            action,
            scope_path,
            controller_attribution,
            constitution_event_id,
            ..
        } => {
            encoder.map(7).expect("Vec writes are infallible");
            encoder.u8(0).expect("Vec writes are infallible");
            encoder
                .bytes(grant_nonce)
                .expect("Vec writes are infallible");
            encoder.u8(1).expect("Vec writes are infallible");
            encode_digest(&mut encoder, *grantee_identity);
            encoder.u8(2).expect("Vec writes are infallible");
            encode_digest(&mut encoder, *grantee_key_ref);
            encoder.u8(3).expect("Vec writes are infallible");
            encoder
                .u8(*action as u8)
                .expect("Vec writes are infallible");
            encoder.u8(4).expect("Vec writes are infallible");
            encode_path(&mut encoder, scope_path);
            encoder.u8(5).expect("Vec writes are infallible");
            encoder
                .str(controller_attribution)
                .expect("Vec writes are infallible");
            encoder.u8(6).expect("Vec writes are infallible");
            encode_digest(&mut encoder, *constitution_event_id);
        }
        DevNamespace02Body::CapabilityRevoke { grant_event_id } => {
            encoder.map(1).expect("Vec writes are infallible");
            encoder.u8(0).expect("Vec writes are infallible");
            encode_digest(&mut encoder, *grant_event_id);
        }
        DevNamespace02Body::CapabilityExercise {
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

fn encode_payload(draft: &DevNamespace02Draft, body_bytes: &[u8]) -> Vec<u8> {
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
    encoder.u8(2).expect("Vec writes are infallible");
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

fn validate_draft(draft: &DevNamespace02Draft) -> bool {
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
    match &draft.body {
        DevNamespace02Body::Genesis { .. } => {
            draft.namespace_id.is_none() && draft.capability_proofs.len() == 1
        }
        DevNamespace02Body::NamespaceAmend { .. }
        | DevNamespace02Body::CapabilityGrant { .. }
        | DevNamespace02Body::CapabilityRevoke { .. } => {
            draft.namespace_id.is_some() && draft.capability_proofs.len() == 1
        }
        DevNamespace02Body::CapabilityExercise { grant_event_id, .. } => {
            draft.namespace_id.is_some()
                && draft.capability_proofs.len() == 2
                && draft.capability_proofs.contains(grant_event_id)
        }
    }
}

pub fn sign_dev_namespace_0_2_event(
    draft: &DevNamespace02Draft,
    signing_seed: &[u8; 32],
) -> Result<DevNamespace02SignedEvent, DevNamespace02BuildError> {
    if (draft.signer_sequence == 0) != draft.signer_previous.is_none() {
        return Err(DevNamespace02BuildError::SignerLinkInvalid);
    }
    if !validate_draft(draft) {
        return Err(DevNamespace02BuildError::ProfileInvalid);
    }
    let signing_key = SigningKey::from_bytes(signing_seed);
    if key_id(
        draft.issuer_identity,
        &signing_key.verifying_key().to_bytes(),
    ) != draft.signing_key_ref
    {
        return Err(DevNamespace02BuildError::SigningKeyMismatch);
    }
    let body_bytes = encode_body(&draft.body);
    if body_bytes.is_empty() || body_bytes.len() > MAX_BODY_BYTES {
        return Err(DevNamespace02BuildError::EncodedBoundExceeded);
    }
    let payload = encode_payload(draft, &body_bytes);
    let bytes = event_bytes(&payload, &signing_key);
    if bytes.len() > MAX_EVENT_BYTES {
        return Err(DevNamespace02BuildError::EncodedBoundExceeded);
    }
    let parsed = parse_event(0, "self-verify", &bytes)
        .map_err(|_| DevNamespace02BuildError::SelfVerificationFailed)?;
    if parsed.event_id
        != event_id_from_complete_bytes(&bytes)
            .ok_or(DevNamespace02BuildError::SelfVerificationFailed)?
    {
        return Err(DevNamespace02BuildError::SelfVerificationFailed);
    }
    let signature_structure = signature_structure(&payload);
    let mut summary = Encoder::new(Vec::new());
    summary.map(9).expect("Vec writes are infallible");
    summary.u8(0).expect("Vec writes are infallible");
    summary
        .str(DEV_NAMESPACE_0_2_PROFILE)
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
        .bytes(&signature_structure)
        .expect("Vec writes are infallible");
    let summary = summary.into_writer();
    Ok(DevNamespace02SignedEvent {
        event_id: parsed.event_id,
        bytes,
        review: DevNamespace02SigningReview {
            impact: u8::from(draft.body.is_high_impact()),
            profile: DEV_NAMESPACE_0_2_PROFILE.to_owned(),
            kind: draft.body.kind().to_owned(),
            issuer_identity: draft.issuer_identity,
            signing_key_ref: draft.signing_key_ref,
            namespace_id: draft.namespace_id,
            capability_proofs: draft.capability_proofs.clone(),
            body_hex: hex::encode(body_bytes),
            payload_hex: hex::encode(&payload),
            signature_structure_hex: hex::encode(signature_structure),
            summary_id: digest(&[DEV_NAMESPACE_0_2_SIGNING_SUMMARY_ID_DOMAIN, &summary]),
        },
    })
}

fn required_map<'a>(
    value: &'a Value<'a>,
    expected_len: usize,
    maximum_key: u64,
) -> Result<&'a [(Value<'a>, Value<'a>)], DevNamespace02ParseError> {
    let pairs = value
        .as_map()
        .filter(|pairs| pairs.len() == expected_len)
        .ok_or(DevNamespace02ParseError::BodySchema)?;
    if pairs
        .iter()
        .any(|(key, _)| !matches!(key.as_u64(), Some(value) if value <= maximum_key))
        || (0..=maximum_key).any(|key| map_get_u64(pairs, key).is_none())
    {
        return Err(DevNamespace02ParseError::BodySchema);
    }
    Ok(pairs)
}

fn value_digest(value: &Value<'_>) -> Result<Digest32, DevNamespace02ParseError> {
    value
        .as_bytes()
        .and_then(|bytes| <[u8; 32]>::try_from(bytes).ok())
        .map(Digest32::new)
        .ok_or(DevNamespace02ParseError::BodySchema)
}

fn optional_value_digest(value: &Value<'_>) -> Result<Option<Digest32>, DevNamespace02ParseError> {
    if matches!(value, Value::Null) {
        Ok(None)
    } else {
        value_digest(value).map(Some)
    }
}

fn value_path(value: &Value<'_>) -> Result<Vec<String>, DevNamespace02ParseError> {
    let values = value
        .as_array()
        .ok_or(DevNamespace02ParseError::BodySchema)?;
    let path: Vec<_> = values
        .iter()
        .map(|value| {
            value
                .as_text()
                .map(str::to_owned)
                .ok_or(DevNamespace02ParseError::BodySchema)
        })
        .collect::<Result<_, _>>()?;
    valid_path(&path)
        .then_some(path)
        .ok_or(DevNamespace02ParseError::BodySchema)
}

fn parse_body(
    kind: &str,
    value: &Value<'_>,
) -> Result<DevNamespace02Body, DevNamespace02ParseError> {
    let body = match kind {
        "namespace.genesis" => {
            let fields = required_map(value, 5, 4)?;
            let nonce = map_get_u64(fields, 0)
                .and_then(Value::as_bytes)
                .and_then(|bytes| <[u8; 32]>::try_from(bytes).ok())
                .ok_or(DevNamespace02ParseError::BodySchema)?;
            DevNamespace02Body::Genesis {
                nonce,
                constitution_digest: value_digest(
                    map_get_u64(fields, 1).ok_or(DevNamespace02ParseError::BodySchema)?,
                )?,
                controller_key_ref: value_digest(
                    map_get_u64(fields, 2).ok_or(DevNamespace02ParseError::BodySchema)?,
                )?,
                controller_attribution: map_get_u64(fields, 3)
                    .and_then(Value::as_text)
                    .ok_or(DevNamespace02ParseError::BodySchema)?
                    .to_owned(),
                mandatory_label: map_get_u64(fields, 4)
                    .and_then(Value::as_text)
                    .ok_or(DevNamespace02ParseError::BodySchema)?
                    .to_owned(),
            }
        }
        "namespace.amend" => {
            let fields = required_map(value, 2, 1)?;
            DevNamespace02Body::NamespaceAmend {
                expected_previous: value_digest(
                    map_get_u64(fields, 0).ok_or(DevNamespace02ParseError::BodySchema)?,
                )?,
                constitution_digest: value_digest(
                    map_get_u64(fields, 1).ok_or(DevNamespace02ParseError::BodySchema)?,
                )?,
            }
        }
        "capability.grant" => {
            let fields = required_map(value, 7, 6)?;
            let grant_nonce = map_get_u64(fields, 0)
                .and_then(Value::as_bytes)
                .and_then(|bytes| <[u8; 32]>::try_from(bytes).ok())
                .ok_or(DevNamespace02ParseError::BodySchema)?;
            DevNamespace02Body::CapabilityGrant {
                grant_nonce,
                grantee_identity: value_digest(
                    map_get_u64(fields, 1).ok_or(DevNamespace02ParseError::BodySchema)?,
                )?,
                grantee_key_ref: value_digest(
                    map_get_u64(fields, 2).ok_or(DevNamespace02ParseError::BodySchema)?,
                )?,
                action: DevNamespace02Action::try_from(
                    map_get_u64(fields, 3)
                        .and_then(Value::as_u64)
                        .ok_or(DevNamespace02ParseError::BodySchema)?,
                )
                .map_err(|_| DevNamespace02ParseError::BodySchema)?,
                scope_path: value_path(
                    map_get_u64(fields, 4).ok_or(DevNamespace02ParseError::BodySchema)?,
                )?,
                controller_attribution: map_get_u64(fields, 5)
                    .and_then(Value::as_text)
                    .ok_or(DevNamespace02ParseError::BodySchema)?
                    .to_owned(),
                constitution_event_id: value_digest(
                    map_get_u64(fields, 6).ok_or(DevNamespace02ParseError::BodySchema)?,
                )?,
            }
        }
        "capability.revoke" => {
            let fields = required_map(value, 1, 0)?;
            DevNamespace02Body::CapabilityRevoke {
                grant_event_id: value_digest(
                    map_get_u64(fields, 0).ok_or(DevNamespace02ParseError::BodySchema)?,
                )?,
            }
        }
        "capability.exercise" => {
            let fields = required_map(value, 4, 3)?;
            DevNamespace02Body::CapabilityExercise {
                grant_event_id: value_digest(
                    map_get_u64(fields, 0).ok_or(DevNamespace02ParseError::BodySchema)?,
                )?,
                action: DevNamespace02Action::try_from(
                    map_get_u64(fields, 1)
                        .and_then(Value::as_u64)
                        .ok_or(DevNamespace02ParseError::BodySchema)?,
                )
                .map_err(|_| DevNamespace02ParseError::BodySchema)?,
                scope_path: value_path(
                    map_get_u64(fields, 2).ok_or(DevNamespace02ParseError::BodySchema)?,
                )?,
                subject: value_digest(
                    map_get_u64(fields, 3).ok_or(DevNamespace02ParseError::BodySchema)?,
                )?,
            }
        }
        _ => return Err(DevNamespace02ParseError::Profile),
    };
    validate_body(&body)
        .then_some(body)
        .ok_or(DevNamespace02ParseError::BodySchema)
}

fn parse_event<'a>(
    input_index: usize,
    label: &str,
    bytes: &'a [u8],
) -> Result<ParsedEvent<'a>, DevNamespace02ParseError> {
    if bytes.is_empty() || bytes.len() > MAX_EVENT_BYTES {
        return Err(DevNamespace02ParseError::Envelope);
    }
    let mut budget = Budget::default();
    let outer = decode_canonical_with_budget(bytes, 0, Limits::envelope(), &mut budget)
        .map_err(|_| DevNamespace02ParseError::Envelope)?;
    let Value::Tag(18, tagged) = outer else {
        return Err(DevNamespace02ParseError::Envelope);
    };
    let envelope = tagged
        .as_array()
        .filter(|values| values.len() == 4)
        .ok_or(DevNamespace02ParseError::Envelope)?;
    if envelope[0].as_bytes() != Some(PROTECTED_ED25519)
        || !envelope[1].as_map().is_some_and(<[_]>::is_empty)
    {
        return Err(DevNamespace02ParseError::Envelope);
    }
    let payload_bytes = envelope[2]
        .as_bytes()
        .filter(|value| !value.is_empty() && value.len() <= 61_440)
        .ok_or(DevNamespace02ParseError::Envelope)?;
    let signature = envelope[3]
        .as_bytes()
        .and_then(|value| <[u8; 64]>::try_from(value).ok())
        .ok_or(DevNamespace02ParseError::Envelope)?;
    let payload = decode_canonical_with_budget(payload_bytes, 2, Limits::payload(), &mut budget)
        .map_err(|_| DevNamespace02ParseError::Envelope)?;
    let fields = required_map(&payload, 14, 13).map_err(|_| DevNamespace02ParseError::Profile)?;
    let wire = map_get_u64(fields, 0)
        .and_then(Value::as_array)
        .filter(|value| value.len() == 2)
        .ok_or(DevNamespace02ParseError::Profile)?;
    if wire[0].as_u64() != Some(0) || wire[1].as_u64() != Some(0) {
        return Err(DevNamespace02ParseError::Profile);
    }
    let profile = map_get_u64(fields, 1)
        .and_then(Value::as_array)
        .filter(|value| value.len() == 3)
        .ok_or(DevNamespace02ParseError::Profile)?;
    if profile[0].as_text() != Some("ion.dev-namespace")
        || profile[1].as_u64() != Some(0)
        || profile[2].as_u64() != Some(2)
    {
        return Err(DevNamespace02ParseError::Profile);
    }
    let kind = map_get_u64(fields, 2)
        .and_then(Value::as_text)
        .ok_or(DevNamespace02ParseError::Profile)?;
    let issuer_identity =
        value_digest(map_get_u64(fields, 3).ok_or(DevNamespace02ParseError::Profile)?)
            .map_err(|_| DevNamespace02ParseError::Profile)?;
    let signing_key_ref =
        value_digest(map_get_u64(fields, 4).ok_or(DevNamespace02ParseError::Profile)?)
            .map_err(|_| DevNamespace02ParseError::Profile)?;
    let signer_sequence = map_get_u64(fields, 5)
        .and_then(Value::as_u64)
        .filter(|value| *value <= MAX_SAFE_UINT)
        .ok_or(DevNamespace02ParseError::Profile)?;
    let signer_previous =
        optional_value_digest(map_get_u64(fields, 6).ok_or(DevNamespace02ParseError::Profile)?)
            .map_err(|_| DevNamespace02ParseError::Profile)?;
    if (signer_sequence == 0) != signer_previous.is_none() {
        return Err(DevNamespace02ParseError::Profile);
    }
    let namespace_id =
        optional_value_digest(map_get_u64(fields, 7).ok_or(DevNamespace02ParseError::Profile)?)
            .map_err(|_| DevNamespace02ParseError::Profile)?;
    map_get_u64(fields, 8)
        .and_then(Value::as_u64)
        .filter(|value| *value <= MAX_SAFE_UINT)
        .ok_or(DevNamespace02ParseError::Profile)?;
    let body_bytes = map_get_u64(fields, 9)
        .and_then(Value::as_bytes)
        .filter(|value| !value.is_empty() && value.len() <= MAX_BODY_BYTES)
        .ok_or(DevNamespace02ParseError::Profile)?;
    let body_value = decode_canonical_with_budget(body_bytes, 3, Limits::ion_value(), &mut budget)
        .map_err(|_| DevNamespace02ParseError::BodySchema)?;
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
        return Err(DevNamespace02ParseError::Profile);
    }
    let proofs = map_get_u64(fields, 11)
        .and_then(Value::as_array)
        .ok_or(DevNamespace02ParseError::Profile)?;
    let capability_proofs: Vec<_> = proofs
        .iter()
        .map(value_digest)
        .collect::<Result<_, _>>()
        .map_err(|_| DevNamespace02ParseError::Profile)?;
    let body = parse_body(kind, &body_value)?;
    let draft_shape = DevNamespace02Draft {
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
        return Err(DevNamespace02ParseError::Profile);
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

fn device_for(
    core: &Core01Reconstruction,
    identity_id: Digest32,
    key_ref: Digest32,
    delegation_event_id: Digest32,
) -> Option<&Core01DeviceProjection> {
    core.identities
        .iter()
        .find(|identity| identity.identity_id == identity_id)?
        .devices
        .iter()
        .find(|device| {
            device.key_id == key_ref && device.delegation_event_id == delegation_event_id
        })
}

fn expected_kinds(body: &DevNamespace02Body) -> &'static [&'static str] {
    match body {
        DevNamespace02Body::Genesis { .. } => &["namespace.genesis"],
        DevNamespace02Body::NamespaceAmend { .. }
        | DevNamespace02Body::CapabilityGrant { .. }
        | DevNamespace02Body::CapabilityRevoke { .. } => {
            &["capability.grant", "capability.revoke", "namespace.amend"]
        }
        DevNamespace02Body::CapabilityExercise { .. } => &["capability.exercise"],
    }
}

fn core_proof(event: &ParsedEvent<'_>) -> Option<Digest32> {
    match &event.body {
        DevNamespace02Body::CapabilityExercise { grant_event_id, .. } => event
            .capability_proofs
            .iter()
            .copied()
            .find(|proof| proof != grant_event_id),
        _ => event.capability_proofs.first().copied(),
    }
}

fn device_is_authoritative_for(device: &Core01DeviceProjection, event: &ParsedEvent<'_>) -> bool {
    device.authoritative
        && device.authority_status == Core01SubjectStatus::Settled
        && !device.revoked
        && device.expires_at_ms.is_none()
        && device_matches_profile(device, event)
}

fn device_matches_profile(device: &Core01DeviceProjection, event: &ParsedEvent<'_>) -> bool {
    let expected_scope = match event.body {
        DevNamespace02Body::Genesis { .. } => None,
        _ => event.namespace_id,
    };
    device.scope == expected_scope
        && match &event.body {
            DevNamespace02Body::Genesis { .. } => device.permitted_kinds.len() == 1,
            DevNamespace02Body::NamespaceAmend { .. }
            | DevNamespace02Body::CapabilityGrant { .. }
            | DevNamespace02Body::CapabilityRevoke { .. } => device
                .permitted_kinds
                .iter()
                .map(String::as_str)
                .eq(expected_kinds(&event.body).iter().copied()),
            DevNamespace02Body::CapabilityExercise { .. } => device.permitted_kinds.len() == 1,
        }
        && device
            .permitted_kinds
            .iter()
            .any(|kind| kind == event.body.kind())
}

fn verify_signature(event: &ParsedEvent<'_>, device: &Core01DeviceProjection) -> bool {
    let Ok(key) = VerifyingKey::from_bytes(&device.public_key) else {
        return false;
    };
    let signature = ed25519_dalek::Signature::from_bytes(&event.signature);
    key.verify_strict(&signature_structure(event.payload_bytes), &signature)
        .is_ok()
}

fn base_result(event: &ParsedEvent<'_>) -> DevNamespace02EventResult {
    DevNamespace02EventResult {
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
        reason: DevNamespace02Reason::CoreAuthorityMissing,
        missing_dependencies: Vec::new(),
    }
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

fn path_is_within(parent: &[String], child: &[String]) -> bool {
    child.starts_with(parent)
}

fn invalid_input_result(label: &str) -> DevNamespace02EventResult {
    DevNamespace02EventResult {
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
        reason: DevNamespace02Reason::InvalidEvent,
        missing_dependencies: Vec::new(),
    }
}

fn apply_result(result: &mut DevNamespace02EventResult) {
    result.status = Core01SubjectStatus::Settled;
    result.authoritative = true;
    result.disposition = Disposition::AcceptAuthorityWithinScope;
    result.reason = DevNamespace02Reason::Applied;
    result.missing_dependencies.clear();
}

fn preserve_conflict(result: &mut DevNamespace02EventResult, reason: DevNamespace02Reason) {
    result.status = Core01SubjectStatus::Conflicting;
    result.authoritative = false;
    result.disposition = Disposition::PreserveConflict;
    result.reason = reason;
}

fn preserve_pending(
    result: &mut DevNamespace02EventResult,
    reason: DevNamespace02Reason,
    missing: Vec<Digest32>,
) {
    result.status = Core01SubjectStatus::Unverified;
    result.authoritative = false;
    result.disposition = Disposition::PreservePendingEvidence;
    result.reason = reason;
    result.missing_dependencies = missing;
}

fn accept_without_authority(result: &mut DevNamespace02EventResult, reason: DevNamespace02Reason) {
    result.status = Core01SubjectStatus::Unverified;
    result.authoritative = false;
    result.disposition = Disposition::AcceptWithoutAuthority;
    result.reason = reason;
}

fn event_is_on_settled_chain(
    event: &ParsedEvent<'_>,
    chains: &BTreeMap<Digest32, ChainFact>,
    conflicting_signers: &BTreeSet<(Digest32, Digest32)>,
) -> bool {
    if conflicting_signers.contains(&(event.issuer_identity, event.signing_key_ref)) {
        return false;
    }
    let heads = signer_heads(event.issuer_identity, event.signing_key_ref, chains);
    heads.len() == 1
        && chain_contains(
            event.event_id,
            heads[0],
            event.issuer_identity,
            event.signing_key_ref,
            chains,
        )
}

/// Reconstructs one bounded founder-controlled namespace from permanent Ion
/// event bytes and raw Core authority event evidence. Core reconstruction runs
/// inside this boundary, so a caller cannot substitute a fabricated authority
/// projection. The reducer never inspects prose details and never treats
/// profile 0.1 component bytes as events.
pub fn reconstruct_dev_namespace_0_2(
    evidence: &[DevNamespace02Evidence<'_>],
    core_evidence: &[Core01Evidence<'_>],
) -> Result<DevNamespace02Reconstruction, DevNamespace02ReconstructionError> {
    let core = reconstruct_core_0_1(core_evidence, &[], &[])
        .map_err(|_| DevNamespace02ReconstructionError::CoreEvidenceBoundExceeded)?;
    reconstruct_dev_namespace_0_2_with_core(evidence, &core)
}

fn reconstruct_dev_namespace_0_2_with_core(
    evidence: &[DevNamespace02Evidence<'_>],
    core: &Core01Reconstruction,
) -> Result<DevNamespace02Reconstruction, DevNamespace02ReconstructionError> {
    if evidence.len() > MAX_EVENTS {
        return Err(DevNamespace02ReconstructionError::EventCountBoundExceeded);
    }
    let total = evidence
        .iter()
        .try_fold(0_usize, |sum, item| sum.checked_add(item.bytes.len()));
    if total.is_none_or(|value| value > MAX_AGGREGATE_BYTES) {
        return Err(DevNamespace02ReconstructionError::AggregateByteBoundExceeded);
    }

    let mut parsed = Vec::new();
    let mut results: Vec<Option<DevNamespace02EventResult>> = vec![None; evidence.len()];
    let mut seen = BTreeMap::<Digest32, usize>::new();
    for (index, input) in evidence.iter().enumerate() {
        match parse_event(index, input.label, input.bytes) {
            Ok(event) => {
                if seen.insert(event.event_id, index).is_some() {
                    let mut result = base_result(&event);
                    result.status = Core01SubjectStatus::Settled;
                    result.disposition = Disposition::PreservePendingEvidence;
                    result.reason = DevNamespace02Reason::DuplicateBytes;
                    results[index] = Some(result);
                } else {
                    parsed.push(event);
                }
            }
            Err(_) => results[index] = Some(invalid_input_result(input.label)),
        }
    }

    // First authenticate every event against an exact settled Core delegation.
    // Profile-dedicated keys make each profile chain unambiguous and avoid
    // pretending a reducer has seen events from unknown profiles.
    let mut authenticated = Vec::new();
    for event in parsed {
        let mut result = base_result(&event);
        let Some(core_proof) = core_proof(&event) else {
            results[event.input_index] = Some(result);
            continue;
        };
        let Some(device) = device_for(
            core,
            event.issuer_identity,
            event.signing_key_ref,
            core_proof,
        ) else {
            result.missing_dependencies.push(core_proof);
            results[event.input_index] = Some(result);
            continue;
        };
        if !verify_signature(&event, device) {
            result.disposition = Disposition::Reject;
            result.reason = DevNamespace02Reason::InvalidEvent;
            results[event.input_index] = Some(result);
            continue;
        }
        if !device_matches_profile(device, &event) {
            result.disposition = Disposition::AcceptWithoutAuthority;
            result.reason = DevNamespace02Reason::CoreAuthorityMissing;
            results[event.input_index] = Some(result);
            continue;
        }
        if device.revoked {
            result.status = Core01SubjectStatus::Retracted;
            result.disposition = Disposition::AcceptWithoutAuthority;
            result.reason = DevNamespace02Reason::CoreAuthorityRevoked;
            results[event.input_index] = Some(result);
            continue;
        }
        if !device_is_authoritative_for(device, &event) {
            if device.authority_status == Core01SubjectStatus::Conflicting {
                preserve_conflict(&mut result, DevNamespace02Reason::CoreAuthorityMissing);
            } else {
                preserve_pending(
                    &mut result,
                    DevNamespace02Reason::CoreAuthorityMissing,
                    vec![core_proof],
                );
            }
            results[event.input_index] = Some(result);
            continue;
        }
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
                // A processed but mismatching predecessor is an invalid chain
                // link. A known unprocessed predecessor is deferred, keeping
                // reconstruction independent of evidence input order.
                let mut result = base_result(event);
                result.disposition = Disposition::Reject;
                result.reason = DevNamespace02Reason::InvalidEvent;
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
            result.disposition = Disposition::Reject;
            result.reason = DevNamespace02Reason::InvalidEvent;
        } else {
            preserve_pending(
                &mut result,
                DevNamespace02Reason::SignerPredecessorMissing,
                event.signer_previous.into_iter().collect(),
            );
        }
        results[event.input_index] = Some(result);
    }

    let mut conflicting_signers = BTreeSet::new();
    let signer_keys: BTreeSet<_> = chains
        .values()
        .map(|fact| (fact.identity_id, fact.key_id))
        .collect();
    for (identity_id, key_id) in signer_keys {
        if signer_heads(identity_id, key_id, &chains).len() > 1 {
            conflicting_signers.insert((identity_id, key_id));
        }
    }

    let genesis_events: Vec<_> = authenticated
        .iter()
        .filter(|event| {
            chains.contains_key(&event.event_id)
                && matches!(event.body, DevNamespace02Body::Genesis { .. })
        })
        .collect();
    let mut namespace_id = None;
    let mut founder_identity = None;
    let mut controller_key_ref = None;
    let mut controller_attribution = None;
    let mut constitution = DevNamespace02ConstitutionProjection {
        status: Core01SubjectStatus::Absent,
        current_event_id: None,
        constitution_digest: None,
        contributing_event_ids: Vec::new(),
    };
    let mut namespace_status = Core01SubjectStatus::Unverified;
    let mut genesis_id = None;
    let mut settled_constitution_ids = BTreeSet::new();
    if let [genesis] = genesis_events.as_slice() {
        if !event_is_on_settled_chain(genesis, &chains, &conflicting_signers) {
            let mut result = base_result(genesis);
            preserve_conflict(&mut result, DevNamespace02Reason::SignerChainConflict);
            results[genesis.input_index] = Some(result);
            namespace_status = Core01SubjectStatus::Conflicting;
        } else if let DevNamespace02Body::Genesis {
            constitution_digest,
            controller_key_ref: declared_controller,
            controller_attribution: attribution,
            ..
        } = &genesis.body
        {
            let mut result = base_result(genesis);
            apply_result(&mut result);
            results[genesis.input_index] = Some(result);
            let derived = dev_namespace_0_2_namespace_id(genesis.event_id);
            namespace_id = Some(derived);
            founder_identity = Some(genesis.issuer_identity);
            controller_key_ref = Some(*declared_controller);
            controller_attribution = Some(attribution.clone());
            genesis_id = Some(genesis.event_id);
            settled_constitution_ids.insert(genesis.event_id);
            namespace_status = Core01SubjectStatus::Settled;
            constitution = DevNamespace02ConstitutionProjection {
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
            preserve_conflict(&mut result, DevNamespace02Reason::ConstitutionConflict);
            results[genesis.input_index] = Some(result);
        }
    }

    let Some(settled_namespace) = namespace_id else {
        for event in &authenticated {
            if results[event.input_index].is_none() {
                let mut result = base_result(event);
                preserve_pending(
                    &mut result,
                    DevNamespace02Reason::CapabilityMissing,
                    genesis_id.into_iter().collect(),
                );
                results[event.input_index] = Some(result);
            }
        }
        return Ok(DevNamespace02Reconstruction {
            profile: DEV_NAMESPACE_0_2_PROFILE.to_owned(),
            status: namespace_status,
            namespace_id,
            founder_identity,
            controller_key_ref,
            controller_attribution,
            mandatory_label: DEV_NAMESPACE_0_2_REQUIRED_LABEL.to_owned(),
            constitution,
            grants: Vec::new(),
            exercises: Vec::new(),
            event_results: results
                .into_iter()
                .enumerate()
                .map(|(index, result)| {
                    result.unwrap_or_else(|| invalid_input_result(evidence[index].label))
                })
                .collect(),
            operation_limitations: vec![
                "proposed_unratified_profile".to_owned(),
                "complete_evidence_not_globally_provable".to_owned(),
                "profile_dedicated_nonexpiring_core_device_keys_required".to_owned(),
                "no_civic_or_collective_authority".to_owned(),
            ],
        });
    };

    // Reject foreign-namespace events before subject-level semantics. The
    // genesis is the sole event whose scope is null.
    for event in &authenticated {
        if !matches!(event.body, DevNamespace02Body::Genesis { .. })
            && event.namespace_id != Some(settled_namespace)
        {
            let mut result = base_result(event);
            result.disposition = Disposition::Reject;
            result.reason = DevNamespace02Reason::ForeignNamespace;
            results[event.input_index] = Some(result);
        }
    }

    let controller = (
        founder_identity.expect("settled genesis has a founder"),
        controller_key_ref.expect("settled genesis binds a controller"),
    );
    if conflicting_signers.contains(&controller) {
        namespace_status = Core01SubjectStatus::Conflicting;
    }

    for event in &authenticated {
        if results[event.input_index].is_none()
            && matches!(event.body, DevNamespace02Body::NamespaceAmend { .. })
            && (event.issuer_identity, event.signing_key_ref) != controller
        {
            let mut result = base_result(event);
            accept_without_authority(&mut result, DevNamespace02Reason::ControllerMismatch);
            results[event.input_index] = Some(result);
        }
    }

    // Constitution transitions are compare-and-swap edges. Exactly one child
    // can advance each head; siblings preserve conflict and neither wins.
    let mut current_constitution = genesis_id.expect("settled genesis exists");
    loop {
        let candidates: Vec<_> = authenticated
            .iter()
            .filter(|event| {
                results[event.input_index].is_none()
                    && event.namespace_id == Some(settled_namespace)
                    && (event.issuer_identity, event.signing_key_ref) == controller
                    && event_is_on_settled_chain(event, &chains, &conflicting_signers)
                    && matches!(
                        event.body,
                        DevNamespace02Body::NamespaceAmend { expected_previous, .. }
                            if expected_previous == current_constitution
                    )
            })
            .collect();
        match candidates.as_slice() {
            [] => break,
            [event] => {
                let DevNamespace02Body::NamespaceAmend {
                    constitution_digest,
                    ..
                } = event.body
                else {
                    unreachable!()
                };
                let mut result = base_result(event);
                apply_result(&mut result);
                results[event.input_index] = Some(result);
                current_constitution = event.event_id;
                constitution.current_event_id = Some(event.event_id);
                constitution.constitution_digest = Some(constitution_digest);
                constitution.contributing_event_ids.push(event.event_id);
                settled_constitution_ids.insert(event.event_id);
            }
            _ => {
                constitution.status = Core01SubjectStatus::Conflicting;
                namespace_status = Core01SubjectStatus::Conflicting;
                for event in candidates {
                    let mut result = base_result(event);
                    preserve_conflict(&mut result, DevNamespace02Reason::ConstitutionConflict);
                    results[event.input_index] = Some(result);
                    constitution.contributing_event_ids.push(event.event_id);
                }
                break;
            }
        }
    }

    let mut grant_events = BTreeMap::new();
    for event in &authenticated {
        let DevNamespace02Body::CapabilityGrant {
            constitution_event_id,
            ..
        } = &event.body
        else {
            continue;
        };
        if results[event.input_index].is_some() {
            continue;
        }
        let mut result = base_result(event);
        let attribution_mismatch = matches!(
            &event.body,
            DevNamespace02Body::CapabilityGrant {
                controller_attribution: grant_attribution,
                ..
            } if controller_attribution.as_deref() != Some(grant_attribution.as_str())
        );
        if (event.issuer_identity, event.signing_key_ref) != controller || attribution_mismatch {
            accept_without_authority(&mut result, DevNamespace02Reason::ControllerMismatch);
        } else if !settled_constitution_ids.contains(constitution_event_id) {
            if by_id.contains_key(constitution_event_id) {
                preserve_conflict(&mut result, DevNamespace02Reason::ConstitutionConflict);
            } else {
                preserve_pending(
                    &mut result,
                    DevNamespace02Reason::CapabilityMissing,
                    vec![*constitution_event_id],
                );
            }
        } else if !event_is_on_settled_chain(event, &chains, &conflicting_signers) {
            preserve_conflict(&mut result, DevNamespace02Reason::SignerChainConflict);
        } else {
            apply_result(&mut result);
            grant_events.insert(event.event_id, event.clone());
        }
        results[event.input_index] = Some(result);
    }

    let mut revocations: BTreeMap<Digest32, Vec<Digest32>> = BTreeMap::new();
    for event in &authenticated {
        let DevNamespace02Body::CapabilityRevoke { grant_event_id } = event.body else {
            continue;
        };
        if results[event.input_index].is_some() {
            continue;
        }
        let mut result = base_result(event);
        if (event.issuer_identity, event.signing_key_ref) != controller {
            accept_without_authority(&mut result, DevNamespace02Reason::ControllerMismatch);
        } else if !grant_events.contains_key(&grant_event_id) {
            preserve_pending(
                &mut result,
                DevNamespace02Reason::CapabilityMissing,
                vec![grant_event_id],
            );
        } else if !event_is_on_settled_chain(event, &chains, &conflicting_signers) {
            preserve_conflict(&mut result, DevNamespace02Reason::SignerChainConflict);
        } else {
            apply_result(&mut result);
            revocations
                .entry(grant_event_id)
                .or_default()
                .push(event.event_id);
        }
        results[event.input_index] = Some(result);
    }

    let mut grants = Vec::new();
    for (event_id, event) in &grant_events {
        let DevNamespace02Body::CapabilityGrant {
            grantee_identity,
            grantee_key_ref,
            action,
            scope_path,
            controller_attribution,
            constitution_event_id,
            ..
        } = &event.body
        else {
            unreachable!()
        };
        let revocation_event_ids = revocations.get(event_id).cloned().unwrap_or_default();
        grants.push(DevNamespace02GrantProjection {
            grant_event_id: *event_id,
            constitution_event_id: *constitution_event_id,
            grantee_identity: *grantee_identity,
            grantee_key_ref: *grantee_key_ref,
            action: *action,
            scope_path: scope_path.clone(),
            controller_attribution: controller_attribution.clone(),
            authority_lineage: vec![
                genesis_id.expect("settled genesis exists"),
                *constitution_event_id,
                *event_id,
            ],
            status: if revocation_event_ids.is_empty() {
                Core01SubjectStatus::Settled
            } else {
                Core01SubjectStatus::Retracted
            },
            revocation_event_ids,
        });
    }
    grants.sort_by_key(|grant| grant.grant_event_id);

    let mut exercises = Vec::new();
    for event in &authenticated {
        let DevNamespace02Body::CapabilityExercise {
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
        let mut authoritative = false;
        let Some(grant_event) = grant_events.get(&grant_event_id) else {
            preserve_pending(
                &mut result,
                DevNamespace02Reason::CapabilityMissing,
                vec![grant_event_id],
            );
            results[event.input_index] = Some(result);
            continue;
        };
        let DevNamespace02Body::CapabilityGrant {
            grantee_identity,
            grantee_key_ref,
            action: granted_action,
            scope_path: granted_scope,
            constitution_event_id,
            ..
        } = &grant_event.body
        else {
            unreachable!()
        };
        let lineage = vec![
            genesis_id.expect("settled genesis exists"),
            *constitution_event_id,
            grant_event_id,
            event.event_id,
        ];
        if revocations.contains_key(&grant_event_id) {
            result.status = Core01SubjectStatus::Retracted;
            result.disposition = Disposition::AcceptWithoutAuthority;
            result.reason = DevNamespace02Reason::CapabilityRevoked;
        } else if event.issuer_identity != *grantee_identity
            || event.signing_key_ref != *grantee_key_ref
            || action != *granted_action
            || !path_is_within(granted_scope, scope_path)
        {
            accept_without_authority(&mut result, DevNamespace02Reason::CapabilityMismatch);
        } else if !event_is_on_settled_chain(event, &chains, &conflicting_signers) {
            preserve_conflict(&mut result, DevNamespace02Reason::SignerChainConflict);
        } else {
            apply_result(&mut result);
            authoritative = true;
        }
        exercises.push(DevNamespace02ExerciseProjection {
            event_id: event.event_id,
            grant_event_id,
            actor_identity: event.issuer_identity,
            actor_key_ref: event.signing_key_ref,
            action,
            scope_path: scope_path.clone(),
            subject,
            authority_lineage: lineage,
            status: result.status,
            authoritative,
        });
        results[event.input_index] = Some(result);
    }
    exercises.sort_by_key(|exercise| exercise.event_id);

    // Any authenticated event not consumed above is attributable but cannot
    // become authority. This includes controller mismatches and stale
    // constitution transitions.
    for event in &authenticated {
        if results[event.input_index].is_none() {
            let mut result = base_result(event);
            preserve_conflict(&mut result, DevNamespace02Reason::ConstitutionConflict);
            results[event.input_index] = Some(result);
        }
    }

    Ok(DevNamespace02Reconstruction {
        profile: DEV_NAMESPACE_0_2_PROFILE.to_owned(),
        status: namespace_status,
        namespace_id: Some(settled_namespace),
        founder_identity,
        controller_key_ref,
        controller_attribution,
        mandatory_label: DEV_NAMESPACE_0_2_REQUIRED_LABEL.to_owned(),
        constitution,
        grants,
        exercises,
        event_results: results
            .into_iter()
            .enumerate()
            .map(|(index, result)| {
                result.unwrap_or_else(|| invalid_input_result(evidence[index].label))
            })
            .collect(),
        operation_limitations: vec![
            "proposed_unratified_profile".to_owned(),
            "complete_evidence_not_globally_provable".to_owned(),
            "profile_dedicated_nonexpiring_core_device_keys_required".to_owned(),
            "direct_grants_only_no_delegation_or_expiry".to_owned(),
            "no_civic_or_collective_authority".to_owned(),
            "provider_continuity_requires_exact_event_bytes_plus_core_authority_evidence"
                .to_owned(),
        ],
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        Core00DelegationDraft, Core01Evidence, create_core_0_0_delegation, create_core_0_0_identity,
    };

    struct Identity {
        identity_id: Digest32,
        root_seed: [u8; 32],
        root_key_ref: Digest32,
        root_head: Digest32,
        root_sequence: u64,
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
        }
    }

    fn delegate(
        identity: &mut Identity,
        device_seed: &[u8; 32],
        scope: Option<Digest32>,
        kinds: &[&str],
    ) -> crate::Core00SignedEvent {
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

    fn sorted_proofs(mut proofs: Vec<Digest32>) -> Vec<Digest32> {
        proofs.sort();
        proofs
    }

    #[test]
    fn shared_envelope_namespace_grant_exercise_and_revoke() {
        let mut founder = identity(11, 21);
        let founder_device_seed = [31_u8; 32];
        let founder_device_key = key_id(
            founder.identity_id,
            &SigningKey::from_bytes(&founder_device_seed)
                .verifying_key()
                .to_bytes(),
        );
        let controller_seed = [51_u8; 32];
        let controller_key = key_id(
            founder.identity_id,
            &SigningKey::from_bytes(&controller_seed)
                .verifying_key()
                .to_bytes(),
        );
        let genesis_grant = delegate(
            &mut founder,
            &founder_device_seed,
            None,
            &["namespace.genesis"],
        );
        let namespace_genesis = sign_dev_namespace_0_2_event(
            &DevNamespace02Draft {
                issuer_identity: founder.identity_id,
                signing_key_ref: founder_device_key,
                signer_sequence: 0,
                signer_previous: None,
                namespace_id: None,
                authored_at_ms: 1,
                capability_proofs: vec![genesis_grant.event_id],
                body: DevNamespace02Body::Genesis {
                    nonce: [41; 32],
                    constitution_digest: Digest32::new([42; 32]),
                    controller_key_ref: controller_key,
                    controller_attribution: "Founder controller".to_owned(),
                    mandatory_label: DEV_NAMESPACE_0_2_REQUIRED_LABEL.to_owned(),
                },
            },
            &founder_device_seed,
        )
        .expect("namespace genesis");
        let namespace_id = dev_namespace_0_2_namespace_id(namespace_genesis.event_id);

        // A profile-dedicated controller key is used after bootstrap. This is
        // an explicit 0.2 limitation, not hidden cross-profile chain state.
        let controller_grant = delegate(
            &mut founder,
            &controller_seed,
            Some(namespace_id),
            &["capability.grant", "capability.revoke", "namespace.amend"],
        );
        let rogue_controller_seed = [53_u8; 32];
        let rogue_controller_key = key_id(
            founder.identity_id,
            &SigningKey::from_bytes(&rogue_controller_seed)
                .verifying_key()
                .to_bytes(),
        );
        let rogue_controller_grant = delegate(
            &mut founder,
            &rogue_controller_seed,
            Some(namespace_id),
            &["capability.grant", "capability.revoke", "namespace.amend"],
        );

        let amendment = sign_dev_namespace_0_2_event(
            &DevNamespace02Draft {
                issuer_identity: founder.identity_id,
                signing_key_ref: controller_key,
                signer_sequence: 0,
                signer_previous: None,
                namespace_id: Some(namespace_id),
                authored_at_ms: 2,
                capability_proofs: vec![controller_grant.event_id],
                body: DevNamespace02Body::NamespaceAmend {
                    expected_previous: namespace_genesis.event_id,
                    constitution_digest: Digest32::new([52; 32]),
                },
            },
            &controller_seed,
        )
        .expect("constitution amendment");

        let mut member = identity(61, 62);
        let member_device_seed = [63_u8; 32];
        let member_device_key = key_id(
            member.identity_id,
            &SigningKey::from_bytes(&member_device_seed)
                .verifying_key()
                .to_bytes(),
        );
        let exercise_grant = delegate(
            &mut member,
            &member_device_seed,
            Some(namespace_id),
            &["capability.exercise"],
        );

        let grant = sign_dev_namespace_0_2_event(
            &DevNamespace02Draft {
                issuer_identity: founder.identity_id,
                signing_key_ref: controller_key,
                signer_sequence: 1,
                signer_previous: Some(amendment.event_id),
                namespace_id: Some(namespace_id),
                authored_at_ms: 3,
                capability_proofs: vec![controller_grant.event_id],
                body: DevNamespace02Body::CapabilityGrant {
                    grant_nonce: [71; 32],
                    grantee_identity: member.identity_id,
                    grantee_key_ref: member_device_key,
                    action: DevNamespace02Action::Publish,
                    scope_path: vec!["public".to_owned()],
                    controller_attribution: "Founder controller".to_owned(),
                    constitution_event_id: amendment.event_id,
                },
            },
            &controller_seed,
        )
        .expect("capability grant");

        let rogue_grant = sign_dev_namespace_0_2_event(
            &DevNamespace02Draft {
                issuer_identity: founder.identity_id,
                signing_key_ref: rogue_controller_key,
                signer_sequence: 0,
                signer_previous: None,
                namespace_id: Some(namespace_id),
                authored_at_ms: 3,
                capability_proofs: vec![rogue_controller_grant.event_id],
                body: DevNamespace02Body::CapabilityGrant {
                    grant_nonce: [74; 32],
                    grantee_identity: member.identity_id,
                    grantee_key_ref: member_device_key,
                    action: DevNamespace02Action::Moderate,
                    scope_path: vec!["public".to_owned()],
                    controller_attribution: "Founder controller".to_owned(),
                    constitution_event_id: amendment.event_id,
                },
            },
            &rogue_controller_seed,
        )
        .expect("rogue controller claim remains attributable");

        let valid_exercise = sign_dev_namespace_0_2_event(
            &DevNamespace02Draft {
                issuer_identity: member.identity_id,
                signing_key_ref: member_device_key,
                signer_sequence: 0,
                signer_previous: None,
                namespace_id: Some(namespace_id),
                authored_at_ms: 4,
                capability_proofs: sorted_proofs(vec![exercise_grant.event_id, grant.event_id]),
                body: DevNamespace02Body::CapabilityExercise {
                    grant_event_id: grant.event_id,
                    action: DevNamespace02Action::Publish,
                    scope_path: vec!["public".to_owned(), "updates".to_owned()],
                    subject: Digest32::new([72; 32]),
                },
            },
            &member_device_seed,
        )
        .expect("exercise");

        let revoked_exercise = sign_dev_namespace_0_2_event(
            &DevNamespace02Draft {
                issuer_identity: member.identity_id,
                signing_key_ref: member_device_key,
                signer_sequence: 1,
                signer_previous: Some(valid_exercise.event_id),
                namespace_id: Some(namespace_id),
                authored_at_ms: 5,
                capability_proofs: sorted_proofs(vec![exercise_grant.event_id, grant.event_id]),
                body: DevNamespace02Body::CapabilityExercise {
                    grant_event_id: grant.event_id,
                    action: DevNamespace02Action::Publish,
                    scope_path: vec!["public".to_owned(), "after-revocation".to_owned()],
                    subject: Digest32::new([73; 32]),
                },
            },
            &member_device_seed,
        )
        .expect("later exercise");

        let revoke = sign_dev_namespace_0_2_event(
            &DevNamespace02Draft {
                issuer_identity: founder.identity_id,
                signing_key_ref: controller_key,
                signer_sequence: 2,
                signer_previous: Some(grant.event_id),
                namespace_id: Some(namespace_id),
                authored_at_ms: 6,
                capability_proofs: vec![controller_grant.event_id],
                body: DevNamespace02Body::CapabilityRevoke {
                    grant_event_id: grant.event_id,
                },
            },
            &controller_seed,
        )
        .expect("revoke");

        let founder_genesis = create_core_0_0_identity(&founder.root_seed, &[21; 32])
            .expect("repeat deterministic founder genesis");
        let member_genesis = create_core_0_0_identity(&member.root_seed, &[62; 32])
            .expect("repeat deterministic member genesis");
        let core_evidence = [
            Core01Evidence {
                label: "founder-genesis",
                bytes: &founder_genesis.bytes,
            },
            Core01Evidence {
                label: "namespace-bootstrap-grant",
                bytes: &genesis_grant.bytes,
            },
            Core01Evidence {
                label: "namespace-controller-grant",
                bytes: &controller_grant.bytes,
            },
            Core01Evidence {
                label: "member-genesis",
                bytes: &member_genesis.bytes,
            },
            Core01Evidence {
                label: "rogue-controller-grant",
                bytes: &rogue_controller_grant.bytes,
            },
            Core01Evidence {
                label: "exercise-device-grant",
                bytes: &exercise_grant.bytes,
            },
        ];
        let before_evidence = [
            DevNamespace02Evidence {
                label: "namespace-genesis",
                bytes: &namespace_genesis.bytes,
            },
            DevNamespace02Evidence {
                label: "amendment",
                bytes: &amendment.bytes,
            },
            DevNamespace02Evidence {
                label: "grant",
                bytes: &grant.bytes,
            },
            DevNamespace02Evidence {
                label: "rogue-grant",
                bytes: &rogue_grant.bytes,
            },
            DevNamespace02Evidence {
                label: "valid-exercise",
                bytes: &valid_exercise.bytes,
            },
        ];
        let before =
            reconstruct_dev_namespace_0_2(&before_evidence, &core_evidence).expect("before");
        assert_eq!(before.status, Core01SubjectStatus::Settled);
        if before.exercises.is_empty() {
            panic!(
                "missing exercise; event results: {:?}",
                before.event_results
            );
        }
        assert!(before.exercises[0].authoritative);
        assert_eq!(before.exercises[0].authority_lineage.len(), 4);
        assert_eq!(before.mandatory_label, DEV_NAMESPACE_0_2_REQUIRED_LABEL);
        assert!(before.event_results.iter().any(|result| {
            result.event_id == Some(rogue_grant.event_id)
                && result.reason == DevNamespace02Reason::ControllerMismatch
                && result.disposition == Disposition::AcceptWithoutAuthority
        }));

        // Revocation is conservative over the complete evidence view: every
        // exercise under the grant becomes non-authoritative, regardless of
        // authored timestamps or input order.
        let after_evidence = [
            DevNamespace02Evidence {
                label: "later-exercise",
                bytes: &revoked_exercise.bytes,
            },
            DevNamespace02Evidence {
                label: "revoke",
                bytes: &revoke.bytes,
            },
            DevNamespace02Evidence {
                label: "namespace-genesis",
                bytes: &namespace_genesis.bytes,
            },
            DevNamespace02Evidence {
                label: "amendment",
                bytes: &amendment.bytes,
            },
            DevNamespace02Evidence {
                label: "grant",
                bytes: &grant.bytes,
            },
            DevNamespace02Evidence {
                label: "earlier-exercise",
                bytes: &valid_exercise.bytes,
            },
        ];
        let after = reconstruct_dev_namespace_0_2(&after_evidence, &core_evidence).expect("after");
        if after.grants[0].status != Core01SubjectStatus::Retracted {
            panic!(
                "revocation not applied; event results: {:?}",
                after.event_results
            );
        }
        assert_eq!(after.grants[0].status, Core01SubjectStatus::Retracted);
        assert_eq!(after.exercises.len(), 2);
        assert!(
            after
                .exercises
                .iter()
                .all(|exercise| !exercise.authoritative)
        );
        assert!(after.event_results.iter().any(|result| {
            result.event_id == Some(valid_exercise.event_id)
                && result.reason == DevNamespace02Reason::CapabilityRevoked
                && result.disposition == Disposition::AcceptWithoutAuthority
        }));
    }
}
