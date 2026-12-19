//! Proposed, unratified `ion.custody@0.2` permanent-envelope vertical.
//!
//! Custody events are attributable service claims. A valid signature does not
//! prove elapsed retention, future performance, or organisational independence.

use std::collections::{BTreeMap, BTreeSet};

use ed25519_dalek::{Signer, SigningKey, VerifyingKey};
use minicbor::Encoder;
use serde::Serialize;
use sha2::{Digest, Sha256};
use thiserror::Error;

use crate::cbor::{Budget, Limits, Value, decode_canonical_with_budget, map_get_u64};
use crate::{
    Core01DeviceProjection, Core01Evidence, Core01Reconstruction, Core01SubjectStatus, Digest32,
    Disposition, EVENT_ID_DOMAIN, event_id_from_complete_bytes, identity_id_from_genesis, key_id,
    reconstruct_core_0_1, signature_structure,
};

pub const CUSTODY_0_2_PROFILE: &str = "ion.custody@0.2";
pub const CUSTODY_0_2_PROVIDER_ID_DOMAIN: &[u8] = b"ion:provider-id:v0\0";
pub const CUSTODY_0_2_MANIFEST_SIGNATURE_DOMAIN: &[u8] = b"ion:provider-manifest:v0\0";
pub const CUSTODY_0_2_MANIFEST_ID_DOMAIN: &[u8] = b"ion:provider-manifest:id:v0\0";
pub const CUSTODY_0_2_SIGNING_SUMMARY_ID_DOMAIN: &[u8] = b"ion:custody:signing-summary:id:v0.2\0";
pub const CUSTODY_0_2_PROVIDER_IDENTITY_NONCE_DOMAIN: &[u8] = b"ion:provider-identity-nonce:v0.2\0";
pub const CUSTODY_0_2_INDEPENDENCE_LIMITATION: &str = "Distinct provider identities and disclosures do not cryptographically prove distinct organisations.";

const MAX_EVENTS: usize = 256;
const MAX_PROVIDER_BINDINGS: usize = 32;
const MAX_AGGREGATE_BYTES: usize = 2 * 1024 * 1024;
const MAX_EVENT_BYTES: usize = 65_536;
const MAX_BODY_BYTES: usize = 16_384;
const MAX_MANIFEST_PAYLOAD_BYTES: usize = 65_536;
const MAX_SAFE_UINT: u64 = 9_007_199_254_740_991;
const MAX_RETENTION_MS: u64 = 10 * 365 * 24 * 60 * 60 * 1_000;
const PROTECTED_ED25519: &[u8] = &[0xa1, 0x01, 0x27];

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
#[repr(u8)]
pub enum Custody02ObjectKind {
    Event = 0,
    Blob = 1,
}

impl TryFrom<u64> for Custody02ObjectKind {
    type Error = ();
    fn try_from(value: u64) -> Result<Self, Self::Error> {
        match value {
            0 => Ok(Self::Event),
            1 => Ok(Self::Blob),
            _ => Err(()),
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
#[repr(u8)]
pub enum Custody02DeliveryClass {
    PreserveOnly = 0,
    DirectReference = 1,
}

impl TryFrom<u64> for Custody02DeliveryClass {
    type Error = ();
    fn try_from(value: u64) -> Result<Self, Self::Error> {
        match value {
            0 => Ok(Self::PreserveOnly),
            1 => Ok(Self::DirectReference),
            _ => Err(()),
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
#[repr(u8)]
pub enum Custody02FundingKind {
    Provider = 0,
    User = 1,
    Sponsor = 2,
    Donated = 3,
    Quota = 4,
}

impl TryFrom<u64> for Custody02FundingKind {
    type Error = ();
    fn try_from(value: u64) -> Result<Self, Self::Error> {
        match value {
            0 => Ok(Self::Provider),
            1 => Ok(Self::User),
            2 => Ok(Self::Sponsor),
            3 => Ok(Self::Donated),
            4 => Ok(Self::Quota),
            _ => Err(()),
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
#[repr(u8)]
pub enum Custody02AuditOutcome {
    Passed = 0,
    Failed = 1,
}

impl TryFrom<u64> for Custody02AuditOutcome {
    type Error = ();
    fn try_from(value: u64) -> Result<Self, Self::Error> {
        match value {
            0 => Ok(Self::Passed),
            1 => Ok(Self::Failed),
            _ => Err(()),
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
#[repr(u8)]
pub enum Custody02ReleaseReason {
    Requested = 0,
    TermEnded = 1,
    ProviderPolicy = 2,
}

impl TryFrom<u64> for Custody02ReleaseReason {
    type Error = ();
    fn try_from(value: u64) -> Result<Self, Self::Error> {
        match value {
            0 => Ok(Self::Requested),
            1 => Ok(Self::TermEnded),
            2 => Ok(Self::ProviderPolicy),
            _ => Err(()),
        }
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum Custody02Body {
    AvailabilityRequest {
        request_nonce: [u8; 32],
        object_kind: Custody02ObjectKind,
        object_id: Digest32,
        byte_length: u64,
        retention_duration_ms: u64,
        replica_target: u8,
        operator_diversity_target: u8,
        delivery_class: Custody02DeliveryClass,
        maximum_resource_units: u64,
        funding_kind: Custody02FundingKind,
        sponsor_or_contract: Option<Digest32>,
    },
    CustodyReceipt {
        request_event_id: Digest32,
        provider_id: Digest32,
        manifest_id: Digest32,
        object_kind: Custody02ObjectKind,
        object_id: Digest32,
        byte_length: u64,
        retention_start_ms: u64,
        retention_end_ms: u64,
        service_class: String,
        operator_disclosure: String,
        upstream_disclosures: Vec<String>,
        funding_reference: Option<Digest32>,
        limitation: String,
    },
    CustodyAudit {
        receipt_event_id: Digest32,
        custodian_provider_id: Digest32,
        auditor_provider_id: Digest32,
        auditor_manifest_id: Digest32,
        object_id: Digest32,
        byte_length: u64,
        challenge_nonce: [u8; 32],
        outcome: Custody02AuditOutcome,
        observed_object_id: Option<Digest32>,
        observed_byte_length: u64,
        observed_at_ms: u64,
    },
    CustodyRelease {
        receipt_event_id: Digest32,
        provider_id: Digest32,
        manifest_id: Digest32,
        released_at_ms: u64,
        reason: Custody02ReleaseReason,
    },
    CustodyRepair {
        failed_audit_event_id: Digest32,
        surviving_receipt_event_id: Digest32,
        replacement_receipt_event_id: Digest32,
        coordinator_provider_id: Digest32,
        coordinator_manifest_id: Digest32,
        object_id: Digest32,
        byte_length: u64,
        repaired_at_ms: u64,
        limitation: String,
    },
}

impl Custody02Body {
    pub const fn kind(&self) -> &'static str {
        match self {
            Self::AvailabilityRequest { .. } => "availability.request",
            Self::CustodyReceipt { .. } => "custody.receipt",
            Self::CustodyAudit { .. } => "custody.audit",
            Self::CustodyRelease { .. } => "custody.release",
            Self::CustodyRepair { .. } => "custody.repair",
        }
    }
    const fn is_high_impact(&self) -> bool {
        !matches!(self, Self::AvailabilityRequest { .. })
    }
    fn provider_binding(&self) -> Option<(Digest32, Digest32)> {
        match self {
            Self::AvailabilityRequest { .. } => None,
            Self::CustodyReceipt {
                provider_id,
                manifest_id,
                ..
            }
            | Self::CustodyRelease {
                provider_id,
                manifest_id,
                ..
            } => Some((*provider_id, *manifest_id)),
            Self::CustodyAudit {
                auditor_provider_id,
                auditor_manifest_id,
                ..
            } => Some((*auditor_provider_id, *auditor_manifest_id)),
            Self::CustodyRepair {
                coordinator_provider_id,
                coordinator_manifest_id,
                ..
            } => Some((*coordinator_provider_id, *coordinator_manifest_id)),
        }
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Custody02Draft {
    pub issuer_identity: Digest32,
    pub signing_key_ref: Digest32,
    pub signer_sequence: u64,
    pub signer_previous: Option<Digest32>,
    pub authored_at_ms: u64,
    pub capability_proofs: Vec<Digest32>,
    pub body: Custody02Body,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct Custody02SigningReview {
    pub impact: u8,
    pub profile: String,
    pub kind: String,
    pub issuer_identity: Digest32,
    pub signing_key_ref: Digest32,
    pub body_hex: String,
    pub payload_hex: String,
    pub signature_structure_hex: String,
    pub summary_id: Digest32,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Custody02SignedEvent {
    pub bytes: Vec<u8>,
    pub event_id: Digest32,
    pub review: Custody02SigningReview,
}

#[derive(Clone, Debug, Error, Eq, PartialEq)]
pub enum Custody02BuildError {
    #[error("signing key does not derive the declared identity-scoped KeyId")]
    SigningKeyMismatch,
    #[error("signer sequence and predecessor are inconsistent")]
    SignerLinkInvalid,
    #[error("draft violates ion.custody@0.2")]
    ProfileInvalid,
    #[error("encoded event exceeds the profile bound")]
    EncodedBoundExceeded,
    #[error("completed event failed strict self-verification")]
    SelfVerificationFailed,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Custody02Evidence<'a> {
    pub label: &'a str,
    pub bytes: &'a [u8],
}

/// Exact evidence for the custody-critical provider binding.
///
/// The reducer verifies the signature, critical embedded manifest members,
/// derived ProviderId and manifest identifier, deterministic service genesis,
/// and Core-root linkage. It deliberately does not duplicate Gate 9's complete
/// closed-shape, quota, disclosure, and downgrade verifier; callers MUST run
/// that separately before claiming full provider-manifest conformance.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Custody02ProviderBindingEvidence<'a> {
    pub label: &'a str,
    pub public_key: [u8; 32],
    pub signed_manifest_payload: &'a [u8],
    pub manifest_signature: [u8; 64],
    pub identity_genesis_bytes: &'a [u8],
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Custody02Reason {
    Applied,
    DuplicateBytes,
    InvalidEvent,
    CoreAuthorityMissing,
    CoreAuthorityRevoked,
    ProviderBindingMissing,
    ProviderBindingMismatch,
    SignerPredecessorMissing,
    SignerChainConflict,
    DependencyMissing,
    RequestMismatch,
    ReceiptMismatch,
    AuditMismatch,
    ReleaseMismatch,
    RepairMismatch,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct Custody02EventResult {
    pub input_label: String,
    pub event_id: Option<Digest32>,
    pub identity_id: Option<Digest32>,
    pub signing_key_ref: Option<Digest32>,
    pub signer_sequence: Option<u64>,
    pub signer_previous: Option<Digest32>,
    pub kind: Option<String>,
    pub status: Core01SubjectStatus,
    pub authoritative: bool,
    pub disposition: Disposition,
    pub reason: Custody02Reason,
    pub missing_dependencies: Vec<Digest32>,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct Custody02RequestProjection {
    pub event_id: Digest32,
    pub requester_identity: Digest32,
    pub object_kind: Custody02ObjectKind,
    pub object_id: Digest32,
    pub byte_length: u64,
    pub retention_duration_ms: u64,
    pub replica_target: u8,
    pub operator_diversity_target: u8,
    pub delivery_class: Custody02DeliveryClass,
    pub maximum_resource_units: u64,
    pub funding_kind: Custody02FundingKind,
    pub sponsor_or_contract: Option<Digest32>,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct Custody02ReceiptProjection {
    pub event_id: Digest32,
    pub request_event_id: Digest32,
    pub provider_id: Digest32,
    pub manifest_id: Digest32,
    pub service_identity_id: Digest32,
    pub object_id: Digest32,
    pub byte_length: u64,
    pub retention_start_ms: u64,
    pub retention_end_ms: u64,
    pub operator_disclosure: String,
    pub upstream_disclosures: Vec<String>,
    pub released_by: Vec<Digest32>,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct Custody02AuditProjection {
    pub event_id: Digest32,
    pub receipt_event_id: Digest32,
    pub custodian_provider_id: Digest32,
    pub auditor_provider_id: Digest32,
    pub auditor_manifest_id: Digest32,
    pub outcome: Custody02AuditOutcome,
    pub auditor_distinct_from_custodian: bool,
    pub observed_at_ms: u64,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct Custody02RepairProjection {
    pub event_id: Digest32,
    pub failed_audit_event_id: Digest32,
    pub surviving_receipt_event_id: Digest32,
    pub replacement_receipt_event_id: Digest32,
    pub object_id: Digest32,
    pub byte_length: u64,
    pub provider_ids: Vec<Digest32>,
    pub authority_lineage: Vec<Digest32>,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct Custody02Reconstruction {
    pub profile: String,
    pub status: Core01SubjectStatus,
    pub requests: Vec<Custody02RequestProjection>,
    pub receipts: Vec<Custody02ReceiptProjection>,
    pub audits: Vec<Custody02AuditProjection>,
    pub repairs: Vec<Custody02RepairProjection>,
    pub event_results: Vec<Custody02EventResult>,
    pub operation_limitations: Vec<String>,
}

#[derive(Clone, Debug, Error, Eq, PartialEq)]
pub enum Custody02ReconstructionError {
    #[error("evidence exceeds the 256-event ion.custody@0.2 bound")]
    EventCountBoundExceeded,
    #[error("evidence exceeds the 2 MiB ion.custody@0.2 aggregate bound")]
    AggregateByteBoundExceeded,
    #[error("provider evidence exceeds the 32-binding ion.custody@0.2 bound")]
    ProviderBindingBoundExceeded,
    #[error("Core authority evidence exceeds the Core 0.1 reconstruction bound")]
    CoreEvidenceBoundExceeded,
}

#[derive(Clone, Copy, Debug, Error, Eq, PartialEq)]
enum ParseError {
    #[error("envelope")]
    Envelope,
    #[error("profile")]
    Profile,
    #[error("body")]
    Body,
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
    capability_proofs: Vec<Digest32>,
    body: Custody02Body,
}

#[derive(Clone, Copy, Debug)]
struct ChainFact {
    identity_id: Digest32,
    key_id: Digest32,
    sequence: u64,
    previous: Option<Digest32>,
}

#[derive(Clone, Copy, Debug)]
struct ProviderBinding {
    provider_id: Digest32,
    manifest_id: Digest32,
    public_key: [u8; 32],
    service_identity_id: Digest32,
    genesis_event_id: Digest32,
}

fn digest(parts: &[&[u8]]) -> Digest32 {
    let mut hasher = Sha256::new();
    for part in parts {
        hasher.update(part);
    }
    Digest32::new(hasher.finalize().into())
}

pub fn custody_0_2_provider_id(public_key: &[u8; 32]) -> Digest32 {
    digest(&[CUSTODY_0_2_PROVIDER_ID_DOMAIN, public_key])
}

pub fn custody_0_2_manifest_id(payload: &[u8], signature: &[u8; 64]) -> Digest32 {
    digest(&[CUSTODY_0_2_MANIFEST_ID_DOMAIN, payload, signature])
}

fn encode_digest(e: &mut Encoder<Vec<u8>>, value: Digest32) {
    e.bytes(value.as_bytes()).expect("Vec write");
}
fn encode_optional_digest(e: &mut Encoder<Vec<u8>>, value: Option<Digest32>) {
    if let Some(value) = value {
        encode_digest(e, value);
    } else {
        e.null().expect("Vec write");
    }
}
fn valid_text(value: &str, max: usize) -> bool {
    (1..=max).contains(&value.len()) && value.bytes().all(|b| (0x20..=0x7e).contains(&b))
}
fn sorted_unique<T: Ord>(values: &[T]) -> bool {
    values.windows(2).all(|pair| pair[0] < pair[1])
}

fn validate_body(body: &Custody02Body) -> bool {
    match body {
        Custody02Body::AvailabilityRequest {
            byte_length,
            retention_duration_ms,
            replica_target,
            operator_diversity_target,
            maximum_resource_units,
            funding_kind,
            sponsor_or_contract,
            ..
        } => {
            (1..=10_485_760).contains(byte_length)
                && (1..=MAX_RETENTION_MS).contains(retention_duration_ms)
                && (1..=8).contains(replica_target)
                && (1..=*replica_target).contains(operator_diversity_target)
                && *maximum_resource_units <= MAX_SAFE_UINT
                && (matches!(funding_kind, Custody02FundingKind::Sponsor)
                    == sponsor_or_contract.is_some())
        }
        Custody02Body::CustodyReceipt {
            byte_length,
            retention_start_ms,
            retention_end_ms,
            service_class,
            operator_disclosure,
            upstream_disclosures,
            limitation,
            ..
        } => {
            (1..=10_485_760).contains(byte_length)
                && *retention_start_ms <= MAX_SAFE_UINT
                && *retention_end_ms <= MAX_SAFE_UINT
                && retention_start_ms < retention_end_ms
                && valid_text(service_class, 64)
                && valid_text(operator_disclosure, 256)
                && upstream_disclosures.len() <= 16
                && sorted_unique(upstream_disclosures)
                && upstream_disclosures.iter().all(|v| valid_text(v, 256))
                && limitation == CUSTODY_0_2_INDEPENDENCE_LIMITATION
        }
        Custody02Body::CustodyAudit {
            byte_length,
            outcome,
            observed_object_id,
            observed_byte_length,
            observed_at_ms,
            ..
        } => {
            (1..=10_485_760).contains(byte_length)
                && *observed_at_ms <= MAX_SAFE_UINT
                && match outcome {
                    Custody02AuditOutcome::Passed => {
                        observed_object_id.is_some() && observed_byte_length == byte_length
                    }
                    Custody02AuditOutcome::Failed => {
                        observed_object_id.is_none() && *observed_byte_length == 0
                    }
                }
        }
        Custody02Body::CustodyRelease { released_at_ms, .. } => *released_at_ms <= MAX_SAFE_UINT,
        Custody02Body::CustodyRepair {
            byte_length,
            repaired_at_ms,
            limitation,
            ..
        } => {
            (1..=10_485_760).contains(byte_length)
                && *repaired_at_ms <= MAX_SAFE_UINT
                && limitation == CUSTODY_0_2_INDEPENDENCE_LIMITATION
        }
    }
}

fn encode_texts(e: &mut Encoder<Vec<u8>>, values: &[String]) {
    e.array(values.len() as u64).expect("Vec write");
    for value in values {
        e.str(value).expect("Vec write");
    }
}

fn encode_body(body: &Custody02Body) -> Vec<u8> {
    let mut e = Encoder::new(Vec::new());
    match body {
        Custody02Body::AvailabilityRequest {
            request_nonce,
            object_kind,
            object_id,
            byte_length,
            retention_duration_ms,
            replica_target,
            operator_diversity_target,
            delivery_class,
            maximum_resource_units,
            funding_kind,
            sponsor_or_contract,
        } => {
            e.map(11).expect("Vec write");
            e.u8(0).unwrap().bytes(request_nonce).unwrap();
            e.u8(1).unwrap().u8(*object_kind as u8).unwrap();
            e.u8(2).unwrap();
            encode_digest(&mut e, *object_id);
            e.u8(3).unwrap().u64(*byte_length).unwrap();
            e.u8(4).unwrap().u64(*retention_duration_ms).unwrap();
            e.u8(5).unwrap().u8(*replica_target).unwrap();
            e.u8(6).unwrap().u8(*operator_diversity_target).unwrap();
            e.u8(7).unwrap().u8(*delivery_class as u8).unwrap();
            e.u8(8).unwrap().u64(*maximum_resource_units).unwrap();
            e.u8(9).unwrap().u8(*funding_kind as u8).unwrap();
            e.u8(10).unwrap();
            encode_optional_digest(&mut e, *sponsor_or_contract);
        }
        Custody02Body::CustodyReceipt {
            request_event_id,
            provider_id,
            manifest_id,
            object_kind,
            object_id,
            byte_length,
            retention_start_ms,
            retention_end_ms,
            service_class,
            operator_disclosure,
            upstream_disclosures,
            funding_reference,
            limitation,
        } => {
            e.map(13).unwrap();
            e.u8(0).unwrap();
            encode_digest(&mut e, *request_event_id);
            e.u8(1).unwrap();
            encode_digest(&mut e, *provider_id);
            e.u8(2).unwrap();
            encode_digest(&mut e, *manifest_id);
            e.u8(3).unwrap().u8(*object_kind as u8).unwrap();
            e.u8(4).unwrap();
            encode_digest(&mut e, *object_id);
            e.u8(5).unwrap().u64(*byte_length).unwrap();
            e.u8(6).unwrap().u64(*retention_start_ms).unwrap();
            e.u8(7).unwrap().u64(*retention_end_ms).unwrap();
            e.u8(8).unwrap().str(service_class).unwrap();
            e.u8(9).unwrap().str(operator_disclosure).unwrap();
            e.u8(10).unwrap();
            encode_texts(&mut e, upstream_disclosures);
            e.u8(11).unwrap();
            encode_optional_digest(&mut e, *funding_reference);
            e.u8(12).unwrap().str(limitation).unwrap();
        }
        Custody02Body::CustodyAudit {
            receipt_event_id,
            custodian_provider_id,
            auditor_provider_id,
            auditor_manifest_id,
            object_id,
            byte_length,
            challenge_nonce,
            outcome,
            observed_object_id,
            observed_byte_length,
            observed_at_ms,
        } => {
            e.map(11).unwrap();
            e.u8(0).unwrap();
            encode_digest(&mut e, *receipt_event_id);
            e.u8(1).unwrap();
            encode_digest(&mut e, *custodian_provider_id);
            e.u8(2).unwrap();
            encode_digest(&mut e, *auditor_provider_id);
            e.u8(3).unwrap();
            encode_digest(&mut e, *auditor_manifest_id);
            e.u8(4).unwrap();
            encode_digest(&mut e, *object_id);
            e.u8(5).unwrap().u64(*byte_length).unwrap();
            e.u8(6).unwrap().bytes(challenge_nonce).unwrap();
            e.u8(7).unwrap().u8(*outcome as u8).unwrap();
            e.u8(8).unwrap();
            encode_optional_digest(&mut e, *observed_object_id);
            e.u8(9).unwrap().u64(*observed_byte_length).unwrap();
            e.u8(10).unwrap().u64(*observed_at_ms).unwrap();
        }
        Custody02Body::CustodyRelease {
            receipt_event_id,
            provider_id,
            manifest_id,
            released_at_ms,
            reason,
        } => {
            e.map(5).unwrap();
            e.u8(0).unwrap();
            encode_digest(&mut e, *receipt_event_id);
            e.u8(1).unwrap();
            encode_digest(&mut e, *provider_id);
            e.u8(2).unwrap();
            encode_digest(&mut e, *manifest_id);
            e.u8(3).unwrap().u64(*released_at_ms).unwrap();
            e.u8(4).unwrap().u8(*reason as u8).unwrap();
        }
        Custody02Body::CustodyRepair {
            failed_audit_event_id,
            surviving_receipt_event_id,
            replacement_receipt_event_id,
            coordinator_provider_id,
            coordinator_manifest_id,
            object_id,
            byte_length,
            repaired_at_ms,
            limitation,
        } => {
            e.map(9).unwrap();
            e.u8(0).unwrap();
            encode_digest(&mut e, *failed_audit_event_id);
            e.u8(1).unwrap();
            encode_digest(&mut e, *surviving_receipt_event_id);
            e.u8(2).unwrap();
            encode_digest(&mut e, *replacement_receipt_event_id);
            e.u8(3).unwrap();
            encode_digest(&mut e, *coordinator_provider_id);
            e.u8(4).unwrap();
            encode_digest(&mut e, *coordinator_manifest_id);
            e.u8(5).unwrap();
            encode_digest(&mut e, *object_id);
            e.u8(6).unwrap().u64(*byte_length).unwrap();
            e.u8(7).unwrap().u64(*repaired_at_ms).unwrap();
            e.u8(8).unwrap().str(limitation).unwrap();
        }
    }
    e.into_writer()
}

fn encode_payload(draft: &Custody02Draft, body: &[u8]) -> Vec<u8> {
    let mut e = Encoder::new(Vec::new());
    e.map(14).unwrap();
    e.u8(0)
        .unwrap()
        .array(2)
        .unwrap()
        .u8(0)
        .unwrap()
        .u8(0)
        .unwrap();
    e.u8(1)
        .unwrap()
        .array(3)
        .unwrap()
        .str("ion.custody")
        .unwrap()
        .u8(0)
        .unwrap()
        .u8(2)
        .unwrap();
    e.u8(2).unwrap().str(draft.body.kind()).unwrap();
    e.u8(3).unwrap();
    encode_digest(&mut e, draft.issuer_identity);
    e.u8(4).unwrap();
    encode_digest(&mut e, draft.signing_key_ref);
    e.u8(5).unwrap().u64(draft.signer_sequence).unwrap();
    e.u8(6).unwrap();
    encode_optional_digest(&mut e, draft.signer_previous);
    e.u8(7).unwrap().null().unwrap();
    e.u8(8).unwrap().u64(draft.authored_at_ms).unwrap();
    e.u8(9).unwrap().bytes(body).unwrap();
    e.u8(10).unwrap().array(0).unwrap();
    e.u8(11)
        .unwrap()
        .array(draft.capability_proofs.len() as u64)
        .unwrap();
    for proof in &draft.capability_proofs {
        encode_digest(&mut e, *proof);
    }
    e.u8(12).unwrap().array(0).unwrap();
    e.u8(13).unwrap().array(0).unwrap();
    e.into_writer()
}

fn event_bytes(payload: &[u8], key: &SigningKey) -> Vec<u8> {
    let signature = key.sign(&signature_structure(payload)).to_bytes();
    let mut e = Encoder::new(Vec::new());
    e.tag(minicbor::data::Tag::new(18)).unwrap();
    e.array(4)
        .unwrap()
        .bytes(PROTECTED_ED25519)
        .unwrap()
        .map(0)
        .unwrap()
        .bytes(payload)
        .unwrap()
        .bytes(&signature)
        .unwrap();
    e.into_writer()
}

fn validate_draft(draft: &Custody02Draft) -> bool {
    draft.authored_at_ms <= MAX_SAFE_UINT
        && (draft.signer_sequence == 0) == draft.signer_previous.is_none()
        && sorted_unique(&draft.capability_proofs)
        && validate_body(&draft.body)
        && if matches!(draft.body, Custody02Body::AvailabilityRequest { .. }) {
            draft.capability_proofs.len() == 1
        } else {
            draft.capability_proofs.is_empty()
                && draft.signer_sequence > 0
                && draft.signer_previous.is_some()
        }
}

pub fn sign_custody_0_2_event(
    draft: &Custody02Draft,
    seed: &[u8; 32],
) -> Result<Custody02SignedEvent, Custody02BuildError> {
    if (draft.signer_sequence == 0) != draft.signer_previous.is_none() {
        return Err(Custody02BuildError::SignerLinkInvalid);
    }
    if !validate_draft(draft) {
        return Err(Custody02BuildError::ProfileInvalid);
    }
    let key = SigningKey::from_bytes(seed);
    if key_id(draft.issuer_identity, &key.verifying_key().to_bytes()) != draft.signing_key_ref {
        return Err(Custody02BuildError::SigningKeyMismatch);
    }
    let body = encode_body(&draft.body);
    if body.is_empty() || body.len() > MAX_BODY_BYTES {
        return Err(Custody02BuildError::EncodedBoundExceeded);
    }
    let payload = encode_payload(draft, &body);
    let bytes = event_bytes(&payload, &key);
    if bytes.len() > MAX_EVENT_BYTES {
        return Err(Custody02BuildError::EncodedBoundExceeded);
    }
    let parsed = parse_event(0, "self-verify", &bytes)
        .map_err(|_| Custody02BuildError::SelfVerificationFailed)?;
    if event_id_from_complete_bytes(&bytes) != Some(parsed.event_id) {
        return Err(Custody02BuildError::SelfVerificationFailed);
    }
    let sig_structure = signature_structure(&payload);
    let summary_id = digest(&[
        CUSTODY_0_2_SIGNING_SUMMARY_ID_DOMAIN,
        &body,
        &payload,
        &sig_structure,
    ]);
    Ok(Custody02SignedEvent {
        event_id: parsed.event_id,
        bytes,
        review: Custody02SigningReview {
            impact: u8::from(draft.body.is_high_impact()),
            profile: CUSTODY_0_2_PROFILE.to_owned(),
            kind: draft.body.kind().to_owned(),
            issuer_identity: draft.issuer_identity,
            signing_key_ref: draft.signing_key_ref,
            body_hex: hex::encode(body),
            payload_hex: hex::encode(&payload),
            signature_structure_hex: hex::encode(sig_structure),
            summary_id,
        },
    })
}

fn required_map<'a>(
    value: &'a Value<'a>,
    len: usize,
    max_key: u64,
) -> Result<&'a [(Value<'a>, Value<'a>)], ParseError> {
    let pairs = value
        .as_map()
        .filter(|pairs| pairs.len() == len)
        .ok_or(ParseError::Body)?;
    if pairs
        .iter()
        .any(|(key, _)| !matches!(key.as_u64(), Some(v) if v <= max_key))
        || (0..=max_key).any(|key| map_get_u64(pairs, key).is_none())
    {
        return Err(ParseError::Body);
    }
    Ok(pairs)
}
fn value_digest(value: &Value<'_>) -> Result<Digest32, ParseError> {
    value
        .as_bytes()
        .and_then(|v| <[u8; 32]>::try_from(v).ok())
        .map(Digest32::new)
        .ok_or(ParseError::Body)
}
fn optional_digest(value: &Value<'_>) -> Result<Option<Digest32>, ParseError> {
    if matches!(value, Value::Null) {
        Ok(None)
    } else {
        value_digest(value).map(Some)
    }
}
fn value_u64(fields: &[(Value<'_>, Value<'_>)], key: u64) -> Result<u64, ParseError> {
    map_get_u64(fields, key)
        .and_then(Value::as_u64)
        .filter(|v| *v <= MAX_SAFE_UINT)
        .ok_or(ParseError::Body)
}
fn value_text(
    fields: &[(Value<'_>, Value<'_>)],
    key: u64,
    max: usize,
) -> Result<String, ParseError> {
    map_get_u64(fields, key)
        .and_then(Value::as_text)
        .filter(|v| valid_text(v, max))
        .map(str::to_owned)
        .ok_or(ParseError::Body)
}
fn value_texts(value: &Value<'_>) -> Result<Vec<String>, ParseError> {
    let values = value
        .as_array()
        .filter(|v| v.len() <= 16)
        .ok_or(ParseError::Body)?;
    let result: Vec<_> = values
        .iter()
        .map(|v| {
            v.as_text()
                .filter(|s| valid_text(s, 256))
                .map(str::to_owned)
                .ok_or(ParseError::Body)
        })
        .collect::<Result<_, _>>()?;
    sorted_unique(&result)
        .then_some(result)
        .ok_or(ParseError::Body)
}

fn parse_body(kind: &str, value: &Value<'_>) -> Result<Custody02Body, ParseError> {
    let body = match kind {
        "availability.request" => {
            let f = required_map(value, 11, 10)?;
            Custody02Body::AvailabilityRequest {
                request_nonce: map_get_u64(f, 0)
                    .and_then(Value::as_bytes)
                    .and_then(|v| <[u8; 32]>::try_from(v).ok())
                    .ok_or(ParseError::Body)?,
                object_kind: Custody02ObjectKind::try_from(value_u64(f, 1)?)
                    .map_err(|_| ParseError::Body)?,
                object_id: value_digest(map_get_u64(f, 2).ok_or(ParseError::Body)?)?,
                byte_length: value_u64(f, 3)?,
                retention_duration_ms: value_u64(f, 4)?,
                replica_target: u8::try_from(value_u64(f, 5)?).map_err(|_| ParseError::Body)?,
                operator_diversity_target: u8::try_from(value_u64(f, 6)?)
                    .map_err(|_| ParseError::Body)?,
                delivery_class: Custody02DeliveryClass::try_from(value_u64(f, 7)?)
                    .map_err(|_| ParseError::Body)?,
                maximum_resource_units: value_u64(f, 8)?,
                funding_kind: Custody02FundingKind::try_from(value_u64(f, 9)?)
                    .map_err(|_| ParseError::Body)?,
                sponsor_or_contract: optional_digest(map_get_u64(f, 10).ok_or(ParseError::Body)?)?,
            }
        }
        "custody.receipt" => {
            let f = required_map(value, 13, 12)?;
            Custody02Body::CustodyReceipt {
                request_event_id: value_digest(map_get_u64(f, 0).ok_or(ParseError::Body)?)?,
                provider_id: value_digest(map_get_u64(f, 1).ok_or(ParseError::Body)?)?,
                manifest_id: value_digest(map_get_u64(f, 2).ok_or(ParseError::Body)?)?,
                object_kind: Custody02ObjectKind::try_from(value_u64(f, 3)?)
                    .map_err(|_| ParseError::Body)?,
                object_id: value_digest(map_get_u64(f, 4).ok_or(ParseError::Body)?)?,
                byte_length: value_u64(f, 5)?,
                retention_start_ms: value_u64(f, 6)?,
                retention_end_ms: value_u64(f, 7)?,
                service_class: value_text(f, 8, 64)?,
                operator_disclosure: value_text(f, 9, 256)?,
                upstream_disclosures: value_texts(map_get_u64(f, 10).ok_or(ParseError::Body)?)?,
                funding_reference: optional_digest(map_get_u64(f, 11).ok_or(ParseError::Body)?)?,
                limitation: value_text(f, 12, 256)?,
            }
        }
        "custody.audit" => {
            let f = required_map(value, 11, 10)?;
            Custody02Body::CustodyAudit {
                receipt_event_id: value_digest(map_get_u64(f, 0).ok_or(ParseError::Body)?)?,
                custodian_provider_id: value_digest(map_get_u64(f, 1).ok_or(ParseError::Body)?)?,
                auditor_provider_id: value_digest(map_get_u64(f, 2).ok_or(ParseError::Body)?)?,
                auditor_manifest_id: value_digest(map_get_u64(f, 3).ok_or(ParseError::Body)?)?,
                object_id: value_digest(map_get_u64(f, 4).ok_or(ParseError::Body)?)?,
                byte_length: value_u64(f, 5)?,
                challenge_nonce: map_get_u64(f, 6)
                    .and_then(Value::as_bytes)
                    .and_then(|v| <[u8; 32]>::try_from(v).ok())
                    .ok_or(ParseError::Body)?,
                outcome: Custody02AuditOutcome::try_from(value_u64(f, 7)?)
                    .map_err(|_| ParseError::Body)?,
                observed_object_id: optional_digest(map_get_u64(f, 8).ok_or(ParseError::Body)?)?,
                observed_byte_length: value_u64(f, 9)?,
                observed_at_ms: value_u64(f, 10)?,
            }
        }
        "custody.release" => {
            let f = required_map(value, 5, 4)?;
            Custody02Body::CustodyRelease {
                receipt_event_id: value_digest(map_get_u64(f, 0).ok_or(ParseError::Body)?)?,
                provider_id: value_digest(map_get_u64(f, 1).ok_or(ParseError::Body)?)?,
                manifest_id: value_digest(map_get_u64(f, 2).ok_or(ParseError::Body)?)?,
                released_at_ms: value_u64(f, 3)?,
                reason: Custody02ReleaseReason::try_from(value_u64(f, 4)?)
                    .map_err(|_| ParseError::Body)?,
            }
        }
        "custody.repair" => {
            let f = required_map(value, 9, 8)?;
            Custody02Body::CustodyRepair {
                failed_audit_event_id: value_digest(map_get_u64(f, 0).ok_or(ParseError::Body)?)?,
                surviving_receipt_event_id: value_digest(
                    map_get_u64(f, 1).ok_or(ParseError::Body)?,
                )?,
                replacement_receipt_event_id: value_digest(
                    map_get_u64(f, 2).ok_or(ParseError::Body)?,
                )?,
                coordinator_provider_id: value_digest(map_get_u64(f, 3).ok_or(ParseError::Body)?)?,
                coordinator_manifest_id: value_digest(map_get_u64(f, 4).ok_or(ParseError::Body)?)?,
                object_id: value_digest(map_get_u64(f, 5).ok_or(ParseError::Body)?)?,
                byte_length: value_u64(f, 6)?,
                repaired_at_ms: value_u64(f, 7)?,
                limitation: value_text(f, 8, 256)?,
            }
        }
        _ => return Err(ParseError::Profile),
    };
    validate_body(&body).then_some(body).ok_or(ParseError::Body)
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
        .filter(|v| v.len() == 4)
        .ok_or(ParseError::Envelope)?;
    if envelope[0].as_bytes() != Some(PROTECTED_ED25519)
        || !envelope[1].as_map().is_some_and(<[_]>::is_empty)
    {
        return Err(ParseError::Envelope);
    }
    let payload_bytes = envelope[2]
        .as_bytes()
        .filter(|v| !v.is_empty() && v.len() <= 61_440)
        .ok_or(ParseError::Envelope)?;
    let signature = envelope[3]
        .as_bytes()
        .and_then(|v| <[u8; 64]>::try_from(v).ok())
        .ok_or(ParseError::Envelope)?;
    let payload = decode_canonical_with_budget(payload_bytes, 2, Limits::payload(), &mut budget)
        .map_err(|_| ParseError::Envelope)?;
    let f = required_map(&payload, 14, 13).map_err(|_| ParseError::Profile)?;
    let wire = map_get_u64(f, 0)
        .and_then(Value::as_array)
        .filter(|v| v.len() == 2)
        .ok_or(ParseError::Profile)?;
    let profile = map_get_u64(f, 1)
        .and_then(Value::as_array)
        .filter(|v| v.len() == 3)
        .ok_or(ParseError::Profile)?;
    if wire[0].as_u64() != Some(0)
        || wire[1].as_u64() != Some(0)
        || profile[0].as_text() != Some("ion.custody")
        || profile[1].as_u64() != Some(0)
        || profile[2].as_u64() != Some(2)
    {
        return Err(ParseError::Profile);
    }
    let kind = map_get_u64(f, 2)
        .and_then(Value::as_text)
        .ok_or(ParseError::Profile)?;
    let issuer_identity = value_digest(map_get_u64(f, 3).ok_or(ParseError::Profile)?)
        .map_err(|_| ParseError::Profile)?;
    let signing_key_ref = value_digest(map_get_u64(f, 4).ok_or(ParseError::Profile)?)
        .map_err(|_| ParseError::Profile)?;
    let signer_sequence = map_get_u64(f, 5)
        .and_then(Value::as_u64)
        .filter(|v| *v <= MAX_SAFE_UINT)
        .ok_or(ParseError::Profile)?;
    let signer_previous = optional_digest(map_get_u64(f, 6).ok_or(ParseError::Profile)?)
        .map_err(|_| ParseError::Profile)?;
    if (signer_sequence == 0) != signer_previous.is_none()
        || !matches!(map_get_u64(f, 7), Some(Value::Null))
    {
        return Err(ParseError::Profile);
    }
    let authored_at_ms = map_get_u64(f, 8)
        .and_then(Value::as_u64)
        .filter(|v| *v <= MAX_SAFE_UINT)
        .ok_or(ParseError::Profile)?;
    let body_bytes = map_get_u64(f, 9)
        .and_then(Value::as_bytes)
        .filter(|v| !v.is_empty() && v.len() <= MAX_BODY_BYTES)
        .ok_or(ParseError::Profile)?;
    let body_value = decode_canonical_with_budget(body_bytes, 3, Limits::ion_value(), &mut budget)
        .map_err(|_| ParseError::Body)?;
    for key in [10, 12, 13] {
        if !map_get_u64(f, key)
            .and_then(Value::as_array)
            .is_some_and(<[_]>::is_empty)
        {
            return Err(ParseError::Profile);
        }
    }
    let capability_proofs: Vec<_> = map_get_u64(f, 11)
        .and_then(Value::as_array)
        .ok_or(ParseError::Profile)?
        .iter()
        .map(value_digest)
        .collect::<Result<_, _>>()
        .map_err(|_| ParseError::Profile)?;
    let body = parse_body(kind, &body_value)?;
    let shape = Custody02Draft {
        issuer_identity,
        signing_key_ref,
        signer_sequence,
        signer_previous,
        authored_at_ms,
        capability_proofs: capability_proofs.clone(),
        body: body.clone(),
    };
    if !validate_draft(&shape) {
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
        capability_proofs,
        body,
    })
}

pub(crate) fn inspect_custody_profile_references(
    input_label: &str,
    bytes: &[u8],
) -> Option<crate::ProfileReferenceInspection> {
    let event = parse_event(0, input_label, bytes).ok()?;
    let kind = event.body.kind().to_owned();
    let mut inspection = crate::references::inspection_base(crate::references::InspectionBase {
        input_label,
        event_id: event.event_id,
        profile: CUSTODY_0_2_PROFILE,
        kind,
        issuer_identity_id: Some(event.issuer_identity),
        signing_key_id: Some(event.signing_key_ref),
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
    let mut object =
        |kind: crate::ProfileObjectReferenceKind, object_id: Digest32, byte_length: u64| {
            inspection.object_refs.push(crate::ProfileObjectReference {
                relation: "custodied_object".to_owned(),
                object_kind: kind,
                object_id,
                byte_length: Some(byte_length),
            });
        };
    match event.body {
        Custody02Body::AvailabilityRequest {
            request_nonce,
            object_kind,
            object_id,
            byte_length,
            sponsor_or_contract,
            ..
        } => {
            if object_kind == Custody02ObjectKind::Event {
                semantic("requested_event_object", object_id);
            }
            object(
                match object_kind {
                    Custody02ObjectKind::Event => crate::ProfileObjectReferenceKind::Event,
                    Custody02ObjectKind::Blob => crate::ProfileObjectReferenceKind::Blob,
                },
                object_id,
                byte_length,
            );
            inspection
                .opaque_digest_refs
                .push(crate::ProfileOpaqueDigestReference {
                    relation: "request_nonce".to_owned(),
                    digest: Digest32::new(request_nonce),
                });
            if let Some(digest) = sponsor_or_contract {
                inspection
                    .opaque_digest_refs
                    .push(crate::ProfileOpaqueDigestReference {
                        relation: "sponsor_or_contract".to_owned(),
                        digest,
                    });
            }
        }
        Custody02Body::CustodyReceipt {
            request_event_id,
            provider_id,
            manifest_id,
            object_kind,
            object_id,
            byte_length,
            funding_reference,
            ..
        } => {
            semantic("availability_request", request_event_id);
            object(
                match object_kind {
                    Custody02ObjectKind::Event => crate::ProfileObjectReferenceKind::Event,
                    Custody02ObjectKind::Blob => crate::ProfileObjectReferenceKind::Blob,
                },
                object_id,
                byte_length,
            );
            inspection
                .provider_refs
                .push(crate::ProfileProviderReference {
                    relation: "receipt_provider".to_owned(),
                    provider_id,
                    manifest_id: Some(manifest_id),
                });
            if let Some(digest) = funding_reference {
                inspection
                    .opaque_digest_refs
                    .push(crate::ProfileOpaqueDigestReference {
                        relation: "funding_reference".to_owned(),
                        digest,
                    });
            }
        }
        Custody02Body::CustodyAudit {
            receipt_event_id,
            custodian_provider_id,
            auditor_provider_id,
            auditor_manifest_id,
            object_id,
            byte_length,
            challenge_nonce,
            ..
        } => {
            semantic("audited_receipt", receipt_event_id);
            object(
                crate::ProfileObjectReferenceKind::DependencyTyped,
                object_id,
                byte_length,
            );
            inspection.provider_refs.extend([
                crate::ProfileProviderReference {
                    relation: "audited_custodian".to_owned(),
                    provider_id: custodian_provider_id,
                    manifest_id: None,
                },
                crate::ProfileProviderReference {
                    relation: "auditor_provider".to_owned(),
                    provider_id: auditor_provider_id,
                    manifest_id: Some(auditor_manifest_id),
                },
            ]);
            inspection
                .opaque_digest_refs
                .push(crate::ProfileOpaqueDigestReference {
                    relation: "challenge_nonce".to_owned(),
                    digest: Digest32::new(challenge_nonce),
                });
        }
        Custody02Body::CustodyRelease {
            receipt_event_id,
            provider_id,
            manifest_id,
            ..
        } => {
            semantic("released_receipt", receipt_event_id);
            inspection
                .provider_refs
                .push(crate::ProfileProviderReference {
                    relation: "release_provider".to_owned(),
                    provider_id,
                    manifest_id: Some(manifest_id),
                });
        }
        Custody02Body::CustodyRepair {
            failed_audit_event_id,
            surviving_receipt_event_id,
            replacement_receipt_event_id,
            coordinator_provider_id,
            coordinator_manifest_id,
            object_id,
            byte_length,
            ..
        } => {
            semantic("failed_audit", failed_audit_event_id);
            semantic("replacement_receipt", replacement_receipt_event_id);
            semantic("surviving_receipt", surviving_receipt_event_id);
            object(
                crate::ProfileObjectReferenceKind::DependencyTyped,
                object_id,
                byte_length,
            );
            inspection
                .provider_refs
                .push(crate::ProfileProviderReference {
                    relation: "repair_coordinator".to_owned(),
                    provider_id: coordinator_provider_id,
                    manifest_id: Some(coordinator_manifest_id),
                });
        }
    }
    Some(inspection)
}

fn verify_provider_evidence(
    input: &Custody02ProviderBindingEvidence<'_>,
) -> Option<ProviderBinding> {
    if input.signed_manifest_payload.is_empty()
        || input.signed_manifest_payload.len() > MAX_MANIFEST_PAYLOAD_BYTES
    {
        return None;
    }
    let key = VerifyingKey::from_bytes(&input.public_key).ok()?;
    let sig = ed25519_dalek::Signature::from_bytes(&input.manifest_signature);
    let mut signed = Vec::with_capacity(
        CUSTODY_0_2_MANIFEST_SIGNATURE_DOMAIN.len() + input.signed_manifest_payload.len(),
    );
    signed.extend_from_slice(CUSTODY_0_2_MANIFEST_SIGNATURE_DOMAIN);
    signed.extend_from_slice(input.signed_manifest_payload);
    key.verify_strict(&signed, &sig).ok()?;
    let provider_id = custody_0_2_provider_id(&input.public_key);
    // This is the minimal profile-side binding check, not a replacement for
    // Gate 9's exact closed-shape verifier. Critical member names must occur
    // exactly once in the signed bytes; JSON values in those members then bind
    // the schema, key, derived ProviderId, capability, and profile.
    for member in [
        b"\"manifest_schema\"".as_slice(),
        b"\"provider_id\"".as_slice(),
        b"\"provider_public_key_hex\"".as_slice(),
        b"\"capabilities\"".as_slice(),
        b"\"supported_profiles\"".as_slice(),
    ] {
        if input
            .signed_manifest_payload
            .windows(member.len())
            .filter(|window| *window == member)
            .count()
            != 1
        {
            return None;
        }
    }
    let manifest: serde_json::Value = serde_json::from_slice(input.signed_manifest_payload).ok()?;
    let object = manifest.as_object()?;
    if object.get("manifest_schema")?.as_str()? != "ion.provider-manifest@0.2"
        || object.get("provider_id")?.as_str()? != provider_id.to_string()
        || object.get("provider_public_key_hex")?.as_str()? != hex::encode(input.public_key)
        || !object
            .get("capabilities")?
            .as_array()?
            .iter()
            .any(|value| value.as_str() == Some("custody"))
        || !object
            .get("supported_profiles")?
            .as_array()?
            .iter()
            .any(|value| value.as_str() == Some(CUSTODY_0_2_PROFILE))
    {
        return None;
    }
    let genesis_event_id = provider_genesis_id(input.identity_genesis_bytes, &input.public_key)?;
    Some(ProviderBinding {
        provider_id,
        manifest_id: custody_0_2_manifest_id(
            input.signed_manifest_payload,
            &input.manifest_signature,
        ),
        public_key: input.public_key,
        service_identity_id: identity_id_from_genesis(genesis_event_id),
        genesis_event_id,
    })
}

fn provider_genesis_id(bytes: &[u8], public_key: &[u8; 32]) -> Option<Digest32> {
    if bytes.is_empty() || bytes.len() > MAX_EVENT_BYTES {
        return None;
    }
    let mut budget = Budget::default();
    let outer = decode_canonical_with_budget(bytes, 0, Limits::envelope(), &mut budget).ok()?;
    let Value::Tag(18, tagged) = outer else {
        return None;
    };
    let envelope = tagged.as_array().filter(|values| values.len() == 4)?;
    if envelope[0].as_bytes() != Some(PROTECTED_ED25519)
        || !envelope[1].as_map().is_some_and(<[_]>::is_empty)
    {
        return None;
    }
    let payload_bytes = envelope[2].as_bytes()?;
    let signature: [u8; 64] = envelope[3].as_bytes()?.try_into().ok()?;
    VerifyingKey::from_bytes(public_key)
        .ok()?
        .verify_strict(
            &signature_structure(payload_bytes),
            &ed25519_dalek::Signature::from_bytes(&signature),
        )
        .ok()?;
    let payload =
        decode_canonical_with_budget(payload_bytes, 2, Limits::payload(), &mut budget).ok()?;
    let fields = required_map(&payload, 14, 13).ok()?;
    let profile = map_get_u64(fields, 1)?
        .as_array()
        .filter(|value| value.len() == 3)?;
    if profile[0].as_text() != Some("ion.core")
        || profile[1].as_u64() != Some(0)
        || profile[2].as_u64() != Some(0)
        || map_get_u64(fields, 2)?.as_text() != Some("identity.genesis")
        || !matches!(map_get_u64(fields, 3), Some(Value::Null))
        || !matches!(map_get_u64(fields, 4), Some(Value::Null))
        || map_get_u64(fields, 5)?.as_u64() != Some(0)
        || !matches!(map_get_u64(fields, 6), Some(Value::Null))
        || !matches!(map_get_u64(fields, 7), Some(Value::Null))
    {
        return None;
    }
    let body_bytes = map_get_u64(fields, 9)?.as_bytes()?;
    let body =
        decode_canonical_with_budget(body_bytes, 3, Limits::ion_value(), &mut budget).ok()?;
    let body_fields = required_map(&body, 2, 1).ok()?;
    let descriptor = map_get_u64(body_fields, 0)?
        .as_map()
        .filter(|v| v.len() == 4)?;
    let descriptor_value = |wanted: i64| {
        descriptor
            .iter()
            .find_map(|(key, value)| (key.as_i64() == Some(wanted)).then_some(value))
    };
    if descriptor_value(1).and_then(Value::as_u64) != Some(1)
        || descriptor_value(3).and_then(Value::as_i64) != Some(-8)
        || descriptor_value(-1).and_then(Value::as_u64) != Some(6)
        || descriptor_value(-2).and_then(Value::as_bytes) != Some(public_key.as_slice())
    {
        return None;
    }
    let nonce: [u8; 32] = map_get_u64(body_fields, 1)?.as_bytes()?.try_into().ok()?;
    let expected_nonce = digest(&[CUSTODY_0_2_PROVIDER_IDENTITY_NONCE_DOMAIN, public_key]);
    if nonce != *expected_nonce.as_bytes() {
        return None;
    }
    event_id_from_complete_bytes(bytes)
}

fn device_for(
    core: &Core01Reconstruction,
    identity: Digest32,
    key: Digest32,
    proof: Digest32,
) -> Option<&Core01DeviceProjection> {
    core.identities
        .iter()
        .find(|v| v.identity_id == identity)?
        .devices
        .iter()
        .find(|v| v.key_id == key && v.delegation_event_id == proof)
}
fn request_device_valid(device: &Core01DeviceProjection) -> bool {
    device.authoritative
        && device.authority_status == Core01SubjectStatus::Settled
        && !device.revoked
        && device.expires_at_ms.is_none()
        && device.scope.is_none()
        && device.permitted_kinds == ["availability.request".to_owned()]
}
fn verify_signature(event: &ParsedEvent<'_>, public_key: &[u8; 32]) -> bool {
    VerifyingKey::from_bytes(public_key).is_ok_and(|key| {
        key.verify_strict(
            &signature_structure(event.payload_bytes),
            &ed25519_dalek::Signature::from_bytes(&event.signature),
        )
        .is_ok()
    })
}
fn provider_root_valid(
    core: &Core01Reconstruction,
    binding: &ProviderBinding,
    event: &ParsedEvent<'_>,
) -> Result<(), Core01SubjectStatus> {
    if binding.service_identity_id != event.issuer_identity {
        return Err(Core01SubjectStatus::Unverified);
    }
    let identity = core
        .identities
        .iter()
        .find(|v| v.identity_id == event.issuer_identity)
        .ok_or(Core01SubjectStatus::Absent)?;
    if identity.status != Core01SubjectStatus::Settled {
        return Err(identity.status);
    }
    let root = identity
        .roots
        .iter()
        .find(|r| r.current && r.key_id == event.signing_key_ref)
        .ok_or(Core01SubjectStatus::Unverified)?;
    if identity.roots.len() != 1
        || identity.current_root_key_id != Some(event.signing_key_ref)
        || identity.genesis_event_id != binding.genesis_event_id
        || root.authority_event != binding.genesis_event_id
        || root.public_key != binding.public_key
        || core.event_results.iter().any(|result| {
            result.authoritative
                && result.disposition == Disposition::AcceptAuthorityWithinScope
                && result.identity_id == Some(binding.service_identity_id)
                && result.signing_key_ref == Some(event.signing_key_ref)
                && result.event_id != Some(binding.genesis_event_id)
        })
    {
        return Err(Core01SubjectStatus::Unverified);
    }
    Ok(())
}

fn base_result(event: &ParsedEvent<'_>) -> Custody02EventResult {
    Custody02EventResult {
        input_label: event.label.clone(),
        event_id: Some(event.event_id),
        identity_id: Some(event.issuer_identity),
        signing_key_ref: Some(event.signing_key_ref),
        signer_sequence: Some(event.signer_sequence),
        signer_previous: event.signer_previous,
        kind: Some(event.body.kind().to_owned()),
        status: Core01SubjectStatus::Unverified,
        authoritative: false,
        disposition: Disposition::Reject,
        reason: Custody02Reason::InvalidEvent,
        missing_dependencies: Vec::new(),
    }
}
fn invalid_result(label: &str) -> Custody02EventResult {
    Custody02EventResult {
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
        kind: None,
        status: Core01SubjectStatus::Unverified,
        authoritative: false,
        disposition: Disposition::Reject,
        reason: Custody02Reason::InvalidEvent,
        missing_dependencies: Vec::new(),
    }
}
fn apply(result: &mut Custody02EventResult) {
    result.status = Core01SubjectStatus::Settled;
    result.authoritative = true;
    result.disposition = Disposition::AcceptAuthorityWithinScope;
    result.reason = Custody02Reason::Applied;
    result.missing_dependencies.clear()
}
fn pending(result: &mut Custody02EventResult, reason: Custody02Reason, mut missing: Vec<Digest32>) {
    missing.sort();
    missing.dedup();
    result.status = Core01SubjectStatus::Unverified;
    result.authoritative = false;
    result.disposition = Disposition::PreservePendingEvidence;
    result.reason = reason;
    result.missing_dependencies = missing
}
fn conflict(result: &mut Custody02EventResult, reason: Custody02Reason) {
    result.status = Core01SubjectStatus::Conflicting;
    result.authoritative = false;
    result.disposition = Disposition::PreserveConflict;
    result.reason = reason
}
fn without_authority(result: &mut Custody02EventResult, reason: Custody02Reason) {
    result.status = Core01SubjectStatus::Unverified;
    result.authoritative = false;
    result.disposition = Disposition::AcceptWithoutAuthority;
    result.reason = reason
}

fn chain_contains(
    ancestor: Digest32,
    mut cursor: Digest32,
    identity: Digest32,
    key: Digest32,
    chains: &BTreeMap<Digest32, ChainFact>,
) -> bool {
    let mut seen = BTreeSet::new();
    loop {
        if !seen.insert(cursor) {
            return false;
        }
        if cursor == ancestor {
            return true;
        }
        let Some(fact) = chains.get(&cursor) else {
            return false;
        };
        if fact.identity_id != identity || fact.key_id != key {
            return false;
        }
        let Some(previous) = fact.previous else {
            return false;
        };
        cursor = previous
    }
}
fn signer_heads(
    identity: Digest32,
    key: Digest32,
    chains: &BTreeMap<Digest32, ChainFact>,
) -> Vec<Digest32> {
    let ids: Vec<_> = chains
        .iter()
        .filter_map(|(id, f)| (f.identity_id == identity && f.key_id == key).then_some(*id))
        .collect();
    ids.iter()
        .copied()
        .filter(|candidate| {
            !ids.iter().any(|other| {
                other != candidate && chain_contains(*candidate, *other, identity, key, chains)
            })
        })
        .collect()
}

fn event_on_settled_chain(
    event: &ParsedEvent<'_>,
    chains: &BTreeMap<Digest32, ChainFact>,
    conflicting: &BTreeSet<(Digest32, Digest32)>,
) -> bool {
    if conflicting.contains(&(event.issuer_identity, event.signing_key_ref)) {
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

/// Reconstructs custody claims from exact permanent-envelope bytes, raw Core
/// authority evidence, and exact signed provider-binding evidence. The reducer
/// performs the custody-critical checks documented above. `authoritative`
/// means only that the bound issuer was authorised to make the attributable
/// profile claim; full provider-manifest conformance remains a separate Gate 9
/// result.
pub fn reconstruct_custody_0_2(
    evidence: &[Custody02Evidence<'_>],
    core_evidence: &[Core01Evidence<'_>],
    provider_evidence: &[Custody02ProviderBindingEvidence<'_>],
) -> Result<Custody02Reconstruction, Custody02ReconstructionError> {
    if evidence.len() > MAX_EVENTS {
        return Err(Custody02ReconstructionError::EventCountBoundExceeded);
    }
    if provider_evidence.len() > MAX_PROVIDER_BINDINGS {
        return Err(Custody02ReconstructionError::ProviderBindingBoundExceeded);
    }
    let total = evidence
        .iter()
        .try_fold(0usize, |sum, v| sum.checked_add(v.bytes.len()));
    if total.is_none_or(|v| v > MAX_AGGREGATE_BYTES) {
        return Err(Custody02ReconstructionError::AggregateByteBoundExceeded);
    }
    let core = reconstruct_core_0_1(core_evidence, &[], &[])
        .map_err(|_| Custody02ReconstructionError::CoreEvidenceBoundExceeded)?;
    let mut bindings: BTreeMap<(Digest32, Digest32), ProviderBinding> = BTreeMap::new();
    let mut conflicting_bindings = BTreeSet::new();
    for binding in provider_evidence
        .iter()
        .filter_map(verify_provider_evidence)
    {
        let key = (binding.provider_id, binding.manifest_id);
        if conflicting_bindings.contains(&key) {
            continue;
        }
        match bindings.get(&key) {
            Some(existing)
                if existing.service_identity_id != binding.service_identity_id
                    || existing.genesis_event_id != binding.genesis_event_id =>
            {
                bindings.remove(&key);
                conflicting_bindings.insert(key);
            }
            Some(_) => {}
            None => {
                bindings.insert(key, binding);
            }
        }
    }

    let mut parsed = Vec::new();
    let mut seen = BTreeSet::new();
    let mut results: Vec<Option<Custody02EventResult>> = vec![None; evidence.len()];
    for (index, input) in evidence.iter().enumerate() {
        match parse_event(index, input.label, input.bytes) {
            Ok(event) if seen.insert(event.event_id) => parsed.push(event),
            Ok(event) => {
                let mut r = base_result(&event);
                r.status = Core01SubjectStatus::Settled;
                r.disposition = Disposition::PreservePendingEvidence;
                r.reason = Custody02Reason::DuplicateBytes;
                results[index] = Some(r)
            }
            Err(_) => results[index] = Some(invalid_result(input.label)),
        }
    }

    let mut authenticated = Vec::new();
    let mut chains = BTreeMap::new();
    for event in parsed {
        let mut result = base_result(&event);
        match &event.body {
            Custody02Body::AvailabilityRequest { .. } => {
                let proof = event.capability_proofs[0];
                let Some(device) =
                    device_for(&core, event.issuer_identity, event.signing_key_ref, proof)
                else {
                    pending(
                        &mut result,
                        Custody02Reason::CoreAuthorityMissing,
                        vec![proof],
                    );
                    results[event.input_index] = Some(result);
                    continue;
                };
                if !verify_signature(&event, &device.public_key) {
                    results[event.input_index] = Some(result);
                    continue;
                }
                if device.revoked {
                    without_authority(&mut result, Custody02Reason::CoreAuthorityRevoked);
                    results[event.input_index] = Some(result);
                    continue;
                }
                if !request_device_valid(device) {
                    if device.authority_status == Core01SubjectStatus::Conflicting {
                        conflict(&mut result, Custody02Reason::CoreAuthorityMissing)
                    } else {
                        without_authority(&mut result, Custody02Reason::CoreAuthorityMissing)
                    }
                    results[event.input_index] = Some(result);
                    continue;
                }
                authenticated.push(event);
            }
            _ => {
                let (provider_id, manifest_id) =
                    event.body.provider_binding().expect("provider event");
                if conflicting_bindings.contains(&(provider_id, manifest_id)) {
                    conflict(&mut result, Custody02Reason::ProviderBindingMismatch);
                    results[event.input_index] = Some(result);
                    continue;
                }
                let Some(binding) = bindings.get(&(provider_id, manifest_id)) else {
                    pending(
                        &mut result,
                        Custody02Reason::ProviderBindingMissing,
                        vec![manifest_id],
                    );
                    results[event.input_index] = Some(result);
                    continue;
                };
                if !verify_signature(&event, &binding.public_key) {
                    results[event.input_index] = Some(result);
                    continue;
                }
                match provider_root_valid(&core, binding, &event) {
                    Ok(()) => {
                        chains.entry(binding.genesis_event_id).or_insert(ChainFact {
                            identity_id: binding.service_identity_id,
                            key_id: event.signing_key_ref,
                            sequence: 0,
                            previous: None,
                        });
                        authenticated.push(event);
                    }
                    Err(Core01SubjectStatus::Absent) => {
                        pending(
                            &mut result,
                            Custody02Reason::CoreAuthorityMissing,
                            vec![binding.genesis_event_id],
                        );
                        results[event.input_index] = Some(result)
                    }
                    Err(Core01SubjectStatus::Conflicting) => {
                        conflict(&mut result, Custody02Reason::ProviderBindingMismatch);
                        results[event.input_index] = Some(result)
                    }
                    Err(_) => {
                        without_authority(&mut result, Custody02Reason::ProviderBindingMismatch);
                        results[event.input_index] = Some(result)
                    }
                }
            }
        }
    }

    let by_id: BTreeMap<_, _> = authenticated.iter().map(|v| (v.event_id, v)).collect();
    let mut pending_positions: BTreeSet<_> = (0..authenticated.len()).collect();
    loop {
        let mut progressed = false;
        for position in pending_positions.clone() {
            let event = &authenticated[position];
            let valid = match event.signer_previous {
                None => event.signer_sequence == 0,
                Some(previous) => chains.get(&previous).is_some_and(|f| {
                    f.identity_id == event.issuer_identity
                        && f.key_id == event.signing_key_ref
                        && f.sequence.checked_add(1) == Some(event.signer_sequence)
                }),
            };
            if valid {
                chains.insert(
                    event.event_id,
                    ChainFact {
                        identity_id: event.issuer_identity,
                        key_id: event.signing_key_ref,
                        sequence: event.signer_sequence,
                        previous: event.signer_previous,
                    },
                );
                pending_positions.remove(&position);
                progressed = true
            } else if event.signer_previous.is_some_and(|previous| {
                chains.get(&previous).is_some_and(|f| {
                    f.identity_id != event.issuer_identity
                        || f.key_id != event.signing_key_ref
                        || f.sequence.checked_add(1) != Some(event.signer_sequence)
                })
            }) {
                results[event.input_index] = Some(base_result(event));
                pending_positions.remove(&position);
                progressed = true
            }
        }
        if !progressed {
            break;
        }
    }
    for position in pending_positions {
        let event = &authenticated[position];
        let mut result = base_result(event);
        if event
            .signer_previous
            .is_some_and(|id| by_id.contains_key(&id))
        {
            result.reason = Custody02Reason::InvalidEvent
        } else {
            pending(
                &mut result,
                Custody02Reason::SignerPredecessorMissing,
                event.signer_previous.into_iter().collect(),
            )
        }
        results[event.input_index] = Some(result)
    }
    let signer_keys: BTreeSet<_> = chains.values().map(|f| (f.identity_id, f.key_id)).collect();
    let conflicting: BTreeSet<_> = signer_keys
        .into_iter()
        .filter(|(identity, key)| signer_heads(*identity, *key, &chains).len() > 1)
        .collect();

    let mut requests_by_id = BTreeMap::new();
    let mut requests = Vec::new();
    for event in &authenticated {
        let Custody02Body::AvailabilityRequest {
            object_kind,
            object_id,
            byte_length,
            retention_duration_ms,
            replica_target,
            operator_diversity_target,
            delivery_class,
            maximum_resource_units,
            funding_kind,
            sponsor_or_contract,
            ..
        } = event.body
        else {
            continue;
        };
        if results[event.input_index].is_some() {
            continue;
        }
        let mut result = base_result(event);
        if event_on_settled_chain(event, &chains, &conflicting) {
            apply(&mut result);
            requests_by_id.insert(event.event_id, event);
            requests.push(Custody02RequestProjection {
                event_id: event.event_id,
                requester_identity: event.issuer_identity,
                object_kind,
                object_id,
                byte_length,
                retention_duration_ms,
                replica_target,
                operator_diversity_target,
                delivery_class,
                maximum_resource_units,
                funding_kind,
                sponsor_or_contract,
            });
        } else {
            conflict(&mut result, Custody02Reason::SignerChainConflict)
        }
        results[event.input_index] = Some(result)
    }

    let mut receipts_by_id = BTreeMap::new();
    let mut receipts_map = BTreeMap::new();
    for event in &authenticated {
        let Custody02Body::CustodyReceipt {
            request_event_id,
            provider_id,
            manifest_id,
            object_kind,
            object_id,
            byte_length,
            retention_start_ms,
            retention_end_ms,
            ref operator_disclosure,
            ref upstream_disclosures,
            funding_reference,
            ..
        } = event.body
        else {
            continue;
        };
        if results[event.input_index].is_some() {
            continue;
        }
        let mut result = base_result(event);
        let Some(request) = requests_by_id.get(&request_event_id) else {
            if let Some(dependency) = by_id.get(&request_event_id) {
                if results[dependency.input_index]
                    .as_ref()
                    .is_some_and(|value| value.status == Core01SubjectStatus::Conflicting)
                {
                    conflict(&mut result, Custody02Reason::RequestMismatch);
                } else {
                    without_authority(&mut result, Custody02Reason::RequestMismatch);
                }
            } else {
                pending(
                    &mut result,
                    Custody02Reason::DependencyMissing,
                    vec![request_event_id],
                );
            }
            results[event.input_index] = Some(result);
            continue;
        };
        let Custody02Body::AvailabilityRequest {
            object_kind: requested_kind,
            object_id: requested_id,
            byte_length: requested_length,
            retention_duration_ms,
            sponsor_or_contract,
            ..
        } = request.body
        else {
            unreachable!()
        };
        let term = retention_end_ms.checked_sub(retention_start_ms);
        if object_kind != requested_kind
            || object_id != requested_id
            || byte_length != requested_length
            || term != Some(retention_duration_ms)
            || funding_reference != sponsor_or_contract
        {
            without_authority(&mut result, Custody02Reason::RequestMismatch)
        } else if !event_on_settled_chain(event, &chains, &conflicting) {
            conflict(&mut result, Custody02Reason::SignerChainConflict)
        } else {
            apply(&mut result);
            receipts_by_id.insert(event.event_id, event);
            let service_identity_id = bindings
                .get(&(provider_id, manifest_id))
                .expect("authenticated binding")
                .service_identity_id;
            receipts_map.insert(
                event.event_id,
                Custody02ReceiptProjection {
                    event_id: event.event_id,
                    request_event_id,
                    provider_id,
                    manifest_id,
                    service_identity_id,
                    object_id,
                    byte_length,
                    retention_start_ms,
                    retention_end_ms,
                    operator_disclosure: operator_disclosure.clone(),
                    upstream_disclosures: upstream_disclosures.clone(),
                    released_by: Vec::new(),
                },
            );
        }
        results[event.input_index] = Some(result)
    }

    let mut audits_by_id = BTreeMap::new();
    let mut audits = Vec::new();
    for event in &authenticated {
        let Custody02Body::CustodyAudit {
            receipt_event_id,
            custodian_provider_id,
            auditor_provider_id,
            auditor_manifest_id,
            object_id,
            byte_length,
            outcome,
            observed_object_id,
            observed_at_ms,
            ..
        } = event.body
        else {
            continue;
        };
        if results[event.input_index].is_some() {
            continue;
        }
        let mut result = base_result(event);
        let Some(receipt) = receipts_by_id.get(&receipt_event_id) else {
            if let Some(dependency) = by_id.get(&receipt_event_id) {
                if results[dependency.input_index]
                    .as_ref()
                    .is_some_and(|value| value.status == Core01SubjectStatus::Conflicting)
                {
                    conflict(&mut result, Custody02Reason::AuditMismatch);
                } else {
                    without_authority(&mut result, Custody02Reason::AuditMismatch);
                }
            } else {
                pending(
                    &mut result,
                    Custody02Reason::DependencyMissing,
                    vec![receipt_event_id],
                );
            }
            results[event.input_index] = Some(result);
            continue;
        };
        let Custody02Body::CustodyReceipt {
            provider_id: receipt_provider,
            object_id: receipt_object,
            byte_length: receipt_length,
            ..
        } = receipt.body
        else {
            unreachable!()
        };
        if custodian_provider_id != receipt_provider
            || auditor_provider_id == custodian_provider_id
            || object_id != receipt_object
            || byte_length != receipt_length
            || (outcome == Custody02AuditOutcome::Passed && observed_object_id != Some(object_id))
        {
            without_authority(&mut result, Custody02Reason::AuditMismatch)
        } else if !event_on_settled_chain(event, &chains, &conflicting) {
            conflict(&mut result, Custody02Reason::SignerChainConflict)
        } else {
            apply(&mut result);
            audits_by_id.insert(event.event_id, event);
            audits.push(Custody02AuditProjection {
                event_id: event.event_id,
                receipt_event_id,
                custodian_provider_id,
                auditor_provider_id,
                auditor_manifest_id,
                outcome,
                auditor_distinct_from_custodian: auditor_provider_id != custodian_provider_id,
                observed_at_ms,
            })
        }
        results[event.input_index] = Some(result)
    }

    for event in &authenticated {
        let Custody02Body::CustodyRelease {
            receipt_event_id,
            provider_id,
            manifest_id,
            ..
        } = event.body
        else {
            continue;
        };
        if results[event.input_index].is_some() {
            continue;
        }
        let mut result = base_result(event);
        let Some(receipt) = receipts_by_id.get(&receipt_event_id) else {
            if let Some(dependency) = by_id.get(&receipt_event_id) {
                if results[dependency.input_index]
                    .as_ref()
                    .is_some_and(|value| value.status == Core01SubjectStatus::Conflicting)
                {
                    conflict(&mut result, Custody02Reason::ReleaseMismatch);
                } else {
                    without_authority(&mut result, Custody02Reason::ReleaseMismatch);
                }
            } else {
                pending(
                    &mut result,
                    Custody02Reason::DependencyMissing,
                    vec![receipt_event_id],
                );
            }
            results[event.input_index] = Some(result);
            continue;
        };
        let Custody02Body::CustodyReceipt {
            provider_id: receipt_provider,
            manifest_id: receipt_manifest,
            ..
        } = receipt.body
        else {
            unreachable!()
        };
        if provider_id != receipt_provider || manifest_id != receipt_manifest {
            without_authority(&mut result, Custody02Reason::ReleaseMismatch)
        } else if !event_on_settled_chain(event, &chains, &conflicting) {
            conflict(&mut result, Custody02Reason::SignerChainConflict)
        } else {
            apply(&mut result);
            receipts_map
                .get_mut(&receipt_event_id)
                .expect("receipt projection")
                .released_by
                .push(event.event_id)
        }
        results[event.input_index] = Some(result)
    }

    let mut repairs = Vec::new();
    for event in &authenticated {
        let Custody02Body::CustodyRepair {
            failed_audit_event_id,
            surviving_receipt_event_id,
            replacement_receipt_event_id,
            object_id,
            byte_length,
            ..
        } = event.body
        else {
            continue;
        };
        if results[event.input_index].is_some() {
            continue;
        }
        let mut result = base_result(event);
        let missing: Vec<_> = [
            failed_audit_event_id,
            surviving_receipt_event_id,
            replacement_receipt_event_id,
        ]
        .into_iter()
        .filter(|id| !by_id.contains_key(id))
        .collect();
        if !missing.is_empty() {
            pending(&mut result, Custody02Reason::DependencyMissing, missing);
            results[event.input_index] = Some(result);
            continue;
        }
        let (Some(audit), Some(surviving), Some(replacement)) = (
            audits_by_id.get(&failed_audit_event_id),
            receipts_by_id.get(&surviving_receipt_event_id),
            receipts_by_id.get(&replacement_receipt_event_id),
        ) else {
            without_authority(&mut result, Custody02Reason::RepairMismatch);
            results[event.input_index] = Some(result);
            continue;
        };
        let Custody02Body::CustodyAudit {
            receipt_event_id: failed_receipt_id,
            outcome,
            ..
        } = audit.body
        else {
            unreachable!()
        };
        let Some(failed_receipt) = receipts_by_id.get(&failed_receipt_id) else {
            without_authority(&mut result, Custody02Reason::RepairMismatch);
            results[event.input_index] = Some(result);
            continue;
        };
        let receipt_fact = |v: &&ParsedEvent<'_>| {
            let Custody02Body::CustodyReceipt {
                request_event_id,
                provider_id,
                object_id,
                byte_length,
                ..
            } = v.body
            else {
                unreachable!()
            };
            (request_event_id, provider_id, object_id, byte_length)
        };
        let failed = receipt_fact(failed_receipt);
        let surviving_fact = receipt_fact(surviving);
        let replacement_fact = receipt_fact(replacement);
        let distinct = failed.1 != surviving_fact.1
            && failed.1 != replacement_fact.1
            && surviving_fact.1 != replacement_fact.1;
        if outcome != Custody02AuditOutcome::Failed
            || !distinct
            || failed.0 != surviving_fact.0
            || failed.0 != replacement_fact.0
            || failed.2 != object_id
            || surviving_fact.2 != object_id
            || replacement_fact.2 != object_id
            || failed.3 != byte_length
            || surviving_fact.3 != byte_length
            || replacement_fact.3 != byte_length
        {
            without_authority(&mut result, Custody02Reason::RepairMismatch)
        } else if !event_on_settled_chain(event, &chains, &conflicting) {
            conflict(&mut result, Custody02Reason::SignerChainConflict)
        } else {
            apply(&mut result);
            let mut provider_ids = vec![failed.1, surviving_fact.1, replacement_fact.1];
            provider_ids.sort();
            repairs.push(Custody02RepairProjection {
                event_id: event.event_id,
                failed_audit_event_id,
                surviving_receipt_event_id,
                replacement_receipt_event_id,
                object_id,
                byte_length,
                provider_ids,
                authority_lineage: vec![
                    failed_receipt_id,
                    failed_audit_event_id,
                    surviving_receipt_event_id,
                    replacement_receipt_event_id,
                    event.event_id,
                ],
            });
        }
        results[event.input_index] = Some(result)
    }

    for event in &authenticated {
        if results[event.input_index].is_none() {
            let mut result = base_result(event);
            without_authority(&mut result, Custody02Reason::DependencyMissing);
            results[event.input_index] = Some(result)
        }
    }
    requests.sort_by_key(|v| v.event_id);
    let mut receipts: Vec<_> = receipts_map.into_values().collect();
    receipts.sort_by_key(|v| v.event_id);
    audits.sort_by_key(|v| v.event_id);
    repairs.sort_by_key(|v| v.event_id);
    let event_results: Vec<_> = results
        .into_iter()
        .enumerate()
        .map(|(i, v)| v.unwrap_or_else(|| invalid_result(evidence[i].label)))
        .collect();
    let status = if event_results
        .iter()
        .any(|v| v.status == Core01SubjectStatus::Conflicting)
    {
        Core01SubjectStatus::Conflicting
    } else if event_results.iter().any(|v| v.authoritative) {
        Core01SubjectStatus::Settled
    } else {
        Core01SubjectStatus::Unverified
    };
    Ok(Custody02Reconstruction {
        profile: CUSTODY_0_2_PROFILE.to_owned(),
        status,
        requests,
        receipts,
        audits,
        repairs,
        event_results,
        operation_limitations: vec![
            "proposed_unratified_profile".to_owned(),
            "signed_claims_do_not_prove_elapsed_or_future_retention".to_owned(),
            "provider_identity_is_service_control_not_legal_organisation".to_owned(),
            "organisational_independence_not_cryptographically_proven".to_owned(),
            "provider_manifest_schema_requires_separate_gate9_verification".to_owned(),
            "complete_object_sha256_audit_only".to_owned(),
            "no_scheduled_audit_term_enforcement_funding_or_provider_root_rotation".to_owned(),
            "exact_events_manifests_and_blobs_required_for_exit".to_owned(),
        ],
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        Core00DelegationDraft, Core01Body, Core01Draft, Core01ReleaseArtifact,
        create_core_0_0_delegation, create_core_0_0_identity, identity_id_from_genesis,
        sign_core_0_1_event,
    };

    struct Identity {
        seed: [u8; 32],
        identity_id: Digest32,
        root_key_ref: Digest32,
        genesis: crate::Core00SignedEvent,
    }

    fn identity(seed: u8, nonce: u8) -> Identity {
        let seed = [seed; 32];
        let genesis = create_core_0_0_identity(&seed, &[nonce; 32]).expect("genesis");
        let identity_id = identity_id_from_genesis(genesis.event_id);
        let root_key_ref = key_id(
            identity_id,
            &SigningKey::from_bytes(&seed).verifying_key().to_bytes(),
        );
        Identity {
            seed,
            identity_id,
            root_key_ref,
            genesis,
        }
    }

    struct ProviderFixture {
        identity: Identity,
        manifest_payload: Vec<u8>,
        manifest_signature: [u8; 64],
        provider_id: Digest32,
        manifest_id: Digest32,
    }

    fn provider(seed: u8) -> ProviderFixture {
        let seed = [seed; 32];
        let key = SigningKey::from_bytes(&seed);
        let public = key.verifying_key().to_bytes();
        let nonce = digest(&[CUSTODY_0_2_PROVIDER_IDENTITY_NONCE_DOMAIN, &public]);
        let genesis = create_core_0_0_identity(&seed, nonce.as_bytes()).expect("provider genesis");
        let identity_id = identity_id_from_genesis(genesis.event_id);
        let identity = Identity {
            seed,
            identity_id,
            root_key_ref: key_id(identity_id, &public),
            genesis,
        };
        let provider_id = custody_0_2_provider_id(&public);
        // Minimal exact JSON for the profile-side critical binding check. It is
        // intentionally not a complete Gate 9 manifest, so this test establishes
        // no full provider-manifest conformance claim.
        let manifest_payload = format!(
            "{{\"manifest_schema\":\"ion.provider-manifest@0.2\",\"provider_id\":\"{}\",\"provider_public_key_hex\":\"{}\",\"capabilities\":[\"custody\"],\"supported_profiles\":[\"ion.custody@0.2\"]}}",
            provider_id,
            hex::encode(public)
        )
        .into_bytes();
        let mut signed = CUSTODY_0_2_MANIFEST_SIGNATURE_DOMAIN.to_vec();
        signed.extend_from_slice(&manifest_payload);
        let manifest_signature = key.sign(&signed).to_bytes();
        let manifest_id = custody_0_2_manifest_id(&manifest_payload, &manifest_signature);
        ProviderFixture {
            identity,
            manifest_payload,
            manifest_signature,
            provider_id,
            manifest_id,
        }
    }

    fn provider_evidence(provider: &ProviderFixture) -> Custody02ProviderBindingEvidence<'_> {
        Custody02ProviderBindingEvidence {
            label: "gate9-preverified-manifest",
            public_key: SigningKey::from_bytes(&provider.identity.seed)
                .verifying_key()
                .to_bytes(),
            signed_manifest_payload: &provider.manifest_payload,
            manifest_signature: provider.manifest_signature,
            identity_genesis_bytes: &provider.identity.genesis.bytes,
        }
    }

    fn alternate_provider_genesis(provider: &ProviderFixture) -> Vec<u8> {
        let public = SigningKey::from_bytes(&provider.identity.seed)
            .verifying_key()
            .to_bytes();
        let nonce = digest(&[CUSTODY_0_2_PROVIDER_IDENTITY_NONCE_DOMAIN, &public]);
        let mut body = Encoder::new(Vec::new());
        body.map(2).unwrap();
        body.u8(0).unwrap();
        body.map(4).unwrap();
        body.u8(1).unwrap().u8(1).unwrap();
        body.u8(3).unwrap().i8(-8).unwrap();
        body.i8(-1).unwrap().u8(6).unwrap();
        body.i8(-2).unwrap().bytes(&public).unwrap();
        body.u8(1).unwrap().bytes(nonce.as_bytes()).unwrap();
        let body = body.into_writer();
        let mut payload = Encoder::new(Vec::new());
        payload.map(14).unwrap();
        payload
            .u8(0)
            .unwrap()
            .array(2)
            .unwrap()
            .u8(0)
            .unwrap()
            .u8(0)
            .unwrap();
        payload
            .u8(1)
            .unwrap()
            .array(3)
            .unwrap()
            .str("ion.core")
            .unwrap()
            .u8(0)
            .unwrap()
            .u8(0)
            .unwrap();
        payload.u8(2).unwrap().str("identity.genesis").unwrap();
        payload.u8(3).unwrap().null().unwrap();
        payload.u8(4).unwrap().null().unwrap();
        payload.u8(5).unwrap().u8(0).unwrap();
        payload.u8(6).unwrap().null().unwrap();
        payload.u8(7).unwrap().null().unwrap();
        // The authored time does not participate in authority, but makes these
        // valid exact genesis bytes distinct from the canonical fixture.
        payload.u8(8).unwrap().u8(1).unwrap();
        payload.u8(9).unwrap().bytes(&body).unwrap();
        for key in 10..=13 {
            payload.u8(key).unwrap().array(0).unwrap();
        }
        let payload = payload.into_writer();
        let key = SigningKey::from_bytes(&provider.identity.seed);
        let signature = key.sign(&signature_structure(&payload)).to_bytes();
        let mut envelope = Encoder::new(Vec::new());
        envelope.tag(minicbor::data::Tag::new(18)).unwrap();
        envelope.array(4).unwrap();
        envelope.bytes(PROTECTED_ED25519).unwrap();
        envelope.map(0).unwrap();
        envelope.bytes(&payload).unwrap();
        envelope.bytes(&signature).unwrap();
        envelope.into_writer()
    }

    fn provider_event(
        provider: &ProviderFixture,
        sequence: u64,
        previous: Digest32,
        authored_at_ms: u64,
        body: Custody02Body,
    ) -> Custody02SignedEvent {
        sign_custody_0_2_event(
            &Custody02Draft {
                issuer_identity: provider.identity.identity_id,
                signing_key_ref: provider.identity.root_key_ref,
                signer_sequence: sequence,
                signer_previous: Some(previous),
                authored_at_ms,
                capability_proofs: Vec::new(),
                body,
            },
            &provider.identity.seed,
        )
        .expect("provider event")
    }

    #[test]
    fn exact_request_two_receipts_failed_audit_and_three_provider_repair() {
        let user = identity(11, 12);
        let device_seed = [13; 32];
        let device_key_ref = key_id(
            user.identity_id,
            &SigningKey::from_bytes(&device_seed)
                .verifying_key()
                .to_bytes(),
        );
        let delegation = create_core_0_0_delegation(
            &Core00DelegationDraft {
                issuer_identity: user.identity_id,
                root_key_ref: user.root_key_ref,
                signer_sequence: 1,
                signer_previous: user.genesis.event_id,
                authored_at_ms: 1,
                device_public_key: SigningKey::from_bytes(&device_seed)
                    .verifying_key()
                    .to_bytes(),
                permitted_event_kinds: vec!["availability.request".to_owned()],
                scope: None,
                expires_at_ms: None,
            },
            &user.seed,
        )
        .expect("request delegation");
        let object_id = Digest32::new([21; 32]);
        let request = sign_custody_0_2_event(
            &Custody02Draft {
                issuer_identity: user.identity_id,
                signing_key_ref: device_key_ref,
                signer_sequence: 0,
                signer_previous: None,
                authored_at_ms: 2,
                capability_proofs: vec![delegation.event_id],
                body: Custody02Body::AvailabilityRequest {
                    request_nonce: [22; 32],
                    object_kind: Custody02ObjectKind::Blob,
                    object_id,
                    byte_length: 12,
                    retention_duration_ms: 1_000,
                    replica_target: 2,
                    operator_diversity_target: 2,
                    delivery_class: Custody02DeliveryClass::DirectReference,
                    maximum_resource_units: 12_000,
                    funding_kind: Custody02FundingKind::Quota,
                    sponsor_or_contract: None,
                },
            },
            &device_seed,
        )
        .expect("request");

        let failed = provider(31);
        let surviving = provider(41);
        let replacement = provider(51);
        let receipt_body =
            |provider: &ProviderFixture, operator: &str| Custody02Body::CustodyReceipt {
                request_event_id: request.event_id,
                provider_id: provider.provider_id,
                manifest_id: provider.manifest_id,
                object_kind: Custody02ObjectKind::Blob,
                object_id,
                byte_length: 12,
                retention_start_ms: 100,
                retention_end_ms: 1_100,
                service_class: "durable-development".to_owned(),
                operator_disclosure: operator.to_owned(),
                upstream_disclosures: vec![format!("{operator}-filesystem")],
                funding_reference: None,
                limitation: CUSTODY_0_2_INDEPENDENCE_LIMITATION.to_owned(),
            };
        let failed_receipt = provider_event(
            &failed,
            1,
            failed.identity.genesis.event_id,
            100,
            receipt_body(&failed, "operator-a"),
        );
        let surviving_receipt = provider_event(
            &surviving,
            1,
            surviving.identity.genesis.event_id,
            100,
            receipt_body(&surviving, "operator-b"),
        );
        let failed_audit = provider_event(
            &surviving,
            2,
            surviving_receipt.event_id,
            200,
            Custody02Body::CustodyAudit {
                receipt_event_id: failed_receipt.event_id,
                custodian_provider_id: failed.provider_id,
                auditor_provider_id: surviving.provider_id,
                auditor_manifest_id: surviving.manifest_id,
                object_id,
                byte_length: 12,
                challenge_nonce: [61; 32],
                outcome: Custody02AuditOutcome::Failed,
                observed_object_id: None,
                observed_byte_length: 0,
                observed_at_ms: 200,
            },
        );
        let mut mismatched_receipt_body = receipt_body(&failed, "operator-a");
        let Custody02Body::CustodyReceipt { byte_length, .. } = &mut mismatched_receipt_body else {
            unreachable!()
        };
        *byte_length = 13;
        let mismatched_receipt = provider_event(
            &failed,
            2,
            failed_receipt.event_id,
            201,
            mismatched_receipt_body,
        );
        let dependent_audit = provider_event(
            &surviving,
            3,
            failed_audit.event_id,
            202,
            Custody02Body::CustodyAudit {
                receipt_event_id: mismatched_receipt.event_id,
                custodian_provider_id: failed.provider_id,
                auditor_provider_id: surviving.provider_id,
                auditor_manifest_id: surviving.manifest_id,
                object_id,
                byte_length: 13,
                challenge_nonce: [62; 32],
                outcome: Custody02AuditOutcome::Failed,
                observed_object_id: None,
                observed_byte_length: 0,
                observed_at_ms: 202,
            },
        );
        let replacement_receipt = provider_event(
            &replacement,
            1,
            replacement.identity.genesis.event_id,
            300,
            receipt_body(&replacement, "operator-c"),
        );
        let repair = provider_event(
            &replacement,
            2,
            replacement_receipt.event_id,
            301,
            Custody02Body::CustodyRepair {
                failed_audit_event_id: failed_audit.event_id,
                surviving_receipt_event_id: surviving_receipt.event_id,
                replacement_receipt_event_id: replacement_receipt.event_id,
                coordinator_provider_id: replacement.provider_id,
                coordinator_manifest_id: replacement.manifest_id,
                object_id,
                byte_length: 12,
                repaired_at_ms: 301,
                limitation: CUSTODY_0_2_INDEPENDENCE_LIMITATION.to_owned(),
            },
        );
        let substituted_repair = provider_event(
            &replacement,
            3,
            repair.event_id,
            302,
            Custody02Body::CustodyRepair {
                failed_audit_event_id: failed_audit.event_id,
                surviving_receipt_event_id: surviving_receipt.event_id,
                replacement_receipt_event_id: surviving_receipt.event_id,
                coordinator_provider_id: replacement.provider_id,
                coordinator_manifest_id: replacement.manifest_id,
                object_id,
                byte_length: 12,
                repaired_at_ms: 302,
                limitation: CUSTODY_0_2_INDEPENDENCE_LIMITATION.to_owned(),
            },
        );

        let core_events = [
            ("user-genesis", &user.genesis.bytes),
            ("request-delegation", &delegation.bytes),
            ("failed-provider-genesis", &failed.identity.genesis.bytes),
            (
                "surviving-provider-genesis",
                &surviving.identity.genesis.bytes,
            ),
            (
                "replacement-provider-genesis",
                &replacement.identity.genesis.bytes,
            ),
        ];
        let core_evidence: Vec<_> = core_events
            .iter()
            .map(|(label, bytes)| Core01Evidence { label, bytes })
            .collect();
        let event_values = [
            ("repair", &repair.bytes),
            ("request", &request.bytes),
            ("failed-audit", &failed_audit.bytes),
            ("surviving", &surviving_receipt.bytes),
            ("failed", &failed_receipt.bytes),
            ("replacement", &replacement_receipt.bytes),
            ("mismatched-receipt", &mismatched_receipt.bytes),
            ("dependent-audit", &dependent_audit.bytes),
            ("substituted-repair", &substituted_repair.bytes),
        ];
        let evidence: Vec<_> = event_values
            .iter()
            .map(|(label, bytes)| Custody02Evidence { label, bytes })
            .collect();
        let provider_bindings = [
            provider_evidence(&failed),
            provider_evidence(&surviving),
            provider_evidence(&replacement),
        ];
        let result = reconstruct_custody_0_2(&evidence, &core_evidence, &provider_bindings)
            .expect("custody reconstruction");

        assert_eq!(result.requests.len(), 1);
        assert_eq!(
            result.requests[0].delivery_class,
            Custody02DeliveryClass::DirectReference
        );
        assert_eq!(result.requests[0].maximum_resource_units, 12_000);
        assert_eq!(result.receipts.len(), 3);
        assert_eq!(result.audits.len(), 1);
        assert!(result.audits[0].auditor_distinct_from_custodian);
        assert_eq!(result.repairs.len(), 1);
        assert_eq!(result.repairs[0].object_id, object_id);
        assert_eq!(result.repairs[0].provider_ids.len(), 3);
        assert_eq!(
            result.repairs[0].authority_lineage.last(),
            Some(&repair.event_id)
        );
        let valid = result
            .event_results
            .iter()
            .find(|item| item.event_id == Some(repair.event_id))
            .expect("repair result");
        assert_eq!(valid.disposition, Disposition::AcceptAuthorityWithinScope);
        let substituted = result
            .event_results
            .iter()
            .find(|item| item.event_id == Some(substituted_repair.event_id))
            .expect("substitution result");
        assert_eq!(substituted.disposition, Disposition::AcceptWithoutAuthority);
        assert_eq!(substituted.reason, Custody02Reason::RepairMismatch);
        let dependent = result
            .event_results
            .iter()
            .find(|item| item.event_id == Some(dependent_audit.event_id))
            .expect("audit with a present non-authoritative dependency");
        assert_eq!(dependent.disposition, Disposition::AcceptWithoutAuthority);
        assert_eq!(dependent.reason, Custody02Reason::AuditMismatch);
        assert!(dependent.missing_dependencies.is_empty());
        assert!(
            result
                .operation_limitations
                .iter()
                .any(|value| { value == "signed_claims_do_not_prove_elapsed_or_future_retention" })
        );

        let alternate_genesis = alternate_provider_genesis(&failed);
        let conflicting_provider_evidence = [
            provider_evidence(&failed),
            Custody02ProviderBindingEvidence {
                label: "same-manifest-different-service-identity",
                public_key: SigningKey::from_bytes(&failed.identity.seed)
                    .verifying_key()
                    .to_bytes(),
                signed_manifest_payload: &failed.manifest_payload,
                manifest_signature: failed.manifest_signature,
                identity_genesis_bytes: &alternate_genesis,
            },
            provider_evidence(&surviving),
            provider_evidence(&replacement),
        ];
        let conflicting_result =
            reconstruct_custody_0_2(&evidence, &core_evidence, &conflicting_provider_evidence)
                .expect("conflicting provider binding reconstruction");
        let failed_result = conflicting_result
            .event_results
            .iter()
            .find(|item| item.event_id == Some(failed_receipt.event_id))
            .expect("failed provider receipt result");
        assert_eq!(failed_result.disposition, Disposition::PreserveConflict);
        assert_eq!(
            failed_result.reason,
            Custody02Reason::ProviderBindingMismatch
        );

        let mut bad_genesis = alternate_genesis.clone();
        let last = bad_genesis.len() - 1;
        bad_genesis[last] ^= 1;
        let unauthenticated_duplicate = [
            provider_evidence(&failed),
            Custody02ProviderBindingEvidence {
                label: "bad-signature-alternate-genesis",
                public_key: SigningKey::from_bytes(&failed.identity.seed)
                    .verifying_key()
                    .to_bytes(),
                signed_manifest_payload: &failed.manifest_payload,
                manifest_signature: failed.manifest_signature,
                identity_genesis_bytes: &bad_genesis,
            },
            provider_evidence(&surviving),
            provider_evidence(&replacement),
        ];
        let unauthenticated_duplicate_result =
            reconstruct_custody_0_2(&evidence, &core_evidence, &unauthenticated_duplicate)
                .expect("unauthenticated duplicate binding is ignored");
        let failed_result = unauthenticated_duplicate_result
            .event_results
            .iter()
            .find(|item| item.event_id == Some(failed_receipt.event_id))
            .expect("failed provider receipt after unauthenticated duplicate");
        assert_eq!(
            failed_result.disposition,
            Disposition::AcceptAuthorityWithinScope
        );

        let mut forged_root_claim = sign_core_0_1_event(
            &Core01Draft {
                issuer_identity: failed.identity.identity_id,
                signing_key_ref: failed.identity.root_key_ref,
                signer_sequence: 1,
                signer_previous: Some(failed.identity.genesis.event_id),
                authored_at_ms: 400,
                capability_proofs: Vec::new(),
                body: Core01Body::SoftwareRelease {
                    project_id: "ion-core".to_owned(),
                    release_label: "forged-root-reuse".to_owned(),
                    source_tree_digest: Digest32::new([71; 32]),
                    artifacts: vec![Core01ReleaseArtifact {
                        artifact_name: "ion-core.wasm".to_owned(),
                        target_id: "wasm32-unknown-unknown".to_owned(),
                        byte_length: 1,
                        sha256: Digest32::new([72; 32]),
                    }],
                    previous_release: None,
                    advisory_ids: Vec::new(),
                },
            },
            &failed.identity.seed,
        )
        .expect("well-shaped root claim");
        let last = forged_root_claim.bytes.len() - 1;
        forged_root_claim.bytes[last] ^= 1;
        let mut core_evidence_with_forgery = core_evidence.clone();
        core_evidence_with_forgery.push(Core01Evidence {
            label: "bad-signature-root-claim",
            bytes: &forged_root_claim.bytes,
        });
        let forgery_result =
            reconstruct_custody_0_2(&evidence, &core_evidence_with_forgery, &provider_bindings)
                .expect("rejected Core claim cannot suppress provider authority");
        let failed_result = forgery_result
            .event_results
            .iter()
            .find(|item| item.event_id == Some(failed_receipt.event_id))
            .expect("failed provider receipt after Core forgery");
        assert_eq!(
            failed_result.disposition,
            Disposition::AcceptAuthorityWithinScope
        );
    }
}
