//! Accepted-as-project-direction `ion.preview-participation@0.1` exact-byte
//! layer (ADR 0022 / `ION-ADR-0022-OUTCOME-0001`; implementation still held
//! by the profile's section 13 conditions).
//!
//! This module implements the reviewed wire contract only: deterministic
//! encoding, signing with the reviewed pre-signing summary, closed
//! structural parsing and classification, and the fixed participation-state
//! digest preimage. It performs **no authority evaluation** — grants,
//! confirmation chains, invitation spending, approval and review semantics
//! are the next implementation slice and nothing here may be presented as
//! participation authority.

use std::collections::BTreeMap;

use ed25519_dalek::{Signature, Signer, SigningKey, Verifier, VerifyingKey};
use minicbor::Encoder;
use serde::Serialize;
use sha2::{Digest, Sha256};
use thiserror::Error;

use crate::cbor::{Budget, Limits, Value, decode_canonical_with_budget, map_get_u64};
use crate::{
    Digest32, Disposition, EVENT_ID_DOMAIN, event_id_from_complete_bytes, key_id,
    signature_structure,
};

pub const PREVIEW_PARTICIPATION_PROFILE: &str = "ion.preview-participation";
pub const PREVIEW_PARTICIPATION_VERSION: [u64; 2] = [0, 1];
pub const PREVIEW_PARTICIPATION_STATE_DOMAIN: &[u8] = b"ion:preview-participation:state:v0\0";
pub const PREVIEW_PARTICIPATION_SIGNING_SUMMARY_ID_DOMAIN: &[u8] =
    b"ion:preview-participation:signing-summary:id:v0.1\0";

const MAX_EVENT_BYTES: usize = 65_536;
const MAX_PAYLOAD_BYTES: usize = 61_440;
const MAX_BODY_BYTES: usize = 8_192;
const MAX_SAFE_UINT: u64 = 9_007_199_254_740_991;
const MAX_PROOFS: usize = 2;
const MAX_FRONTIER_EVENTS: usize = 256;
const MAX_LIVE_INVITATIONS: u64 = 64;
const MAX_ACTIVE_PARTICIPATIONS: u64 = 64;
const MAX_ADMINISTRATIVE_GRANTS: u64 = 32;
const MAX_CAPABILITY_OFFERS: usize = 16;
const MAX_REVIEW_REASONS: usize = 8;
const MAX_EVIDENCE_BYTES: u64 = 65_536;
const MAX_BOOTSTRAP_BYTES: u64 = 2 * 1024 * 1024;
const PROTECTED_ED25519: &[u8] = &[0xa1, 0x01, 0x27];

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
#[repr(u8)]
pub enum InvitationMode {
    TargetIdentity = 0,
    BearerCommitment = 1,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
#[repr(u8)]
pub enum ReviewOutcome {
    Uphold = 0,
    Remand = 1,
    Restore = 2,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize)]
pub struct EvidenceReference {
    pub sha256: Digest32,
    pub byte_length: u64,
    pub visibility: u8,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize)]
pub struct RouteReference {
    pub sha256: Digest32,
    pub byte_length: u64,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum ParticipationBody {
    AuthorityGrant {
        grant_nonce: [u8; 32],
        grantee_identity: Digest32,
        grantee_key_ref: Digest32,
        actions: Vec<u8>,
        controller_state_event_id: Digest32,
        expires_at_ms: Option<u64>,
    },
    AuthorityRevoke {
        grant_event_id: Digest32,
    },
    ActionConfirm {
        action_event_id: Digest32,
        administrative_grant_event_id: Digest32,
        expected_controller_state_event_id: Digest32,
        expected_rules_digest: Digest32,
        expected_participation_state_digest: Digest32,
        resulting_participation_state_digest: Digest32,
        confirmation_nonce: [u8; 32],
    },
    InvitationIssue {
        invitation_nonce: [u8; 32],
        administrative_grant_event_id: Option<Digest32>,
        rules_sha256: Digest32,
        community_descriptor_sha256: Digest32,
        mode: InvitationMode,
        target_identity: Option<Digest32>,
        bearer_secret_sha256: Option<Digest32>,
        offered_role_text: String,
        offered_capability_event_ids: Vec<Digest32>,
        maximum_uses: u64,
        expires_at_ms: Option<u64>,
    },
    InvitationRevoke {
        invitation_event_id: Digest32,
    },
    InvitationAccept {
        invitation_event_id: Digest32,
        participant_identity: Digest32,
        participation_device_key_id: Digest32,
        rules_sha256: Digest32,
        community_descriptor_sha256: Digest32,
        acceptance_nonce: [u8; 32],
        bearer_redemption_commitment: Option<Digest32>,
    },
    BootstrapReceipt {
        bootstrap_id: Digest32,
        bootstrap_sha256: Digest32,
        bootstrap_byte_length: u64,
        community_descriptor_sha256: Digest32,
        receipt_nonce: [u8; 32],
    },
    ParticipationApprove {
        invitation_event_id: Digest32,
        acceptance_event_id: Digest32,
        participant_identity: Digest32,
        participation_device_key_id: Digest32,
        rules_sha256: Digest32,
        community_descriptor_sha256: Digest32,
        bearer_preimage_checked: bool,
        role_label: String,
        capability_event_ids: Vec<Digest32>,
    },
    ParticipationLeave {
        approval_event_id: Digest32,
    },
    DepartureAssist {
        approval_event_id: Digest32,
        departing_identity: Digest32,
        assistance_evidence: EvidenceReference,
        appeal_route: RouteReference,
    },
    ParticipationRemove {
        approval_event_id: Digest32,
        reason: EvidenceReference,
        appeal_route: RouteReference,
    },
    ParticipationAppeal {
        removal_event_id: Digest32,
        statement_digest: Digest32,
        requested_remedy: String,
    },
    ParticipationReview {
        removal_event_id: Digest32,
        appeal_event_id: Option<Digest32>,
        external_appeal_reference: Option<RouteReference>,
        outcome: ReviewOutcome,
        reason_codes: Vec<String>,
    },
}

impl ParticipationBody {
    pub const fn kind(&self) -> &'static str {
        match self {
            Self::AuthorityGrant { .. } => "participation.authority.grant",
            Self::AuthorityRevoke { .. } => "participation.authority.revoke",
            Self::ActionConfirm { .. } => "participation.action.confirm",
            Self::InvitationIssue { .. } => "invitation.issue",
            Self::InvitationRevoke { .. } => "invitation.revoke",
            Self::InvitationAccept { .. } => "invitation.accept",
            Self::BootstrapReceipt { .. } => "bootstrap.receipt",
            Self::ParticipationApprove { .. } => "participation.approve",
            Self::ParticipationLeave { .. } => "participation.leave",
            Self::DepartureAssist { .. } => "participation.departure.assist",
            Self::ParticipationRemove { .. } => "participation.remove",
            Self::ParticipationAppeal { .. } => "participation.appeal",
            Self::ParticipationReview { .. } => "participation.review",
        }
    }

    const fn is_high_impact(&self) -> bool {
        !matches!(self, Self::BootstrapReceipt { .. })
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ParticipationDraft {
    pub issuer_identity: Digest32,
    pub signing_key_ref: Digest32,
    pub signer_sequence: u64,
    pub signer_previous: Option<Digest32>,
    pub scope: Digest32,
    pub authored_at_ms: u64,
    pub capability_proofs: Vec<Digest32>,
    pub body: ParticipationBody,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct ParticipationStatePreimage {
    pub scope: Digest32,
    pub controller_state_event_id: Option<Digest32>,
    pub rules_digest: Option<Digest32>,
    pub community_descriptor_digest: Option<Digest32>,
    pub settled_event_frontier: Vec<Digest32>,
    pub live_invitations: u64,
    pub active_participations: u64,
    pub administrative_grants: u64,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct ParticipationSigningReview {
    pub impact: u8,
    pub profile: String,
    pub kind: String,
    pub issuer_identity: Digest32,
    pub signing_key_ref: Digest32,
    pub scope: Digest32,
    pub capability_proofs: Vec<Digest32>,
    pub body_hex: String,
    pub payload_hex: String,
    pub signature_structure_hex: String,
    pub summary_id: Digest32,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct ParticipationSignedEvent {
    pub event_id: Digest32,
    pub bytes: Vec<u8>,
    pub review: ParticipationSigningReview,
}

#[derive(Clone, Copy, Debug, Eq, Error, PartialEq)]
pub enum ParticipationBuildError {
    #[error("signer sequence and predecessor are inconsistent")]
    SignerLinkInvalid,
    #[error("draft violates the closed profile rules")]
    ProfileInvalid,
    #[error("the signing key does not derive the declared key reference")]
    SigningKeyMismatch,
    #[error("the encoded event exceeds its bound")]
    EncodedBoundExceeded,
    #[error("self-verification of the signed event failed")]
    SelfVerificationFailed,
}

#[derive(Clone, Copy, Debug, Eq, Error, PartialEq)]
pub enum ParticipationParseError {
    #[error("event envelope is invalid")]
    Envelope,
    #[error("event profile or cross-field rules are invalid")]
    Profile,
    #[error("event body schema is invalid")]
    BodySchema,
    #[error("bearer invitation carries offered capabilities")]
    BearerCapabilitiesPresent,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ParticipationParsedEvent {
    pub label: String,
    pub payload_bytes: Vec<u8>,
    pub signature: [u8; 64],
    pub event_id: Digest32,
    pub issuer_identity: Digest32,
    pub signing_key_ref: Digest32,
    pub signer_sequence: u64,
    pub signer_previous: Option<Digest32>,
    pub scope: Digest32,
    pub authored_at_ms: u64,
    pub capability_proofs: Vec<Digest32>,
    pub body: ParticipationBody,
    pub signature_structure_bytes: Vec<u8>,
}

fn digest(parts: &[&[u8]]) -> Digest32 {
    let mut hasher = Sha256::new();
    for part in parts {
        hasher.update(part);
    }
    Digest32::new(hasher.finalize().into())
}

fn hex(bytes: &[u8]) -> String {
    let mut output = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        output.push_str(&format!("{byte:02x}"));
    }
    output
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

fn encode_optional_u64(encoder: &mut Encoder<Vec<u8>>, value: Option<u64>) {
    if let Some(value) = value {
        encoder.u64(value).expect("Vec writes are infallible");
    } else {
        encoder.null().expect("Vec writes are infallible");
    }
}

fn valid_ascii_text(value: &str, maximum: usize) -> bool {
    (1..=maximum).contains(&value.len())
        && value
            .bytes()
            .all(|byte| byte.is_ascii_graphic() || byte == b' ')
}

fn valid_sorted_unique_digests(values: &[Digest32]) -> bool {
    values.windows(2).all(|pair| pair[0] < pair[1])
}

fn valid_evidence(value: &EvidenceReference) -> bool {
    (1..=MAX_EVIDENCE_BYTES).contains(&value.byte_length) && value.visibility <= 1
}

fn valid_route(value: &RouteReference) -> bool {
    (1..=MAX_EVIDENCE_BYTES).contains(&value.byte_length)
}

fn validate_body(body: &ParticipationBody) -> bool {
    match body {
        ParticipationBody::AuthorityGrant { actions, .. } => {
            (1..=4).contains(&actions.len())
                && actions.iter().all(|action| *action <= 3)
                && actions.windows(2).all(|pair| pair[0] < pair[1])
        }
        ParticipationBody::AuthorityRevoke { .. }
        | ParticipationBody::ActionConfirm { .. }
        | ParticipationBody::InvitationRevoke { .. }
        | ParticipationBody::InvitationAccept { .. }
        | ParticipationBody::ParticipationLeave { .. } => true,
        ParticipationBody::InvitationIssue {
            mode,
            target_identity,
            bearer_secret_sha256,
            offered_role_text,
            offered_capability_event_ids,
            maximum_uses,
            ..
        } => {
            let mode_shape = match mode {
                InvitationMode::TargetIdentity => {
                    target_identity.is_some() && bearer_secret_sha256.is_none()
                }
                InvitationMode::BearerCommitment => {
                    target_identity.is_none() && bearer_secret_sha256.is_some()
                }
            };
            mode_shape
                && valid_ascii_text(offered_role_text, 64)
                && offered_capability_event_ids.len() <= MAX_CAPABILITY_OFFERS
                && valid_sorted_unique_digests(offered_capability_event_ids)
                && *maximum_uses == 1
        }
        ParticipationBody::BootstrapReceipt {
            bootstrap_byte_length,
            ..
        } => (1..=MAX_BOOTSTRAP_BYTES).contains(bootstrap_byte_length),
        ParticipationBody::ParticipationApprove {
            role_label,
            capability_event_ids,
            ..
        } => {
            valid_ascii_text(role_label, 64)
                && capability_event_ids.len() <= MAX_CAPABILITY_OFFERS
                && valid_sorted_unique_digests(capability_event_ids)
        }
        ParticipationBody::DepartureAssist {
            assistance_evidence,
            appeal_route,
            ..
        } => valid_evidence(assistance_evidence) && valid_route(appeal_route),
        ParticipationBody::ParticipationRemove {
            reason,
            appeal_route,
            ..
        } => valid_evidence(reason) && valid_route(appeal_route),
        ParticipationBody::ParticipationAppeal {
            requested_remedy, ..
        } => valid_ascii_text(requested_remedy, 64),
        ParticipationBody::ParticipationReview {
            appeal_event_id,
            external_appeal_reference,
            outcome: _,
            reason_codes,
            ..
        } => {
            (appeal_event_id.is_some() != external_appeal_reference.is_some())
                && reason_codes.len() <= MAX_REVIEW_REASONS
                && reason_codes.iter().all(|code| valid_ascii_text(code, 64))
                && reason_codes.windows(2).all(|pair| pair[0] < pair[1])
                && external_appeal_reference
                    .map(|route| valid_route(&route))
                    .unwrap_or(true)
        }
    }
}

fn encode_evidence(encoder: &mut Encoder<Vec<u8>>, value: EvidenceReference) {
    encoder.array(3).expect("Vec writes are infallible");
    encode_digest(encoder, value.sha256);
    encoder
        .u64(value.byte_length)
        .expect("Vec writes are infallible");
    encoder
        .u8(value.visibility)
        .expect("Vec writes are infallible");
}

fn encode_route(encoder: &mut Encoder<Vec<u8>>, value: RouteReference) {
    encoder.array(2).expect("Vec writes are infallible");
    encode_digest(encoder, value.sha256);
    encoder
        .u64(value.byte_length)
        .expect("Vec writes are infallible");
}

fn encode_body(body: &ParticipationBody) -> Vec<u8> {
    let mut encoder = Encoder::new(Vec::new());
    match body {
        ParticipationBody::AuthorityGrant {
            grant_nonce,
            grantee_identity,
            grantee_key_ref,
            actions,
            controller_state_event_id,
            expires_at_ms,
        } => {
            encoder.map(6).expect("Vec writes are infallible");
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
                .array(actions.len() as u64)
                .expect("Vec writes are infallible");
            for action in actions {
                encoder.u8(*action).expect("Vec writes are infallible");
            }
            encoder.u8(4).expect("Vec writes are infallible");
            encode_digest(&mut encoder, *controller_state_event_id);
            encoder.u8(5).expect("Vec writes are infallible");
            encode_optional_u64(&mut encoder, *expires_at_ms);
        }
        ParticipationBody::AuthorityRevoke { grant_event_id } => {
            encoder.map(1).expect("Vec writes are infallible");
            encoder.u8(0).expect("Vec writes are infallible");
            encode_digest(&mut encoder, *grant_event_id);
        }
        ParticipationBody::ActionConfirm {
            action_event_id,
            administrative_grant_event_id,
            expected_controller_state_event_id,
            expected_rules_digest,
            expected_participation_state_digest,
            resulting_participation_state_digest,
            confirmation_nonce,
        } => {
            encoder.map(7).expect("Vec writes are infallible");
            encoder.u8(0).expect("Vec writes are infallible");
            encode_digest(&mut encoder, *action_event_id);
            encoder.u8(1).expect("Vec writes are infallible");
            encode_digest(&mut encoder, *administrative_grant_event_id);
            encoder.u8(2).expect("Vec writes are infallible");
            encode_digest(&mut encoder, *expected_controller_state_event_id);
            encoder.u8(3).expect("Vec writes are infallible");
            encode_digest(&mut encoder, *expected_rules_digest);
            encoder.u8(4).expect("Vec writes are infallible");
            encode_digest(&mut encoder, *expected_participation_state_digest);
            encoder.u8(5).expect("Vec writes are infallible");
            encode_digest(&mut encoder, *resulting_participation_state_digest);
            encoder.u8(6).expect("Vec writes are infallible");
            encoder
                .bytes(confirmation_nonce)
                .expect("Vec writes are infallible");
        }
        ParticipationBody::InvitationIssue {
            invitation_nonce,
            administrative_grant_event_id,
            rules_sha256,
            community_descriptor_sha256,
            mode,
            target_identity,
            bearer_secret_sha256,
            offered_role_text,
            offered_capability_event_ids,
            maximum_uses,
            expires_at_ms,
        } => {
            encoder.map(11).expect("Vec writes are infallible");
            encoder.u8(0).expect("Vec writes are infallible");
            encoder
                .bytes(invitation_nonce)
                .expect("Vec writes are infallible");
            encoder.u8(1).expect("Vec writes are infallible");
            encode_optional_digest(&mut encoder, *administrative_grant_event_id);
            encoder.u8(2).expect("Vec writes are infallible");
            encode_digest(&mut encoder, *rules_sha256);
            encoder.u8(3).expect("Vec writes are infallible");
            encode_digest(&mut encoder, *community_descriptor_sha256);
            encoder.u8(4).expect("Vec writes are infallible");
            encoder.u8(*mode as u8).expect("Vec writes are infallible");
            encoder.u8(5).expect("Vec writes are infallible");
            encode_optional_digest(&mut encoder, *target_identity);
            encoder.u8(6).expect("Vec writes are infallible");
            encode_optional_digest(&mut encoder, *bearer_secret_sha256);
            encoder.u8(7).expect("Vec writes are infallible");
            encoder
                .str(offered_role_text)
                .expect("Vec writes are infallible");
            encoder.u8(8).expect("Vec writes are infallible");
            encoder
                .array(offered_capability_event_ids.len() as u64)
                .expect("Vec writes are infallible");
            for capability in offered_capability_event_ids {
                encode_digest(&mut encoder, *capability);
            }
            encoder.u8(9).expect("Vec writes are infallible");
            encoder
                .u64(*maximum_uses)
                .expect("Vec writes are infallible");
            encoder.u8(10).expect("Vec writes are infallible");
            encode_optional_u64(&mut encoder, *expires_at_ms);
        }
        ParticipationBody::InvitationRevoke {
            invitation_event_id,
        } => {
            encoder.map(1).expect("Vec writes are infallible");
            encoder.u8(0).expect("Vec writes are infallible");
            encode_digest(&mut encoder, *invitation_event_id);
        }
        ParticipationBody::InvitationAccept {
            invitation_event_id,
            participant_identity,
            participation_device_key_id,
            rules_sha256,
            community_descriptor_sha256,
            acceptance_nonce,
            bearer_redemption_commitment,
        } => {
            encoder.map(7).expect("Vec writes are infallible");
            encoder.u8(0).expect("Vec writes are infallible");
            encode_digest(&mut encoder, *invitation_event_id);
            encoder.u8(1).expect("Vec writes are infallible");
            encode_digest(&mut encoder, *participant_identity);
            encoder.u8(2).expect("Vec writes are infallible");
            encode_digest(&mut encoder, *participation_device_key_id);
            encoder.u8(3).expect("Vec writes are infallible");
            encode_digest(&mut encoder, *rules_sha256);
            encoder.u8(4).expect("Vec writes are infallible");
            encode_digest(&mut encoder, *community_descriptor_sha256);
            encoder.u8(5).expect("Vec writes are infallible");
            encoder
                .bytes(acceptance_nonce)
                .expect("Vec writes are infallible");
            encoder.u8(6).expect("Vec writes are infallible");
            encode_optional_digest(&mut encoder, *bearer_redemption_commitment);
        }
        ParticipationBody::BootstrapReceipt {
            bootstrap_id,
            bootstrap_sha256,
            bootstrap_byte_length,
            community_descriptor_sha256,
            receipt_nonce,
        } => {
            encoder.map(5).expect("Vec writes are infallible");
            encoder.u8(0).expect("Vec writes are infallible");
            encode_digest(&mut encoder, *bootstrap_id);
            encoder.u8(1).expect("Vec writes are infallible");
            encode_digest(&mut encoder, *bootstrap_sha256);
            encoder.u8(2).expect("Vec writes are infallible");
            encoder
                .u64(*bootstrap_byte_length)
                .expect("Vec writes are infallible");
            encoder.u8(3).expect("Vec writes are infallible");
            encode_digest(&mut encoder, *community_descriptor_sha256);
            encoder.u8(4).expect("Vec writes are infallible");
            encoder
                .bytes(receipt_nonce)
                .expect("Vec writes are infallible");
        }
        ParticipationBody::ParticipationApprove {
            invitation_event_id,
            acceptance_event_id,
            participant_identity,
            participation_device_key_id,
            rules_sha256,
            community_descriptor_sha256,
            bearer_preimage_checked,
            role_label,
            capability_event_ids,
        } => {
            encoder.map(9).expect("Vec writes are infallible");
            encoder.u8(0).expect("Vec writes are infallible");
            encode_digest(&mut encoder, *invitation_event_id);
            encoder.u8(1).expect("Vec writes are infallible");
            encode_digest(&mut encoder, *acceptance_event_id);
            encoder.u8(2).expect("Vec writes are infallible");
            encode_digest(&mut encoder, *participant_identity);
            encoder.u8(3).expect("Vec writes are infallible");
            encode_digest(&mut encoder, *participation_device_key_id);
            encoder.u8(4).expect("Vec writes are infallible");
            encode_digest(&mut encoder, *rules_sha256);
            encoder.u8(5).expect("Vec writes are infallible");
            encode_digest(&mut encoder, *community_descriptor_sha256);
            encoder.u8(6).expect("Vec writes are infallible");
            encoder
                .bool(*bearer_preimage_checked)
                .expect("Vec writes are infallible");
            encoder.u8(7).expect("Vec writes are infallible");
            encoder.str(role_label).expect("Vec writes are infallible");
            encoder.u8(8).expect("Vec writes are infallible");
            encoder
                .array(capability_event_ids.len() as u64)
                .expect("Vec writes are infallible");
            for capability in capability_event_ids {
                encode_digest(&mut encoder, *capability);
            }
        }
        ParticipationBody::ParticipationLeave { approval_event_id } => {
            encoder.map(1).expect("Vec writes are infallible");
            encoder.u8(0).expect("Vec writes are infallible");
            encode_digest(&mut encoder, *approval_event_id);
        }
        ParticipationBody::DepartureAssist {
            approval_event_id,
            departing_identity,
            assistance_evidence,
            appeal_route,
        } => {
            encoder.map(4).expect("Vec writes are infallible");
            encoder.u8(0).expect("Vec writes are infallible");
            encode_digest(&mut encoder, *approval_event_id);
            encoder.u8(1).expect("Vec writes are infallible");
            encode_digest(&mut encoder, *departing_identity);
            encoder.u8(2).expect("Vec writes are infallible");
            encode_evidence(&mut encoder, *assistance_evidence);
            encoder.u8(3).expect("Vec writes are infallible");
            encode_route(&mut encoder, *appeal_route);
        }
        ParticipationBody::ParticipationRemove {
            approval_event_id,
            reason,
            appeal_route,
        } => {
            encoder.map(3).expect("Vec writes are infallible");
            encoder.u8(0).expect("Vec writes are infallible");
            encode_digest(&mut encoder, *approval_event_id);
            encoder.u8(1).expect("Vec writes are infallible");
            encode_evidence(&mut encoder, *reason);
            encoder.u8(2).expect("Vec writes are infallible");
            encode_route(&mut encoder, *appeal_route);
        }
        ParticipationBody::ParticipationAppeal {
            removal_event_id,
            statement_digest,
            requested_remedy,
        } => {
            encoder.map(3).expect("Vec writes are infallible");
            encoder.u8(0).expect("Vec writes are infallible");
            encode_digest(&mut encoder, *removal_event_id);
            encoder.u8(1).expect("Vec writes are infallible");
            encode_digest(&mut encoder, *statement_digest);
            encoder.u8(2).expect("Vec writes are infallible");
            encoder
                .str(requested_remedy)
                .expect("Vec writes are infallible");
        }
        ParticipationBody::ParticipationReview {
            removal_event_id,
            appeal_event_id,
            external_appeal_reference,
            outcome,
            reason_codes,
        } => {
            encoder.map(5).expect("Vec writes are infallible");
            encoder.u8(0).expect("Vec writes are infallible");
            encode_digest(&mut encoder, *removal_event_id);
            encoder.u8(1).expect("Vec writes are infallible");
            encode_optional_digest(&mut encoder, *appeal_event_id);
            encoder.u8(2).expect("Vec writes are infallible");
            if let Some(route) = external_appeal_reference {
                encode_route(&mut encoder, *route);
            } else {
                encoder.null().expect("Vec writes are infallible");
            }
            encoder.u8(3).expect("Vec writes are infallible");
            encoder
                .u8(*outcome as u8)
                .expect("Vec writes are infallible");
            encoder.u8(4).expect("Vec writes are infallible");
            encoder
                .array(reason_codes.len() as u64)
                .expect("Vec writes are infallible");
            for code in reason_codes {
                encoder.str(code).expect("Vec writes are infallible");
            }
        }
    }
    encoder.into_writer()
}

fn encode_payload(draft: &ParticipationDraft, body_bytes: &[u8]) -> Vec<u8> {
    let mut encoder = Encoder::new(Vec::new());
    encoder.map(14).expect("Vec writes are infallible");
    encoder.u8(0).expect("Vec writes are infallible");
    encoder.array(2).expect("Vec writes are infallible");
    encoder.u8(0).expect("Vec writes are infallible");
    encoder.u8(0).expect("Vec writes are infallible");
    encoder.u8(1).expect("Vec writes are infallible");
    encoder.array(3).expect("Vec writes are infallible");
    encoder
        .str(PREVIEW_PARTICIPATION_PROFILE)
        .expect("Vec writes are infallible");
    encoder
        .u64(PREVIEW_PARTICIPATION_VERSION[0])
        .expect("Vec writes are infallible");
    encoder
        .u64(PREVIEW_PARTICIPATION_VERSION[1])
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
    encoder
        .u64(draft.signer_sequence)
        .expect("Vec writes are infallible");
    encoder.u8(6).expect("Vec writes are infallible");
    encode_optional_digest(&mut encoder, draft.signer_previous);
    encoder.u8(7).expect("Vec writes are infallible");
    encode_digest(&mut encoder, draft.scope);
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

fn validate_draft(draft: &ParticipationDraft) -> bool {
    draft.authored_at_ms <= MAX_SAFE_UINT
        && draft.capability_proofs.len() <= MAX_PROOFS
        && valid_sorted_unique_digests(&draft.capability_proofs)
        && validate_body(&draft.body)
}

pub fn participation_state_digest(
    preimage: &ParticipationStatePreimage,
) -> Result<Digest32, ParticipationBuildError> {
    if preimage.settled_event_frontier.len() > MAX_FRONTIER_EVENTS
        || !valid_sorted_unique_digests(&preimage.settled_event_frontier)
        || preimage.live_invitations > MAX_LIVE_INVITATIONS
        || preimage.active_participations > MAX_ACTIVE_PARTICIPATIONS
        || preimage.administrative_grants > MAX_ADMINISTRATIVE_GRANTS
    {
        return Err(ParticipationBuildError::ProfileInvalid);
    }
    let mut encoder = Encoder::new(Vec::new());
    encoder.map(8).expect("Vec writes are infallible");
    encoder.u8(0).expect("Vec writes are infallible");
    encode_digest(&mut encoder, preimage.scope);
    encoder.u8(1).expect("Vec writes are infallible");
    encode_optional_digest(&mut encoder, preimage.controller_state_event_id);
    encoder.u8(2).expect("Vec writes are infallible");
    encode_optional_digest(&mut encoder, preimage.rules_digest);
    encoder.u8(3).expect("Vec writes are infallible");
    encode_optional_digest(&mut encoder, preimage.community_descriptor_digest);
    encoder.u8(4).expect("Vec writes are infallible");
    encoder
        .array(preimage.settled_event_frontier.len() as u64)
        .expect("Vec writes are infallible");
    for event_id in &preimage.settled_event_frontier {
        encode_digest(&mut encoder, *event_id);
    }
    encoder.u8(5).expect("Vec writes are infallible");
    encoder
        .u64(preimage.live_invitations)
        .expect("Vec writes are infallible");
    encoder.u8(6).expect("Vec writes are infallible");
    encoder
        .u64(preimage.active_participations)
        .expect("Vec writes are infallible");
    encoder.u8(7).expect("Vec writes are infallible");
    encoder
        .u64(preimage.administrative_grants)
        .expect("Vec writes are infallible");
    Ok(digest(&[
        PREVIEW_PARTICIPATION_STATE_DOMAIN,
        &encoder.into_writer(),
    ]))
}

pub fn sign_participation_event(
    draft: &ParticipationDraft,
    signing_seed: &[u8; 32],
) -> Result<ParticipationSignedEvent, ParticipationBuildError> {
    if (draft.signer_sequence == 0) != draft.signer_previous.is_none() {
        return Err(ParticipationBuildError::SignerLinkInvalid);
    }
    if !validate_draft(draft) {
        return Err(ParticipationBuildError::ProfileInvalid);
    }
    let signing_key = SigningKey::from_bytes(signing_seed);
    if key_id(
        draft.issuer_identity,
        &signing_key.verifying_key().to_bytes(),
    ) != draft.signing_key_ref
    {
        return Err(ParticipationBuildError::SigningKeyMismatch);
    }
    let body_bytes = encode_body(&draft.body);
    if body_bytes.is_empty() || body_bytes.len() > MAX_BODY_BYTES {
        return Err(ParticipationBuildError::EncodedBoundExceeded);
    }
    let payload = encode_payload(draft, &body_bytes);
    let bytes = event_bytes(&payload, &signing_key);
    if bytes.len() > MAX_EVENT_BYTES {
        return Err(ParticipationBuildError::EncodedBoundExceeded);
    }
    let event_id = event_id_from_complete_bytes(&bytes)
        .ok_or(ParticipationBuildError::SelfVerificationFailed)?;
    if parse_participation_event("self-verify", &bytes)
        .map_err(|_| ParticipationBuildError::SelfVerificationFailed)?
        .event_id
        != event_id
    {
        return Err(ParticipationBuildError::SelfVerificationFailed);
    }
    let signature_structure_bytes = signature_structure(&payload);
    let mut summary = Encoder::new(Vec::new());
    summary.map(9).expect("Vec writes are infallible");
    summary.u8(0).expect("Vec writes are infallible");
    summary
        .str(PREVIEW_PARTICIPATION_PROFILE)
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
    encode_digest(&mut summary, draft.scope);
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
        .bytes(&signature_structure_bytes)
        .expect("Vec writes are infallible");
    let summary_bytes = summary.into_writer();
    Ok(ParticipationSignedEvent {
        event_id,
        review: ParticipationSigningReview {
            impact: u8::from(draft.body.is_high_impact()),
            profile: PREVIEW_PARTICIPATION_PROFILE.to_owned(),
            kind: draft.body.kind().to_owned(),
            issuer_identity: draft.issuer_identity,
            signing_key_ref: draft.signing_key_ref,
            scope: draft.scope,
            capability_proofs: draft.capability_proofs.clone(),
            body_hex: hex(&body_bytes),
            payload_hex: hex(&payload),
            signature_structure_hex: hex(&signature_structure_bytes),
            summary_id: digest(&[
                PREVIEW_PARTICIPATION_SIGNING_SUMMARY_ID_DOMAIN,
                &summary_bytes,
            ]),
        },
        bytes,
    })
}

fn required_map<'a>(
    value: &'a Value<'_>,
    expected_len: usize,
    maximum_key: u64,
) -> Result<&'a [(Value<'a>, Value<'a>)], ParticipationParseError> {
    let pairs = value
        .as_map()
        .filter(|pairs| pairs.len() == expected_len)
        .ok_or(ParticipationParseError::BodySchema)?;
    if pairs
        .iter()
        .any(|(key, _)| !matches!(key.as_u64(), Some(value) if value <= maximum_key))
        || (0..=maximum_key).any(|key| map_get_u64(pairs, key).is_none())
    {
        return Err(ParticipationParseError::BodySchema);
    }
    Ok(pairs)
}

fn value_digest(value: &Value<'_>) -> Result<Digest32, ParticipationParseError> {
    value
        .as_bytes()
        .and_then(|bytes| <[u8; 32]>::try_from(bytes).ok())
        .map(Digest32::new)
        .ok_or(ParticipationParseError::BodySchema)
}

fn optional_value_digest(value: &Value<'_>) -> Result<Option<Digest32>, ParticipationParseError> {
    if matches!(value, Value::Null) {
        Ok(None)
    } else {
        value_digest(value).map(Some)
    }
}

fn value_nonce(value: &Value<'_>) -> Result<[u8; 32], ParticipationParseError> {
    value
        .as_bytes()
        .and_then(|bytes| <[u8; 32]>::try_from(bytes).ok())
        .ok_or(ParticipationParseError::BodySchema)
}

fn value_optional_u64(value: &Value<'_>) -> Result<Option<u64>, ParticipationParseError> {
    if matches!(value, Value::Null) {
        Ok(None)
    } else {
        value
            .as_u64()
            .filter(|number| *number <= MAX_SAFE_UINT)
            .map(Some)
            .ok_or(ParticipationParseError::BodySchema)
    }
}

fn value_text(value: &Value<'_>) -> Result<String, ParticipationParseError> {
    value
        .as_text()
        .map(str::to_owned)
        .ok_or(ParticipationParseError::BodySchema)
}

fn value_digest_list(value: &Value<'_>) -> Result<Vec<Digest32>, ParticipationParseError> {
    let list = value
        .as_array()
        .ok_or(ParticipationParseError::BodySchema)?;
    if list.len() > MAX_CAPABILITY_OFFERS {
        return Err(ParticipationParseError::BodySchema);
    }
    list.iter().map(value_digest).collect()
}

fn value_evidence(value: &Value<'_>) -> Result<EvidenceReference, ParticipationParseError> {
    let array = value
        .as_array()
        .filter(|values| values.len() == 3)
        .ok_or(ParticipationParseError::BodySchema)?;
    Ok(EvidenceReference {
        sha256: value_digest(&array[0])?,
        byte_length: array[1]
            .as_u64()
            .filter(|length| (1..=MAX_EVIDENCE_BYTES).contains(length))
            .ok_or(ParticipationParseError::BodySchema)?,
        visibility: array[2]
            .as_u64()
            .and_then(|value| u8::try_from(value).ok())
            .filter(|visibility| *visibility <= 1)
            .ok_or(ParticipationParseError::BodySchema)?,
    })
}

fn value_route(value: &Value<'_>) -> Result<RouteReference, ParticipationParseError> {
    let array = value
        .as_array()
        .filter(|values| values.len() == 2)
        .ok_or(ParticipationParseError::BodySchema)?;
    Ok(RouteReference {
        sha256: value_digest(&array[0])?,
        byte_length: array[1]
            .as_u64()
            .filter(|length| (1..=MAX_EVIDENCE_BYTES).contains(length))
            .ok_or(ParticipationParseError::BodySchema)?,
    })
}

fn parse_body(kind: &str, value: &Value<'_>) -> Result<ParticipationBody, ParticipationParseError> {
    let body = match kind {
        "participation.authority.grant" => {
            let fields = required_map(value, 6, 5)?;
            let actions = map_get_u64(fields, 3)
                .and_then(Value::as_array)
                .ok_or(ParticipationParseError::BodySchema)?
                .iter()
                .map(|action| {
                    action
                        .as_u64()
                        .and_then(|value| u8::try_from(value).ok())
                        .filter(|code| *code <= 3)
                        .ok_or(ParticipationParseError::BodySchema)
                })
                .collect::<Result<Vec<_>, _>>()?;
            ParticipationBody::AuthorityGrant {
                grant_nonce: value_nonce(
                    map_get_u64(fields, 0).ok_or(ParticipationParseError::BodySchema)?,
                )?,
                grantee_identity: value_digest(
                    map_get_u64(fields, 1).ok_or(ParticipationParseError::BodySchema)?,
                )?,
                grantee_key_ref: value_digest(
                    map_get_u64(fields, 2).ok_or(ParticipationParseError::BodySchema)?,
                )?,
                actions,
                controller_state_event_id: value_digest(
                    map_get_u64(fields, 4).ok_or(ParticipationParseError::BodySchema)?,
                )?,
                expires_at_ms: value_optional_u64(
                    map_get_u64(fields, 5).ok_or(ParticipationParseError::BodySchema)?,
                )?,
            }
        }
        "participation.authority.revoke" => {
            let fields = required_map(value, 1, 0)?;
            ParticipationBody::AuthorityRevoke {
                grant_event_id: value_digest(
                    map_get_u64(fields, 0).ok_or(ParticipationParseError::BodySchema)?,
                )?,
            }
        }
        "participation.action.confirm" => {
            let fields = required_map(value, 7, 6)?;
            ParticipationBody::ActionConfirm {
                action_event_id: value_digest(
                    map_get_u64(fields, 0).ok_or(ParticipationParseError::BodySchema)?,
                )?,
                administrative_grant_event_id: value_digest(
                    map_get_u64(fields, 1).ok_or(ParticipationParseError::BodySchema)?,
                )?,
                expected_controller_state_event_id: value_digest(
                    map_get_u64(fields, 2).ok_or(ParticipationParseError::BodySchema)?,
                )?,
                expected_rules_digest: value_digest(
                    map_get_u64(fields, 3).ok_or(ParticipationParseError::BodySchema)?,
                )?,
                expected_participation_state_digest: value_digest(
                    map_get_u64(fields, 4).ok_or(ParticipationParseError::BodySchema)?,
                )?,
                resulting_participation_state_digest: value_digest(
                    map_get_u64(fields, 5).ok_or(ParticipationParseError::BodySchema)?,
                )?,
                confirmation_nonce: value_nonce(
                    map_get_u64(fields, 6).ok_or(ParticipationParseError::BodySchema)?,
                )?,
            }
        }
        "invitation.issue" => {
            let fields = required_map(value, 11, 10)?;
            let maximum_uses = map_get_u64(fields, 9)
                .and_then(Value::as_u64)
                .ok_or(ParticipationParseError::BodySchema)?;
            let offered_capability_event_ids = value_digest_list(
                map_get_u64(fields, 8).ok_or(ParticipationParseError::BodySchema)?,
            )?;
            let mode = match map_get_u64(fields, 4)
                .and_then(Value::as_u64)
                .ok_or(ParticipationParseError::BodySchema)?
            {
                0 => InvitationMode::TargetIdentity,
                1 => InvitationMode::BearerCommitment,
                _ => return Err(ParticipationParseError::BodySchema),
            };
            if maximum_uses != 1 {
                return Err(ParticipationParseError::BodySchema);
            }
            if matches!(mode, InvitationMode::BearerCommitment)
                && !offered_capability_event_ids.is_empty()
            {
                return Err(ParticipationParseError::BearerCapabilitiesPresent);
            }
            ParticipationBody::InvitationIssue {
                invitation_nonce: value_nonce(
                    map_get_u64(fields, 0).ok_or(ParticipationParseError::BodySchema)?,
                )?,
                administrative_grant_event_id: optional_value_digest(
                    map_get_u64(fields, 1).ok_or(ParticipationParseError::BodySchema)?,
                )?,
                rules_sha256: value_digest(
                    map_get_u64(fields, 2).ok_or(ParticipationParseError::BodySchema)?,
                )?,
                community_descriptor_sha256: value_digest(
                    map_get_u64(fields, 3).ok_or(ParticipationParseError::BodySchema)?,
                )?,
                mode,
                target_identity: optional_value_digest(
                    map_get_u64(fields, 5).ok_or(ParticipationParseError::BodySchema)?,
                )?,
                bearer_secret_sha256: optional_value_digest(
                    map_get_u64(fields, 6).ok_or(ParticipationParseError::BodySchema)?,
                )?,
                offered_role_text: value_text(
                    map_get_u64(fields, 7).ok_or(ParticipationParseError::BodySchema)?,
                )?,
                offered_capability_event_ids,
                maximum_uses,
                expires_at_ms: value_optional_u64(
                    map_get_u64(fields, 10).ok_or(ParticipationParseError::BodySchema)?,
                )?,
            }
        }
        "invitation.revoke" => {
            let fields = required_map(value, 1, 0)?;
            ParticipationBody::InvitationRevoke {
                invitation_event_id: value_digest(
                    map_get_u64(fields, 0).ok_or(ParticipationParseError::BodySchema)?,
                )?,
            }
        }
        "invitation.accept" => {
            let fields = required_map(value, 7, 6)?;
            ParticipationBody::InvitationAccept {
                invitation_event_id: value_digest(
                    map_get_u64(fields, 0).ok_or(ParticipationParseError::BodySchema)?,
                )?,
                participant_identity: value_digest(
                    map_get_u64(fields, 1).ok_or(ParticipationParseError::BodySchema)?,
                )?,
                participation_device_key_id: value_digest(
                    map_get_u64(fields, 2).ok_or(ParticipationParseError::BodySchema)?,
                )?,
                rules_sha256: value_digest(
                    map_get_u64(fields, 3).ok_or(ParticipationParseError::BodySchema)?,
                )?,
                community_descriptor_sha256: value_digest(
                    map_get_u64(fields, 4).ok_or(ParticipationParseError::BodySchema)?,
                )?,
                acceptance_nonce: value_nonce(
                    map_get_u64(fields, 5).ok_or(ParticipationParseError::BodySchema)?,
                )?,
                bearer_redemption_commitment: optional_value_digest(
                    map_get_u64(fields, 6).ok_or(ParticipationParseError::BodySchema)?,
                )?,
            }
        }
        "bootstrap.receipt" => {
            let fields = required_map(value, 5, 4)?;
            ParticipationBody::BootstrapReceipt {
                bootstrap_id: value_digest(
                    map_get_u64(fields, 0).ok_or(ParticipationParseError::BodySchema)?,
                )?,
                bootstrap_sha256: value_digest(
                    map_get_u64(fields, 1).ok_or(ParticipationParseError::BodySchema)?,
                )?,
                bootstrap_byte_length: map_get_u64(fields, 2)
                    .and_then(Value::as_u64)
                    .filter(|length| (1..=MAX_BOOTSTRAP_BYTES).contains(length))
                    .ok_or(ParticipationParseError::BodySchema)?,
                community_descriptor_sha256: value_digest(
                    map_get_u64(fields, 3).ok_or(ParticipationParseError::BodySchema)?,
                )?,
                receipt_nonce: value_nonce(
                    map_get_u64(fields, 4).ok_or(ParticipationParseError::BodySchema)?,
                )?,
            }
        }
        "participation.approve" => {
            let fields = required_map(value, 9, 8)?;
            ParticipationBody::ParticipationApprove {
                invitation_event_id: value_digest(
                    map_get_u64(fields, 0).ok_or(ParticipationParseError::BodySchema)?,
                )?,
                acceptance_event_id: value_digest(
                    map_get_u64(fields, 1).ok_or(ParticipationParseError::BodySchema)?,
                )?,
                participant_identity: value_digest(
                    map_get_u64(fields, 2).ok_or(ParticipationParseError::BodySchema)?,
                )?,
                participation_device_key_id: value_digest(
                    map_get_u64(fields, 3).ok_or(ParticipationParseError::BodySchema)?,
                )?,
                rules_sha256: value_digest(
                    map_get_u64(fields, 4).ok_or(ParticipationParseError::BodySchema)?,
                )?,
                community_descriptor_sha256: value_digest(
                    map_get_u64(fields, 5).ok_or(ParticipationParseError::BodySchema)?,
                )?,
                bearer_preimage_checked: map_get_u64(fields, 6)
                    .and_then(Value::as_bool)
                    .ok_or(ParticipationParseError::BodySchema)?,
                role_label: value_text(
                    map_get_u64(fields, 7).ok_or(ParticipationParseError::BodySchema)?,
                )?,
                capability_event_ids: value_digest_list(
                    map_get_u64(fields, 8).ok_or(ParticipationParseError::BodySchema)?,
                )?,
            }
        }
        "participation.leave" => {
            let fields = required_map(value, 1, 0)?;
            ParticipationBody::ParticipationLeave {
                approval_event_id: value_digest(
                    map_get_u64(fields, 0).ok_or(ParticipationParseError::BodySchema)?,
                )?,
            }
        }
        "participation.departure.assist" => {
            let fields = required_map(value, 4, 3)?;
            ParticipationBody::DepartureAssist {
                approval_event_id: value_digest(
                    map_get_u64(fields, 0).ok_or(ParticipationParseError::BodySchema)?,
                )?,
                departing_identity: value_digest(
                    map_get_u64(fields, 1).ok_or(ParticipationParseError::BodySchema)?,
                )?,
                assistance_evidence: value_evidence(
                    map_get_u64(fields, 2).ok_or(ParticipationParseError::BodySchema)?,
                )?,
                appeal_route: value_route(
                    map_get_u64(fields, 3).ok_or(ParticipationParseError::BodySchema)?,
                )?,
            }
        }
        "participation.remove" => {
            let fields = required_map(value, 3, 2)?;
            ParticipationBody::ParticipationRemove {
                approval_event_id: value_digest(
                    map_get_u64(fields, 0).ok_or(ParticipationParseError::BodySchema)?,
                )?,
                reason: value_evidence(
                    map_get_u64(fields, 1).ok_or(ParticipationParseError::BodySchema)?,
                )?,
                appeal_route: value_route(
                    map_get_u64(fields, 2).ok_or(ParticipationParseError::BodySchema)?,
                )?,
            }
        }
        "participation.appeal" => {
            let fields = required_map(value, 3, 2)?;
            ParticipationBody::ParticipationAppeal {
                removal_event_id: value_digest(
                    map_get_u64(fields, 0).ok_or(ParticipationParseError::BodySchema)?,
                )?,
                statement_digest: value_digest(
                    map_get_u64(fields, 1).ok_or(ParticipationParseError::BodySchema)?,
                )?,
                requested_remedy: value_text(
                    map_get_u64(fields, 2).ok_or(ParticipationParseError::BodySchema)?,
                )?,
            }
        }
        "participation.review" => {
            let fields = required_map(value, 5, 4)?;
            let appeal_event_id = optional_value_digest(
                map_get_u64(fields, 1).ok_or(ParticipationParseError::BodySchema)?,
            )?;
            let external = map_get_u64(fields, 2).ok_or(ParticipationParseError::BodySchema)?;
            let external_appeal_reference = if matches!(external, Value::Null) {
                None
            } else {
                Some(value_route(external)?)
            };
            if appeal_event_id.is_some() == external_appeal_reference.is_some() {
                return Err(ParticipationParseError::BodySchema);
            }
            let reason_codes = map_get_u64(fields, 4)
                .and_then(Value::as_array)
                .ok_or(ParticipationParseError::BodySchema)?
                .iter()
                .map(value_text)
                .collect::<Result<Vec<_>, _>>()?;
            ParticipationBody::ParticipationReview {
                removal_event_id: value_digest(
                    map_get_u64(fields, 0).ok_or(ParticipationParseError::BodySchema)?,
                )?,
                appeal_event_id,
                external_appeal_reference,
                outcome: match map_get_u64(fields, 3)
                    .and_then(Value::as_u64)
                    .ok_or(ParticipationParseError::BodySchema)?
                {
                    0 => ReviewOutcome::Uphold,
                    1 => ReviewOutcome::Remand,
                    2 => ReviewOutcome::Restore,
                    _ => return Err(ParticipationParseError::BodySchema),
                },
                reason_codes,
            }
        }
        _ => return Err(ParticipationParseError::Profile),
    };
    validate_body(&body)
        .then_some(body)
        .ok_or(ParticipationParseError::BodySchema)
}

pub fn parse_participation_event(
    label: &str,
    bytes: &[u8],
) -> Result<ParticipationParsedEvent, ParticipationParseError> {
    if bytes.is_empty() || bytes.len() > MAX_EVENT_BYTES {
        return Err(ParticipationParseError::Envelope);
    }
    let mut budget = Budget::default();
    let outer = decode_canonical_with_budget(bytes, 0, Limits::envelope(), &mut budget)
        .map_err(|_| ParticipationParseError::Envelope)?;
    let Value::Tag(18, tagged) = outer else {
        return Err(ParticipationParseError::Envelope);
    };
    let envelope = tagged
        .as_array()
        .filter(|values| values.len() == 4)
        .ok_or(ParticipationParseError::Envelope)?;
    if envelope[0].as_bytes() != Some(PROTECTED_ED25519)
        || !envelope[1].as_map().is_some_and(<[_]>::is_empty)
    {
        return Err(ParticipationParseError::Envelope);
    }
    let payload_bytes = envelope[2]
        .as_bytes()
        .filter(|value| !value.is_empty() && value.len() <= MAX_PAYLOAD_BYTES)
        .ok_or(ParticipationParseError::Envelope)?;
    let signature = envelope[3]
        .as_bytes()
        .and_then(|value| <[u8; 64]>::try_from(value).ok())
        .ok_or(ParticipationParseError::Envelope)?;
    let payload = decode_canonical_with_budget(payload_bytes, 2, Limits::payload(), &mut budget)
        .map_err(|_| ParticipationParseError::Envelope)?;
    let fields = required_map(&payload, 14, 13).map_err(|_| ParticipationParseError::Profile)?;
    let wire = map_get_u64(fields, 0)
        .and_then(Value::as_array)
        .filter(|value| value.len() == 2)
        .ok_or(ParticipationParseError::Profile)?;
    if wire[0].as_u64() != Some(0) || wire[1].as_u64() != Some(0) {
        return Err(ParticipationParseError::Profile);
    }
    let profile = map_get_u64(fields, 1)
        .and_then(Value::as_array)
        .filter(|value| value.len() == 3)
        .ok_or(ParticipationParseError::Profile)?;
    if profile[0].as_text() != Some(PREVIEW_PARTICIPATION_PROFILE)
        || profile[1].as_u64() != Some(PREVIEW_PARTICIPATION_VERSION[0])
        || profile[2].as_u64() != Some(PREVIEW_PARTICIPATION_VERSION[1])
    {
        return Err(ParticipationParseError::Profile);
    }
    let kind = map_get_u64(fields, 2)
        .and_then(Value::as_text)
        .ok_or(ParticipationParseError::Profile)?;
    let issuer_identity =
        value_digest(map_get_u64(fields, 3).ok_or(ParticipationParseError::Profile)?)
            .map_err(|_| ParticipationParseError::Profile)?;
    let signing_key_ref =
        value_digest(map_get_u64(fields, 4).ok_or(ParticipationParseError::Profile)?)
            .map_err(|_| ParticipationParseError::Profile)?;
    let signer_sequence = map_get_u64(fields, 5)
        .and_then(Value::as_u64)
        .filter(|value| *value <= MAX_SAFE_UINT)
        .ok_or(ParticipationParseError::Profile)?;
    let signer_previous =
        optional_value_digest(map_get_u64(fields, 6).ok_or(ParticipationParseError::Profile)?)
            .map_err(|_| ParticipationParseError::Profile)?;
    if (signer_sequence == 0) != signer_previous.is_none() {
        return Err(ParticipationParseError::Profile);
    }
    let scope = value_digest(map_get_u64(fields, 7).ok_or(ParticipationParseError::Profile)?)
        .map_err(|_| ParticipationParseError::Profile)?;
    let authored_at_ms = map_get_u64(fields, 8)
        .and_then(Value::as_u64)
        .filter(|value| *value <= MAX_SAFE_UINT)
        .ok_or(ParticipationParseError::Profile)?;
    let body_bytes = map_get_u64(fields, 9)
        .and_then(Value::as_bytes)
        .filter(|value| !value.is_empty() && value.len() <= MAX_BODY_BYTES)
        .ok_or(ParticipationParseError::Profile)?;
    let body_value = decode_canonical_with_budget(body_bytes, 3, Limits::ion_value(), &mut budget)
        .map_err(|_| ParticipationParseError::BodySchema)?;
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
        return Err(ParticipationParseError::Profile);
    }
    let proofs = map_get_u64(fields, 11)
        .and_then(Value::as_array)
        .filter(|values| values.len() <= MAX_PROOFS)
        .ok_or(ParticipationParseError::Profile)?;
    let capability_proofs: Vec<_> = proofs
        .iter()
        .map(value_digest)
        .collect::<Result<_, _>>()
        .map_err(|_| ParticipationParseError::Profile)?;
    if !valid_sorted_unique_digests(&capability_proofs) {
        return Err(ParticipationParseError::Profile);
    }
    let body = parse_body(kind, &body_value)?;
    let event_id = digest(&[EVENT_ID_DOMAIN, bytes]);
    Ok(ParticipationParsedEvent {
        label: label.to_owned(),
        payload_bytes: payload_bytes.to_vec(),
        signature,
        event_id,
        issuer_identity,
        signing_key_ref,
        signer_sequence,
        signer_previous,
        scope,
        authored_at_ms,
        capability_proofs,
        body,
        signature_structure_bytes: signature_structure(payload_bytes),
    })
}

impl ParticipationParsedEvent {
    pub fn verify_signature(&self, verifying_key: &ed25519_dalek::VerifyingKey) -> bool {
        verifying_key
            .verify(
                &self.signature_structure_bytes,
                &Signature::from_bytes(&self.signature),
            )
            .is_ok()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const CONTROLLER_SEED: [u8; 32] = [0x11; 32];
    const ADMIN_SEED: [u8; 32] = [0x22; 32];
    const PARTICIPANT_SEED: [u8; 32] = [0x33; 32];

    fn key_ref_for(identity_id: Digest32, seed: &[u8; 32]) -> Digest32 {
        key_id(
            identity_id,
            &SigningKey::from_bytes(seed).verifying_key().to_bytes(),
        )
    }

    fn synthetic_identity(seed: u8) -> (Digest32, [u8; 32], Digest32) {
        let root_seed = [seed; 32];
        let genesis = crate::create_core_0_0_identity(&root_seed, &[seed; 32]).expect("genesis");
        let identity_id = crate::identity_id_from_genesis(genesis.event_id);
        let root_key_ref = key_ref_for(identity_id, &root_seed);
        (identity_id, root_seed, root_key_ref)
    }

    fn namespace() -> Digest32 {
        Digest32::new([0x66; 32])
    }

    fn authority_grant_draft(
        identity_id: Digest32,
        grantee_key_ref: Digest32,
    ) -> ParticipationDraft {
        ParticipationDraft {
            issuer_identity: identity_id,
            signing_key_ref: key_ref_for(identity_id, &CONTROLLER_SEED),
            signer_sequence: 0,
            signer_previous: None,
            scope: namespace(),
            authored_at_ms: 1_700_000_000_000,
            capability_proofs: vec![Digest32::new([0x41; 32])],
            body: ParticipationBody::AuthorityGrant {
                grant_nonce: [0x0A; 32],
                grantee_identity: identity_id,
                grantee_key_ref,
                actions: vec![0, 1, 3],
                controller_state_event_id: Digest32::new([0x43; 32]),
                expires_at_ms: None,
            },
        }
    }

    fn one_draft_per_kind(
        controller: Digest32,
        controller_key: Digest32,
        admin: Digest32,
        admin_key: Digest32,
        participant: Digest32,
        participant_key: Digest32,
    ) -> Vec<ParticipationDraft> {
        let scope = namespace();
        let common = |sequence: u64, previous: Option<Digest32>| ParticipationDraft {
            issuer_identity: controller,
            signing_key_ref: controller_key,
            signer_sequence: sequence,
            signer_previous: previous,
            scope,
            authored_at_ms: 1_700_000_000_000 + sequence,
            capability_proofs: Vec::new(),
            body: ParticipationBody::ParticipationLeave {
                approval_event_id: Digest32::new([0x50; 32]),
            },
        };
        let drafts = vec![
            authority_grant_draft(controller, admin_key),
            ParticipationDraft {
                issuer_identity: controller,
                signing_key_ref: controller_key,
                signer_sequence: 1,
                signer_previous: Some(Digest32::new([0x91; 32])),
                scope,
                authored_at_ms: 2,
                capability_proofs: vec![Digest32::new([0x41; 32])],
                body: ParticipationBody::AuthorityRevoke {
                    grant_event_id: Digest32::new([0x42; 32]),
                },
            },
            ParticipationDraft {
                issuer_identity: controller,
                signing_key_ref: controller_key,
                signer_sequence: 2,
                signer_previous: Some(Digest32::new([0x92; 32])),
                scope,
                authored_at_ms: 3,
                capability_proofs: vec![Digest32::new([0x43; 32])],
                body: ParticipationBody::ActionConfirm {
                    action_event_id: Digest32::new([0x44; 32]),
                    administrative_grant_event_id: Digest32::new([0x45; 32]),
                    expected_controller_state_event_id: Digest32::new([0x46; 32]),
                    expected_rules_digest: Digest32::new([0x47; 32]),
                    expected_participation_state_digest: Digest32::new([0x48; 32]),
                    resulting_participation_state_digest: Digest32::new([0x49; 32]),
                    confirmation_nonce: [0x0C; 32],
                },
            },
            ParticipationDraft {
                issuer_identity: admin,
                signing_key_ref: admin_key,
                signer_sequence: 3,
                signer_previous: Some(Digest32::new([0x93; 32])),
                scope,
                authored_at_ms: 4,
                capability_proofs: vec![Digest32::new([0x4A; 32])],
                body: ParticipationBody::InvitationIssue {
                    invitation_nonce: [0x0D; 32],
                    administrative_grant_event_id: Some(Digest32::new([0x4B; 32])),
                    rules_sha256: Digest32::new([0x4C; 32]),
                    community_descriptor_sha256: Digest32::new([0x4D; 32]),
                    mode: InvitationMode::TargetIdentity,
                    target_identity: Some(participant),
                    bearer_secret_sha256: None,
                    offered_role_text: "maker".to_owned(),
                    offered_capability_event_ids: vec![Digest32::new([0x30; 32])],
                    maximum_uses: 1,
                    expires_at_ms: None,
                },
            },
            ParticipationDraft {
                issuer_identity: admin,
                signing_key_ref: admin_key,
                signer_sequence: 4,
                signer_previous: Some(Digest32::new([0x94; 32])),
                scope,
                authored_at_ms: 5,
                capability_proofs: Vec::new(),
                body: ParticipationBody::InvitationRevoke {
                    invitation_event_id: Digest32::new([0x4E; 32]),
                },
            },
            ParticipationDraft {
                issuer_identity: participant,
                signing_key_ref: participant_key,
                signer_sequence: 0,
                signer_previous: None,
                scope,
                authored_at_ms: 6,
                capability_proofs: Vec::new(),
                body: ParticipationBody::InvitationAccept {
                    invitation_event_id: Digest32::new([0x4F; 32]),
                    participant_identity: participant,
                    participation_device_key_id: participant_key,
                    rules_sha256: Digest32::new([0x4C; 32]),
                    community_descriptor_sha256: Digest32::new([0x4D; 32]),
                    acceptance_nonce: [0x0E; 32],
                    bearer_redemption_commitment: None,
                },
            },
            ParticipationDraft {
                issuer_identity: participant,
                signing_key_ref: participant_key,
                signer_sequence: 1,
                signer_previous: Some(Digest32::new([0x95; 32])),
                scope,
                authored_at_ms: 7,
                capability_proofs: Vec::new(),
                body: ParticipationBody::BootstrapReceipt {
                    bootstrap_id: Digest32::new([0x52; 32]),
                    bootstrap_sha256: Digest32::new([0x53; 32]),
                    bootstrap_byte_length: 1_024,
                    community_descriptor_sha256: Digest32::new([0x4D; 32]),
                    receipt_nonce: [0x0F; 32],
                },
            },
            ParticipationDraft {
                issuer_identity: controller,
                signing_key_ref: controller_key,
                signer_sequence: 5,
                signer_previous: Some(Digest32::new([0x96; 32])),
                scope,
                authored_at_ms: 8,
                capability_proofs: Vec::new(),
                body: ParticipationBody::ParticipationApprove {
                    invitation_event_id: Digest32::new([0x4F; 32]),
                    acceptance_event_id: Digest32::new([0x55; 32]),
                    participant_identity: participant,
                    participation_device_key_id: participant_key,
                    rules_sha256: Digest32::new([0x4C; 32]),
                    community_descriptor_sha256: Digest32::new([0x4D; 32]),
                    bearer_preimage_checked: false,
                    role_label: "maker".to_owned(),
                    capability_event_ids: vec![Digest32::new([0x30; 32])],
                },
            },
            common(6, Some(Digest32::new([0x97; 32]))),
            ParticipationDraft {
                issuer_identity: admin,
                signing_key_ref: admin_key,
                signer_sequence: 7,
                signer_previous: Some(Digest32::new([0x98; 32])),
                scope,
                authored_at_ms: 10,
                capability_proofs: Vec::new(),
                body: ParticipationBody::DepartureAssist {
                    approval_event_id: Digest32::new([0x50; 32]),
                    departing_identity: participant,
                    assistance_evidence: EvidenceReference {
                        sha256: Digest32::new([0x56; 32]),
                        byte_length: 64,
                        visibility: 1,
                    },
                    appeal_route: RouteReference {
                        sha256: Digest32::new([0x57; 32]),
                        byte_length: 32,
                    },
                },
            },
            ParticipationDraft {
                issuer_identity: admin,
                signing_key_ref: admin_key,
                signer_sequence: 8,
                signer_previous: Some(Digest32::new([0x99; 32])),
                scope,
                authored_at_ms: 11,
                capability_proofs: Vec::new(),
                body: ParticipationBody::ParticipationRemove {
                    approval_event_id: Digest32::new([0x50; 32]),
                    reason: EvidenceReference {
                        sha256: Digest32::new([0x58; 32]),
                        byte_length: 128,
                        visibility: 0,
                    },
                    appeal_route: RouteReference {
                        sha256: Digest32::new([0x57; 32]),
                        byte_length: 32,
                    },
                },
            },
            ParticipationDraft {
                issuer_identity: participant,
                signing_key_ref: participant_key,
                signer_sequence: 2,
                signer_previous: Some(Digest32::new([0x9A; 32])),
                scope,
                authored_at_ms: 12,
                capability_proofs: Vec::new(),
                body: ParticipationBody::ParticipationAppeal {
                    removal_event_id: Digest32::new([0x5A; 32]),
                    statement_digest: Digest32::new([0x5B; 32]),
                    requested_remedy: "restore".to_owned(),
                },
            },
            ParticipationDraft {
                issuer_identity: controller,
                signing_key_ref: controller_key,
                signer_sequence: 9,
                signer_previous: Some(Digest32::new([0x9B; 32])),
                scope,
                authored_at_ms: 13,
                capability_proofs: Vec::new(),
                body: ParticipationBody::ParticipationReview {
                    removal_event_id: Digest32::new([0x5A; 32]),
                    appeal_event_id: Some(Digest32::new([0x5C; 32])),
                    external_appeal_reference: None,
                    outcome: ReviewOutcome::Remand,
                    reason_codes: vec!["needs-evidence".to_owned()],
                },
            },
        ];
        assert_eq!(drafts.len(), 13);
        drafts
    }

    fn signed(draft: &ParticipationDraft, seed: &[u8; 32]) -> ParticipationSignedEvent {
        sign_participation_event(draft, seed).expect("the closed profile accepts this draft")
    }

    fn raw_invitation_issue_body(
        mode: InvitationMode,
        target: Option<Digest32>,
        bearer: Option<Digest32>,
        capabilities: &[Digest32],
        maximum_uses: u64,
    ) -> Vec<u8> {
        encode_body(&ParticipationBody::InvitationIssue {
            invitation_nonce: [0x0D; 32],
            administrative_grant_event_id: None,
            rules_sha256: Digest32::new([0x4C; 32]),
            community_descriptor_sha256: Digest32::new([0x4D; 32]),
            mode,
            target_identity: target,
            bearer_secret_sha256: bearer,
            offered_role_text: "maker".to_owned(),
            offered_capability_event_ids: capabilities.to_vec(),
            maximum_uses,
            expires_at_ms: None,
        })
    }

    fn crafted_event(kind: &str, body: &[u8]) -> Vec<u8> {
        let mut encoder = Encoder::new(Vec::new());
        encoder.map(14).expect("Vec writes are infallible");
        encoder.u8(0).expect("Vec writes are infallible");
        encoder.array(2).expect("Vec writes are infallible");
        encoder.u8(0).expect("Vec writes are infallible");
        encoder.u8(0).expect("Vec writes are infallible");
        encoder.u8(1).expect("Vec writes are infallible");
        encoder.array(3).expect("Vec writes are infallible");
        encoder
            .str(PREVIEW_PARTICIPATION_PROFILE)
            .expect("Vec writes are infallible");
        encoder
            .u64(PREVIEW_PARTICIPATION_VERSION[0])
            .expect("Vec writes are infallible");
        encoder
            .u64(PREVIEW_PARTICIPATION_VERSION[1])
            .expect("Vec writes are infallible");
        encoder.u8(2).expect("Vec writes are infallible");
        encoder.str(kind).expect("Vec writes are infallible");
        encoder.u8(3).expect("Vec writes are infallible");
        encode_digest(&mut encoder, Digest32::new([0x11; 32]));
        encoder.u8(4).expect("Vec writes are infallible");
        encode_digest(&mut encoder, Digest32::new([0x12; 32]));
        encoder.u8(5).expect("Vec writes are infallible");
        encoder.u64(0).expect("Vec writes are infallible");
        encoder.u8(6).expect("Vec writes are infallible");
        encoder.null().expect("Vec writes are infallible");
        encoder.u8(7).expect("Vec writes are infallible");
        encode_digest(&mut encoder, namespace());
        encoder.u8(8).expect("Vec writes are infallible");
        encoder.u64(1).expect("Vec writes are infallible");
        encoder.u8(9).expect("Vec writes are infallible");
        encoder.bytes(body).expect("Vec writes are infallible");
        encoder.u8(10).expect("Vec writes are infallible");
        encoder.array(0).expect("Vec writes are infallible");
        encoder.u8(11).expect("Vec writes are infallible");
        encoder.array(0).expect("Vec writes are infallible");
        encoder.u8(12).expect("Vec writes are infallible");
        encoder.array(0).expect("Vec writes are infallible");
        encoder.u8(13).expect("Vec writes are infallible");
        encoder.array(0).expect("Vec writes are infallible");
        let payload = encoder.into_writer();
        let mut envelope = Encoder::new(Vec::new());
        envelope
            .tag(minicbor::data::Tag::new(18))
            .expect("Vec writes are infallible");
        envelope.array(4).expect("Vec writes are infallible");
        envelope
            .bytes(PROTECTED_ED25519)
            .expect("Vec writes are infallible");
        envelope.map(0).expect("Vec writes are infallible");
        envelope.bytes(&payload).expect("Vec writes are infallible");
        envelope
            .bytes(&[0u8; 64])
            .expect("Vec writes are infallible");
        envelope.into_writer()
    }

    #[test]
    fn signs_and_reparses_every_kind_deterministically() {
        let (controller, _controller_seed, controller_key) = synthetic_identity(0x11);
        let (admin, _admin_seed, admin_key) = synthetic_identity(0x22);
        let (participant, _participant_seed, participant_key) = synthetic_identity(0x33);
        let seeds = [CONTROLLER_SEED, ADMIN_SEED, PARTICIPANT_SEED];
        for draft in one_draft_per_kind(
            controller,
            controller_key,
            admin,
            admin_key,
            participant,
            participant_key,
        ) {
            let seed = if draft.issuer_identity == controller {
                &seeds[0]
            } else if draft.issuer_identity == admin {
                &seeds[1]
            } else {
                &seeds[2]
            };
            let first = signed(&draft, seed);
            let second = signed(&draft, seed);
            assert_eq!(first.bytes, second.bytes, "signing is deterministic");
            assert_eq!(first.review.summary_id, second.review.summary_id);
            let parsed =
                parse_participation_event("reparse", &first.bytes).expect("reparsed event");
            assert_eq!(parsed.event_id, first.event_id);
            assert_eq!(parsed.body, draft.body);
            assert_eq!(parsed.scope, draft.scope);
            assert_eq!(parsed.capability_proofs, draft.capability_proofs);
            let verifying_key = &SigningKey::from_bytes(seed).verifying_key();
            assert!(parsed.verify_signature(verifying_key));
            let mut mutated = first.bytes.clone();
            let last = mutated.len() - 1;
            mutated[last] ^= 1;
            let mutated_parsed = parse_participation_event("mutated", &mutated)
                .expect("structural parse is signature-agnostic");
            assert!(!mutated_parsed.verify_signature(verifying_key));
        }
    }

    #[test]
    fn rejects_invalid_drafts_before_signing() {
        let (controller, _, _) = synthetic_identity(0x11);
        let (_, _, admin_key) = synthetic_identity(0x22);
        let mut grant = authority_grant_draft(controller, admin_key);
        grant.signer_sequence = 1;
        assert_eq!(
            sign_participation_event(&grant, &CONTROLLER_SEED),
            Err(ParticipationBuildError::SignerLinkInvalid)
        );
        let mut grant = authority_grant_draft(controller, admin_key);
        if let ParticipationBody::AuthorityGrant { actions, .. } = &mut grant.body {
            actions.push(3);
        }
        assert_eq!(
            sign_participation_event(&grant, &CONTROLLER_SEED),
            Err(ParticipationBuildError::ProfileInvalid)
        );
        let mut grant = authority_grant_draft(controller, admin_key);
        grant.signing_key_ref = Digest32::new([0xFF; 32]);
        assert_eq!(
            sign_participation_event(&grant, &CONTROLLER_SEED),
            Err(ParticipationBuildError::SigningKeyMismatch)
        );
    }

    #[test]
    fn parses_bearer_and_shape_hostility_fail_closed() {
        let target = Digest32::new([0x33; 32]);
        let bearer = Digest32::new([0x77; 32]);
        let capability = Digest32::new([0x30; 32]);

        let hostile = crafted_event(
            "invitation.issue",
            &raw_invitation_issue_body(
                InvitationMode::BearerCommitment,
                None,
                Some(bearer),
                &[capability],
                1,
            ),
        );
        assert_eq!(
            parse_participation_event("bearer", &hostile),
            Err(ParticipationParseError::BearerCapabilitiesPresent)
        );

        let hostile = crafted_event(
            "invitation.issue",
            &raw_invitation_issue_body(InvitationMode::TargetIdentity, Some(target), None, &[], 2),
        );
        assert_eq!(
            parse_participation_event("uses", &hostile),
            Err(ParticipationParseError::BodySchema)
        );

        let hostile = crafted_event(
            "invitation.issue",
            &raw_invitation_issue_body(InvitationMode::TargetIdentity, None, Some(bearer), &[], 1),
        );
        assert_eq!(
            parse_participation_event("target", &hostile),
            Err(ParticipationParseError::BodySchema)
        );

        let hostile = crafted_event(
            "participation.review",
            &encode_body(&ParticipationBody::ParticipationReview {
                removal_event_id: target,
                appeal_event_id: None,
                external_appeal_reference: None,
                outcome: ReviewOutcome::Uphold,
                reason_codes: Vec::new(),
            }),
        );
        assert_eq!(
            parse_participation_event("review", &hostile),
            Err(ParticipationParseError::BodySchema)
        );

        let hostile = crafted_event(
            "participation.unknown",
            &encode_body(&ParticipationBody::ParticipationLeave {
                approval_event_id: target,
            }),
        );
        assert_eq!(
            parse_participation_event("unknown", &hostile),
            Err(ParticipationParseError::Profile)
        );
    }

    #[test]
    fn rejects_unknown_version_downgrade() {
        let (controller, _, _) = synthetic_identity(0x11);
        let (_, _, admin_key) = synthetic_identity(0x22);
        let grant = authority_grant_draft(controller, admin_key);
        let signed_event = signed(&grant, &CONTROLLER_SEED);
        let mut downgraded = signed_event.bytes.clone();
        let profile_offset = downgraded
            .windows(25)
            .position(|window| window == b"ion.preview-participation")
            .map(|position| position + 25)
            .expect("profile marker");
        assert_eq!(downgraded[profile_offset], 0);
        assert_eq!(downgraded[profile_offset + 1], 1);
        downgraded[profile_offset + 1] = 2;
        assert_eq!(
            parse_participation_event("downgrade", &downgraded),
            Err(ParticipationParseError::Profile)
        );
    }

    struct ReducerFixture {
        context: Participation01Context,
        identities: BTreeMap<&'static str, Digest32>,
        keys: BTreeMap<&'static str, Digest32>,
        seeds: BTreeMap<&'static str, [u8; 32]>,
        heads: BTreeMap<&'static str, Digest32>,
        sequences: BTreeMap<&'static str, u64>,
    }

    impl ReducerFixture {
        fn new() -> Self {
            let controller = synthetic_identity(0x71);
            let admin = synthetic_identity(0x72);
            let participant = synthetic_identity(0x73);
            let mut delegated_keys = BTreeMap::new();
            delegated_keys.insert(
                admin.2,
                (admin.0, SigningKey::from_bytes(&admin.1).verifying_key()),
            );
            delegated_keys.insert(
                participant.2,
                (
                    participant.0,
                    SigningKey::from_bytes(&participant.1).verifying_key(),
                ),
            );
            let mut identities = BTreeMap::new();
            identities.insert("controller", controller.0);
            identities.insert("admin", admin.0);
            identities.insert("participant", participant.0);
            let mut keys = BTreeMap::new();
            keys.insert("controller", controller.2);
            keys.insert("admin", admin.2);
            keys.insert("participant", participant.2);
            let mut seeds = BTreeMap::new();
            seeds.insert("controller", controller.1);
            seeds.insert("admin", admin.1);
            seeds.insert("participant", participant.1);
            Self {
                context: Participation01Context {
                    scope: Digest32::new([0x66; 32]),
                    controller_identity: controller.0,
                    controller_key_ref: controller.2,
                    controller_verifying_key: SigningKey::from_bytes(&controller.1).verifying_key(),
                    controller_state_event_id: Digest32::new([0x43; 32]),
                    rules_digest: Digest32::new([0x4C; 32]),
                    community_descriptor_sha256: Digest32::new([0x4D; 32]),
                    delegated_keys,
                },
                identities,
                keys,
                seeds,
                heads: BTreeMap::new(),
                sequences: BTreeMap::new(),
            }
        }

        fn sign(
            &mut self,
            body: ParticipationBody,
            author: &'static str,
        ) -> ParticipationSignedEvent {
            let draft = ParticipationDraft {
                issuer_identity: *self.identities.get(author).expect("identity"),
                signing_key_ref: *self.keys.get(author).expect("key"),
                signer_sequence: self.sequences.get(author).copied().unwrap_or(0),
                signer_previous: self.heads.get(author).copied(),
                scope: self.context.scope,
                authored_at_ms: 1_700_000_000_000,
                capability_proofs: Vec::new(),
                body,
            };
            let seed = *self.seeds.get(author).expect("seed");
            let signed = sign_participation_event(&draft, &seed).expect("draft signs");
            self.heads.insert(author, signed.event_id);
            self.sequences.insert(author, draft.signer_sequence + 1);
            signed
        }

        fn grant_to_admin(&mut self) -> ParticipationSignedEvent {
            self.sign(
                ParticipationBody::AuthorityGrant {
                    grant_nonce: [0x0A; 32],
                    grantee_identity: *self.identities.get("admin").expect("identity"),
                    grantee_key_ref: *self.keys.get("admin").expect("key"),
                    actions: vec![0, 1, 2, 3],
                    controller_state_event_id: self.context.controller_state_event_id,
                    expires_at_ms: None,
                },
                "controller",
            )
        }

        fn confirm(
            &mut self,
            action: &ParticipationSignedEvent,
            grant: &ParticipationSignedEvent,
            expected_state: Digest32,
            resulting_state: Digest32,
        ) -> ParticipationSignedEvent {
            self.sign(
                ParticipationBody::ActionConfirm {
                    action_event_id: action.event_id,
                    administrative_grant_event_id: grant.event_id,
                    expected_controller_state_event_id: self.context.controller_state_event_id,
                    expected_rules_digest: self.context.rules_digest,
                    expected_participation_state_digest: expected_state,
                    resulting_participation_state_digest: resulting_state,
                    confirmation_nonce: [0x0C; 32],
                },
                "controller",
            )
        }

        fn digest_over(
            &self,
            frontier: &[Digest32],
            live_invitations: u64,
            active_participations: u64,
        ) -> Digest32 {
            let mut sorted = frontier.to_vec();
            sorted.sort_unstable();
            participation_state_digest(&ParticipationStatePreimage {
                scope: self.context.scope,
                controller_state_event_id: Some(self.context.controller_state_event_id),
                rules_digest: Some(self.context.rules_digest),
                community_descriptor_digest: Some(self.context.community_descriptor_sha256),
                settled_event_frontier: sorted,
                live_invitations,
                active_participations,
                administrative_grants: 1,
            })
            .expect("the digest is within its bounds")
        }

        fn run(&self, inputs: &[(&str, Vec<u8>)]) -> Participation01Reconstruction {
            let borrowed: Vec<(&str, &[u8])> = inputs
                .iter()
                .map(|(label, bytes)| (*label, bytes.as_slice()))
                .collect();
            reconstruct_participation_0_1(&self.context, &borrowed)
        }
    }

    fn result_of<'a>(
        reconstruction: &'a Participation01Reconstruction,
        label: &str,
    ) -> &'a Participation01EventResult {
        reconstruction
            .event_results
            .iter()
            .find(|result| result.input_label == label)
            .unwrap_or_else(|| panic!("no result for {label}"))
    }

    #[test]
    fn full_delegated_lifecycle_settles_stepwise() {
        let mut fixture = ReducerFixture::new();
        let grant = fixture.grant_to_admin();
        let digest_after_grant = fixture.digest_over(&[grant.event_id], 0, 0);

        let issue = fixture.sign(
            ParticipationBody::InvitationIssue {
                invitation_nonce: [0x0D; 32],
                administrative_grant_event_id: Some(grant.event_id),
                rules_sha256: fixture.context.rules_digest,
                community_descriptor_sha256: fixture.context.community_descriptor_sha256,
                mode: InvitationMode::TargetIdentity,
                target_identity: Some(*fixture.identities.get("participant").expect("identity")),
                bearer_secret_sha256: None,
                offered_role_text: "maker".to_owned(),
                offered_capability_event_ids: Vec::new(),
                maximum_uses: 1,
                expires_at_ms: None,
            },
            "admin",
        );
        // The resulting digest the signer can predict: the settled frontier gains the
        // action only; the confirmation is the effect point, not a frontier event.
        let digest_after_issue = fixture.digest_over(&[grant.event_id, issue.event_id], 1, 0);
        let confirm_issue = fixture.confirm(&issue, &grant, digest_after_grant, digest_after_issue);

        let accept = fixture.sign(
            ParticipationBody::InvitationAccept {
                invitation_event_id: issue.event_id,
                participant_identity: *fixture.identities.get("participant").expect("identity"),
                participation_device_key_id: *fixture.keys.get("participant").expect("key"),
                rules_sha256: fixture.context.rules_digest,
                community_descriptor_sha256: fixture.context.community_descriptor_sha256,
                acceptance_nonce: [0x0E; 32],
                bearer_redemption_commitment: None,
            },
            "participant",
        );
        let receipt = fixture.sign(
            ParticipationBody::BootstrapReceipt {
                bootstrap_id: Digest32::new([0x52; 32]),
                bootstrap_sha256: Digest32::new([0x53; 32]),
                bootstrap_byte_length: 1_024,
                community_descriptor_sha256: fixture.context.community_descriptor_sha256,
                receipt_nonce: [0x0F; 32],
            },
            "participant",
        );
        let approve = fixture.sign(
            ParticipationBody::ParticipationApprove {
                invitation_event_id: issue.event_id,
                acceptance_event_id: accept.event_id,
                participant_identity: *fixture.identities.get("participant").expect("identity"),
                participation_device_key_id: *fixture.keys.get("participant").expect("key"),
                rules_sha256: fixture.context.rules_digest,
                community_descriptor_sha256: fixture.context.community_descriptor_sha256,
                bearer_preimage_checked: false,
                role_label: "maker".to_owned(),
                capability_event_ids: Vec::new(),
            },
            "admin",
        );
        let digest_before_confirming_approval = fixture.digest_over(
            &[
                grant.event_id,
                issue.event_id,
                accept.event_id,
                receipt.event_id,
            ],
            1,
            0,
        );
        let digest_after_confirming_approval = fixture.digest_over(
            &[
                grant.event_id,
                issue.event_id,
                accept.event_id,
                receipt.event_id,
                approve.event_id,
            ],
            0,
            1,
        );
        let confirm_approve = fixture.confirm(
            &approve,
            &grant,
            digest_before_confirming_approval,
            digest_after_confirming_approval,
        );
        let leave = fixture.sign(
            ParticipationBody::ParticipationLeave {
                approval_event_id: approve.event_id,
            },
            "participant",
        );

        let inputs = vec![
            ("grant", grant.bytes.clone()),
            ("issue", issue.bytes.clone()),
            ("confirm-issue", confirm_issue.bytes.clone()),
            ("accept", accept.bytes.clone()),
            ("receipt", receipt.bytes.clone()),
            ("approve", approve.bytes.clone()),
            ("confirm-approve", confirm_approve.bytes.clone()),
            ("leave", leave.bytes.clone()),
        ];
        let reconstruction = fixture.run(&inputs);
        assert_eq!(reconstruction.status, Participation01Status::Settled);
        for (label, reason) in [
            ("grant", Participation01Reason::Applied),
            ("issue", Participation01Reason::ActionConfirmationMissing),
            ("confirm-issue", Participation01Reason::Applied),
            ("accept", Participation01Reason::Applied),
            ("receipt", Participation01Reason::Applied),
            ("approve", Participation01Reason::ActionConfirmationMissing),
            ("confirm-approve", Participation01Reason::Applied),
            ("leave", Participation01Reason::Applied),
        ] {
            assert_eq!(
                result_of(&reconstruction, label).reason,
                reason,
                "unexpected reason for {label}"
            );
        }
        assert!(result_of(&reconstruction, "confirm-approve").authoritative);
        assert!(!result_of(&reconstruction, "issue").authoritative);
        let projection = &reconstruction.projection;
        assert_eq!(projection.participations.len(), 1);
        assert_eq!(
            projection.participations[0].state,
            Participation01PersonState::Left
        );
        assert!(
            projection
                .administrative_grants
                .iter()
                .all(|grant_projection| !grant_projection.revoked)
        );
        assert_eq!(projection.live_invitations.len(), 0);
        assert_eq!(projection.settled_event_ids.len(), 8 - 2);
        let digest_with_leave = fixture.digest_over(
            &[
                grant.event_id,
                issue.event_id,
                accept.event_id,
                receipt.event_id,
                approve.event_id,
                leave.event_id,
            ],
            0,
            0,
        );
        assert_eq!(projection.participation_state_digest, digest_with_leave);
    }

    #[test]
    fn security_families_fail_closed_and_preserve_conflicts() {
        let mut fixture = ReducerFixture::new();
        let grant = fixture.grant_to_admin();
        let revoke = fixture.sign(
            ParticipationBody::AuthorityRevoke {
                grant_event_id: grant.event_id,
            },
            "controller",
        );
        let issue_after_revoke = fixture.sign(
            ParticipationBody::InvitationIssue {
                invitation_nonce: [0x0D; 32],
                administrative_grant_event_id: Some(grant.event_id),
                rules_sha256: fixture.context.rules_digest,
                community_descriptor_sha256: fixture.context.community_descriptor_sha256,
                mode: InvitationMode::TargetIdentity,
                target_identity: Some(*fixture.identities.get("participant").expect("identity")),
                bearer_secret_sha256: None,
                offered_role_text: "maker".to_owned(),
                offered_capability_event_ids: Vec::new(),
                maximum_uses: 1,
                expires_at_ms: None,
            },
            "admin",
        );
        let inputs = vec![
            ("grant", grant.bytes.clone()),
            ("revoke", revoke.bytes.clone()),
            ("late-issue", issue_after_revoke.bytes.clone()),
        ];
        let reconstruction = fixture.run(&inputs);
        assert_eq!(
            result_of(&reconstruction, "revoke").reason,
            Participation01Reason::Applied
        );
        assert_eq!(
            result_of(&reconstruction, "late-issue").reason,
            Participation01Reason::AdministrativeGrantRevoked
        );
        assert_eq!(reconstruction.projection.live_invitations.len(), 0);

        // a fresh grant keeps the delegated path but a stale confirmation is refused
        let mut fixture = ReducerFixture::new();
        let grant = fixture.grant_to_admin();
        let issue = fixture.sign(
            ParticipationBody::InvitationIssue {
                invitation_nonce: [0x0D; 32],
                administrative_grant_event_id: Some(grant.event_id),
                rules_sha256: fixture.context.rules_digest,
                community_descriptor_sha256: fixture.context.community_descriptor_sha256,
                mode: InvitationMode::TargetIdentity,
                target_identity: Some(*fixture.identities.get("participant").expect("identity")),
                bearer_secret_sha256: None,
                offered_role_text: "maker".to_owned(),
                offered_capability_event_ids: Vec::new(),
                maximum_uses: 1,
                expires_at_ms: None,
            },
            "admin",
        );
        let wrong_expected = fixture.confirm(
            &issue,
            &grant,
            Digest32::new([0xFE; 32]),
            Digest32::new([0xFD; 32]),
        );
        let inputs = vec![
            ("grant", grant.bytes.clone()),
            ("issue", issue.bytes.clone()),
            ("stale-confirm", wrong_expected.bytes.clone()),
        ];
        let reconstruction = fixture.run(&inputs);
        assert_eq!(
            result_of(&reconstruction, "stale-confirm").reason,
            Participation01Reason::ParticipationStateStale
        );
        assert_eq!(
            result_of(&reconstruction, "issue").reason,
            Participation01Reason::ActionConfirmationMissing
        );
        assert_eq!(reconstruction.projection.live_invitations.len(), 0);

        // a duplicate submission is preserved without a second state change
        let inputs = vec![
            ("grant-1", grant.bytes.clone()),
            ("issue", issue.bytes.clone()),
            ("grant-2", grant.bytes.clone()),
        ];
        let reconstruction = fixture.run(&inputs);
        assert_eq!(
            result_of(&reconstruction, "grant-2").reason,
            Participation01Reason::DuplicateBytes
        );
        assert!(!result_of(&reconstruction, "grant-2").authoritative);

        // the wrong signer for an administrative act gains nothing
        let mut fixture = ReducerFixture::new();
        let forged_grant = fixture.sign(
            ParticipationBody::AuthorityGrant {
                grant_nonce: [0x0A; 32],
                grantee_identity: *fixture.identities.get("admin").expect("identity"),
                grantee_key_ref: *fixture.keys.get("admin").expect("key"),
                actions: vec![0, 1, 2, 3],
                controller_state_event_id: fixture.context.controller_state_event_id,
                expires_at_ms: None,
            },
            "participant",
        );
        let reconstruction = fixture.run(&[("forged-grant", forged_grant.bytes.clone())]);
        assert_eq!(
            result_of(&reconstruction, "forged-grant").reason,
            Participation01Reason::CoreAuthorityMissing
        );
        assert!(!result_of(&reconstruction, "forged-grant").authoritative);
        assert_eq!(reconstruction.projection.administrative_grants.len(), 0);
    }

    #[test]
    fn state_digest_is_deterministic_and_bounded() {
        let preimage = ParticipationStatePreimage {
            scope: namespace(),
            controller_state_event_id: Some(Digest32::new([0x43; 32])),
            rules_digest: Some(Digest32::new([0x4C; 32])),
            community_descriptor_digest: Some(Digest32::new([0x4D; 32])),
            settled_event_frontier: vec![Digest32::new([0x01; 32]), Digest32::new([0x02; 32])],
            live_invitations: 3,
            active_participations: 2,
            administrative_grants: 1,
        };
        let first = participation_state_digest(&preimage).expect("digest");
        let second = participation_state_digest(&preimage).expect("digest");
        assert_eq!(first, second);
        let mut changed = preimage.clone();
        changed
            .settled_event_frontier
            .push(Digest32::new([0x03; 32]));
        assert_ne!(
            participation_state_digest(&changed).expect("digest"),
            first,
            "the frontier is binding"
        );
        let mut stale = preimage.clone();
        stale.controller_state_event_id = None;
        assert_ne!(participation_state_digest(&stale).expect("digest"), first);
        let mut oversize = preimage;
        oversize.settled_event_frontier = vec![Digest32::new([0x05; 32]); MAX_FRONTIER_EVENTS + 1];
        assert_eq!(
            participation_state_digest(&oversize),
            Err(ParticipationBuildError::ProfileInvalid)
        );
    }
}

#[derive(Clone, Debug)]
pub struct Participation01Context {
    pub scope: Digest32,
    pub controller_identity: Digest32,
    pub controller_key_ref: Digest32,
    pub controller_verifying_key: VerifyingKey,
    pub controller_state_event_id: Digest32,
    pub rules_digest: Digest32,
    pub community_descriptor_sha256: Digest32,
    pub delegated_keys: BTreeMap<Digest32, (Digest32, VerifyingKey)>,
}

impl Participation01Context {
    fn delegated_verifying_key(
        &self,
        identity: Digest32,
        key_ref: Digest32,
    ) -> Option<&VerifyingKey> {
        self.delegated_keys
            .get(&key_ref)
            .filter(|(key_identity, _)| *key_identity == identity)
            .map(|(_, key)| key)
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Participation01Reason {
    Applied,
    DuplicateBytes,
    InvalidEvent,
    CoreAuthorityMissing,
    SignerPredecessorMissing,
    SignerChainConflict,
    NamespaceMissing,
    ControllerStateStale,
    ParticipationStateStale,
    ParticipationStateConflict,
    AdministrativeGrantMissing,
    AdministrativeGrantRevoked,
    ActionConfirmationMissing,
    ActionConfirmationConflict,
    ResultDigestMismatch,
    InvitationMissing,
    InvitationRevoked,
    InvitationSpent,
    InvitationSpendConflict,
    InvitationTargetMismatch,
    AcceptanceMissing,
    AcceptanceConflict,
    ApprovalTermsMismatch,
    BearerCapabilitiesPresent,
    RulesDigestMismatch,
    CommunityDescriptorDigestMismatch,
    BearerPreimageUnverified,
    ExpiryUnverified,
    ParticipationInactive,
    AppealMissing,
    BootstrapReceiptConflict,
    AppealAttributionExternal,
    AssistanceAttributionExternal,
    ReviewConflict,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Participation01Status {
    Settled,
    Conflicting,
    Unverified,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct Participation01EventResult {
    pub input_label: String,
    pub event_id: Digest32,
    pub kind: String,
    pub issuer_identity: Digest32,
    pub signing_key_ref: Digest32,
    pub signer_sequence: u64,
    pub signer_previous: Option<Digest32>,
    pub status: Participation01Status,
    pub authoritative: bool,
    pub disposition: Disposition,
    pub reason: Participation01Reason,
    pub details: Vec<String>,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct Participation01GrantProjection {
    pub grant_event_id: Digest32,
    pub grantee_identity: Digest32,
    pub grantee_key_ref: Digest32,
    pub actions: Vec<u8>,
    pub revoked: bool,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct Participation01InvitationProjection {
    pub invitation_event_id: Digest32,
    pub mode: InvitationMode,
    pub target_identity: Option<Digest32>,
    pub bearer_secret_sha256: Option<Digest32>,
    pub offered_role_text: String,
    pub offered_capability_event_ids: Vec<Digest32>,
    pub revoked: bool,
    pub spent: bool,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Participation01PersonState {
    Active,
    Left,
    AssistedDeparture,
    Removed,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct Participation01PersonProjection {
    pub approval_event_id: Digest32,
    pub participant_identity: Digest32,
    pub participation_device_key_id: Digest32,
    pub state: Participation01PersonState,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct Participation01Projection {
    pub controller_state_event_id: Digest32,
    pub rules_digest: Digest32,
    pub community_descriptor_sha256: Digest32,
    pub administrative_grants: Vec<Participation01GrantProjection>,
    pub live_invitations: Vec<Digest32>,
    pub participations: Vec<Participation01PersonProjection>,
    pub settled_event_ids: Vec<Digest32>,
    pub participation_state_digest: Digest32,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct Participation01Reconstruction {
    pub profile: String,
    pub scope: Digest32,
    pub status: Participation01Status,
    pub event_results: Vec<Participation01EventResult>,
    pub projection: Participation01Projection,
    pub operation_limitations: Vec<String>,
}

#[derive(Clone, Debug, Eq, PartialEq)]
struct SettledReview {
    review_event_id: Digest32,
    outcome: Option<ReviewOutcome>,
}

#[derive(Clone, Debug, Eq, PartialEq)]
struct GrantRecord {
    grantee_identity: Digest32,
    grantee_key_ref: Digest32,
    actions: Vec<u8>,
    revoked: bool,
}

#[derive(Clone, Debug, Eq, PartialEq)]
struct InvitationRecord {
    mode: InvitationMode,
    target_identity: Option<Digest32>,
    bearer_secret_sha256: Option<Digest32>,
    rules_sha256: Digest32,
    community_descriptor_sha256: Digest32,
    offered_role_text: String,
    offered_capability_event_ids: Vec<Digest32>,
    revoked: bool,
    spent: bool,
    acceptances: Vec<Digest32>,
}

#[derive(Clone, Debug, Eq, PartialEq)]
struct AcceptanceRecord {
    invitation_event_id: Digest32,
    participant_identity: Digest32,
    participation_device_key_id: Digest32,
    rules_sha256: Digest32,
    community_descriptor_sha256: Digest32,
}

#[derive(Clone, Debug, Eq, PartialEq)]
struct PersonRecord {
    approval_event_id: Digest32,
    participant_identity: Digest32,
    participation_device_key_id: Digest32,
    state: Participation01PersonState,
}

#[derive(Clone, Debug, Eq, PartialEq)]
enum ActionEffect {
    InsertInvitation {
        invitation_event_id: Digest32,
        record: InvitationRecord,
    },
    RevokeInvitation {
        invitation_event_id: Digest32,
    },
    ActivateApproval {
        invitation_event_id: Digest32,
        participant_identity: Digest32,
        participation_device_key_id: Digest32,
    },
    RemoveParticipation {
        approval_event_id: Digest32,
    },
    DepartureAssist {
        approval_event_id: Digest32,
    },
    LeaveParticipation {
        approval_event_id: Digest32,
    },
    ReviewOutcome {
        terminal_event_id: Digest32,
        approval_event_id: Digest32,
        outcome: ReviewOutcome,
    },
}

#[derive(Clone, Debug, Eq, PartialEq)]
struct PendingProposal {
    grant_event_id: Digest32,
    action_event_id: Digest32,
    effect: ActionEffect,
}

#[derive(Clone, Debug)]
struct Participation01State {
    context_scope: Digest32,
    grants: BTreeMap<Digest32, GrantRecord>,
    invitations: BTreeMap<Digest32, InvitationRecord>,
    acceptances: BTreeMap<Digest32, AcceptanceRecord>,
    persons: BTreeMap<Digest32, PersonRecord>,
    removals: BTreeMap<Digest32, Digest32>,
    reviews_of_removal: BTreeMap<Digest32, SettledReview>,
    settled_receipts: BTreeMap<Digest32, u64>,
    pending: BTreeMap<Digest32, PendingProposal>,
    confirmed_actions: BTreeMap<Digest32, ()>,
    seen_event_ids: BTreeMap<Digest32, ()>,
    settled_event_ids: Vec<Digest32>,
    signer_heads: BTreeMap<(Digest32, Digest32), (u64, Digest32)>,
}

impl Participation01State {
    fn new(scope: Digest32) -> Self {
        Self {
            context_scope: scope,
            grants: BTreeMap::new(),
            invitations: BTreeMap::new(),
            acceptances: BTreeMap::new(),
            persons: BTreeMap::new(),
            removals: BTreeMap::new(),
            reviews_of_removal: BTreeMap::new(),
            settled_receipts: BTreeMap::new(),
            pending: BTreeMap::new(),
            confirmed_actions: BTreeMap::new(),
            seen_event_ids: BTreeMap::new(),
            settled_event_ids: Vec::new(),
            signer_heads: BTreeMap::new(),
        }
    }

    fn live_invitations(&self) -> usize {
        self.invitations
            .values()
            .filter(|invitation| !invitation.revoked && !invitation.spent)
            .count()
    }

    fn active_participations(&self) -> usize {
        self.persons
            .values()
            .filter(|person| person.state == Participation01PersonState::Active)
            .count()
    }

    fn unrevoked_grants(&self) -> usize {
        self.grants.values().filter(|grant| !grant.revoked).count()
    }

    fn state_preimage(&self, context: &Participation01Context) -> ParticipationStatePreimage {
        ParticipationStatePreimage {
            scope: self.context_scope,
            controller_state_event_id: Some(context.controller_state_event_id),
            rules_digest: Some(context.rules_digest),
            community_descriptor_digest: Some(context.community_descriptor_sha256),
            settled_event_frontier: self.settled_event_ids.clone(),
            live_invitations: self.live_invitations() as u64,
            active_participations: self.active_participations() as u64,
            administrative_grants: self.unrevoked_grants() as u64,
        }
    }

    fn state_digest(&self, context: &Participation01Context) -> Digest32 {
        participation_state_digest(&self.state_preimage(context))
            .expect("the settled state is always within its bounds")
    }

    fn settle(&mut self, event_id: Digest32) {
        self.settled_event_ids.push(event_id);
        self.settled_event_ids.sort_unstable();
    }
}

fn participation_result_class(
    reason: Participation01Reason,
) -> (Participation01Status, Disposition, bool) {
    match reason {
        Participation01Reason::Applied => (
            Participation01Status::Settled,
            Disposition::AcceptAuthorityWithinScope,
            true,
        ),
        Participation01Reason::InvalidEvent | Participation01Reason::BearerCapabilitiesPresent => (
            Participation01Status::Unverified,
            Disposition::Reject,
            false,
        ),
        Participation01Reason::ExpiryUnverified => (
            Participation01Status::Unverified,
            Disposition::AcceptWithoutAuthority,
            false,
        ),
        Participation01Reason::SignerChainConflict
        | Participation01Reason::ParticipationStateConflict
        | Participation01Reason::ActionConfirmationConflict
        | Participation01Reason::InvitationSpendConflict
        | Participation01Reason::AcceptanceConflict
        | Participation01Reason::ReviewConflict
        | Participation01Reason::BootstrapReceiptConflict => (
            Participation01Status::Conflicting,
            Disposition::PreserveConflict,
            false,
        ),
        Participation01Reason::DuplicateBytes => (
            Participation01Status::Settled,
            Disposition::PreserveWithoutSemanticClaim,
            false,
        ),
        _ => (
            Participation01Status::Unverified,
            Disposition::PreservePendingEvidence,
            false,
        ),
    }
}

enum SignerRole {
    Controller,
    Delegated { grant_event_id: Option<Digest32> },
    Participant,
}

struct Evaluation {
    reason: Participation01Reason,
    details: Vec<String>,
    settle: bool,
    effect: Option<ActionEffect>,
    proposal_grant: Option<Digest32>,
}

fn detail_of(message: &str) -> Vec<String> {
    vec![message.to_owned()]
}

fn evaluate_grant(
    state: &mut Participation01State,
    context: &Participation01Context,
    parsed: &ParticipationParsedEvent,
) -> Evaluation {
    let ParticipationBody::AuthorityGrant {
        grant_nonce: _,
        grantee_identity,
        grantee_key_ref,
        actions,
        controller_state_event_id,
        expires_at_ms,
    } = &parsed.body
    else {
        unreachable!("dispatch selected the grant kind")
    };
    if *controller_state_event_id != context.controller_state_event_id {
        return Evaluation {
            reason: Participation01Reason::ControllerStateStale,
            details: Vec::new(),
            settle: false,
            effect: None,
            proposal_grant: None,
        };
    }
    if expires_at_ms.is_some() {
        return Evaluation {
            reason: Participation01Reason::ExpiryUnverified,
            details: Vec::new(),
            settle: false,
            effect: None,
            proposal_grant: None,
        };
    }
    if *grantee_key_ref == context.controller_key_ref {
        return Evaluation {
            reason: Participation01Reason::CoreAuthorityMissing,
            details: detail_of("the grantee key must not reuse the controller role"),
            settle: false,
            effect: None,
            proposal_grant: None,
        };
    }
    let already_issued = state.grants.values().any(|grant| {
        grant.grantee_identity == *grantee_identity && grant.grantee_key_ref == *grantee_key_ref
    });
    if already_issued {
        return Evaluation {
            reason: Participation01Reason::CoreAuthorityMissing,
            details: detail_of(
                "this grantee identity and key already hold an administrative grant",
            ),
            settle: false,
            effect: None,
            proposal_grant: None,
        };
    }
    state.grants.insert(
        parsed.event_id,
        GrantRecord {
            grantee_identity: *grantee_identity,
            grantee_key_ref: *grantee_key_ref,
            actions: actions.clone(),
            revoked: false,
        },
    );
    Evaluation {
        reason: Participation01Reason::Applied,
        details: Vec::new(),
        settle: true,
        effect: None,
        proposal_grant: None,
    }
}

fn evaluate_grant_revoke(
    state: &mut Participation01State,
    parsed: &ParticipationParsedEvent,
) -> Evaluation {
    let ParticipationBody::AuthorityRevoke { grant_event_id } = &parsed.body else {
        unreachable!("dispatch selected the grant revoke kind")
    };
    let Some(grant) = state.grants.get_mut(grant_event_id) else {
        return Evaluation {
            reason: Participation01Reason::AdministrativeGrantMissing,
            details: Vec::new(),
            settle: false,
            effect: None,
            proposal_grant: None,
        };
    };
    if grant.revoked {
        return Evaluation {
            reason: Participation01Reason::AdministrativeGrantRevoked,
            details: Vec::new(),
            settle: false,
            effect: None,
            proposal_grant: None,
        };
    }
    grant.revoked = true;
    state
        .pending
        .retain(|_, proposal| proposal.grant_event_id != *grant_event_id);
    Evaluation {
        reason: Participation01Reason::Applied,
        details: Vec::new(),
        settle: true,
        effect: None,
        proposal_grant: None,
    }
}

fn evaluate_invitation_issue(parsed: &ParticipationParsedEvent) -> Evaluation {
    let ParticipationBody::InvitationIssue {
        rules_sha256,
        community_descriptor_sha256,
        mode,
        target_identity,
        bearer_secret_sha256,
        offered_role_text,
        offered_capability_event_ids,
        expires_at_ms,
        ..
    } = &parsed.body
    else {
        unreachable!("dispatch selected the invitation kind")
    };
    if expires_at_ms.is_some() {
        return Evaluation {
            reason: Participation01Reason::ExpiryUnverified,
            details: Vec::new(),
            settle: false,
            effect: None,
            proposal_grant: None,
        };
    }
    Evaluation {
        reason: Participation01Reason::Applied,
        details: Vec::new(),
        settle: true,
        effect: Some(ActionEffect::InsertInvitation {
            invitation_event_id: parsed.event_id,
            record: InvitationRecord {
                mode: *mode,
                target_identity: *target_identity,
                bearer_secret_sha256: *bearer_secret_sha256,
                rules_sha256: *rules_sha256,
                community_descriptor_sha256: *community_descriptor_sha256,
                offered_role_text: offered_role_text.clone(),
                offered_capability_event_ids: offered_capability_event_ids.clone(),
                revoked: false,
                spent: false,
                acceptances: Vec::new(),
            },
        }),
        proposal_grant: None,
    }
}

fn evaluate_invitation_revoke(
    state: &Participation01State,
    parsed: &ParticipationParsedEvent,
) -> Evaluation {
    let ParticipationBody::InvitationRevoke {
        invitation_event_id,
    } = &parsed.body
    else {
        unreachable!("dispatch selected the invitation revoke kind")
    };
    let Some(invitation) = state.invitations.get(invitation_event_id) else {
        return Evaluation {
            reason: Participation01Reason::InvitationMissing,
            details: Vec::new(),
            settle: false,
            effect: None,
            proposal_grant: None,
        };
    };
    if invitation.revoked {
        return Evaluation {
            reason: Participation01Reason::InvitationRevoked,
            details: Vec::new(),
            settle: false,
            effect: None,
            proposal_grant: None,
        };
    }
    Evaluation {
        reason: Participation01Reason::Applied,
        details: Vec::new(),
        settle: true,
        effect: Some(ActionEffect::RevokeInvitation {
            invitation_event_id: *invitation_event_id,
        }),
        proposal_grant: None,
    }
}

fn evaluate_acceptance(
    state: &mut Participation01State,
    context: &Participation01Context,
    parsed: &ParticipationParsedEvent,
) -> Evaluation {
    let ParticipationBody::InvitationAccept {
        invitation_event_id,
        rules_sha256,
        community_descriptor_sha256,
        ..
    } = &parsed.body
    else {
        unreachable!("dispatch selected the acceptance kind")
    };
    if parsed.signing_key_ref == context.controller_key_ref
        || state
            .grants
            .values()
            .any(|grant| grant.grantee_key_ref == parsed.signing_key_ref)
    {
        return Evaluation {
            reason: Participation01Reason::CoreAuthorityMissing,
            details: detail_of("the participation device key must not reuse another role"),
            settle: false,
            effect: None,
            proposal_grant: None,
        };
    }
    let Some(invitation) = state.invitations.get(invitation_event_id) else {
        return Evaluation {
            reason: Participation01Reason::InvitationMissing,
            details: Vec::new(),
            settle: false,
            effect: None,
            proposal_grant: None,
        };
    };
    if invitation.revoked {
        return Evaluation {
            reason: Participation01Reason::InvitationRevoked,
            details: Vec::new(),
            settle: false,
            effect: None,
            proposal_grant: None,
        };
    }
    if invitation.spent {
        return Evaluation {
            reason: Participation01Reason::InvitationSpent,
            details: Vec::new(),
            settle: false,
            effect: None,
            proposal_grant: None,
        };
    }
    if invitation.rules_sha256 != *rules_sha256 {
        return Evaluation {
            reason: Participation01Reason::RulesDigestMismatch,
            details: Vec::new(),
            settle: false,
            effect: None,
            proposal_grant: None,
        };
    }
    if invitation.community_descriptor_sha256 != *community_descriptor_sha256 {
        return Evaluation {
            reason: Participation01Reason::CommunityDescriptorDigestMismatch,
            details: Vec::new(),
            settle: false,
            effect: None,
            proposal_grant: None,
        };
    }
    if let Some(target) = invitation.target_identity {
        if target != parsed.issuer_identity {
            return Evaluation {
                reason: Participation01Reason::InvitationTargetMismatch,
                details: Vec::new(),
                settle: false,
                effect: None,
                proposal_grant: None,
            };
        }
    }
    let record = AcceptanceRecord {
        invitation_event_id: *invitation_event_id,
        participant_identity: parsed.issuer_identity,
        participation_device_key_id: parsed.signing_key_ref,
        rules_sha256: *rules_sha256,
        community_descriptor_sha256: *community_descriptor_sha256,
    };
    state
        .invitations
        .get_mut(invitation_event_id)
        .expect("the invitation exists")
        .acceptances
        .push(parsed.event_id);
    state.acceptances.insert(parsed.event_id, record);
    Evaluation {
        reason: Participation01Reason::Applied,
        details: Vec::new(),
        settle: true,
        effect: None,
        proposal_grant: None,
    }
}

fn evaluate_receipt(
    state: &mut Participation01State,
    parsed: &ParticipationParsedEvent,
) -> Evaluation {
    let participant = parsed.issuer_identity;
    match state.settled_receipts.get(&participant) {
        Some(settled_sequence) if parsed.signer_sequence <= *settled_sequence => {
            return Evaluation {
                reason: Participation01Reason::BootstrapReceiptConflict,
                details: Vec::new(),
                settle: false,
                effect: None,
                proposal_grant: None,
            };
        }
        _ => {}
    }
    state
        .settled_receipts
        .insert(participant, parsed.signer_sequence);
    Evaluation {
        reason: Participation01Reason::Applied,
        details: Vec::new(),
        settle: true,
        effect: None,
        proposal_grant: None,
    }
}

fn evaluate_approval(
    state: &Participation01State,
    parsed: &ParticipationParsedEvent,
) -> Evaluation {
    let ParticipationBody::ParticipationApprove {
        invitation_event_id,
        acceptance_event_id,
        participant_identity,
        participation_device_key_id,
        rules_sha256,
        community_descriptor_sha256,
        bearer_preimage_checked,
        role_label,
        capability_event_ids,
    } = &parsed.body
    else {
        unreachable!("dispatch selected the approval kind")
    };
    let Some(invitation) = state.invitations.get(invitation_event_id) else {
        return Evaluation {
            reason: Participation01Reason::InvitationMissing,
            details: Vec::new(),
            settle: false,
            effect: None,
            proposal_grant: None,
        };
    };
    if invitation.revoked {
        return Evaluation {
            reason: Participation01Reason::InvitationRevoked,
            details: Vec::new(),
            settle: false,
            effect: None,
            proposal_grant: None,
        };
    }
    if invitation.spent {
        return Evaluation {
            reason: Participation01Reason::InvitationSpendConflict,
            details: Vec::new(),
            settle: false,
            effect: None,
            proposal_grant: None,
        };
    }
    let matching: Vec<&AcceptanceRecord> = state
        .acceptances
        .values()
        .filter(|acceptance| acceptance.invitation_event_id == *invitation_event_id)
        .collect();
    if matching.is_empty() {
        return Evaluation {
            reason: Participation01Reason::AcceptanceMissing,
            details: Vec::new(),
            settle: false,
            effect: None,
            proposal_grant: None,
        };
    }
    if matching.len() > 1 {
        return Evaluation {
            reason: Participation01Reason::AcceptanceConflict,
            details: Vec::new(),
            settle: false,
            effect: None,
            proposal_grant: None,
        };
    }
    let acceptance = matching[0];
    if acceptance.participant_identity != *participant_identity
        || acceptance.participation_device_key_id != *participation_device_key_id
        || state.acceptances.get(acceptance_event_id) != Some(acceptance)
    {
        return Evaluation {
            reason: Participation01Reason::AcceptanceMissing,
            details: detail_of("the approval does not repeat its settled acceptance"),
            settle: false,
            effect: None,
            proposal_grant: None,
        };
    }
    if invitation.rules_sha256 != *rules_sha256 {
        return Evaluation {
            reason: Participation01Reason::RulesDigestMismatch,
            details: Vec::new(),
            settle: false,
            effect: None,
            proposal_grant: None,
        };
    }
    if invitation.community_descriptor_sha256 != *community_descriptor_sha256 {
        return Evaluation {
            reason: Participation01Reason::CommunityDescriptorDigestMismatch,
            details: Vec::new(),
            settle: false,
            effect: None,
            proposal_grant: None,
        };
    }
    if invitation.offered_role_text != *role_label
        || invitation.offered_capability_event_ids != *capability_event_ids
    {
        return Evaluation {
            reason: Participation01Reason::ApprovalTermsMismatch,
            details: Vec::new(),
            settle: false,
            effect: None,
            proposal_grant: None,
        };
    }
    match (invitation.mode, invitation.target_identity) {
        (InvitationMode::TargetIdentity, Some(target)) if target != *participant_identity => {
            return Evaluation {
                reason: Participation01Reason::InvitationTargetMismatch,
                details: Vec::new(),
                settle: false,
                effect: None,
                proposal_grant: None,
            };
        }
        _ => {}
    }
    if invitation.mode == InvitationMode::BearerCommitment && !*bearer_preimage_checked {
        return Evaluation {
            reason: Participation01Reason::BearerPreimageUnverified,
            details: Vec::new(),
            settle: false,
            effect: None,
            proposal_grant: None,
        };
    }
    Evaluation {
        reason: Participation01Reason::Applied,
        details: Vec::new(),
        settle: true,
        effect: Some(ActionEffect::ActivateApproval {
            invitation_event_id: *invitation_event_id,
            participant_identity: *participant_identity,
            participation_device_key_id: *participation_device_key_id,
        }),
        proposal_grant: None,
    }
}

fn person_of_approval<'a>(
    state: &'a Participation01State,
    approval_event_id: &Digest32,
) -> Option<&'a PersonRecord> {
    state.persons.get(approval_event_id)
}

fn evaluate_leave(state: &Participation01State, parsed: &ParticipationParsedEvent) -> Evaluation {
    let ParticipationBody::ParticipationLeave { approval_event_id } = &parsed.body else {
        unreachable!("dispatch selected the leave kind")
    };
    match person_of_approval(state, approval_event_id) {
        Some(person)
            if person.participant_identity == parsed.issuer_identity
                && person.participation_device_key_id == parsed.signing_key_ref =>
        {
            if person.state == Participation01PersonState::Active {
                Evaluation {
                    reason: Participation01Reason::Applied,
                    details: Vec::new(),
                    settle: true,
                    effect: Some(ActionEffect::LeaveParticipation {
                        approval_event_id: *approval_event_id,
                    }),
                    proposal_grant: None,
                }
            } else {
                Evaluation {
                    reason: Participation01Reason::ParticipationInactive,
                    details: Vec::new(),
                    settle: false,
                    effect: None,
                    proposal_grant: None,
                }
            }
        }
        _ => Evaluation {
            reason: Participation01Reason::ParticipationInactive,
            details: Vec::new(),
            settle: false,
            effect: None,
            proposal_grant: None,
        },
    }
}

fn evaluate_departure_assist(
    state: &Participation01State,
    parsed: &ParticipationParsedEvent,
) -> Evaluation {
    let ParticipationBody::DepartureAssist {
        approval_event_id,
        departing_identity,
        ..
    } = &parsed.body
    else {
        unreachable!("dispatch selected the departure assist kind")
    };
    let Some(person) = person_of_approval(state, approval_event_id) else {
        return Evaluation {
            reason: Participation01Reason::ParticipationInactive,
            details: Vec::new(),
            settle: false,
            effect: None,
            proposal_grant: None,
        };
    };
    if person.state != Participation01PersonState::Active {
        return Evaluation {
            reason: Participation01Reason::ParticipationInactive,
            details: Vec::new(),
            settle: false,
            effect: None,
            proposal_grant: None,
        };
    }
    if person.participant_identity != *departing_identity {
        return Evaluation {
            reason: Participation01Reason::ApprovalTermsMismatch,
            details: detail_of("the assisted departure names a different departing identity"),
            settle: false,
            effect: None,
            proposal_grant: None,
        };
    }
    Evaluation {
        reason: Participation01Reason::AssistanceAttributionExternal,
        details: detail_of(
            "the administrator records its own attributable action; the departing person \
             consent lives in the out-of-band assistance request, never a fabricated signature",
        ),
        settle: true,
        effect: Some(ActionEffect::DepartureAssist {
            approval_event_id: *approval_event_id,
        }),
        proposal_grant: None,
    }
}

fn evaluate_removal(state: &Participation01State, parsed: &ParticipationParsedEvent) -> Evaluation {
    let ParticipationBody::ParticipationRemove {
        approval_event_id, ..
    } = &parsed.body
    else {
        unreachable!("dispatch selected the removal kind")
    };
    let Some(person) = person_of_approval(state, approval_event_id) else {
        return Evaluation {
            reason: Participation01Reason::ParticipationInactive,
            details: Vec::new(),
            settle: false,
            effect: None,
            proposal_grant: None,
        };
    };
    if person.state != Participation01PersonState::Active {
        return Evaluation {
            reason: Participation01Reason::ParticipationInactive,
            details: Vec::new(),
            settle: false,
            effect: None,
            proposal_grant: None,
        };
    }
    Evaluation {
        reason: Participation01Reason::Applied,
        details: detail_of(
            "the referenced appeal-route bytes are matched by the caller against \
                            the accepted community descriptor contents",
        ),
        settle: true,
        effect: Some(ActionEffect::RemoveParticipation {
            approval_event_id: *approval_event_id,
        }),
        proposal_grant: None,
    }
}

fn evaluate_appeal(state: &Participation01State, parsed: &ParticipationParsedEvent) -> Evaluation {
    let ParticipationBody::ParticipationAppeal {
        removal_event_id, ..
    } = &parsed.body
    else {
        unreachable!("dispatch selected the appeal kind")
    };
    let Some(approval_event_id) = state.removals.get(removal_event_id) else {
        return Evaluation {
            reason: Participation01Reason::AppealMissing,
            details: Vec::new(),
            settle: false,
            effect: None,
            proposal_grant: None,
        };
    };
    let Some(person) = person_of_approval(state, approval_event_id) else {
        return Evaluation {
            reason: Participation01Reason::AppealMissing,
            details: Vec::new(),
            settle: false,
            effect: None,
            proposal_grant: None,
        };
    };
    if person.participant_identity != parsed.issuer_identity {
        return Evaluation {
            reason: Participation01Reason::AppealMissing,
            details: detail_of("only the removed person may sign this appeal"),
            settle: false,
            effect: None,
            proposal_grant: None,
        };
    }
    Evaluation {
        reason: Participation01Reason::Applied,
        details: Vec::new(),
        settle: true,
        effect: None,
        proposal_grant: None,
    }
}

fn evaluate_review(state: &Participation01State, parsed: &ParticipationParsedEvent) -> Evaluation {
    let ParticipationBody::ParticipationReview {
        removal_event_id,
        appeal_event_id,
        external_appeal_reference,
        outcome,
        ..
    } = &parsed.body
    else {
        unreachable!("dispatch selected the review kind")
    };
    let Some(approval_event_id) = state.removals.get(removal_event_id) else {
        return Evaluation {
            reason: Participation01Reason::AppealMissing,
            details: Vec::new(),
            settle: false,
            effect: None,
            proposal_grant: None,
        };
    };
    if let Some(previous) = state.reviews_of_removal.get(removal_event_id) {
        let permit_new_review = matches!(previous.outcome, Some(ReviewOutcome::Remand))
            && !state
                .confirmed_actions
                .contains_key(&previous.review_event_id);
        if !permit_new_review {
            return Evaluation {
                reason: Participation01Reason::ReviewConflict,
                details: Vec::new(),
                settle: false,
                effect: None,
                proposal_grant: None,
            };
        }
    }
    let mut details = Vec::new();
    if external_appeal_reference.is_some() {
        details
            .push("appeal attribution is external; no participant signature is claimed".to_owned());
    }
    let _ = appeal_event_id;
    Evaluation {
        reason: Participation01Reason::Applied,
        details,
        settle: true,
        effect: Some(ActionEffect::ReviewOutcome {
            terminal_event_id: *removal_event_id,
            approval_event_id: *approval_event_id,
            outcome: *outcome,
        }),
        proposal_grant: None,
    }
}

fn apply_effect(
    state: &mut Participation01State,
    action_event_id: Digest32,
    effect: &ActionEffect,
) {
    match effect {
        ActionEffect::InsertInvitation {
            invitation_event_id,
            record,
        } => {
            state
                .invitations
                .insert(*invitation_event_id, record.clone());
        }
        ActionEffect::RevokeInvitation {
            invitation_event_id,
        } => {
            if let Some(invitation) = state.invitations.get_mut(invitation_event_id) {
                invitation.revoked = true;
            }
        }
        ActionEffect::ActivateApproval {
            invitation_event_id,
            participant_identity,
            participation_device_key_id,
        } => {
            if let Some(invitation) = state.invitations.get_mut(invitation_event_id) {
                invitation.spent = true;
            }
            state.persons.insert(
                action_event_id,
                PersonRecord {
                    approval_event_id: action_event_id,
                    participant_identity: *participant_identity,
                    participation_device_key_id: *participation_device_key_id,
                    state: Participation01PersonState::Active,
                },
            );
        }
        ActionEffect::RemoveParticipation { approval_event_id }
        | ActionEffect::DepartureAssist { approval_event_id }
        | ActionEffect::LeaveParticipation { approval_event_id } => {
            let resulting_state = match effect {
                ActionEffect::DepartureAssist { .. } => {
                    Participation01PersonState::AssistedDeparture
                }
                ActionEffect::LeaveParticipation { .. } => Participation01PersonState::Left,
                _ => Participation01PersonState::Removed,
            };
            if let Some(person) = state.persons.get_mut(approval_event_id) {
                person.state = resulting_state;
            }
            if resulting_state == Participation01PersonState::Removed {
                state.removals.insert(action_event_id, *approval_event_id);
            }
        }
        ActionEffect::ReviewOutcome {
            terminal_event_id,
            approval_event_id,
            outcome,
        } => {
            state.reviews_of_removal.insert(
                *terminal_event_id,
                SettledReview {
                    review_event_id: action_event_id,
                    outcome: Some(*outcome),
                },
            );
            if *outcome == ReviewOutcome::Restore {
                if let Some(person) = state.persons.get_mut(approval_event_id) {
                    person.state = Participation01PersonState::Active;
                }
            }
        }
    }
}

fn resolve_role(
    state: &Participation01State,
    context: &Participation01Context,
    parsed: &ParticipationParsedEvent,
    action_code: Option<u8>,
) -> Result<SignerRole, Box<Evaluation>> {
    let is_controller = parsed.issuer_identity == context.controller_identity
        && parsed.signing_key_ref == context.controller_key_ref;
    if is_controller {
        return Ok(SignerRole::Controller);
    }
    if action_code.is_some() {
        let grant = state
            .grants
            .values()
            .find(|grant| {
                grant.grantee_identity == parsed.issuer_identity
                    && grant.grantee_key_ref == parsed.signing_key_ref
            })
            .map(|grant| (grant.actions.clone(), grant.revoked));
        if let Some((actions, revoked)) = grant {
            if revoked {
                return Err(Box::new(Evaluation {
                    reason: Participation01Reason::AdministrativeGrantRevoked,
                    details: Vec::new(),
                    settle: false,
                    effect: None,
                    proposal_grant: None,
                }));
            }
            if !actions.contains(&action_code.expect("the action code is present")) {
                return Err(Box::new(Evaluation {
                    reason: Participation01Reason::AdministrativeGrantMissing,
                    details: detail_of("the administrative grant does not carry this action"),
                    settle: false,
                    effect: None,
                    proposal_grant: None,
                }));
            }
            let grant_event_id = state
                .grants
                .iter()
                .find(|(_, grant)| {
                    grant.grantee_identity == parsed.issuer_identity
                        && grant.grantee_key_ref == parsed.signing_key_ref
                })
                .map(|(event_id, _)| *event_id)
                .expect("the grant was found above");
            return Ok(SignerRole::Delegated {
                grant_event_id: Some(grant_event_id),
            });
        }
    }
    if context.delegated_keys.contains_key(&parsed.signing_key_ref) {
        return Ok(SignerRole::Participant);
    }
    Err(Box::new(Evaluation {
        reason: Participation01Reason::CoreAuthorityMissing,
        details: Vec::new(),
        settle: false,
        effect: None,
        proposal_grant: None,
    }))
}

fn confirming_key(context: &Participation01Context, parsed: &ParticipationParsedEvent) -> bool {
    parsed.issuer_identity == context.controller_identity
        && parsed.signing_key_ref == context.controller_key_ref
}

fn evaluate_confirmation(
    state: &mut Participation01State,
    context: &Participation01Context,
    parsed: &ParticipationParsedEvent,
) -> Evaluation {
    let ParticipationBody::ActionConfirm {
        action_event_id,
        administrative_grant_event_id,
        expected_controller_state_event_id,
        expected_rules_digest,
        expected_participation_state_digest,
        resulting_participation_state_digest,
        ..
    } = &parsed.body
    else {
        unreachable!("dispatch selected the confirmation kind")
    };
    if *expected_controller_state_event_id != context.controller_state_event_id {
        return Evaluation {
            reason: Participation01Reason::ControllerStateStale,
            details: Vec::new(),
            settle: false,
            effect: None,
            proposal_grant: None,
        };
    }
    if *expected_rules_digest != context.rules_digest {
        return Evaluation {
            reason: Participation01Reason::RulesDigestMismatch,
            details: Vec::new(),
            settle: false,
            effect: None,
            proposal_grant: None,
        };
    }
    let Some(proposal) = state.pending.get(action_event_id) else {
        return Evaluation {
            reason: Participation01Reason::ActionConfirmationMissing,
            details: Vec::new(),
            settle: false,
            effect: None,
            proposal_grant: None,
        };
    };
    if proposal.grant_event_id != *administrative_grant_event_id {
        return Evaluation {
            reason: Participation01Reason::ActionConfirmationConflict,
            details: detail_of("the confirmation names a different administrative grant"),
            settle: false,
            effect: None,
            proposal_grant: None,
        };
    }
    if state
        .grants
        .get(administrative_grant_event_id)
        .is_some_and(|grant| grant.revoked)
    {
        return Evaluation {
            reason: Participation01Reason::AdministrativeGrantRevoked,
            details: Vec::new(),
            settle: false,
            effect: None,
            proposal_grant: None,
        };
    }
    if *expected_participation_state_digest != state.state_digest(context) {
        return Evaluation {
            reason: Participation01Reason::ParticipationStateStale,
            details: Vec::new(),
            settle: false,
            effect: None,
            proposal_grant: None,
        };
    }
    let mut projected = state.clone();
    apply_effect(&mut projected, *action_event_id, &proposal.effect.clone());
    projected.settle(*action_event_id);
    let resulting_digest = projected.state_digest(context);
    if resulting_digest != *resulting_participation_state_digest {
        return Evaluation {
            reason: Participation01Reason::ResultDigestMismatch,
            details: Vec::new(),
            settle: false,
            effect: None,
            proposal_grant: None,
        };
    }
    let proposal = state.pending.remove(action_event_id).expect("present");
    apply_effect(state, *action_event_id, &proposal.effect);
    state.settle(*action_event_id);
    state.confirmed_actions.insert(*action_event_id, ());
    Evaluation {
        reason: Participation01Reason::Applied,
        details: vec![format!(
            "confirmed action {}",
            hex(action_event_id.as_bytes())
        )],
        settle: false,
        effect: None,
        proposal_grant: None,
    }
}

fn evaluate_kind(
    state: &mut Participation01State,
    context: &Participation01Context,
    parsed: &ParticipationParsedEvent,
) -> Evaluation {
    match &parsed.body {
        ParticipationBody::AuthorityGrant { .. } => {
            if !confirming_key(context, parsed) {
                return Evaluation {
                    reason: Participation01Reason::CoreAuthorityMissing,
                    details: detail_of("only the current controller may issue grants"),
                    settle: false,
                    effect: None,
                    proposal_grant: None,
                };
            }
            evaluate_grant(state, context, parsed)
        }
        ParticipationBody::AuthorityRevoke { .. } => {
            if !confirming_key(context, parsed) {
                return Evaluation {
                    reason: Participation01Reason::CoreAuthorityMissing,
                    details: detail_of("only the current controller may revoke grants"),
                    settle: false,
                    effect: None,
                    proposal_grant: None,
                };
            }
            evaluate_grant_revoke(state, parsed)
        }
        ParticipationBody::ActionConfirm { .. } => {
            if !confirming_key(context, parsed) {
                return Evaluation {
                    reason: Participation01Reason::CoreAuthorityMissing,
                    details: detail_of("only the current controller may confirm actions"),
                    settle: false,
                    effect: None,
                    proposal_grant: None,
                };
            }
            evaluate_confirmation(state, context, parsed)
        }
        ParticipationBody::InvitationIssue { .. } => {
            match resolve_role(state, context, parsed, Some(0)) {
                Ok(SignerRole::Controller) => evaluate_invitation_issue(parsed),
                Ok(SignerRole::Delegated { grant_event_id, .. }) => {
                    let mut evaluation = evaluate_invitation_issue(parsed);
                    if evaluation.reason == Participation01Reason::Applied {
                        evaluation.proposal_grant = grant_event_id;
                        evaluation.settle = false;
                    }
                    evaluation
                }
                Ok(_) => role_violation(parsed),
                Err(evaluation) => *evaluation,
            }
        }
        ParticipationBody::InvitationRevoke { .. } => {
            match resolve_role(state, context, parsed, Some(0)) {
                Ok(SignerRole::Controller) => evaluate_invitation_revoke(state, parsed),
                Ok(SignerRole::Delegated { grant_event_id, .. }) => {
                    let mut evaluation = evaluate_invitation_revoke(state, parsed);
                    if evaluation.reason == Participation01Reason::Applied {
                        evaluation.proposal_grant = grant_event_id;
                        evaluation.settle = false;
                    }
                    evaluation
                }
                Ok(_) => role_violation(parsed),
                Err(evaluation) => *evaluation,
            }
        }
        ParticipationBody::InvitationAccept { .. } => {
            match resolve_role(state, context, parsed, None) {
                Ok(SignerRole::Participant) => evaluate_acceptance(state, context, parsed),
                Ok(_) => role_violation(parsed),
                Err(evaluation) => *evaluation,
            }
        }
        ParticipationBody::BootstrapReceipt { .. } => {
            match resolve_role(state, context, parsed, None) {
                Ok(SignerRole::Participant) => evaluate_receipt(state, parsed),
                Ok(_) => role_violation(parsed),
                Err(evaluation) => *evaluation,
            }
        }
        ParticipationBody::ParticipationApprove { .. } => {
            match resolve_role(state, context, parsed, Some(1)) {
                Ok(SignerRole::Controller) => evaluate_approval(state, parsed),
                Ok(SignerRole::Delegated { grant_event_id, .. }) => {
                    let mut evaluation = evaluate_approval(state, parsed);
                    if evaluation.reason == Participation01Reason::Applied {
                        evaluation.proposal_grant = grant_event_id;
                        evaluation.settle = false;
                    }
                    evaluation
                }
                Ok(_) => role_violation(parsed),
                Err(evaluation) => *evaluation,
            }
        }
        ParticipationBody::ParticipationLeave { .. } => {
            match resolve_role(state, context, parsed, None) {
                Ok(SignerRole::Participant) => evaluate_leave(state, parsed),
                Ok(_) => role_violation(parsed),
                Err(evaluation) => *evaluation,
            }
        }
        ParticipationBody::DepartureAssist { .. } => {
            match resolve_role(state, context, parsed, Some(2)) {
                Ok(SignerRole::Controller) => evaluate_departure_assist(state, parsed),
                Ok(SignerRole::Delegated { grant_event_id, .. }) => {
                    let mut evaluation = evaluate_departure_assist(state, parsed);
                    if evaluation.reason == Participation01Reason::AssistanceAttributionExternal {
                        evaluation.proposal_grant = grant_event_id;
                        evaluation.settle = false;
                    }
                    evaluation
                }
                Ok(_) => role_violation(parsed),
                Err(evaluation) => *evaluation,
            }
        }
        ParticipationBody::ParticipationRemove { .. } => {
            match resolve_role(state, context, parsed, Some(2)) {
                Ok(SignerRole::Controller) => evaluate_removal(state, parsed),
                Ok(SignerRole::Delegated { grant_event_id, .. }) => {
                    let mut evaluation = evaluate_removal(state, parsed);
                    if evaluation.reason == Participation01Reason::Applied {
                        evaluation.proposal_grant = grant_event_id;
                        evaluation.settle = false;
                    }
                    evaluation
                }
                Ok(_) => role_violation(parsed),
                Err(evaluation) => *evaluation,
            }
        }
        ParticipationBody::ParticipationAppeal { .. } => {
            match resolve_role(state, context, parsed, None) {
                Ok(SignerRole::Participant) => evaluate_appeal(state, parsed),
                Ok(_) => role_violation(parsed),
                Err(evaluation) => *evaluation,
            }
        }
        ParticipationBody::ParticipationReview { .. } => {
            match resolve_role(state, context, parsed, Some(3)) {
                Ok(SignerRole::Controller) => evaluate_review(state, parsed),
                Ok(SignerRole::Delegated { grant_event_id, .. }) => {
                    let mut evaluation = evaluate_review(state, parsed);
                    if evaluation.reason == Participation01Reason::Applied {
                        evaluation.proposal_grant = grant_event_id;
                        evaluation.settle = false;
                    }
                    evaluation
                }
                Ok(_) => role_violation(parsed),
                Err(evaluation) => *evaluation,
            }
        }
    }
}

fn role_violation(parsed: &ParticipationParsedEvent) -> Evaluation {
    Evaluation {
        reason: Participation01Reason::CoreAuthorityMissing,
        details: vec![format!(
            "the {} kind is closed against this signer role",
            parsed.body.kind()
        )],
        settle: false,
        effect: None,
        proposal_grant: None,
    }
}

pub fn reconstruct_participation_0_1(
    context: &Participation01Context,
    inputs: &[(&str, &[u8])],
) -> Participation01Reconstruction {
    let mut state = Participation01State::new(context.scope);
    let mut results = Vec::new();
    let mut any_conflict = false;
    for &(label, bytes) in inputs {
        let parsed = match parse_participation_event(label, bytes) {
            Ok(parsed) => parsed,
            Err(error) => {
                let reason = match error {
                    ParticipationParseError::BearerCapabilitiesPresent => {
                        Participation01Reason::BearerCapabilitiesPresent
                    }
                    _ => Participation01Reason::InvalidEvent,
                };
                let (status, disposition, authoritative) = participation_result_class(reason);
                any_conflict |= status == Participation01Status::Conflicting;
                results.push(Participation01EventResult {
                    input_label: label.to_owned(),
                    event_id: Digest32::new([0; 32]),
                    kind: String::new(),
                    issuer_identity: Digest32::new([0; 32]),
                    signing_key_ref: Digest32::new([0; 32]),
                    signer_sequence: 0,
                    signer_previous: None,
                    status,
                    authoritative,
                    disposition,
                    reason,
                    details: Vec::new(),
                });
                continue;
            }
        };
        if state.seen_event_ids.contains_key(&parsed.event_id) {
            let (status, disposition, authoritative) =
                participation_result_class(Participation01Reason::DuplicateBytes);
            any_conflict |= status == Participation01Status::Conflicting;
            results.push(Participation01EventResult {
                input_label: parsed.label,
                event_id: parsed.event_id,
                kind: parsed.body.kind().to_owned(),
                issuer_identity: parsed.issuer_identity,
                signing_key_ref: parsed.signing_key_ref,
                signer_sequence: parsed.signer_sequence,
                signer_previous: parsed.signer_previous,
                status,
                authoritative,
                disposition,
                reason: Participation01Reason::DuplicateBytes,
                details: Vec::new(),
            });
            continue;
        }
        state.seen_event_ids.insert(parsed.event_id, ());
        if parsed.scope != context.scope {
            let (status, disposition, authoritative) =
                participation_result_class(Participation01Reason::NamespaceMissing);
            any_conflict |= status == Participation01Status::Conflicting;
            results.push(Participation01EventResult {
                input_label: parsed.label,
                event_id: parsed.event_id,
                kind: parsed.body.kind().to_owned(),
                issuer_identity: parsed.issuer_identity,
                signing_key_ref: parsed.signing_key_ref,
                signer_sequence: parsed.signer_sequence,
                signer_previous: parsed.signer_previous,
                status,
                authoritative,
                disposition,
                reason: Participation01Reason::NamespaceMissing,
                details: Vec::new(),
            });
            continue;
        }
        let verifying_key = if parsed.issuer_identity == context.controller_identity
            && parsed.signing_key_ref == context.controller_key_ref
        {
            Some(&context.controller_verifying_key)
        } else {
            context.delegated_verifying_key(parsed.issuer_identity, parsed.signing_key_ref)
        };
        let signature_valid = verifying_key
            .map(|key| parsed.verify_signature(key))
            .unwrap_or(false);
        let mut evaluation = if !signature_valid {
            Evaluation {
                reason: Participation01Reason::InvalidEvent,
                details: detail_of("signature verification failed or the signing key is unknown"),
                settle: false,
                effect: None,
                proposal_grant: None,
            }
        } else {
            let chain_key = (parsed.issuer_identity, parsed.signing_key_ref);
            match state.signer_heads.get(&chain_key) {
                None if parsed.signer_sequence != 0 => Evaluation {
                    reason: Participation01Reason::SignerPredecessorMissing,
                    details: Vec::new(),
                    settle: false,
                    effect: None,
                    proposal_grant: None,
                },
                None => evaluate_kind(&mut state, context, &parsed),
                Some((head_sequence, head_event_id)) => {
                    if parsed.signer_sequence <= *head_sequence {
                        Evaluation {
                            reason: Participation01Reason::SignerChainConflict,
                            details: Vec::new(),
                            settle: false,
                            effect: None,
                            proposal_grant: None,
                        }
                    } else if parsed.signer_previous != Some(*head_event_id) {
                        Evaluation {
                            reason: Participation01Reason::SignerPredecessorMissing,
                            details: Vec::new(),
                            settle: false,
                            effect: None,
                            proposal_grant: None,
                        }
                    } else {
                        evaluate_kind(&mut state, context, &parsed)
                    }
                }
            }
        };
        let mut reason = evaluation.reason;
        if let Some(grant_event_id) = evaluation.proposal_grant {
            if let Some(effect) = evaluation.effect.clone() {
                state.pending.insert(
                    parsed.event_id,
                    PendingProposal {
                        grant_event_id,
                        action_event_id: parsed.event_id,
                        effect,
                    },
                );
                reason = Participation01Reason::ActionConfirmationMissing;
                evaluation.details.push(
                    "a delegated action is a proposal until the controller confirms it".to_owned(),
                );
            }
        } else if let Some(effect) = evaluation.effect.take() {
            apply_effect(&mut state, parsed.event_id, &effect);
        }
        if evaluation.settle {
            state.settle(parsed.event_id);
        }
        if evaluation.reason != Participation01Reason::InvalidEvent
            && evaluation.reason != Participation01Reason::DuplicateBytes
        {
            let chain_key = (parsed.issuer_identity, parsed.signing_key_ref);
            let advances = state
                .signer_heads
                .get(&chain_key)
                .is_none_or(|(head_sequence, _)| parsed.signer_sequence > *head_sequence);
            if advances {
                state
                    .signer_heads
                    .insert(chain_key, (parsed.signer_sequence, parsed.event_id));
            }
        }
        let (status, disposition, authoritative) = participation_result_class(reason);
        any_conflict |= status == Participation01Status::Conflicting;
        results.push(Participation01EventResult {
            input_label: parsed.label,
            event_id: parsed.event_id,
            kind: parsed.body.kind().to_owned(),
            issuer_identity: parsed.issuer_identity,
            signing_key_ref: parsed.signing_key_ref,
            signer_sequence: parsed.signer_sequence,
            signer_previous: parsed.signer_previous,
            status,
            authoritative,
            disposition,
            reason,
            details: evaluation.details,
        });
    }
    let projection = Participation01Projection {
        controller_state_event_id: context.controller_state_event_id,
        rules_digest: context.rules_digest,
        community_descriptor_sha256: context.community_descriptor_sha256,
        administrative_grants: state
            .grants
            .iter()
            .map(|(grant_event_id, grant)| Participation01GrantProjection {
                grant_event_id: *grant_event_id,
                grantee_identity: grant.grantee_identity,
                grantee_key_ref: grant.grantee_key_ref,
                actions: grant.actions.clone(),
                revoked: grant.revoked,
            })
            .collect(),
        live_invitations: state
            .invitations
            .iter()
            .filter(|(_, invitation)| !invitation.revoked && !invitation.spent)
            .map(|(invitation_event_id, _)| *invitation_event_id)
            .collect(),
        participations: state
            .persons
            .iter()
            .map(
                |(approval_event_id, person)| Participation01PersonProjection {
                    approval_event_id: *approval_event_id,
                    participant_identity: person.participant_identity,
                    participation_device_key_id: person.participation_device_key_id,
                    state: person.state,
                },
            )
            .collect(),
        settled_event_ids: state.settled_event_ids.clone(),
        participation_state_digest: state.state_digest(context),
    };
    Participation01Reconstruction {
        profile: format!("{PREVIEW_PARTICIPATION_PROFILE}@0.1"),
        scope: context.scope,
        status: if any_conflict {
            Participation01Status::Conflicting
        } else {
            Participation01Status::Settled
        },
        event_results: results,
        projection,
        operation_limitations: vec![
            "participation_state_digest_binds_only_settled_events".to_owned(),
            "direct_administrative_actions_carry_no_expected_state_digest_on_the_reviewed_wire"
                .to_owned(),
            "appeal_route_bytes_are_matched_by_the_descriptor_aware_caller".to_owned(),
        ],
    }
}
