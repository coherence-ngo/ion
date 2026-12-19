//! Proposed, unratified `ion.moderation@0.2` shared-envelope vertical.
//!
//! The earlier `ion.moderation@0.1` component bytes remain non-Ion development
//! evidence. This module uses the permanent Ion event envelope, consumes raw
//! Core authority evidence, and keeps attribution separate from truth,
//! eligibility, provider adoption, and enforcement.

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

pub const MODERATION_0_2_PROFILE: &str = "ion.moderation@0.2";
pub const MODERATION_0_2_CATEGORY_SCHEMA: &str = "ion.moderation.categories@0.1";
pub const MODERATION_0_2_SIGNING_SUMMARY_ID_DOMAIN: &[u8] =
    b"ion:moderation:signing-summary:id:v0.2\0";

const MAX_EVENTS: usize = 256;
const MAX_AGGREGATE_BYTES: usize = 2 * 1024 * 1024;
const MAX_EVENT_BYTES: usize = 65_536;
const MAX_BODY_BYTES: usize = 16_384;
const MAX_SAFE_UINT: u64 = 9_007_199_254_740_991;
const PROTECTED_ED25519: &[u8] = &[0xa1, 0x01, 0x27];

#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd, Serialize)]
#[serde(rename_all = "snake_case")]
#[repr(u8)]
pub enum Moderation02Category {
    GraphicInjury = 0,
    PersonalAddress = 1,
    TargetedThreat = 2,
    DocumentaryContext = 3,
}

impl TryFrom<u64> for Moderation02Category {
    type Error = ();

    fn try_from(value: u64) -> Result<Self, Self::Error> {
        match value {
            0 => Ok(Self::GraphicInjury),
            1 => Ok(Self::PersonalAddress),
            2 => Ok(Self::TargetedThreat),
            3 => Ok(Self::DocumentaryContext),
            _ => Err(()),
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
#[repr(u8)]
pub enum Moderation02Comparator {
    AtLeast = 0,
    LessThan = 1,
}

impl TryFrom<u64> for Moderation02Comparator {
    type Error = ();

    fn try_from(value: u64) -> Result<Self, Self::Error> {
        match value {
            0 => Ok(Self::AtLeast),
            1 => Ok(Self::LessThan),
            _ => Err(()),
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd, Serialize)]
#[serde(rename_all = "snake_case")]
#[repr(u8)]
pub enum Moderation02Action {
    Accept = 0,
    Label = 1,
    Quarantine = 2,
    Escalate = 3,
    Refuse = 4,
}

impl TryFrom<u64> for Moderation02Action {
    type Error = ();

    fn try_from(value: u64) -> Result<Self, Self::Error> {
        match value {
            0 => Ok(Self::Accept),
            1 => Ok(Self::Label),
            2 => Ok(Self::Quarantine),
            3 => Ok(Self::Escalate),
            4 => Ok(Self::Refuse),
            _ => Err(()),
        }
    }
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct Moderation02Score {
    pub category: Moderation02Category,
    pub basis_points: u16,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct Moderation02Condition {
    pub category: Moderation02Category,
    pub comparator: Moderation02Comparator,
    pub threshold_basis_points: u16,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct Moderation02Rule {
    pub conditions: Vec<Moderation02Condition>,
    pub action: Moderation02Action,
    pub reason_code: String,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum Moderation02Body {
    ClassificationAttest {
        target_event: Digest32,
        classifier_identifier: String,
        model_version: String,
        scores: Vec<Moderation02Score>,
        uncertainty_basis_points: u16,
        evidence_references: Vec<Digest32>,
        inference_settings_digest: Digest32,
        created_time: u64,
    },
    PolicyPublish {
        policy_identifier: String,
        policy_version: u16,
        context: String,
        rules: Vec<Moderation02Rule>,
        default_action: Moderation02Action,
        appeal_route: String,
        activated_time: u64,
    },
    PolicyDecision {
        target_event: Digest32,
        policy_event_id: Digest32,
        attestation_event_id: Digest32,
        context: String,
        action: Moderation02Action,
        reason_codes: Vec<String>,
        automatic: bool,
        created_time: u64,
    },
    AppealSubmit {
        decision_event_id: Digest32,
        statement_digest: Digest32,
        requested_action: Moderation02Action,
        created_time: u64,
    },
    ReviewDecision {
        decision_event_id: Digest32,
        appeal_event_id: Option<Digest32>,
        outcome: Moderation02Action,
        reason_codes: Vec<String>,
        reviewer_identifier: String,
        created_time: u64,
    },
}

impl Moderation02Body {
    pub const fn kind(&self) -> &'static str {
        match self {
            Self::ClassificationAttest { .. } => "classification.attest",
            Self::PolicyPublish { .. } => "policy.publish",
            Self::PolicyDecision { .. } => "policy.decision",
            Self::AppealSubmit { .. } => "appeal.submit",
            Self::ReviewDecision { .. } => "review.decision",
        }
    }

    const fn is_high_impact(&self) -> bool {
        matches!(
            self,
            Self::PolicyPublish { .. } | Self::PolicyDecision { .. } | Self::ReviewDecision { .. }
        )
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Moderation02Draft {
    pub issuer_identity: Digest32,
    pub signing_key_ref: Digest32,
    pub signer_sequence: u64,
    pub signer_previous: Option<Digest32>,
    pub authored_at_ms: u64,
    pub core_delegation_proof: Digest32,
    pub body: Moderation02Body,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct Moderation02SigningReview {
    pub impact: u8,
    pub profile: String,
    pub kind: String,
    pub issuer_identity: Digest32,
    pub signing_key_ref: Digest32,
    pub core_delegation_proof: Digest32,
    pub body_hex: String,
    pub payload_hex: String,
    pub signature_structure_hex: String,
    pub summary_id: Digest32,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Moderation02SignedEvent {
    pub bytes: Vec<u8>,
    pub event_id: Digest32,
    pub review: Moderation02SigningReview,
}

#[derive(Clone, Debug, Error, Eq, PartialEq)]
pub enum Moderation02BuildError {
    #[error("signing key does not derive the declared identity-scoped key reference")]
    SigningKeyMismatch,
    #[error("signer sequence and predecessor are inconsistent")]
    SignerLinkInvalid,
    #[error("the event body or envelope violates ion.moderation@0.2")]
    ProfileInvalid,
    #[error("the encoded event exceeds the profile bound")]
    EncodedBoundExceeded,
    #[error("the completed event failed strict self-verification")]
    SelfVerificationFailed,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Moderation02Evidence<'a> {
    pub label: &'a str,
    pub bytes: &'a [u8],
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Moderation02AuthorityScope {
    None,
    SignerAttribution,
    IssuerPolicyDeclaration,
    DeterministicIssuerDecision,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Moderation02TruthStatus {
    Unestablished,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Moderation02MissingProcedure {
    AppealEligibility,
    ReviewerEligibility,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Moderation02Reason {
    Applied,
    DuplicateBytes,
    InvalidEvent,
    CoreAuthorityMissing,
    CoreAuthorityRevoked,
    CoreAuthorityExpiringUnsupported,
    SignerPredecessorMissing,
    SignerChainConflict,
    DependencyMissing,
    DependencyConflict,
    PolicyIssuerMismatch,
    EvaluationMismatch,
    AppealEligibilityUnestablished,
    ReviewerEligibilityUnestablished,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct Moderation02EventResult {
    pub input_label: String,
    pub event_id: Option<Digest32>,
    pub identity_id: Option<Digest32>,
    pub signing_key_ref: Option<Digest32>,
    pub signer_sequence: Option<u64>,
    pub signer_previous: Option<Digest32>,
    pub kind: Option<String>,
    pub status: Core01SubjectStatus,
    pub authorized_signer: bool,
    pub profile_authoritative: bool,
    pub authority_scope: Moderation02AuthorityScope,
    pub disposition: Disposition,
    pub reason: Moderation02Reason,
    pub missing_dependencies: Vec<Digest32>,
    pub missing_procedures: Vec<Moderation02MissingProcedure>,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct Moderation02AttestationProjection {
    pub event_id: Digest32,
    pub target_event: Digest32,
    pub classifier_identity: Digest32,
    pub classifier_key_ref: Digest32,
    pub classifier_identifier: String,
    pub model_version: String,
    pub scores: Vec<Moderation02Score>,
    pub uncertainty_basis_points: u16,
    pub evidence_references: Vec<Digest32>,
    pub inference_settings_digest: Digest32,
    pub truth_status: Moderation02TruthStatus,
    pub provider_adopted: bool,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct Moderation02PolicyProjection {
    pub event_id: Digest32,
    pub issuer_identity: Digest32,
    pub issuer_key_ref: Digest32,
    pub policy_identifier: String,
    pub policy_version: u16,
    pub context: String,
    pub rules: Vec<Moderation02Rule>,
    pub default_action: Moderation02Action,
    pub appeal_route: String,
    pub provider_adopted: bool,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct Moderation02DecisionProjection {
    pub event_id: Digest32,
    pub target_event: Digest32,
    pub policy_event_id: Digest32,
    pub attestation_event_id: Digest32,
    pub issuer_identity: Digest32,
    pub issuer_key_ref: Digest32,
    pub action: Moderation02Action,
    pub reason_codes: Vec<String>,
    pub exact_evaluation: bool,
    pub provider_adopted: bool,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct Moderation02AppealProjection {
    pub event_id: Digest32,
    pub decision_event_id: Digest32,
    pub appellant_identity: Digest32,
    pub statement_digest: Digest32,
    pub requested_action: Moderation02Action,
    pub eligibility_established: bool,
    pub provider_adopted: bool,
    pub mutates_prior_events: bool,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct Moderation02ReviewProjection {
    pub event_id: Digest32,
    pub decision_event_id: Digest32,
    pub appeal_event_id: Option<Digest32>,
    pub reviewer_identity: Digest32,
    pub outcome: Moderation02Action,
    pub reason_codes: Vec<String>,
    pub reviewer_identifier: String,
    pub eligibility_established: bool,
    pub provider_adopted: bool,
    pub mutates_prior_events: bool,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct Moderation02Reconstruction {
    pub profile: String,
    pub status: Core01SubjectStatus,
    pub attestations: Vec<Moderation02AttestationProjection>,
    pub policies: Vec<Moderation02PolicyProjection>,
    pub decisions: Vec<Moderation02DecisionProjection>,
    pub appeals: Vec<Moderation02AppealProjection>,
    pub reviews: Vec<Moderation02ReviewProjection>,
    pub event_results: Vec<Moderation02EventResult>,
    pub operation_limitations: Vec<String>,
}

#[derive(Clone, Debug, Error, Eq, PartialEq)]
pub enum Moderation02ReconstructionError {
    #[error("evidence exceeds the 256-event ion.moderation@0.2 bound")]
    EventCountBoundExceeded,
    #[error("evidence exceeds the 2 MiB ion.moderation@0.2 aggregate bound")]
    AggregateByteBoundExceeded,
    #[error("Core authority evidence exceeds the Core 0.1 reconstruction bound")]
    CoreEvidenceBoundExceeded,
}

#[derive(Clone, Copy, Debug, Error, Eq, PartialEq)]
enum Moderation02ParseError {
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
    core_delegation_proof: Digest32,
    body: Moderation02Body,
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

fn valid_text(value: &str, maximum: usize) -> bool {
    !value.is_empty()
        && value.len() <= maximum
        && value.bytes().all(|byte| (0x20..=0x7e).contains(&byte))
}

fn sorted_unique_digests(values: &[Digest32], maximum: usize) -> bool {
    values.len() <= maximum && values.windows(2).all(|pair| pair[0] < pair[1])
}

fn valid_reason_codes(values: &[String]) -> bool {
    (1..=8).contains(&values.len())
        && values.iter().all(|value| valid_text(value, 64))
        && values.windows(2).all(|pair| pair[0] < pair[1])
}

fn valid_rules(rules: &[Moderation02Rule]) -> bool {
    (1..=16).contains(&rules.len())
        && rules.iter().all(|rule| {
            (1..=8).contains(&rule.conditions.len())
                && valid_text(&rule.reason_code, 64)
                && rule
                    .conditions
                    .windows(2)
                    .all(|pair| pair[0].category < pair[1].category)
                && rule
                    .conditions
                    .iter()
                    .all(|condition| condition.threshold_basis_points <= 10_000)
        })
}

fn validate_body(body: &Moderation02Body) -> bool {
    match body {
        Moderation02Body::ClassificationAttest {
            classifier_identifier,
            model_version,
            scores,
            uncertainty_basis_points,
            evidence_references,
            created_time,
            ..
        } => {
            valid_text(classifier_identifier, 96)
                && valid_text(model_version, 64)
                && (1..=4).contains(&scores.len())
                && scores
                    .windows(2)
                    .all(|pair| pair[0].category < pair[1].category)
                && scores.iter().all(|score| score.basis_points <= 10_000)
                && *uncertainty_basis_points <= 10_000
                && sorted_unique_digests(evidence_references, 8)
                && *created_time <= MAX_SAFE_UINT
        }
        Moderation02Body::PolicyPublish {
            policy_identifier,
            policy_version,
            context,
            rules,
            appeal_route,
            activated_time,
            ..
        } => {
            valid_text(policy_identifier, 96)
                && *policy_version > 0
                && valid_text(context, 64)
                && valid_rules(rules)
                && valid_text(appeal_route, 160)
                && *activated_time <= MAX_SAFE_UINT
        }
        Moderation02Body::PolicyDecision {
            context,
            reason_codes,
            automatic,
            created_time,
            ..
        } => {
            valid_text(context, 64)
                && valid_reason_codes(reason_codes)
                && *automatic
                && *created_time <= MAX_SAFE_UINT
        }
        Moderation02Body::AppealSubmit { created_time, .. } => *created_time <= MAX_SAFE_UINT,
        Moderation02Body::ReviewDecision {
            reason_codes,
            reviewer_identifier,
            created_time,
            ..
        } => {
            valid_reason_codes(reason_codes)
                && valid_text(reviewer_identifier, 96)
                && *created_time <= MAX_SAFE_UINT
        }
    }
}

fn encode_scores(encoder: &mut Encoder<Vec<u8>>, scores: &[Moderation02Score]) {
    encoder
        .array(scores.len() as u64)
        .expect("Vec writes are infallible");
    for score in scores {
        encoder.array(2).expect("Vec writes are infallible");
        encoder
            .u8(score.category as u8)
            .expect("Vec writes are infallible");
        encoder
            .u16(score.basis_points)
            .expect("Vec writes are infallible");
    }
}

fn encode_rules(encoder: &mut Encoder<Vec<u8>>, rules: &[Moderation02Rule]) {
    encoder
        .array(rules.len() as u64)
        .expect("Vec writes are infallible");
    for rule in rules {
        encoder.array(3).expect("Vec writes are infallible");
        encoder
            .array(rule.conditions.len() as u64)
            .expect("Vec writes are infallible");
        for condition in &rule.conditions {
            encoder.array(3).expect("Vec writes are infallible");
            encoder
                .u8(condition.category as u8)
                .expect("Vec writes are infallible");
            encoder
                .u8(condition.comparator as u8)
                .expect("Vec writes are infallible");
            encoder
                .u16(condition.threshold_basis_points)
                .expect("Vec writes are infallible");
        }
        encoder
            .u8(rule.action as u8)
            .expect("Vec writes are infallible");
        encoder
            .str(&rule.reason_code)
            .expect("Vec writes are infallible");
    }
}

fn encode_digests(encoder: &mut Encoder<Vec<u8>>, values: &[Digest32]) {
    encoder
        .array(values.len() as u64)
        .expect("Vec writes are infallible");
    for value in values {
        encode_digest(encoder, *value);
    }
}

fn encode_strings(encoder: &mut Encoder<Vec<u8>>, values: &[String]) {
    encoder
        .array(values.len() as u64)
        .expect("Vec writes are infallible");
    for value in values {
        encoder.str(value).expect("Vec writes are infallible");
    }
}

fn encode_body(body: &Moderation02Body) -> Vec<u8> {
    let mut encoder = Encoder::new(Vec::new());
    match body {
        Moderation02Body::ClassificationAttest {
            target_event,
            classifier_identifier,
            model_version,
            scores,
            uncertainty_basis_points,
            evidence_references,
            inference_settings_digest,
            created_time,
        } => {
            encoder.map(9).expect("Vec writes are infallible");
            encoder.u8(0).expect("Vec writes are infallible");
            encode_digest(&mut encoder, *target_event);
            encoder.u8(1).expect("Vec writes are infallible");
            encoder
                .str(classifier_identifier)
                .expect("Vec writes are infallible");
            encoder.u8(2).expect("Vec writes are infallible");
            encoder
                .str(model_version)
                .expect("Vec writes are infallible");
            encoder.u8(3).expect("Vec writes are infallible");
            encoder
                .str(MODERATION_0_2_CATEGORY_SCHEMA)
                .expect("Vec writes are infallible");
            encoder.u8(4).expect("Vec writes are infallible");
            encode_scores(&mut encoder, scores);
            encoder.u8(5).expect("Vec writes are infallible");
            encoder
                .u16(*uncertainty_basis_points)
                .expect("Vec writes are infallible");
            encoder.u8(6).expect("Vec writes are infallible");
            encode_digests(&mut encoder, evidence_references);
            encoder.u8(7).expect("Vec writes are infallible");
            encode_digest(&mut encoder, *inference_settings_digest);
            encoder.u8(8).expect("Vec writes are infallible");
            encoder
                .u64(*created_time)
                .expect("Vec writes are infallible");
        }
        Moderation02Body::PolicyPublish {
            policy_identifier,
            policy_version,
            context,
            rules,
            default_action,
            appeal_route,
            activated_time,
        } => {
            encoder.map(7).expect("Vec writes are infallible");
            encoder.u8(0).expect("Vec writes are infallible");
            encoder
                .str(policy_identifier)
                .expect("Vec writes are infallible");
            encoder.u8(1).expect("Vec writes are infallible");
            encoder
                .u16(*policy_version)
                .expect("Vec writes are infallible");
            encoder.u8(2).expect("Vec writes are infallible");
            encoder.str(context).expect("Vec writes are infallible");
            encoder.u8(3).expect("Vec writes are infallible");
            encode_rules(&mut encoder, rules);
            encoder.u8(4).expect("Vec writes are infallible");
            encoder
                .u8(*default_action as u8)
                .expect("Vec writes are infallible");
            encoder.u8(5).expect("Vec writes are infallible");
            encoder
                .str(appeal_route)
                .expect("Vec writes are infallible");
            encoder.u8(6).expect("Vec writes are infallible");
            encoder
                .u64(*activated_time)
                .expect("Vec writes are infallible");
        }
        Moderation02Body::PolicyDecision {
            target_event,
            policy_event_id,
            attestation_event_id,
            context,
            action,
            reason_codes,
            automatic,
            created_time,
        } => {
            encoder.map(8).expect("Vec writes are infallible");
            encoder.u8(0).expect("Vec writes are infallible");
            encode_digest(&mut encoder, *target_event);
            encoder.u8(1).expect("Vec writes are infallible");
            encode_digest(&mut encoder, *policy_event_id);
            encoder.u8(2).expect("Vec writes are infallible");
            encode_digest(&mut encoder, *attestation_event_id);
            encoder.u8(3).expect("Vec writes are infallible");
            encoder.str(context).expect("Vec writes are infallible");
            encoder.u8(4).expect("Vec writes are infallible");
            encoder
                .u8(*action as u8)
                .expect("Vec writes are infallible");
            encoder.u8(5).expect("Vec writes are infallible");
            encode_strings(&mut encoder, reason_codes);
            encoder.u8(6).expect("Vec writes are infallible");
            encoder.bool(*automatic).expect("Vec writes are infallible");
            encoder.u8(7).expect("Vec writes are infallible");
            encoder
                .u64(*created_time)
                .expect("Vec writes are infallible");
        }
        Moderation02Body::AppealSubmit {
            decision_event_id,
            statement_digest,
            requested_action,
            created_time,
        } => {
            encoder.map(4).expect("Vec writes are infallible");
            encoder.u8(0).expect("Vec writes are infallible");
            encode_digest(&mut encoder, *decision_event_id);
            encoder.u8(1).expect("Vec writes are infallible");
            encode_digest(&mut encoder, *statement_digest);
            encoder.u8(2).expect("Vec writes are infallible");
            encoder
                .u8(*requested_action as u8)
                .expect("Vec writes are infallible");
            encoder.u8(3).expect("Vec writes are infallible");
            encoder
                .u64(*created_time)
                .expect("Vec writes are infallible");
        }
        Moderation02Body::ReviewDecision {
            decision_event_id,
            appeal_event_id,
            outcome,
            reason_codes,
            reviewer_identifier,
            created_time,
        } => {
            encoder.map(6).expect("Vec writes are infallible");
            encoder.u8(0).expect("Vec writes are infallible");
            encode_digest(&mut encoder, *decision_event_id);
            encoder.u8(1).expect("Vec writes are infallible");
            encode_optional_digest(&mut encoder, *appeal_event_id);
            encoder.u8(2).expect("Vec writes are infallible");
            encoder
                .u8(*outcome as u8)
                .expect("Vec writes are infallible");
            encoder.u8(3).expect("Vec writes are infallible");
            encode_strings(&mut encoder, reason_codes);
            encoder.u8(4).expect("Vec writes are infallible");
            encoder
                .str(reviewer_identifier)
                .expect("Vec writes are infallible");
            encoder.u8(5).expect("Vec writes are infallible");
            encoder
                .u64(*created_time)
                .expect("Vec writes are infallible");
        }
    }
    encoder.into_writer()
}

fn encode_payload(draft: &Moderation02Draft, body_bytes: &[u8]) -> Vec<u8> {
    let mut encoder = Encoder::new(Vec::new());
    encoder.map(14).expect("Vec writes are infallible");
    encoder.u8(0).expect("Vec writes are infallible");
    encoder.array(2).expect("Vec writes are infallible");
    encoder.u8(0).expect("Vec writes are infallible");
    encoder.u8(0).expect("Vec writes are infallible");
    encoder.u8(1).expect("Vec writes are infallible");
    encoder.array(3).expect("Vec writes are infallible");
    encoder
        .str("ion.moderation")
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
    encoder.array(1).expect("Vec writes are infallible");
    encode_digest(&mut encoder, draft.core_delegation_proof);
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

pub fn sign_moderation_0_2_event(
    draft: &Moderation02Draft,
    signing_seed: &[u8; 32],
) -> Result<Moderation02SignedEvent, Moderation02BuildError> {
    if (draft.signer_sequence == 0) != draft.signer_previous.is_none() {
        return Err(Moderation02BuildError::SignerLinkInvalid);
    }
    if draft.authored_at_ms > MAX_SAFE_UINT || !validate_body(&draft.body) {
        return Err(Moderation02BuildError::ProfileInvalid);
    }
    let signing_key = SigningKey::from_bytes(signing_seed);
    if key_id(
        draft.issuer_identity,
        &signing_key.verifying_key().to_bytes(),
    ) != draft.signing_key_ref
    {
        return Err(Moderation02BuildError::SigningKeyMismatch);
    }
    let body_bytes = encode_body(&draft.body);
    if body_bytes.is_empty() || body_bytes.len() > MAX_BODY_BYTES {
        return Err(Moderation02BuildError::EncodedBoundExceeded);
    }
    let payload = encode_payload(draft, &body_bytes);
    let bytes = event_bytes(&payload, &signing_key);
    if bytes.len() > MAX_EVENT_BYTES {
        return Err(Moderation02BuildError::EncodedBoundExceeded);
    }
    let parsed = parse_event(0, "self-verify", &bytes)
        .map_err(|_| Moderation02BuildError::SelfVerificationFailed)?;
    if parsed.event_id
        != event_id_from_complete_bytes(&bytes)
            .ok_or(Moderation02BuildError::SelfVerificationFailed)?
    {
        return Err(Moderation02BuildError::SelfVerificationFailed);
    }
    let signature_structure = signature_structure(&payload);
    let mut summary = Encoder::new(Vec::new());
    summary.map(7).expect("Vec writes are infallible");
    summary.u8(0).expect("Vec writes are infallible");
    summary
        .str(MODERATION_0_2_PROFILE)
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
    encode_digest(&mut summary, draft.core_delegation_proof);
    summary.u8(5).expect("Vec writes are infallible");
    summary
        .bytes(&body_bytes)
        .expect("Vec writes are infallible");
    summary.u8(6).expect("Vec writes are infallible");
    summary.bytes(&payload).expect("Vec writes are infallible");
    let summary = summary.into_writer();
    Ok(Moderation02SignedEvent {
        event_id: parsed.event_id,
        bytes,
        review: Moderation02SigningReview {
            impact: u8::from(draft.body.is_high_impact()),
            profile: MODERATION_0_2_PROFILE.to_owned(),
            kind: draft.body.kind().to_owned(),
            issuer_identity: draft.issuer_identity,
            signing_key_ref: draft.signing_key_ref,
            core_delegation_proof: draft.core_delegation_proof,
            body_hex: hex::encode(body_bytes),
            payload_hex: hex::encode(&payload),
            signature_structure_hex: hex::encode(signature_structure),
            summary_id: digest(&[MODERATION_0_2_SIGNING_SUMMARY_ID_DOMAIN, &summary]),
        },
    })
}

fn required_map<'a>(
    value: &'a Value<'a>,
    expected_len: usize,
    maximum_key: u64,
) -> Result<&'a [(Value<'a>, Value<'a>)], Moderation02ParseError> {
    let pairs = value
        .as_map()
        .filter(|pairs| pairs.len() == expected_len)
        .ok_or(Moderation02ParseError::BodySchema)?;
    if pairs
        .iter()
        .any(|(key, _)| !matches!(key.as_u64(), Some(value) if value <= maximum_key))
        || (0..=maximum_key).any(|key| map_get_u64(pairs, key).is_none())
    {
        return Err(Moderation02ParseError::BodySchema);
    }
    Ok(pairs)
}

fn value_digest(value: &Value<'_>) -> Result<Digest32, Moderation02ParseError> {
    value
        .as_bytes()
        .and_then(|bytes| <[u8; 32]>::try_from(bytes).ok())
        .map(Digest32::new)
        .ok_or(Moderation02ParseError::BodySchema)
}

fn optional_value_digest(value: &Value<'_>) -> Result<Option<Digest32>, Moderation02ParseError> {
    if matches!(value, Value::Null) {
        Ok(None)
    } else {
        value_digest(value).map(Some)
    }
}

fn value_text(value: &Value<'_>, maximum: usize) -> Result<String, Moderation02ParseError> {
    value
        .as_text()
        .filter(|value| valid_text(value, maximum))
        .map(str::to_owned)
        .ok_or(Moderation02ParseError::BodySchema)
}

fn value_u16(value: &Value<'_>) -> Result<u16, Moderation02ParseError> {
    value
        .as_u64()
        .and_then(|value| u16::try_from(value).ok())
        .ok_or(Moderation02ParseError::BodySchema)
}

fn value_digests(
    value: &Value<'_>,
    maximum: usize,
) -> Result<Vec<Digest32>, Moderation02ParseError> {
    let values = value
        .as_array()
        .filter(|values| values.len() <= maximum)
        .ok_or(Moderation02ParseError::BodySchema)?;
    let values: Vec<_> = values.iter().map(value_digest).collect::<Result<_, _>>()?;
    sorted_unique_digests(&values, maximum)
        .then_some(values)
        .ok_or(Moderation02ParseError::BodySchema)
}

fn value_strings(
    value: &Value<'_>,
    minimum: usize,
    maximum: usize,
) -> Result<Vec<String>, Moderation02ParseError> {
    let values = value
        .as_array()
        .filter(|values| (minimum..=maximum).contains(&values.len()))
        .ok_or(Moderation02ParseError::BodySchema)?;
    let values: Vec<_> = values
        .iter()
        .map(|value| value_text(value, 64))
        .collect::<Result<_, _>>()?;
    values
        .windows(2)
        .all(|pair| pair[0] < pair[1])
        .then_some(values)
        .ok_or(Moderation02ParseError::BodySchema)
}

fn value_scores(value: &Value<'_>) -> Result<Vec<Moderation02Score>, Moderation02ParseError> {
    let values = value
        .as_array()
        .filter(|values| (1..=4).contains(&values.len()))
        .ok_or(Moderation02ParseError::BodySchema)?;
    let scores: Vec<_> = values
        .iter()
        .map(|value| {
            let pair = value
                .as_array()
                .filter(|values| values.len() == 2)
                .ok_or(Moderation02ParseError::BodySchema)?;
            Ok(Moderation02Score {
                category: Moderation02Category::try_from(
                    pair[0].as_u64().ok_or(Moderation02ParseError::BodySchema)?,
                )
                .map_err(|_| Moderation02ParseError::BodySchema)?,
                basis_points: value_u16(&pair[1])?,
            })
        })
        .collect::<Result<_, _>>()?;
    scores
        .windows(2)
        .all(|pair| pair[0].category < pair[1].category)
        .then_some(scores)
        .ok_or(Moderation02ParseError::BodySchema)
}

fn value_rules(value: &Value<'_>) -> Result<Vec<Moderation02Rule>, Moderation02ParseError> {
    let values = value
        .as_array()
        .filter(|values| (1..=16).contains(&values.len()))
        .ok_or(Moderation02ParseError::BodySchema)?;
    let rules: Vec<_> = values
        .iter()
        .map(|value| {
            let rule = value
                .as_array()
                .filter(|values| values.len() == 3)
                .ok_or(Moderation02ParseError::BodySchema)?;
            let conditions = rule[0]
                .as_array()
                .filter(|values| (1..=8).contains(&values.len()))
                .ok_or(Moderation02ParseError::BodySchema)?;
            let conditions: Vec<_> = conditions
                .iter()
                .map(|value| {
                    let condition = value
                        .as_array()
                        .filter(|values| values.len() == 3)
                        .ok_or(Moderation02ParseError::BodySchema)?;
                    Ok(Moderation02Condition {
                        category: Moderation02Category::try_from(
                            condition[0]
                                .as_u64()
                                .ok_or(Moderation02ParseError::BodySchema)?,
                        )
                        .map_err(|_| Moderation02ParseError::BodySchema)?,
                        comparator: Moderation02Comparator::try_from(
                            condition[1]
                                .as_u64()
                                .ok_or(Moderation02ParseError::BodySchema)?,
                        )
                        .map_err(|_| Moderation02ParseError::BodySchema)?,
                        threshold_basis_points: value_u16(&condition[2])?,
                    })
                })
                .collect::<Result<_, _>>()?;
            Ok(Moderation02Rule {
                conditions,
                action: Moderation02Action::try_from(
                    rule[1].as_u64().ok_or(Moderation02ParseError::BodySchema)?,
                )
                .map_err(|_| Moderation02ParseError::BodySchema)?,
                reason_code: value_text(&rule[2], 64)?,
            })
        })
        .collect::<Result<_, _>>()?;
    valid_rules(&rules)
        .then_some(rules)
        .ok_or(Moderation02ParseError::BodySchema)
}

fn required_field<'a>(
    fields: &'a [(Value<'a>, Value<'a>)],
    key: u64,
) -> Result<&'a Value<'a>, Moderation02ParseError> {
    map_get_u64(fields, key).ok_or(Moderation02ParseError::BodySchema)
}

fn parse_body(kind: &str, value: &Value<'_>) -> Result<Moderation02Body, Moderation02ParseError> {
    let body = match kind {
        "classification.attest" => {
            let fields = required_map(value, 9, 8)?;
            if required_field(fields, 3)?.as_text() != Some(MODERATION_0_2_CATEGORY_SCHEMA) {
                return Err(Moderation02ParseError::BodySchema);
            }
            Moderation02Body::ClassificationAttest {
                target_event: value_digest(required_field(fields, 0)?)?,
                classifier_identifier: value_text(required_field(fields, 1)?, 96)?,
                model_version: value_text(required_field(fields, 2)?, 64)?,
                scores: value_scores(required_field(fields, 4)?)?,
                uncertainty_basis_points: value_u16(required_field(fields, 5)?)?,
                evidence_references: value_digests(required_field(fields, 6)?, 8)?,
                inference_settings_digest: value_digest(required_field(fields, 7)?)?,
                created_time: required_field(fields, 8)?
                    .as_u64()
                    .filter(|value| *value <= MAX_SAFE_UINT)
                    .ok_or(Moderation02ParseError::BodySchema)?,
            }
        }
        "policy.publish" => {
            let fields = required_map(value, 7, 6)?;
            Moderation02Body::PolicyPublish {
                policy_identifier: value_text(required_field(fields, 0)?, 96)?,
                policy_version: value_u16(required_field(fields, 1)?)?,
                context: value_text(required_field(fields, 2)?, 64)?,
                rules: value_rules(required_field(fields, 3)?)?,
                default_action: Moderation02Action::try_from(
                    required_field(fields, 4)?
                        .as_u64()
                        .ok_or(Moderation02ParseError::BodySchema)?,
                )
                .map_err(|_| Moderation02ParseError::BodySchema)?,
                appeal_route: value_text(required_field(fields, 5)?, 160)?,
                activated_time: required_field(fields, 6)?
                    .as_u64()
                    .filter(|value| *value <= MAX_SAFE_UINT)
                    .ok_or(Moderation02ParseError::BodySchema)?,
            }
        }
        "policy.decision" => {
            let fields = required_map(value, 8, 7)?;
            Moderation02Body::PolicyDecision {
                target_event: value_digest(required_field(fields, 0)?)?,
                policy_event_id: value_digest(required_field(fields, 1)?)?,
                attestation_event_id: value_digest(required_field(fields, 2)?)?,
                context: value_text(required_field(fields, 3)?, 64)?,
                action: Moderation02Action::try_from(
                    required_field(fields, 4)?
                        .as_u64()
                        .ok_or(Moderation02ParseError::BodySchema)?,
                )
                .map_err(|_| Moderation02ParseError::BodySchema)?,
                reason_codes: value_strings(required_field(fields, 5)?, 1, 8)?,
                automatic: match required_field(fields, 6)? {
                    Value::Bool(value) => *value,
                    _ => return Err(Moderation02ParseError::BodySchema),
                },
                created_time: required_field(fields, 7)?
                    .as_u64()
                    .filter(|value| *value <= MAX_SAFE_UINT)
                    .ok_or(Moderation02ParseError::BodySchema)?,
            }
        }
        "appeal.submit" => {
            let fields = required_map(value, 4, 3)?;
            Moderation02Body::AppealSubmit {
                decision_event_id: value_digest(required_field(fields, 0)?)?,
                statement_digest: value_digest(required_field(fields, 1)?)?,
                requested_action: Moderation02Action::try_from(
                    required_field(fields, 2)?
                        .as_u64()
                        .ok_or(Moderation02ParseError::BodySchema)?,
                )
                .map_err(|_| Moderation02ParseError::BodySchema)?,
                created_time: required_field(fields, 3)?
                    .as_u64()
                    .filter(|value| *value <= MAX_SAFE_UINT)
                    .ok_or(Moderation02ParseError::BodySchema)?,
            }
        }
        "review.decision" => {
            let fields = required_map(value, 6, 5)?;
            Moderation02Body::ReviewDecision {
                decision_event_id: value_digest(required_field(fields, 0)?)?,
                appeal_event_id: optional_value_digest(required_field(fields, 1)?)?,
                outcome: Moderation02Action::try_from(
                    required_field(fields, 2)?
                        .as_u64()
                        .ok_or(Moderation02ParseError::BodySchema)?,
                )
                .map_err(|_| Moderation02ParseError::BodySchema)?,
                reason_codes: value_strings(required_field(fields, 3)?, 1, 8)?,
                reviewer_identifier: value_text(required_field(fields, 4)?, 96)?,
                created_time: required_field(fields, 5)?
                    .as_u64()
                    .filter(|value| *value <= MAX_SAFE_UINT)
                    .ok_or(Moderation02ParseError::BodySchema)?,
            }
        }
        _ => return Err(Moderation02ParseError::Profile),
    };
    validate_body(&body)
        .then_some(body)
        .ok_or(Moderation02ParseError::BodySchema)
}

fn parse_event<'a>(
    input_index: usize,
    label: &str,
    bytes: &'a [u8],
) -> Result<ParsedEvent<'a>, Moderation02ParseError> {
    if bytes.is_empty() || bytes.len() > MAX_EVENT_BYTES {
        return Err(Moderation02ParseError::Envelope);
    }
    let mut budget = Budget::default();
    let outer = decode_canonical_with_budget(bytes, 0, Limits::envelope(), &mut budget)
        .map_err(|_| Moderation02ParseError::Envelope)?;
    let Value::Tag(18, tagged) = outer else {
        return Err(Moderation02ParseError::Envelope);
    };
    let envelope = tagged
        .as_array()
        .filter(|values| values.len() == 4)
        .ok_or(Moderation02ParseError::Envelope)?;
    if envelope[0].as_bytes() != Some(PROTECTED_ED25519)
        || !envelope[1].as_map().is_some_and(<[_]>::is_empty)
    {
        return Err(Moderation02ParseError::Envelope);
    }
    let payload_bytes = envelope[2]
        .as_bytes()
        .filter(|value| !value.is_empty() && value.len() <= 61_440)
        .ok_or(Moderation02ParseError::Envelope)?;
    let signature = envelope[3]
        .as_bytes()
        .and_then(|value| <[u8; 64]>::try_from(value).ok())
        .ok_or(Moderation02ParseError::Envelope)?;
    let payload = decode_canonical_with_budget(payload_bytes, 2, Limits::payload(), &mut budget)
        .map_err(|_| Moderation02ParseError::Envelope)?;
    let fields = required_map(&payload, 14, 13).map_err(|_| Moderation02ParseError::Profile)?;
    let wire = map_get_u64(fields, 0)
        .and_then(Value::as_array)
        .filter(|values| values.len() == 2)
        .ok_or(Moderation02ParseError::Profile)?;
    let profile = map_get_u64(fields, 1)
        .and_then(Value::as_array)
        .filter(|values| values.len() == 3)
        .ok_or(Moderation02ParseError::Profile)?;
    if wire[0].as_u64() != Some(0)
        || wire[1].as_u64() != Some(0)
        || profile[0].as_text() != Some("ion.moderation")
        || profile[1].as_u64() != Some(0)
        || profile[2].as_u64() != Some(2)
    {
        return Err(Moderation02ParseError::Profile);
    }
    let kind = map_get_u64(fields, 2)
        .and_then(Value::as_text)
        .ok_or(Moderation02ParseError::Profile)?;
    let issuer_identity =
        value_digest(map_get_u64(fields, 3).ok_or(Moderation02ParseError::Profile)?)
            .map_err(|_| Moderation02ParseError::Profile)?;
    let signing_key_ref =
        value_digest(map_get_u64(fields, 4).ok_or(Moderation02ParseError::Profile)?)
            .map_err(|_| Moderation02ParseError::Profile)?;
    let signer_sequence = map_get_u64(fields, 5)
        .and_then(Value::as_u64)
        .filter(|value| *value <= MAX_SAFE_UINT)
        .ok_or(Moderation02ParseError::Profile)?;
    let signer_previous =
        optional_value_digest(map_get_u64(fields, 6).ok_or(Moderation02ParseError::Profile)?)
            .map_err(|_| Moderation02ParseError::Profile)?;
    if (signer_sequence == 0) != signer_previous.is_none()
        || !matches!(map_get_u64(fields, 7), Some(Value::Null))
        || map_get_u64(fields, 8)
            .and_then(Value::as_u64)
            .is_none_or(|value| value > MAX_SAFE_UINT)
    {
        return Err(Moderation02ParseError::Profile);
    }
    let body_bytes = map_get_u64(fields, 9)
        .and_then(Value::as_bytes)
        .filter(|value| !value.is_empty() && value.len() <= MAX_BODY_BYTES)
        .ok_or(Moderation02ParseError::Profile)?;
    let body_value = decode_canonical_with_budget(body_bytes, 3, Limits::ion_value(), &mut budget)
        .map_err(|_| Moderation02ParseError::BodySchema)?;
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
        return Err(Moderation02ParseError::Profile);
    }
    let proofs = map_get_u64(fields, 11)
        .and_then(Value::as_array)
        .filter(|values| values.len() == 1)
        .ok_or(Moderation02ParseError::Profile)?;
    let core_delegation_proof =
        value_digest(&proofs[0]).map_err(|_| Moderation02ParseError::Profile)?;
    let body = parse_body(kind, &body_value)?;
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
        core_delegation_proof,
        body,
    })
}

pub(crate) fn inspect_moderation_profile_references(
    input_label: &str,
    bytes: &[u8],
) -> Option<crate::ProfileReferenceInspection> {
    let event = parse_event(0, input_label, bytes).ok()?;
    let kind = event.body.kind().to_owned();
    let mut inspection = crate::references::inspection_base(crate::references::InspectionBase {
        input_label,
        event_id: event.event_id,
        profile: MODERATION_0_2_PROFILE,
        kind,
        issuer_identity_id: Some(event.issuer_identity),
        signing_key_id: Some(event.signing_key_ref),
        signer_sequence: event.signer_sequence,
        signer_predecessor_event_id: event.signer_previous,
        capability_proof_event_ids: vec![event.core_delegation_proof],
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
        Moderation02Body::ClassificationAttest {
            target_event,
            evidence_references,
            inference_settings_digest,
            ..
        } => {
            semantic("classified_target", target_event);
            inspection
                .opaque_digest_refs
                .extend(evidence_references.into_iter().map(|digest| {
                    crate::ProfileOpaqueDigestReference {
                        relation: "classification_evidence".to_owned(),
                        digest,
                    }
                }));
            inspection
                .opaque_digest_refs
                .push(crate::ProfileOpaqueDigestReference {
                    relation: "inference_settings".to_owned(),
                    digest: inference_settings_digest,
                });
        }
        Moderation02Body::PolicyPublish { .. } => {}
        Moderation02Body::PolicyDecision {
            target_event,
            policy_event_id,
            attestation_event_id,
            ..
        } => {
            semantic("attestation", attestation_event_id);
            semantic("decision_target", target_event);
            semantic("policy", policy_event_id);
        }
        Moderation02Body::AppealSubmit {
            decision_event_id,
            statement_digest,
            ..
        } => {
            semantic("appealed_decision", decision_event_id);
            inspection
                .opaque_digest_refs
                .push(crate::ProfileOpaqueDigestReference {
                    relation: "appeal_statement".to_owned(),
                    digest: statement_digest,
                });
        }
        Moderation02Body::ReviewDecision {
            decision_event_id,
            appeal_event_id,
            ..
        } => {
            if let Some(event_id) = appeal_event_id {
                semantic("reviewed_appeal", event_id);
            }
            semantic("reviewed_decision", decision_event_id);
        }
    }
    Some(inspection)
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

fn expected_kinds(body: &Moderation02Body) -> &'static [&'static str] {
    match body {
        Moderation02Body::ClassificationAttest { .. } => &["classification.attest"],
        Moderation02Body::PolicyPublish { .. } | Moderation02Body::PolicyDecision { .. } => {
            &["policy.decision", "policy.publish"]
        }
        Moderation02Body::AppealSubmit { .. } => &["appeal.submit"],
        Moderation02Body::ReviewDecision { .. } => &["review.decision"],
    }
}

fn device_matches_profile(device: &Core01DeviceProjection, event: &ParsedEvent<'_>) -> bool {
    device.scope.is_none()
        && device
            .permitted_kinds
            .iter()
            .map(String::as_str)
            .eq(expected_kinds(&event.body).iter().copied())
}

fn device_is_authoritative(device: &Core01DeviceProjection) -> bool {
    device.authoritative
        && device.authority_status == Core01SubjectStatus::Settled
        && !device.revoked
        && device.expires_at_ms.is_none()
}

fn verify_signature(event: &ParsedEvent<'_>, device: &Core01DeviceProjection) -> bool {
    let Ok(key) = VerifyingKey::from_bytes(&device.public_key) else {
        return false;
    };
    let signature = ed25519_dalek::Signature::from_bytes(&event.signature);
    key.verify_strict(&signature_structure(event.payload_bytes), &signature)
        .is_ok()
}

fn base_result(event: &ParsedEvent<'_>) -> Moderation02EventResult {
    Moderation02EventResult {
        input_label: event.label.clone(),
        event_id: Some(event.event_id),
        identity_id: Some(event.issuer_identity),
        signing_key_ref: Some(event.signing_key_ref),
        signer_sequence: Some(event.signer_sequence),
        signer_previous: event.signer_previous,
        kind: Some(event.body.kind().to_owned()),
        status: Core01SubjectStatus::Unverified,
        authorized_signer: false,
        profile_authoritative: false,
        authority_scope: Moderation02AuthorityScope::None,
        disposition: Disposition::PreservePendingEvidence,
        reason: Moderation02Reason::CoreAuthorityMissing,
        missing_dependencies: Vec::new(),
        missing_procedures: Vec::new(),
    }
}

fn invalid_input_result(label: &str) -> Moderation02EventResult {
    Moderation02EventResult {
        input_label: if label.is_empty() || label.len() > 128 {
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
        authorized_signer: false,
        profile_authoritative: false,
        authority_scope: Moderation02AuthorityScope::None,
        disposition: Disposition::Reject,
        reason: Moderation02Reason::InvalidEvent,
        missing_dependencies: Vec::new(),
        missing_procedures: Vec::new(),
    }
}

fn preserve_pending(
    result: &mut Moderation02EventResult,
    reason: Moderation02Reason,
    missing_dependencies: Vec<Digest32>,
) {
    result.status = Core01SubjectStatus::Unverified;
    result.profile_authoritative = false;
    result.authority_scope = Moderation02AuthorityScope::None;
    result.disposition = Disposition::PreservePendingEvidence;
    result.reason = reason;
    result.missing_dependencies = missing_dependencies;
}

fn preserve_conflict(result: &mut Moderation02EventResult, reason: Moderation02Reason) {
    result.status = Core01SubjectStatus::Conflicting;
    result.profile_authoritative = false;
    result.authority_scope = Moderation02AuthorityScope::None;
    result.disposition = Disposition::PreserveConflict;
    result.reason = reason;
}

fn apply_result(
    result: &mut Moderation02EventResult,
    scope: Moderation02AuthorityScope,
    profile_authoritative: bool,
) {
    result.status = Core01SubjectStatus::Settled;
    result.authorized_signer = true;
    result.profile_authoritative = profile_authoritative;
    result.authority_scope = scope;
    result.disposition = Disposition::AcceptAuthorityWithinScope;
    result.reason = Moderation02Reason::Applied;
}

fn chain_contains(
    ancestor: Digest32,
    descendant: Digest32,
    chains: &BTreeMap<Digest32, ChainFact>,
) -> bool {
    let mut current = Some(descendant);
    let mut traversed = BTreeSet::new();
    while let Some(event_id) = current {
        if event_id == ancestor {
            return true;
        }
        if !traversed.insert(event_id) {
            return false;
        }
        let Some(fact) = chains.get(&event_id) else {
            return false;
        };
        current = fact.previous;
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
        .collect();
    ids.difference(&predecessors).copied().collect()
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
    heads.len() == 1 && chain_contains(event.event_id, heads[0], chains)
}

fn evaluate_policy(
    rules: &[Moderation02Rule],
    default_action: Moderation02Action,
    scores: &[Moderation02Score],
) -> (Moderation02Action, Vec<String>) {
    let selected = rules.iter().find(|rule| {
        rule.conditions.iter().all(|condition| {
            scores
                .iter()
                .find(|score| score.category == condition.category)
                .is_some_and(|score| match condition.comparator {
                    Moderation02Comparator::AtLeast => {
                        score.basis_points >= condition.threshold_basis_points
                    }
                    Moderation02Comparator::LessThan => {
                        score.basis_points < condition.threshold_basis_points
                    }
                })
        })
    });
    selected.map_or_else(
        || (default_action, vec!["default_action".to_owned()]),
        |rule| (rule.action, vec![rule.reason_code.clone()]),
    )
}

fn dependency_unavailable(
    result: &mut Moderation02EventResult,
    dependency_ids: Vec<Digest32>,
    observed_event_ids: &BTreeSet<Digest32>,
) {
    if dependency_ids
        .iter()
        .all(|event_id| observed_event_ids.contains(event_id))
    {
        preserve_conflict(result, Moderation02Reason::DependencyConflict);
    } else {
        let missing = dependency_ids
            .into_iter()
            .filter(|event_id| !observed_event_ids.contains(event_id))
            .collect();
        preserve_pending(result, Moderation02Reason::DependencyMissing, missing);
    }
}

/// Reconstructs the candidate profile from raw Core and moderation evidence.
///
/// The Core reducer executes inside this boundary. Callers cannot inject an
/// authority projection, and component-format 0.1 bytes are never dispatched
/// as 0.2 events.
pub fn reconstruct_moderation_0_2(
    evidence: &[Moderation02Evidence<'_>],
    core_evidence: &[Core01Evidence<'_>],
) -> Result<Moderation02Reconstruction, Moderation02ReconstructionError> {
    let core = reconstruct_core_0_1(core_evidence, &[], &[])
        .map_err(|_| Moderation02ReconstructionError::CoreEvidenceBoundExceeded)?;
    reconstruct_moderation_0_2_with_core(evidence, &core)
}

fn reconstruct_moderation_0_2_with_core(
    evidence: &[Moderation02Evidence<'_>],
    core: &Core01Reconstruction,
) -> Result<Moderation02Reconstruction, Moderation02ReconstructionError> {
    if evidence.len() > MAX_EVENTS {
        return Err(Moderation02ReconstructionError::EventCountBoundExceeded);
    }
    let total = evidence
        .iter()
        .try_fold(0_usize, |sum, input| sum.checked_add(input.bytes.len()));
    if total.is_none_or(|value| value > MAX_AGGREGATE_BYTES) {
        return Err(Moderation02ReconstructionError::AggregateByteBoundExceeded);
    }

    let mut parsed = Vec::new();
    let mut results: Vec<Option<Moderation02EventResult>> = vec![None; evidence.len()];
    let mut seen = BTreeMap::<Digest32, usize>::new();
    for (index, input) in evidence.iter().enumerate() {
        match parse_event(index, input.label, input.bytes) {
            Ok(event) => {
                if seen.insert(event.event_id, index).is_some() {
                    let mut result = base_result(&event);
                    result.status = Core01SubjectStatus::Settled;
                    result.disposition = Disposition::PreservePendingEvidence;
                    result.reason = Moderation02Reason::DuplicateBytes;
                    results[index] = Some(result);
                } else {
                    parsed.push(event);
                }
            }
            Err(_) => results[index] = Some(invalid_input_result(input.label)),
        }
    }

    let observed_event_ids: BTreeSet<_> = parsed.iter().map(|event| event.event_id).collect();
    let mut authenticated = Vec::new();
    for event in parsed {
        let mut result = base_result(&event);
        let Some(device) = device_for(
            core,
            event.issuer_identity,
            event.signing_key_ref,
            event.core_delegation_proof,
        ) else {
            result
                .missing_dependencies
                .push(event.core_delegation_proof);
            results[event.input_index] = Some(result);
            continue;
        };
        if !verify_signature(&event, device) {
            result.disposition = Disposition::Reject;
            result.reason = Moderation02Reason::InvalidEvent;
            results[event.input_index] = Some(result);
            continue;
        }
        if !device_matches_profile(device, &event) {
            result.status = Core01SubjectStatus::Settled;
            result.disposition = Disposition::AcceptWithoutAuthority;
            result.reason = Moderation02Reason::CoreAuthorityMissing;
            results[event.input_index] = Some(result);
            continue;
        }
        if device.revoked {
            result.status = Core01SubjectStatus::Retracted;
            result.disposition = Disposition::AcceptWithoutAuthority;
            result.reason = Moderation02Reason::CoreAuthorityRevoked;
            results[event.input_index] = Some(result);
            continue;
        }
        if device.expires_at_ms.is_some() {
            result.status = Core01SubjectStatus::Unverified;
            result.disposition = Disposition::AcceptWithoutAuthority;
            result.reason = Moderation02Reason::CoreAuthorityExpiringUnsupported;
            results[event.input_index] = Some(result);
            continue;
        }
        if !device_is_authoritative(device) {
            if device.authority_status == Core01SubjectStatus::Conflicting {
                preserve_conflict(&mut result, Moderation02Reason::CoreAuthorityMissing);
            } else {
                preserve_pending(
                    &mut result,
                    Moderation02Reason::CoreAuthorityMissing,
                    vec![event.core_delegation_proof],
                );
            }
            results[event.input_index] = Some(result);
            continue;
        }
        authenticated.push(event);
    }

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
                result.authorized_signer = true;
                result.disposition = Disposition::Reject;
                result.reason = Moderation02Reason::InvalidEvent;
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
        result.authorized_signer = true;
        if event
            .signer_previous
            .is_some_and(|previous| observed_event_ids.contains(&previous))
        {
            result.disposition = Disposition::Reject;
            result.reason = Moderation02Reason::InvalidEvent;
        } else {
            preserve_pending(
                &mut result,
                Moderation02Reason::SignerPredecessorMissing,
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

    let mut attestations = Vec::new();
    let mut attestation_events = BTreeMap::new();
    let mut policies = Vec::new();
    let mut policy_events = BTreeMap::new();
    for event in &authenticated {
        if results[event.input_index].is_some() {
            continue;
        }
        if !event_is_on_settled_chain(event, &chains, &conflicting_signers) {
            let mut result = base_result(event);
            result.authorized_signer = true;
            preserve_conflict(&mut result, Moderation02Reason::SignerChainConflict);
            results[event.input_index] = Some(result);
            continue;
        }
        match &event.body {
            Moderation02Body::ClassificationAttest {
                target_event,
                classifier_identifier,
                model_version,
                scores,
                uncertainty_basis_points,
                evidence_references,
                inference_settings_digest,
                ..
            } => {
                let mut result = base_result(event);
                apply_result(
                    &mut result,
                    Moderation02AuthorityScope::SignerAttribution,
                    false,
                );
                results[event.input_index] = Some(result);
                attestation_events.insert(event.event_id, event);
                attestations.push(Moderation02AttestationProjection {
                    event_id: event.event_id,
                    target_event: *target_event,
                    classifier_identity: event.issuer_identity,
                    classifier_key_ref: event.signing_key_ref,
                    classifier_identifier: classifier_identifier.clone(),
                    model_version: model_version.clone(),
                    scores: scores.clone(),
                    uncertainty_basis_points: *uncertainty_basis_points,
                    evidence_references: evidence_references.clone(),
                    inference_settings_digest: *inference_settings_digest,
                    truth_status: Moderation02TruthStatus::Unestablished,
                    provider_adopted: false,
                });
            }
            Moderation02Body::PolicyPublish {
                policy_identifier,
                policy_version,
                context,
                rules,
                default_action,
                appeal_route,
                ..
            } => {
                let mut result = base_result(event);
                apply_result(
                    &mut result,
                    Moderation02AuthorityScope::IssuerPolicyDeclaration,
                    true,
                );
                results[event.input_index] = Some(result);
                policy_events.insert(event.event_id, event);
                policies.push(Moderation02PolicyProjection {
                    event_id: event.event_id,
                    issuer_identity: event.issuer_identity,
                    issuer_key_ref: event.signing_key_ref,
                    policy_identifier: policy_identifier.clone(),
                    policy_version: *policy_version,
                    context: context.clone(),
                    rules: rules.clone(),
                    default_action: *default_action,
                    appeal_route: appeal_route.clone(),
                    provider_adopted: false,
                });
            }
            _ => {}
        }
    }

    let mut decisions = Vec::new();
    let mut decision_events = BTreeMap::new();
    for event in &authenticated {
        let Moderation02Body::PolicyDecision {
            target_event,
            policy_event_id,
            attestation_event_id,
            context,
            action,
            reason_codes,
            automatic,
            ..
        } = &event.body
        else {
            continue;
        };
        if results[event.input_index].is_some() {
            continue;
        }
        let mut result = base_result(event);
        result.authorized_signer = true;
        if !event_is_on_settled_chain(event, &chains, &conflicting_signers) {
            preserve_conflict(&mut result, Moderation02Reason::SignerChainConflict);
            results[event.input_index] = Some(result);
            continue;
        }
        let (Some(policy), Some(attestation)) = (
            policy_events.get(policy_event_id),
            attestation_events.get(attestation_event_id),
        ) else {
            dependency_unavailable(
                &mut result,
                vec![*policy_event_id, *attestation_event_id],
                &observed_event_ids,
            );
            results[event.input_index] = Some(result);
            continue;
        };
        let Moderation02Body::PolicyPublish {
            context: policy_context,
            rules,
            default_action,
            ..
        } = &policy.body
        else {
            unreachable!()
        };
        let Moderation02Body::ClassificationAttest {
            target_event: classified_target,
            scores,
            ..
        } = &attestation.body
        else {
            unreachable!()
        };
        if policy.issuer_identity != event.issuer_identity
            || policy.signing_key_ref != event.signing_key_ref
            || !chain_contains(policy.event_id, event.event_id, &chains)
        {
            result.disposition = Disposition::Reject;
            result.reason = Moderation02Reason::PolicyIssuerMismatch;
            results[event.input_index] = Some(result);
            continue;
        }
        let (expected_action, expected_reasons) = evaluate_policy(rules, *default_action, scores);
        if target_event != classified_target
            || context != policy_context
            || *action != expected_action
            || reason_codes != &expected_reasons
            || !*automatic
        {
            result.disposition = Disposition::Reject;
            result.reason = Moderation02Reason::EvaluationMismatch;
            results[event.input_index] = Some(result);
            continue;
        }
        apply_result(
            &mut result,
            Moderation02AuthorityScope::DeterministicIssuerDecision,
            true,
        );
        results[event.input_index] = Some(result);
        decision_events.insert(event.event_id, event);
        decisions.push(Moderation02DecisionProjection {
            event_id: event.event_id,
            target_event: *target_event,
            policy_event_id: *policy_event_id,
            attestation_event_id: *attestation_event_id,
            issuer_identity: event.issuer_identity,
            issuer_key_ref: event.signing_key_ref,
            action: *action,
            reason_codes: reason_codes.clone(),
            exact_evaluation: true,
            provider_adopted: false,
        });
    }

    let mut appeals = Vec::new();
    let mut appeal_events = BTreeMap::new();
    for event in &authenticated {
        let Moderation02Body::AppealSubmit {
            decision_event_id,
            statement_digest,
            requested_action,
            ..
        } = event.body
        else {
            continue;
        };
        if results[event.input_index].is_some() {
            continue;
        }
        let mut result = base_result(event);
        result.authorized_signer = true;
        if !event_is_on_settled_chain(event, &chains, &conflicting_signers) {
            preserve_conflict(&mut result, Moderation02Reason::SignerChainConflict);
        } else if !decision_events.contains_key(&decision_event_id) {
            dependency_unavailable(&mut result, vec![decision_event_id], &observed_event_ids);
        } else {
            preserve_pending(
                &mut result,
                Moderation02Reason::AppealEligibilityUnestablished,
                Vec::new(),
            );
            result.authorized_signer = true;
            result
                .missing_procedures
                .push(Moderation02MissingProcedure::AppealEligibility);
            appeal_events.insert(event.event_id, event);
            appeals.push(Moderation02AppealProjection {
                event_id: event.event_id,
                decision_event_id,
                appellant_identity: event.issuer_identity,
                statement_digest,
                requested_action,
                eligibility_established: false,
                provider_adopted: false,
                mutates_prior_events: false,
            });
        }
        results[event.input_index] = Some(result);
    }

    let mut reviews = Vec::new();
    for event in &authenticated {
        let Moderation02Body::ReviewDecision {
            decision_event_id,
            appeal_event_id,
            outcome,
            ref reason_codes,
            ref reviewer_identifier,
            ..
        } = event.body
        else {
            continue;
        };
        if results[event.input_index].is_some() {
            continue;
        }
        let mut result = base_result(event);
        result.authorized_signer = true;
        if !event_is_on_settled_chain(event, &chains, &conflicting_signers) {
            preserve_conflict(&mut result, Moderation02Reason::SignerChainConflict);
        } else if !decision_events.contains_key(&decision_event_id) {
            dependency_unavailable(&mut result, vec![decision_event_id], &observed_event_ids);
        } else if let Some(appeal_event_id) = appeal_event_id {
            match appeal_events.get(&appeal_event_id) {
                Some(appeal)
                    if matches!(
                        appeal.body,
                        Moderation02Body::AppealSubmit {
                            decision_event_id: appealed_decision,
                            ..
                        } if appealed_decision == decision_event_id
                    ) => {}
                Some(_) => {
                    result.disposition = Disposition::Reject;
                    result.reason = Moderation02Reason::EvaluationMismatch;
                    results[event.input_index] = Some(result);
                    continue;
                }
                None => {
                    dependency_unavailable(&mut result, vec![appeal_event_id], &observed_event_ids);
                    results[event.input_index] = Some(result);
                    continue;
                }
            }
            preserve_pending(
                &mut result,
                Moderation02Reason::ReviewerEligibilityUnestablished,
                Vec::new(),
            );
            result.authorized_signer = true;
            result
                .missing_procedures
                .push(Moderation02MissingProcedure::ReviewerEligibility);
            reviews.push(Moderation02ReviewProjection {
                event_id: event.event_id,
                decision_event_id,
                appeal_event_id: Some(appeal_event_id),
                reviewer_identity: event.issuer_identity,
                outcome,
                reason_codes: reason_codes.clone(),
                reviewer_identifier: reviewer_identifier.clone(),
                eligibility_established: false,
                provider_adopted: false,
                mutates_prior_events: false,
            });
        } else {
            preserve_pending(
                &mut result,
                Moderation02Reason::ReviewerEligibilityUnestablished,
                Vec::new(),
            );
            result.authorized_signer = true;
            result
                .missing_procedures
                .push(Moderation02MissingProcedure::ReviewerEligibility);
            reviews.push(Moderation02ReviewProjection {
                event_id: event.event_id,
                decision_event_id,
                appeal_event_id: None,
                reviewer_identity: event.issuer_identity,
                outcome,
                reason_codes: reason_codes.clone(),
                reviewer_identifier: reviewer_identifier.clone(),
                eligibility_established: false,
                provider_adopted: false,
                mutates_prior_events: false,
            });
        }
        results[event.input_index] = Some(result);
    }

    for event in &authenticated {
        if results[event.input_index].is_none() {
            let mut result = base_result(event);
            result.authorized_signer = true;
            preserve_conflict(&mut result, Moderation02Reason::DependencyConflict);
            results[event.input_index] = Some(result);
        }
    }

    attestations.sort_by_key(|item| item.event_id);
    policies.sort_by_key(|item| item.event_id);
    decisions.sort_by_key(|item| item.event_id);
    appeals.sort_by_key(|item| item.event_id);
    reviews.sort_by_key(|item| item.event_id);
    let has_pending_procedure = results.iter().flatten().any(|result| {
        matches!(
            result.reason,
            Moderation02Reason::AppealEligibilityUnestablished
                | Moderation02Reason::ReviewerEligibilityUnestablished
        )
    });
    let status = if !conflicting_signers.is_empty() {
        Core01SubjectStatus::Conflicting
    } else if decisions.is_empty() || has_pending_procedure {
        Core01SubjectStatus::Unverified
    } else {
        Core01SubjectStatus::Settled
    };

    Ok(Moderation02Reconstruction {
        profile: MODERATION_0_2_PROFILE.to_owned(),
        status,
        attestations,
        policies,
        decisions,
        appeals,
        reviews,
        event_results: results
            .into_iter()
            .enumerate()
            .map(|(index, result)| {
                result.unwrap_or_else(|| invalid_input_result(evidence[index].label))
            })
            .collect(),
        operation_limitations: vec![
            "proposed_unratified_profile".to_owned(),
            "classification_is_attributed_claim_not_truth".to_owned(),
            "single_classifier_input_only".to_owned(),
            "appeal_eligibility_procedure_missing".to_owned(),
            "reviewer_eligibility_procedure_missing".to_owned(),
            "provider_adoption_and_enforcement_external".to_owned(),
            "profile_dedicated_nonexpiring_core_device_keys_required".to_owned(),
            "provider_sdk_and_continuity_dispatch_missing".to_owned(),
        ],
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        Core00DelegationDraft, Core00SignedEvent, create_core_0_0_delegation,
        create_core_0_0_identity, identity_id_from_genesis,
    };

    struct Identity {
        identity_id: Digest32,
        root_seed: [u8; 32],
        root_key_ref: Digest32,
        root_head: Digest32,
        root_sequence: u64,
        genesis: Core00SignedEvent,
    }

    fn identity(seed: u8, nonce: u8) -> Identity {
        let root_seed = [seed; 32];
        let genesis = create_core_0_0_identity(&root_seed, &[nonce; 32]).expect("genesis");
        let identity_id = identity_id_from_genesis(genesis.event_id);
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
            genesis,
        }
    }

    fn delegate(
        identity: &mut Identity,
        device_seed: &[u8; 32],
        kinds: &[&str],
    ) -> Core00SignedEvent {
        delegate_with_expiry(identity, device_seed, kinds, None)
    }

    fn delegate_with_expiry(
        identity: &mut Identity,
        device_seed: &[u8; 32],
        kinds: &[&str],
        expires_at_ms: Option<u64>,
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
                scope: None,
                expires_at_ms,
            },
            &identity.root_seed,
        )
        .expect("delegation");
        identity.root_head = delegation.event_id;
        delegation
    }

    fn key_ref(identity: Digest32, seed: &[u8; 32]) -> Digest32 {
        key_id(
            identity,
            &SigningKey::from_bytes(seed).verifying_key().to_bytes(),
        )
    }

    fn signed(
        identity: Digest32,
        seed: &[u8; 32],
        proof: Digest32,
        sequence: u64,
        previous: Option<Digest32>,
        body: Moderation02Body,
    ) -> Moderation02SignedEvent {
        sign_moderation_0_2_event(
            &Moderation02Draft {
                issuer_identity: identity,
                signing_key_ref: key_ref(identity, seed),
                signer_sequence: sequence,
                signer_previous: previous,
                authored_at_ms: sequence,
                core_delegation_proof: proof,
                body,
            },
            seed,
        )
        .expect("signed moderation event")
    }

    #[test]
    fn shared_envelope_policies_disagree_and_appeal_review_remain_immutable_pending() {
        let target = Digest32::new([90; 32]);
        let mut classifier = identity(11, 12);
        let classifier_seed = [13; 32];
        let classifier_grant = delegate(
            &mut classifier,
            &classifier_seed,
            &["classification.attest"],
        );
        let attestation = signed(
            classifier.identity_id,
            &classifier_seed,
            classifier_grant.event_id,
            0,
            None,
            Moderation02Body::ClassificationAttest {
                target_event: target,
                classifier_identifier: "classifier.example".to_owned(),
                model_version: "model-1".to_owned(),
                scores: vec![
                    Moderation02Score {
                        category: Moderation02Category::GraphicInjury,
                        basis_points: 8_000,
                    },
                    Moderation02Score {
                        category: Moderation02Category::DocumentaryContext,
                        basis_points: 9_000,
                    },
                ],
                uncertainty_basis_points: 500,
                evidence_references: vec![Digest32::new([91; 32])],
                inference_settings_digest: Digest32::new([92; 32]),
                created_time: 1,
            },
        );

        let mut strict_host = identity(21, 22);
        let strict_seed = [23; 32];
        let strict_grant = delegate(
            &mut strict_host,
            &strict_seed,
            &["policy.decision", "policy.publish"],
        );
        let strict_policy = signed(
            strict_host.identity_id,
            &strict_seed,
            strict_grant.event_id,
            0,
            None,
            Moderation02Body::PolicyPublish {
                policy_identifier: "strict".to_owned(),
                policy_version: 1,
                context: "public".to_owned(),
                rules: vec![Moderation02Rule {
                    conditions: vec![Moderation02Condition {
                        category: Moderation02Category::GraphicInjury,
                        comparator: Moderation02Comparator::AtLeast,
                        threshold_basis_points: 7_000,
                    }],
                    action: Moderation02Action::Quarantine,
                    reason_code: "graphic_injury".to_owned(),
                }],
                default_action: Moderation02Action::Accept,
                appeal_route: "appeal.example/strict".to_owned(),
                activated_time: 1,
            },
        );
        let strict_decision = signed(
            strict_host.identity_id,
            &strict_seed,
            strict_grant.event_id,
            1,
            Some(strict_policy.event_id),
            Moderation02Body::PolicyDecision {
                target_event: target,
                policy_event_id: strict_policy.event_id,
                attestation_event_id: attestation.event_id,
                context: "public".to_owned(),
                action: Moderation02Action::Quarantine,
                reason_codes: vec!["graphic_injury".to_owned()],
                automatic: true,
                created_time: 2,
            },
        );

        let mut contextual_host = identity(31, 32);
        let contextual_seed = [33; 32];
        let contextual_grant = delegate(
            &mut contextual_host,
            &contextual_seed,
            &["policy.decision", "policy.publish"],
        );
        let contextual_policy = signed(
            contextual_host.identity_id,
            &contextual_seed,
            contextual_grant.event_id,
            0,
            None,
            Moderation02Body::PolicyPublish {
                policy_identifier: "documentary".to_owned(),
                policy_version: 1,
                context: "public".to_owned(),
                rules: vec![Moderation02Rule {
                    conditions: vec![Moderation02Condition {
                        category: Moderation02Category::DocumentaryContext,
                        comparator: Moderation02Comparator::AtLeast,
                        threshold_basis_points: 8_000,
                    }],
                    action: Moderation02Action::Label,
                    reason_code: "documentary_context".to_owned(),
                }],
                default_action: Moderation02Action::Quarantine,
                appeal_route: "appeal.example/context".to_owned(),
                activated_time: 1,
            },
        );
        let contextual_decision = signed(
            contextual_host.identity_id,
            &contextual_seed,
            contextual_grant.event_id,
            1,
            Some(contextual_policy.event_id),
            Moderation02Body::PolicyDecision {
                target_event: target,
                policy_event_id: contextual_policy.event_id,
                attestation_event_id: attestation.event_id,
                context: "public".to_owned(),
                action: Moderation02Action::Label,
                reason_codes: vec!["documentary_context".to_owned()],
                automatic: true,
                created_time: 2,
            },
        );

        let mut appellant = identity(41, 42);
        let appellant_seed = [43; 32];
        let appellant_grant = delegate(&mut appellant, &appellant_seed, &["appeal.submit"]);
        let appeal = signed(
            appellant.identity_id,
            &appellant_seed,
            appellant_grant.event_id,
            0,
            None,
            Moderation02Body::AppealSubmit {
                decision_event_id: strict_decision.event_id,
                statement_digest: Digest32::new([44; 32]),
                requested_action: Moderation02Action::Label,
                created_time: 3,
            },
        );

        let mut reviewer = identity(51, 52);
        let reviewer_seed = [53; 32];
        let reviewer_grant = delegate(&mut reviewer, &reviewer_seed, &["review.decision"]);
        let review = signed(
            reviewer.identity_id,
            &reviewer_seed,
            reviewer_grant.event_id,
            0,
            None,
            Moderation02Body::ReviewDecision {
                decision_event_id: strict_decision.event_id,
                appeal_event_id: Some(appeal.event_id),
                outcome: Moderation02Action::Label,
                reason_codes: vec!["documentary_context".to_owned()],
                reviewer_identifier: "reviewer.example".to_owned(),
                created_time: 4,
            },
        );

        let mut expiring_classifier = identity(61, 62);
        let expiring_seed = [63; 32];
        let expiring_grant = delegate_with_expiry(
            &mut expiring_classifier,
            &expiring_seed,
            &["classification.attest"],
            Some(9_999),
        );
        let expiring_attestation = signed(
            expiring_classifier.identity_id,
            &expiring_seed,
            expiring_grant.event_id,
            0,
            None,
            Moderation02Body::ClassificationAttest {
                target_event: target,
                classifier_identifier: "expiring.example".to_owned(),
                model_version: "model-1".to_owned(),
                scores: vec![Moderation02Score {
                    category: Moderation02Category::GraphicInjury,
                    basis_points: 8_000,
                }],
                uncertainty_basis_points: 500,
                evidence_references: Vec::new(),
                inference_settings_digest: Digest32::new([64; 32]),
                created_time: 1,
            },
        );

        let event_inputs = [
            ("review", review.bytes.as_slice()),
            ("context decision", contextual_decision.bytes.as_slice()),
            ("strict decision", strict_decision.bytes.as_slice()),
            ("appeal", appeal.bytes.as_slice()),
            ("attestation", attestation.bytes.as_slice()),
            ("context policy", contextual_policy.bytes.as_slice()),
            ("strict policy", strict_policy.bytes.as_slice()),
            (
                "expiring attestation",
                expiring_attestation.bytes.as_slice(),
            ),
        ];
        let evidence: Vec<_> = event_inputs
            .iter()
            .map(|(label, bytes)| Moderation02Evidence { label, bytes })
            .collect();
        let core_inputs = [
            classifier.genesis.bytes.as_slice(),
            classifier_grant.bytes.as_slice(),
            strict_host.genesis.bytes.as_slice(),
            strict_grant.bytes.as_slice(),
            contextual_host.genesis.bytes.as_slice(),
            contextual_grant.bytes.as_slice(),
            appellant.genesis.bytes.as_slice(),
            appellant_grant.bytes.as_slice(),
            reviewer.genesis.bytes.as_slice(),
            reviewer_grant.bytes.as_slice(),
            expiring_classifier.genesis.bytes.as_slice(),
            expiring_grant.bytes.as_slice(),
        ];
        let core_evidence: Vec<_> = core_inputs
            .iter()
            .enumerate()
            .map(|(index, bytes)| Core01Evidence {
                label: if index == 0 { "core" } else { "core evidence" },
                bytes,
            })
            .collect();
        let result = reconstruct_moderation_0_2(&evidence, &core_evidence).expect("reconstruct");

        assert_eq!(result.status, Core01SubjectStatus::Unverified);
        assert_eq!(result.attestations.len(), 1);
        assert_eq!(
            result.attestations[0].truth_status,
            Moderation02TruthStatus::Unestablished
        );
        assert_eq!(result.decisions.len(), 2);
        assert!(result.decisions.iter().any(|item| {
            item.event_id == strict_decision.event_id
                && item.action == Moderation02Action::Quarantine
                && item.exact_evaluation
        }));
        assert!(result.decisions.iter().any(|item| {
            item.event_id == contextual_decision.event_id
                && item.action == Moderation02Action::Label
                && item.exact_evaluation
        }));
        assert!(result.decisions.iter().all(|item| !item.provider_adopted));
        assert!(
            result
                .attestations
                .iter()
                .all(|item| !item.provider_adopted)
        );
        assert_eq!(result.appeals.len(), 1);
        assert!(!result.appeals[0].eligibility_established);
        assert!(!result.appeals[0].provider_adopted);
        assert!(!result.appeals[0].mutates_prior_events);
        assert_eq!(result.reviews.len(), 1);
        assert!(!result.reviews[0].eligibility_established);
        assert!(!result.reviews[0].provider_adopted);
        assert!(!result.reviews[0].mutates_prior_events);
        assert!(result.event_results.iter().any(|item| {
            item.event_id == Some(attestation.event_id)
                && item.authorized_signer
                && !item.profile_authoritative
                && item.authority_scope == Moderation02AuthorityScope::SignerAttribution
        }));
        assert!(result.event_results.iter().any(|item| {
            item.event_id == Some(expiring_attestation.event_id)
                && !item.authorized_signer
                && item.disposition == Disposition::AcceptWithoutAuthority
                && item.reason == Moderation02Reason::CoreAuthorityExpiringUnsupported
                && item.missing_dependencies.is_empty()
        }));
        assert!(result.event_results.iter().any(|item| {
            item.event_id == Some(appeal.event_id)
                && item.disposition == Disposition::PreservePendingEvidence
                && item.reason == Moderation02Reason::AppealEligibilityUnestablished
                && item.missing_procedures == vec![Moderation02MissingProcedure::AppealEligibility]
        }));
        assert!(result.event_results.iter().any(|item| {
            item.event_id == Some(review.event_id)
                && item.disposition == Disposition::PreservePendingEvidence
                && item.reason == Moderation02Reason::ReviewerEligibilityUnestablished
                && item.missing_procedures
                    == vec![Moderation02MissingProcedure::ReviewerEligibility]
        }));

        let chronological_inputs = [
            ("attestation", attestation.bytes.as_slice()),
            ("strict policy", strict_policy.bytes.as_slice()),
            ("strict decision", strict_decision.bytes.as_slice()),
            ("context policy", contextual_policy.bytes.as_slice()),
            ("context decision", contextual_decision.bytes.as_slice()),
            ("appeal", appeal.bytes.as_slice()),
            ("review", review.bytes.as_slice()),
            (
                "expiring attestation",
                expiring_attestation.bytes.as_slice(),
            ),
        ];
        let chronological: Vec<_> = chronological_inputs
            .iter()
            .map(|(label, bytes)| Moderation02Evidence { label, bytes })
            .collect();
        let reordered =
            reconstruct_moderation_0_2(&chronological, &core_evidence).expect("reordered");
        assert_eq!(result.status, reordered.status);
        assert_eq!(result.attestations, reordered.attestations);
        assert_eq!(result.policies, reordered.policies);
        assert_eq!(result.decisions, reordered.decisions);
        assert_eq!(result.appeals, reordered.appeals);
        assert_eq!(result.reviews, reordered.reviews);
    }
}
