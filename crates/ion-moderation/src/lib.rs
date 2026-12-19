#![forbid(unsafe_code)]
//! Non-normative Gate 7 signed-component evaluator and deterministic Policy IR.
//! Its records are not Ion Core events or an Ion profile, and no provider
//! adoption or enforcement is implied.

use ed25519_dalek::{Signer, SigningKey, VerifyingKey};
use minicbor::data::Type;
use minicbor::{Decoder, Encoder};
use serde::Serialize;
use sha2::{Digest, Sha256};
use thiserror::Error;

pub const MAX_RECORD_BYTES: usize = 16_384;
pub const MAX_SAFE_UINT: u64 = 9_007_199_254_740_991;
const SIGNATURE_DOMAIN: &[u8] = b"ion:moderation:signature:v0\0";
const RECORD_ID_DOMAIN: &[u8] = b"ion:moderation:record-id:v0\0";
const CATEGORY_SCHEMA: &str = "ion.moderation.categories@0.1";

pub type Id = [u8; 32];

#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd, Serialize)]
#[serde(rename_all = "snake_case")]
#[repr(u8)]
pub enum Category {
    GraphicInjury = 0,
    PersonalAddress = 1,
    TargetedThreat = 2,
    DocumentaryContext = 3,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
#[repr(u8)]
pub enum Comparator {
    AtLeast = 0,
    LessThan = 1,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
#[repr(u8)]
pub enum ModerationAction {
    Accept = 0,
    Label = 1,
    Quarantine = 2,
    Escalate = 3,
    Refuse = 4,
}

macro_rules! enum_try_from {
    ($name:ident { $($number:literal => $variant:ident),+ $(,)? }) => {
        impl TryFrom<u8> for $name {
            type Error = ModerationError;

            fn try_from(value: u8) -> Result<Self, Self::Error> {
                match value {
                    $($number => Ok(Self::$variant),)+
                    _ => Err(ModerationError::InvalidRecord),
                }
            }
        }
    };
}

enum_try_from!(Category {
    0 => GraphicInjury,
    1 => PersonalAddress,
    2 => TargetedThreat,
    3 => DocumentaryContext,
});
enum_try_from!(Comparator { 0 => AtLeast, 1 => LessThan });
enum_try_from!(ModerationAction {
    0 => Accept,
    1 => Label,
    2 => Quarantine,
    3 => Escalate,
    4 => Refuse,
});

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Score {
    pub category: Category,
    pub basis_points: u16,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Condition {
    pub category: Category,
    pub comparator: Comparator,
    pub threshold_basis_points: u16,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Rule {
    pub conditions: Vec<Condition>,
    pub action: ModerationAction,
    pub reason_code: String,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum RecordBody {
    Classification {
        target_event: Id,
        classifier_identifier: String,
        model_version: String,
        scores: Vec<Score>,
        uncertainty_basis_points: u16,
        evidence_references: Vec<Id>,
        inference_settings_digest: Id,
        created_time: u64,
    },
    Policy {
        policy_identifier: String,
        policy_version: u16,
        context: String,
        rules: Vec<Rule>,
        default_action: ModerationAction,
        appeal_route: String,
        activated_time: u64,
    },
    Decision {
        target_event: Id,
        policy_id: Id,
        input_attestations: Vec<Id>,
        context: String,
        action: ModerationAction,
        reason_codes: Vec<String>,
        automatic: bool,
        created_time: u64,
    },
    Appeal {
        decision_id: Id,
        statement_digest: Id,
        requested_action: ModerationAction,
        created_time: u64,
    },
    Review {
        decision_id: Id,
        appeal_id: Option<Id>,
        outcome: ModerationAction,
        reason_codes: Vec<String>,
        reviewer_identifier: String,
        created_time: u64,
    },
}

impl RecordBody {
    const fn kind(&self) -> u8 {
        match self {
            Self::Classification { .. } => 0,
            Self::Policy { .. } => 1,
            Self::Decision { .. } => 2,
            Self::Appeal { .. } => 3,
            Self::Review { .. } => 4,
        }
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct SignedRecord {
    pub record_id: Id,
    pub issuer_public_key: Id,
    pub bytes: Vec<u8>,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct VerifiedRecord {
    pub record_id: Id,
    pub issuer_public_key: Id,
    pub body: RecordBody,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct DecisionResult {
    pub policy_id: String,
    pub attestation_id: String,
    pub action: ModerationAction,
    pub reason_codes: Vec<String>,
    #[serde(skip)]
    pub signed_decision: SignedRecord,
}

#[derive(Debug, Error)]
pub enum ModerationError {
    #[error("record is not the exact bounded canonical moderation form")]
    InvalidRecord,
    #[error("record signature is invalid")]
    InvalidSignature,
    #[error("record kind does not match the requested operation")]
    WrongKind,
    #[error("policy and explicit signed input do not form a valid evaluation")]
    EvaluationRejected,
}

pub fn sign_record(
    body: &RecordBody,
    issuer_seed: &[u8; 32],
) -> Result<SignedRecord, ModerationError> {
    validate_body(body)?;
    let key = SigningKey::from_bytes(issuer_seed);
    let issuer_public_key = key.verifying_key().to_bytes();
    let payload = encode_payload(issuer_public_key, body);
    let signature = key.sign(&signature_input(&payload)).to_bytes();
    let bytes = encode_envelope(&payload, &signature);
    if bytes.len() > MAX_RECORD_BYTES {
        return Err(ModerationError::InvalidRecord);
    }
    verify_record(&bytes)?;
    Ok(SignedRecord {
        record_id: record_id(&bytes),
        issuer_public_key,
        bytes,
    })
}

pub fn verify_record(bytes: &[u8]) -> Result<VerifiedRecord, ModerationError> {
    if bytes.is_empty() || bytes.len() > MAX_RECORD_BYTES {
        return Err(ModerationError::InvalidRecord);
    }
    let mut envelope = Decoder::new(bytes);
    if envelope.array().map_err(invalid)? != Some(2) {
        return Err(ModerationError::InvalidRecord);
    }
    let payload = envelope.bytes().map_err(invalid)?.to_vec();
    let signature: [u8; 64] = fixed(envelope.bytes().map_err(invalid)?)?;
    if envelope.position() != bytes.len() || encode_envelope(&payload, &signature) != bytes {
        return Err(ModerationError::InvalidRecord);
    }
    let mut decoder = Decoder::new(&payload);
    if decoder.map().map_err(invalid)? != Some(4)
        || decoder.u8().map_err(invalid)? != 0
        || decoder.array().map_err(invalid)? != Some(3)
        || decoder.str().map_err(invalid)? != "ion.moderation"
        || decoder.u8().map_err(invalid)? != 0
        || decoder.u8().map_err(invalid)? != 1
        || decoder.u8().map_err(invalid)? != 1
    {
        return Err(ModerationError::InvalidRecord);
    }
    let kind = decoder.u8().map_err(invalid)?;
    exact_key(&mut decoder, 2)?;
    let issuer_public_key = fixed(decoder.bytes().map_err(invalid)?)?;
    exact_key(&mut decoder, 3)?;
    let body = decode_body(&mut decoder, kind)?;
    if decoder.position() != payload.len() {
        return Err(ModerationError::InvalidRecord);
    }
    validate_body(&body)?;
    if encode_payload(issuer_public_key, &body) != payload {
        return Err(ModerationError::InvalidRecord);
    }
    let key = VerifyingKey::from_bytes(&issuer_public_key)
        .map_err(|_| ModerationError::InvalidSignature)?;
    let signature = ed25519_dalek::Signature::from_bytes(&signature);
    key.verify_strict(&signature_input(&payload), &signature)
        .map_err(|_| ModerationError::InvalidSignature)?;
    Ok(VerifiedRecord {
        record_id: record_id(bytes),
        issuer_public_key,
        body,
    })
}

pub fn evaluate_and_sign(
    policy_bytes: &[u8],
    attestation_bytes: &[u8],
    decision_time: u64,
    policy_issuer_seed: &[u8; 32],
) -> Result<DecisionResult, ModerationError> {
    let policy = verify_record(policy_bytes)?;
    let attestation = verify_record(attestation_bytes)?;
    let RecordBody::Policy {
        context,
        rules,
        default_action,
        ..
    } = &policy.body
    else {
        return Err(ModerationError::WrongKind);
    };
    let RecordBody::Classification {
        target_event,
        scores,
        ..
    } = &attestation.body
    else {
        return Err(ModerationError::WrongKind);
    };
    let expected_issuer = SigningKey::from_bytes(policy_issuer_seed)
        .verifying_key()
        .to_bytes();
    if expected_issuer != policy.issuer_public_key || decision_time > MAX_SAFE_UINT {
        return Err(ModerationError::EvaluationRejected);
    }
    let selected = rules.iter().find(|rule| {
        rule.conditions.iter().all(|condition| {
            scores
                .iter()
                .find(|score| score.category == condition.category)
                .is_some_and(|score| match condition.comparator {
                    Comparator::AtLeast => score.basis_points >= condition.threshold_basis_points,
                    Comparator::LessThan => score.basis_points < condition.threshold_basis_points,
                })
        })
    });
    let (action, reason_codes) = selected.map_or_else(
        || (*default_action, vec!["default_action".to_owned()]),
        |rule| (rule.action, vec![rule.reason_code.clone()]),
    );
    let signed_decision = sign_record(
        &RecordBody::Decision {
            target_event: *target_event,
            policy_id: policy.record_id,
            input_attestations: vec![attestation.record_id],
            context: context.clone(),
            action,
            reason_codes: reason_codes.clone(),
            automatic: true,
            created_time: decision_time,
        },
        policy_issuer_seed,
    )?;
    Ok(DecisionResult {
        policy_id: hex::encode(policy.record_id),
        attestation_id: hex::encode(attestation.record_id),
        action,
        reason_codes,
        signed_decision,
    })
}

fn validate_body(body: &RecordBody) -> Result<(), ModerationError> {
    match body {
        RecordBody::Classification {
            classifier_identifier,
            model_version,
            scores,
            uncertainty_basis_points,
            evidence_references,
            created_time,
            ..
        } => {
            bounded_identifier(classifier_identifier, 96)?;
            bounded_identifier(model_version, 64)?;
            if scores.is_empty()
                || scores.len() > 4
                || scores
                    .windows(2)
                    .any(|pair| pair[0].category >= pair[1].category)
                || scores.iter().any(|score| score.basis_points > 10_000)
                || *uncertainty_basis_points > 10_000
                || evidence_references.len() > 8
                || evidence_references
                    .windows(2)
                    .any(|pair| pair[0] >= pair[1])
                || *created_time > MAX_SAFE_UINT
            {
                return Err(ModerationError::InvalidRecord);
            }
        }
        RecordBody::Policy {
            policy_identifier,
            policy_version,
            context,
            rules,
            appeal_route,
            activated_time,
            ..
        } => {
            bounded_identifier(policy_identifier, 96)?;
            bounded_identifier(context, 64)?;
            bounded_identifier(appeal_route, 160)?;
            if *policy_version == 0
                || rules.is_empty()
                || rules.len() > 16
                || *activated_time > MAX_SAFE_UINT
            {
                return Err(ModerationError::InvalidRecord);
            }
            for rule in rules {
                if rule.conditions.is_empty()
                    || rule.conditions.len() > 8
                    || rule
                        .conditions
                        .windows(2)
                        .any(|pair| pair[0].category >= pair[1].category)
                    || rule
                        .conditions
                        .iter()
                        .any(|condition| condition.threshold_basis_points > 10_000)
                {
                    return Err(ModerationError::InvalidRecord);
                }
                bounded_identifier(&rule.reason_code, 64)?;
            }
        }
        RecordBody::Decision {
            input_attestations,
            context,
            reason_codes,
            created_time,
            ..
        } => {
            bounded_identifier(context, 64)?;
            validate_ids(input_attestations, 1, 1)?;
            validate_reasons(reason_codes)?;
            if *created_time > MAX_SAFE_UINT {
                return Err(ModerationError::InvalidRecord);
            }
        }
        RecordBody::Appeal { created_time, .. } => {
            if *created_time > MAX_SAFE_UINT {
                return Err(ModerationError::InvalidRecord);
            }
        }
        RecordBody::Review {
            reason_codes,
            reviewer_identifier,
            created_time,
            ..
        } => {
            validate_reasons(reason_codes)?;
            bounded_identifier(reviewer_identifier, 96)?;
            if *created_time > MAX_SAFE_UINT {
                return Err(ModerationError::InvalidRecord);
            }
        }
    }
    Ok(())
}

fn validate_ids(ids: &[Id], minimum: usize, maximum: usize) -> Result<(), ModerationError> {
    if !(minimum..=maximum).contains(&ids.len()) || ids.windows(2).any(|pair| pair[0] >= pair[1]) {
        return Err(ModerationError::InvalidRecord);
    }
    Ok(())
}

fn validate_reasons(reasons: &[String]) -> Result<(), ModerationError> {
    if !(1..=8).contains(&reasons.len()) {
        return Err(ModerationError::InvalidRecord);
    }
    for reason in reasons {
        bounded_identifier(reason, 64)?;
    }
    Ok(())
}

fn bounded_identifier(value: &str, maximum: usize) -> Result<(), ModerationError> {
    if value.is_empty() || value.len() > maximum || !value.is_ascii() {
        return Err(ModerationError::InvalidRecord);
    }
    Ok(())
}

fn encode_payload(issuer: Id, body: &RecordBody) -> Vec<u8> {
    let mut encoder = Encoder::new(Vec::new());
    encoder.map(4).expect("Vec writes are infallible");
    encoder.u8(0).expect("Vec writes are infallible");
    encoder.array(3).expect("Vec writes are infallible");
    encoder
        .str("ion.moderation")
        .expect("Vec writes are infallible");
    encoder.u8(0).expect("Vec writes are infallible");
    encoder.u8(1).expect("Vec writes are infallible");
    encoder.u8(1).expect("Vec writes are infallible");
    encoder.u8(body.kind()).expect("Vec writes are infallible");
    encoder.u8(2).expect("Vec writes are infallible");
    encoder.bytes(&issuer).expect("Vec writes are infallible");
    encoder.u8(3).expect("Vec writes are infallible");
    encode_body(&mut encoder, body);
    encoder.into_writer()
}

fn encode_body(encoder: &mut Encoder<Vec<u8>>, body: &RecordBody) {
    match body {
        RecordBody::Classification {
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
            key_bytes(encoder, 0, target_event);
            key_text(encoder, 1, classifier_identifier);
            key_text(encoder, 2, model_version);
            key_text(encoder, 3, CATEGORY_SCHEMA);
            encoder.u8(4).expect("Vec writes are infallible");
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
            encoder.u8(5).expect("Vec writes are infallible");
            encoder
                .u16(*uncertainty_basis_points)
                .expect("Vec writes are infallible");
            encoder.u8(6).expect("Vec writes are infallible");
            encode_ids(encoder, evidence_references);
            key_bytes(encoder, 7, inference_settings_digest);
            key_u64(encoder, 8, *created_time);
        }
        RecordBody::Policy {
            policy_identifier,
            policy_version,
            context,
            rules,
            default_action,
            appeal_route,
            activated_time,
        } => {
            encoder.map(7).expect("Vec writes are infallible");
            key_text(encoder, 0, policy_identifier);
            encoder.u8(1).expect("Vec writes are infallible");
            encoder
                .u16(*policy_version)
                .expect("Vec writes are infallible");
            key_text(encoder, 2, context);
            encoder.u8(3).expect("Vec writes are infallible");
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
            encoder.u8(4).expect("Vec writes are infallible");
            encoder
                .u8(*default_action as u8)
                .expect("Vec writes are infallible");
            key_text(encoder, 5, appeal_route);
            key_u64(encoder, 6, *activated_time);
        }
        RecordBody::Decision {
            target_event,
            policy_id,
            input_attestations,
            context,
            action,
            reason_codes,
            automatic,
            created_time,
        } => {
            encoder.map(8).expect("Vec writes are infallible");
            key_bytes(encoder, 0, target_event);
            key_bytes(encoder, 1, policy_id);
            encoder.u8(2).expect("Vec writes are infallible");
            encode_ids(encoder, input_attestations);
            key_text(encoder, 3, context);
            encoder.u8(4).expect("Vec writes are infallible");
            encoder
                .u8(*action as u8)
                .expect("Vec writes are infallible");
            encoder.u8(5).expect("Vec writes are infallible");
            encode_texts(encoder, reason_codes);
            encoder.u8(6).expect("Vec writes are infallible");
            encoder.bool(*automatic).expect("Vec writes are infallible");
            key_u64(encoder, 7, *created_time);
        }
        RecordBody::Appeal {
            decision_id,
            statement_digest,
            requested_action,
            created_time,
        } => {
            encoder.map(4).expect("Vec writes are infallible");
            key_bytes(encoder, 0, decision_id);
            key_bytes(encoder, 1, statement_digest);
            encoder.u8(2).expect("Vec writes are infallible");
            encoder
                .u8(*requested_action as u8)
                .expect("Vec writes are infallible");
            key_u64(encoder, 3, *created_time);
        }
        RecordBody::Review {
            decision_id,
            appeal_id,
            outcome,
            reason_codes,
            reviewer_identifier,
            created_time,
        } => {
            encoder.map(6).expect("Vec writes are infallible");
            key_bytes(encoder, 0, decision_id);
            encoder.u8(1).expect("Vec writes are infallible");
            encode_optional_id(encoder, *appeal_id);
            encoder.u8(2).expect("Vec writes are infallible");
            encoder
                .u8(*outcome as u8)
                .expect("Vec writes are infallible");
            encoder.u8(3).expect("Vec writes are infallible");
            encode_texts(encoder, reason_codes);
            key_text(encoder, 4, reviewer_identifier);
            key_u64(encoder, 5, *created_time);
        }
    }
}

fn decode_body(decoder: &mut Decoder<'_>, kind: u8) -> Result<RecordBody, ModerationError> {
    match kind {
        0 => {
            exact_map(decoder, 9)?;
            let target_event = decode_key_bytes(decoder, 0)?;
            let classifier_identifier = decode_key_text(decoder, 1)?;
            let model_version = decode_key_text(decoder, 2)?;
            if decode_key_text(decoder, 3)? != CATEGORY_SCHEMA {
                return Err(ModerationError::InvalidRecord);
            }
            exact_key(decoder, 4)?;
            let scores = decode_scores(decoder)?;
            exact_key(decoder, 5)?;
            let uncertainty_basis_points = decoder.u16().map_err(invalid)?;
            exact_key(decoder, 6)?;
            let evidence_references = decode_ids(decoder, 0, 8)?;
            let inference_settings_digest = decode_key_bytes(decoder, 7)?;
            let created_time = decode_key_u64(decoder, 8)?;
            Ok(RecordBody::Classification {
                target_event,
                classifier_identifier,
                model_version,
                scores,
                uncertainty_basis_points,
                evidence_references,
                inference_settings_digest,
                created_time,
            })
        }
        1 => {
            exact_map(decoder, 7)?;
            let policy_identifier = decode_key_text(decoder, 0)?;
            exact_key(decoder, 1)?;
            let policy_version = decoder.u16().map_err(invalid)?;
            let context = decode_key_text(decoder, 2)?;
            exact_key(decoder, 3)?;
            let rules = decode_rules(decoder)?;
            exact_key(decoder, 4)?;
            let default_action = ModerationAction::try_from(decoder.u8().map_err(invalid)?)?;
            let appeal_route = decode_key_text(decoder, 5)?;
            let activated_time = decode_key_u64(decoder, 6)?;
            Ok(RecordBody::Policy {
                policy_identifier,
                policy_version,
                context,
                rules,
                default_action,
                appeal_route,
                activated_time,
            })
        }
        2 => {
            exact_map(decoder, 8)?;
            let target_event = decode_key_bytes(decoder, 0)?;
            let policy_id = decode_key_bytes(decoder, 1)?;
            exact_key(decoder, 2)?;
            let input_attestations = decode_ids(decoder, 1, 8)?;
            let context = decode_key_text(decoder, 3)?;
            exact_key(decoder, 4)?;
            let action = ModerationAction::try_from(decoder.u8().map_err(invalid)?)?;
            exact_key(decoder, 5)?;
            let reason_codes = decode_texts(decoder, 1, 8)?;
            exact_key(decoder, 6)?;
            let automatic = decoder.bool().map_err(invalid)?;
            let created_time = decode_key_u64(decoder, 7)?;
            Ok(RecordBody::Decision {
                target_event,
                policy_id,
                input_attestations,
                context,
                action,
                reason_codes,
                automatic,
                created_time,
            })
        }
        3 => {
            exact_map(decoder, 4)?;
            let decision_id = decode_key_bytes(decoder, 0)?;
            let statement_digest = decode_key_bytes(decoder, 1)?;
            exact_key(decoder, 2)?;
            let requested_action = ModerationAction::try_from(decoder.u8().map_err(invalid)?)?;
            let created_time = decode_key_u64(decoder, 3)?;
            Ok(RecordBody::Appeal {
                decision_id,
                statement_digest,
                requested_action,
                created_time,
            })
        }
        4 => {
            exact_map(decoder, 6)?;
            let decision_id = decode_key_bytes(decoder, 0)?;
            exact_key(decoder, 1)?;
            let appeal_id = decode_optional_id(decoder)?;
            exact_key(decoder, 2)?;
            let outcome = ModerationAction::try_from(decoder.u8().map_err(invalid)?)?;
            exact_key(decoder, 3)?;
            let reason_codes = decode_texts(decoder, 1, 8)?;
            let reviewer_identifier = decode_key_text(decoder, 4)?;
            let created_time = decode_key_u64(decoder, 5)?;
            Ok(RecordBody::Review {
                decision_id,
                appeal_id,
                outcome,
                reason_codes,
                reviewer_identifier,
                created_time,
            })
        }
        _ => Err(ModerationError::InvalidRecord),
    }
}

fn decode_scores(decoder: &mut Decoder<'_>) -> Result<Vec<Score>, ModerationError> {
    let length = definite_array(decoder, 1, 4)?;
    (0..length)
        .map(|_| {
            if decoder.array().map_err(invalid)? != Some(2) {
                return Err(ModerationError::InvalidRecord);
            }
            Ok(Score {
                category: Category::try_from(decoder.u8().map_err(invalid)?)?,
                basis_points: decoder.u16().map_err(invalid)?,
            })
        })
        .collect()
}

fn decode_rules(decoder: &mut Decoder<'_>) -> Result<Vec<Rule>, ModerationError> {
    let length = definite_array(decoder, 1, 16)?;
    (0..length)
        .map(|_| {
            if decoder.array().map_err(invalid)? != Some(3) {
                return Err(ModerationError::InvalidRecord);
            }
            let conditions_length = definite_array(decoder, 1, 8)?;
            let conditions = (0..conditions_length)
                .map(|_| {
                    if decoder.array().map_err(invalid)? != Some(3) {
                        return Err(ModerationError::InvalidRecord);
                    }
                    Ok(Condition {
                        category: Category::try_from(decoder.u8().map_err(invalid)?)?,
                        comparator: Comparator::try_from(decoder.u8().map_err(invalid)?)?,
                        threshold_basis_points: decoder.u16().map_err(invalid)?,
                    })
                })
                .collect::<Result<Vec<_>, _>>()?;
            Ok(Rule {
                conditions,
                action: ModerationAction::try_from(decoder.u8().map_err(invalid)?)?,
                reason_code: decoder.str().map_err(invalid)?.to_owned(),
            })
        })
        .collect()
}

fn exact_map(decoder: &mut Decoder<'_>, length: u64) -> Result<(), ModerationError> {
    if decoder.map().map_err(invalid)? != Some(length) {
        return Err(ModerationError::InvalidRecord);
    }
    Ok(())
}

fn exact_key(decoder: &mut Decoder<'_>, key: u8) -> Result<(), ModerationError> {
    if decoder.u8().map_err(invalid)? != key {
        return Err(ModerationError::InvalidRecord);
    }
    Ok(())
}

fn definite_array(
    decoder: &mut Decoder<'_>,
    minimum: u64,
    maximum: u64,
) -> Result<u64, ModerationError> {
    let length = decoder
        .array()
        .map_err(invalid)?
        .ok_or(ModerationError::InvalidRecord)?;
    if !(minimum..=maximum).contains(&length) {
        return Err(ModerationError::InvalidRecord);
    }
    Ok(length)
}

fn decode_ids(
    decoder: &mut Decoder<'_>,
    minimum: u64,
    maximum: u64,
) -> Result<Vec<Id>, ModerationError> {
    let length = definite_array(decoder, minimum, maximum)?;
    (0..length)
        .map(|_| fixed(decoder.bytes().map_err(invalid)?))
        .collect()
}

fn decode_texts(
    decoder: &mut Decoder<'_>,
    minimum: u64,
    maximum: u64,
) -> Result<Vec<String>, ModerationError> {
    let length = definite_array(decoder, minimum, maximum)?;
    (0..length)
        .map(|_| decoder.str().map(str::to_owned).map_err(invalid))
        .collect()
}

fn decode_key_bytes(decoder: &mut Decoder<'_>, key: u8) -> Result<Id, ModerationError> {
    exact_key(decoder, key)?;
    fixed(decoder.bytes().map_err(invalid)?)
}

fn decode_key_text(decoder: &mut Decoder<'_>, key: u8) -> Result<String, ModerationError> {
    exact_key(decoder, key)?;
    Ok(decoder.str().map_err(invalid)?.to_owned())
}

fn decode_key_u64(decoder: &mut Decoder<'_>, key: u8) -> Result<u64, ModerationError> {
    exact_key(decoder, key)?;
    decoder.u64().map_err(invalid)
}

fn decode_optional_id(decoder: &mut Decoder<'_>) -> Result<Option<Id>, ModerationError> {
    if decoder.datatype().map_err(invalid)? == Type::Null {
        decoder.null().map_err(invalid)?;
        Ok(None)
    } else {
        Ok(Some(fixed(decoder.bytes().map_err(invalid)?)?))
    }
}

fn encode_envelope(payload: &[u8], signature: &[u8; 64]) -> Vec<u8> {
    let mut encoder = Encoder::new(Vec::new());
    encoder.array(2).expect("Vec writes are infallible");
    encoder.bytes(payload).expect("Vec writes are infallible");
    encoder.bytes(signature).expect("Vec writes are infallible");
    encoder.into_writer()
}

fn key_bytes(encoder: &mut Encoder<Vec<u8>>, key: u8, bytes: &Id) {
    encoder.u8(key).expect("Vec writes are infallible");
    encoder.bytes(bytes).expect("Vec writes are infallible");
}

fn key_text(encoder: &mut Encoder<Vec<u8>>, key: u8, value: &str) {
    encoder.u8(key).expect("Vec writes are infallible");
    encoder.str(value).expect("Vec writes are infallible");
}

fn key_u64(encoder: &mut Encoder<Vec<u8>>, key: u8, value: u64) {
    encoder.u8(key).expect("Vec writes are infallible");
    encoder.u64(value).expect("Vec writes are infallible");
}

fn encode_ids(encoder: &mut Encoder<Vec<u8>>, ids: &[Id]) {
    encoder
        .array(ids.len() as u64)
        .expect("Vec writes are infallible");
    for id in ids {
        encoder.bytes(id).expect("Vec writes are infallible");
    }
}

fn encode_texts(encoder: &mut Encoder<Vec<u8>>, values: &[String]) {
    encoder
        .array(values.len() as u64)
        .expect("Vec writes are infallible");
    for value in values {
        encoder.str(value).expect("Vec writes are infallible");
    }
}

fn encode_optional_id(encoder: &mut Encoder<Vec<u8>>, value: Option<Id>) {
    if let Some(value) = value {
        encoder.bytes(&value).expect("Vec writes are infallible");
    } else {
        encoder.null().expect("Vec writes are infallible");
    }
}

fn signature_input(payload: &[u8]) -> Vec<u8> {
    [SIGNATURE_DOMAIN, payload].concat()
}

fn record_id(bytes: &[u8]) -> Id {
    let mut hasher = Sha256::new();
    hasher.update(RECORD_ID_DOMAIN);
    hasher.update(bytes);
    hasher.finalize().into()
}

fn fixed<const N: usize>(bytes: &[u8]) -> Result<[u8; N], ModerationError> {
    bytes.try_into().map_err(|_| ModerationError::InvalidRecord)
}

fn invalid<T>(_: T) -> ModerationError {
    ModerationError::InvalidRecord
}

#[cfg(test)]
mod tests {
    use super::*;

    fn score(category: Category, basis_points: u16) -> Score {
        Score {
            category,
            basis_points,
        }
    }

    fn condition(category: Category, threshold_basis_points: u16) -> Condition {
        Condition {
            category,
            comparator: Comparator::AtLeast,
            threshold_basis_points,
        }
    }

    #[test]
    fn two_policies_disagree_and_appeal_is_a_new_signed_record() {
        let classifier = [1; 32];
        let host_a = [2; 32];
        let host_b = [3; 32];
        let appellant = [4; 32];
        let reviewer = [5; 32];
        let attestation = sign_record(
            &RecordBody::Classification {
                target_event: [11; 32],
                classifier_identifier: "classifier.example".to_owned(),
                model_version: "1.0".to_owned(),
                scores: vec![
                    score(Category::GraphicInjury, 8_000),
                    score(Category::PersonalAddress, 9_000),
                    score(Category::TargetedThreat, 1_000),
                    score(Category::DocumentaryContext, 7_500),
                ],
                uncertainty_basis_points: 500,
                evidence_references: vec![[12; 32]],
                inference_settings_digest: [13; 32],
                created_time: 1,
            },
            &classifier,
        )
        .expect("attestation");
        let strict = sign_record(
            &RecordBody::Policy {
                policy_identifier: "strict-safety".to_owned(),
                policy_version: 1,
                context: "host-publication".to_owned(),
                rules: vec![Rule {
                    conditions: vec![condition(Category::PersonalAddress, 8_500)],
                    action: ModerationAction::Quarantine,
                    reason_code: "personal_address_high".to_owned(),
                }],
                default_action: ModerationAction::Accept,
                appeal_route: "review.example/strict".to_owned(),
                activated_time: 2,
            },
            &host_a,
        )
        .expect("strict policy");
        let contextual = sign_record(
            &RecordBody::Policy {
                policy_identifier: "contextual-documentary".to_owned(),
                policy_version: 1,
                context: "host-publication".to_owned(),
                rules: vec![Rule {
                    conditions: vec![
                        condition(Category::GraphicInjury, 7_000),
                        condition(Category::DocumentaryContext, 6_000),
                    ],
                    action: ModerationAction::Label,
                    reason_code: "documentary_graphic_context".to_owned(),
                }],
                default_action: ModerationAction::Accept,
                appeal_route: "review.example/contextual".to_owned(),
                activated_time: 2,
            },
            &host_b,
        )
        .expect("contextual policy");
        let strict_result = evaluate_and_sign(&strict.bytes, &attestation.bytes, 3, &host_a)
            .expect("strict result");
        let contextual_result =
            evaluate_and_sign(&contextual.bytes, &attestation.bytes, 3, &host_b)
                .expect("contextual result");
        assert_eq!(strict_result.action, ModerationAction::Quarantine);
        assert_eq!(contextual_result.action, ModerationAction::Label);
        let appeal = sign_record(
            &RecordBody::Appeal {
                decision_id: strict_result.signed_decision.record_id,
                statement_digest: [14; 32],
                requested_action: ModerationAction::Label,
                created_time: 4,
            },
            &appellant,
        )
        .expect("appeal");
        let review = sign_record(
            &RecordBody::Review {
                decision_id: strict_result.signed_decision.record_id,
                appeal_id: Some(appeal.record_id),
                outcome: ModerationAction::Label,
                reason_codes: vec!["documentary_context_confirmed".to_owned()],
                reviewer_identifier: "independent-reviewer.example".to_owned(),
                created_time: 5,
            },
            &reviewer,
        )
        .expect("review");
        assert!(matches!(
            verify_record(&appeal.bytes).expect("appeal verifies").body,
            RecordBody::Appeal { .. }
        ));
        assert!(matches!(
            verify_record(&review.bytes).expect("review verifies").body,
            RecordBody::Review { .. }
        ));
        let mut hostile = strict.bytes.clone();
        *hostile.last_mut().expect("byte") ^= 1;
        assert!(matches!(
            verify_record(&hostile),
            Err(ModerationError::InvalidSignature)
        ));
    }
}
