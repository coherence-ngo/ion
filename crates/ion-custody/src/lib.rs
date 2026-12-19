#![forbid(unsafe_code)]
//! Non-normative Gate 8 in-memory custody/audit/repair component experiment.
//! Its records are not Ion Core events and its actors are not operated provider
//! custody.

use std::collections::{BTreeMap, BTreeSet};

use ed25519_dalek::{Signer, SigningKey, VerifyingKey};
use minicbor::data::Type;
use minicbor::{Decoder, Encoder};
use serde::Serialize;
use sha2::{Digest, Sha256};
use thiserror::Error;

pub const MAX_RECORD_BYTES: usize = 8_192;
pub const MAX_OBJECT_BYTES: usize = 10 * 1024 * 1024;
pub const MAX_SAFE_UINT: u64 = 9_007_199_254_740_991;
pub const INDEPENDENCE_LIMITATION: &str = "distinct signed operator disclosures; organisational independence is not cryptographically proven";

const SIGNATURE_DOMAIN: &[u8] = b"ion:custody:signature:v0\0";
const RECORD_ID_DOMAIN: &[u8] = b"ion:custody:record-id:v0\0";

pub type Id = [u8; 32];

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum RecordBody {
    AvailabilityRequest {
        object_id: Id,
        object_length: u64,
        retention_start: u64,
        retention_end: u64,
        replica_target: u8,
        operator_diversity_target: u8,
        delivery_class: String,
        maximum_resource_units: u64,
        funding_kind: String,
        funding_reference: Option<Id>,
    },
    CustodyReceipt {
        request_id: Id,
        object_id: Id,
        object_length: u64,
        retention_start: u64,
        retention_end: u64,
        service_class: String,
        audit_method: String,
        operator_identifier: String,
        upstream_identifier: String,
        funding_reference: Option<Id>,
    },
    AuditChallenge {
        receipt_id: Id,
        nonce: Id,
        requested_time: u64,
    },
    AuditAttestation {
        challenge_id: Id,
        receipt_id: Id,
        object_id: Id,
        observed_object_id: Option<Id>,
        observed_length: Option<u64>,
        success: bool,
        verified_time: u64,
        auditor_identifier: String,
    },
    RepairAttestation {
        failed_audit_id: Id,
        failed_receipt_id: Id,
        source_receipt_id: Id,
        replacement_receipt_id: Id,
        object_id: Id,
        coordinator_identifier: String,
        repaired_time: u64,
    },
}

impl RecordBody {
    const fn kind(&self) -> u8 {
        match self {
            Self::AvailabilityRequest { .. } => 0,
            Self::CustodyReceipt { .. } => 1,
            Self::AuditChallenge { .. } => 2,
            Self::AuditAttestation { .. } => 3,
            Self::RepairAttestation { .. } => 4,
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
pub struct CustodyAssessment {
    pub replica_target: u8,
    pub operator_diversity_target: u8,
    pub valid_receipts: usize,
    pub disclosed_distinct_operators: usize,
    pub distinct_custodian_keys: usize,
    pub target_met: bool,
    pub independence_claim: String,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct AuditResult {
    pub challenge: SignedRecord,
    pub attestation: SignedRecord,
    pub success: bool,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct RepairResult {
    pub replacement_receipt: SignedRecord,
    pub repair_attestation: SignedRecord,
}

#[derive(Clone)]
pub struct Custodian {
    seed: Id,
    operator_identifier: String,
    upstream_identifier: String,
    objects: BTreeMap<Id, Vec<u8>>,
}

impl Custodian {
    pub fn new(
        seed: Id,
        operator_identifier: &str,
        upstream_identifier: &str,
    ) -> Result<Self, CustodyError> {
        bounded_identifier(operator_identifier, 96)?;
        bounded_identifier(upstream_identifier, 96)?;
        Ok(Self {
            seed,
            operator_identifier: operator_identifier.to_owned(),
            upstream_identifier: upstream_identifier.to_owned(),
            objects: BTreeMap::new(),
        })
    }

    pub fn accept(
        &mut self,
        request_bytes: &[u8],
        object: &[u8],
    ) -> Result<SignedRecord, CustodyError> {
        let request = verify_record(request_bytes)?;
        let RecordBody::AvailabilityRequest {
            object_id,
            object_length,
            retention_start,
            retention_end,
            funding_reference,
            ..
        } = request.body
        else {
            return Err(CustodyError::WrongKind);
        };
        if object.is_empty()
            || object.len() > MAX_OBJECT_BYTES
            || object.len() as u64 != object_length
            || derive_object_id(object) != object_id
        {
            return Err(CustodyError::ObjectMismatch);
        }
        self.objects.insert(object_id, object.to_vec());
        sign_record(
            &RecordBody::CustodyReceipt {
                request_id: request.record_id,
                object_id,
                object_length,
                retention_start,
                retention_end,
                service_class: "durable".to_owned(),
                audit_method: "full-retrieval-sha256".to_owned(),
                operator_identifier: self.operator_identifier.clone(),
                upstream_identifier: self.upstream_identifier.clone(),
                funding_reference,
            },
            &self.seed,
        )
    }

    pub fn retrieve(&self, object_id: &Id) -> Option<&[u8]> {
        self.objects.get(object_id).map(Vec::as_slice)
    }

    pub fn simulate_loss(&mut self, object_id: &Id) {
        self.objects.remove(object_id);
    }
}

#[derive(Debug, Error)]
pub enum CustodyError {
    #[error("record is not the exact bounded canonical custody form")]
    InvalidRecord,
    #[error("record signature is invalid")]
    InvalidSignature,
    #[error("record kind does not match the requested operation")]
    WrongKind,
    #[error("object bytes do not match the committed content identifier or length")]
    ObjectMismatch,
    #[error("custody terms, operators, or audit evidence do not permit repair")]
    RepairRejected,
}

pub fn create_availability_request(
    client_seed: &Id,
    object: &[u8],
    retention_start: u64,
    retention_end: u64,
    funding_kind: &str,
    funding_reference: Option<Id>,
) -> Result<SignedRecord, CustodyError> {
    if object.is_empty() || object.len() > MAX_OBJECT_BYTES {
        return Err(CustodyError::ObjectMismatch);
    }
    sign_record(
        &RecordBody::AvailabilityRequest {
            object_id: derive_object_id(object),
            object_length: object.len() as u64,
            retention_start,
            retention_end,
            replica_target: 2,
            operator_diversity_target: 2,
            delivery_class: "exact-bytes".to_owned(),
            maximum_resource_units: object.len() as u64,
            funding_kind: funding_kind.to_owned(),
            funding_reference,
        },
        client_seed,
    )
}

pub fn run_retrieval_audit(
    custodian: &Custodian,
    receipt_bytes: &[u8],
    nonce: Id,
    requested_time: u64,
    auditor_seed: &Id,
    auditor_identifier: &str,
) -> Result<AuditResult, CustodyError> {
    let receipt = verify_record(receipt_bytes)?;
    let RecordBody::CustodyReceipt {
        object_id,
        object_length,
        retention_start,
        retention_end,
        operator_identifier,
        upstream_identifier,
        ..
    } = receipt.body
    else {
        return Err(CustodyError::WrongKind);
    };
    let custodian_public_key = SigningKey::from_bytes(&custodian.seed)
        .verifying_key()
        .to_bytes();
    if receipt.issuer_public_key != custodian_public_key
        || operator_identifier != custodian.operator_identifier
        || upstream_identifier != custodian.upstream_identifier
        || requested_time < retention_start
        || requested_time > retention_end
    {
        return Err(CustodyError::RepairRejected);
    }
    let challenge = sign_record(
        &RecordBody::AuditChallenge {
            receipt_id: receipt.record_id,
            nonce,
            requested_time,
        },
        auditor_seed,
    )?;
    let observed = custodian.retrieve(&object_id);
    let observed_object_id = observed.map(derive_object_id);
    let observed_length = observed.map(|bytes| bytes.len() as u64);
    let success = observed_object_id == Some(object_id) && observed_length == Some(object_length);
    let attestation = sign_record(
        &RecordBody::AuditAttestation {
            challenge_id: challenge.record_id,
            receipt_id: receipt.record_id,
            object_id,
            observed_object_id,
            observed_length,
            success,
            verified_time: requested_time,
            auditor_identifier: auditor_identifier.to_owned(),
        },
        auditor_seed,
    )?;
    Ok(AuditResult {
        challenge,
        attestation,
        success,
    })
}

pub fn assess_target(
    request_bytes: &[u8],
    receipt_bytes: &[&[u8]],
    assessment_time: u64,
) -> Result<CustodyAssessment, CustodyError> {
    let request = verify_record(request_bytes)?;
    let RecordBody::AvailabilityRequest {
        object_id,
        object_length,
        retention_start,
        retention_end,
        replica_target,
        operator_diversity_target,
        funding_reference,
        ..
    } = request.body
    else {
        return Err(CustodyError::WrongKind);
    };
    if assessment_time < retention_start || assessment_time > retention_end {
        return Err(CustodyError::RepairRejected);
    }
    let mut receipt_ids = BTreeSet::new();
    let mut operators = BTreeSet::new();
    let mut custodian_keys = BTreeSet::new();
    for bytes in receipt_bytes {
        let receipt = verify_record(bytes)?;
        let RecordBody::CustodyReceipt {
            request_id,
            object_id: receipt_object,
            object_length: receipt_length,
            retention_start: receipt_start,
            retention_end: receipt_end,
            service_class,
            audit_method,
            operator_identifier,
            funding_reference: receipt_funding,
            ..
        } = receipt.body
        else {
            return Err(CustodyError::WrongKind);
        };
        if request_id != request.record_id
            || receipt_object != object_id
            || receipt_length != object_length
            || receipt_start != retention_start
            || receipt_end != retention_end
            || receipt_funding != funding_reference
            || service_class != "durable"
            || audit_method != "full-retrieval-sha256"
        {
            return Err(CustodyError::RepairRejected);
        }
        receipt_ids.insert(receipt.record_id);
        operators.insert(operator_identifier);
        custodian_keys.insert(receipt.issuer_public_key);
    }
    let target_met = receipt_ids.len() >= replica_target as usize
        && operators.len() >= operator_diversity_target as usize
        && custodian_keys.len() >= operator_diversity_target as usize;
    Ok(CustodyAssessment {
        replica_target,
        operator_diversity_target,
        valid_receipts: receipt_ids.len(),
        disclosed_distinct_operators: operators.len(),
        distinct_custodian_keys: custodian_keys.len(),
        target_met,
        independence_claim: INDEPENDENCE_LIMITATION.to_owned(),
    })
}

#[allow(clippy::too_many_arguments)]
pub fn repair_from_survivor(
    request_bytes: &[u8],
    failed_receipt_bytes: &[u8],
    failed_challenge_bytes: &[u8],
    failed_audit_bytes: &[u8],
    source_receipt_bytes: &[u8],
    source: &Custodian,
    replacement: &mut Custodian,
    coordinator_seed: &Id,
    coordinator_identifier: &str,
    repaired_time: u64,
) -> Result<RepairResult, CustodyError> {
    let request = verify_record(request_bytes)?;
    let failed_receipt = verify_record(failed_receipt_bytes)?;
    let failed_challenge = verify_record(failed_challenge_bytes)?;
    let failed_audit = verify_record(failed_audit_bytes)?;
    let source_receipt = verify_record(source_receipt_bytes)?;
    let RecordBody::AvailabilityRequest { object_id, .. } = request.body else {
        return Err(CustodyError::WrongKind);
    };
    let RecordBody::CustodyReceipt {
        request_id: failed_request,
        object_id: failed_object,
        retention_start: failed_start,
        retention_end: failed_end,
        operator_identifier: failed_operator,
        ..
    } = failed_receipt.body
    else {
        return Err(CustodyError::WrongKind);
    };
    let RecordBody::AuditChallenge {
        receipt_id: challenged_receipt,
        requested_time,
        ..
    } = failed_challenge.body
    else {
        return Err(CustodyError::WrongKind);
    };
    let RecordBody::AuditAttestation {
        challenge_id,
        receipt_id: audited_receipt,
        object_id: audited_object,
        success,
        verified_time,
        ..
    } = failed_audit.body
    else {
        return Err(CustodyError::WrongKind);
    };
    let RecordBody::CustodyReceipt {
        request_id: source_request,
        object_id: source_object,
        retention_start: source_start,
        retention_end: source_end,
        operator_identifier: source_operator,
        upstream_identifier: source_upstream,
        ..
    } = source_receipt.body
    else {
        return Err(CustodyError::WrongKind);
    };
    if failed_request != request.record_id
        || source_request != request.record_id
        || failed_object != object_id
        || source_object != object_id
        || audited_receipt != failed_receipt.record_id
        || challenged_receipt != failed_receipt.record_id
        || challenge_id != failed_challenge.record_id
        || failed_audit.issuer_public_key != failed_challenge.issuer_public_key
        || audited_object != object_id
        || verified_time != requested_time
        || success
        || failed_operator == source_operator
        || replacement.operator_identifier == failed_operator
        || replacement.operator_identifier == source_operator
        || requested_time > repaired_time
        || requested_time < failed_start
        || requested_time > failed_end
        || repaired_time < source_start
        || repaired_time > source_end
    {
        return Err(CustodyError::RepairRejected);
    }
    let object = source
        .retrieve(&object_id)
        .ok_or(CustodyError::RepairRejected)?;
    let source_public_key = SigningKey::from_bytes(&source.seed)
        .verifying_key()
        .to_bytes();
    let replacement_public_key = SigningKey::from_bytes(&replacement.seed)
        .verifying_key()
        .to_bytes();
    if source_receipt.issuer_public_key != source_public_key
        || source.operator_identifier != source_operator
        || source.upstream_identifier != source_upstream
        || replacement_public_key == source_receipt.issuer_public_key
        || replacement_public_key == failed_receipt.issuer_public_key
        || derive_object_id(object) != object_id
    {
        return Err(CustodyError::ObjectMismatch);
    }
    let replacement_receipt = replacement.accept(request_bytes, object)?;
    let repair_attestation = sign_record(
        &RecordBody::RepairAttestation {
            failed_audit_id: failed_audit.record_id,
            failed_receipt_id: failed_receipt.record_id,
            source_receipt_id: source_receipt.record_id,
            replacement_receipt_id: replacement_receipt.record_id,
            object_id,
            coordinator_identifier: coordinator_identifier.to_owned(),
            repaired_time,
        },
        coordinator_seed,
    )?;
    Ok(RepairResult {
        replacement_receipt,
        repair_attestation,
    })
}

pub fn derive_object_id(object: &[u8]) -> Id {
    let mut hasher = Sha256::new();
    hasher.update(object);
    hasher.finalize().into()
}

pub fn sign_record(body: &RecordBody, issuer_seed: &Id) -> Result<SignedRecord, CustodyError> {
    validate_body(body)?;
    let key = SigningKey::from_bytes(issuer_seed);
    let issuer_public_key = key.verifying_key().to_bytes();
    let payload = encode_payload(issuer_public_key, body);
    let signature = key.sign(&signature_input(&payload)).to_bytes();
    let bytes = encode_envelope(&payload, &signature);
    if bytes.len() > MAX_RECORD_BYTES {
        return Err(CustodyError::InvalidRecord);
    }
    verify_record(&bytes)?;
    Ok(SignedRecord {
        record_id: derive_record_id(&bytes),
        issuer_public_key,
        bytes,
    })
}

pub fn verify_record(bytes: &[u8]) -> Result<VerifiedRecord, CustodyError> {
    if bytes.is_empty() || bytes.len() > MAX_RECORD_BYTES {
        return Err(CustodyError::InvalidRecord);
    }
    let mut envelope = Decoder::new(bytes);
    if envelope.array().map_err(invalid)? != Some(2) {
        return Err(CustodyError::InvalidRecord);
    }
    let payload = envelope.bytes().map_err(invalid)?.to_vec();
    let signature: [u8; 64] = fixed(envelope.bytes().map_err(invalid)?)?;
    if envelope.position() != bytes.len() || encode_envelope(&payload, &signature) != bytes {
        return Err(CustodyError::InvalidRecord);
    }
    let mut decoder = Decoder::new(&payload);
    if decoder.array().map_err(invalid)? != Some(6)
        || decoder.str().map_err(invalid)? != "ion.custody"
        || decoder.u8().map_err(invalid)? != 0
        || decoder.u8().map_err(invalid)? != 1
    {
        return Err(CustodyError::InvalidRecord);
    }
    let kind = decoder.u8().map_err(invalid)?;
    let issuer_public_key = fixed(decoder.bytes().map_err(invalid)?)?;
    let body = decode_body(&mut decoder, kind)?;
    if decoder.position() != payload.len() {
        return Err(CustodyError::InvalidRecord);
    }
    validate_body(&body)?;
    if encode_payload(issuer_public_key, &body) != payload {
        return Err(CustodyError::InvalidRecord);
    }
    let key =
        VerifyingKey::from_bytes(&issuer_public_key).map_err(|_| CustodyError::InvalidSignature)?;
    let signature = ed25519_dalek::Signature::from_bytes(&signature);
    key.verify_strict(&signature_input(&payload), &signature)
        .map_err(|_| CustodyError::InvalidSignature)?;
    Ok(VerifiedRecord {
        record_id: derive_record_id(bytes),
        issuer_public_key,
        body,
    })
}

fn validate_body(body: &RecordBody) -> Result<(), CustodyError> {
    match body {
        RecordBody::AvailabilityRequest {
            object_length,
            retention_start,
            retention_end,
            replica_target,
            operator_diversity_target,
            delivery_class,
            maximum_resource_units,
            funding_kind,
            ..
        } => {
            bounded_identifier(delivery_class, 64)?;
            bounded_identifier(funding_kind, 64)?;
            if *object_length == 0
                || *object_length > MAX_OBJECT_BYTES as u64
                || *maximum_resource_units < *object_length
                || *maximum_resource_units > MAX_OBJECT_BYTES as u64
                || *retention_start > MAX_SAFE_UINT
                || *retention_end > MAX_SAFE_UINT
                || retention_end <= retention_start
                || !(1..=8).contains(replica_target)
                || !(1..=*replica_target).contains(operator_diversity_target)
            {
                return Err(CustodyError::InvalidRecord);
            }
        }
        RecordBody::CustodyReceipt {
            object_length,
            retention_start,
            retention_end,
            service_class,
            audit_method,
            operator_identifier,
            upstream_identifier,
            ..
        } => {
            bounded_identifier(service_class, 64)?;
            bounded_identifier(audit_method, 64)?;
            bounded_identifier(operator_identifier, 96)?;
            bounded_identifier(upstream_identifier, 96)?;
            if *object_length == 0
                || *object_length > MAX_OBJECT_BYTES as u64
                || *retention_start > MAX_SAFE_UINT
                || *retention_end > MAX_SAFE_UINT
                || retention_end <= retention_start
            {
                return Err(CustodyError::InvalidRecord);
            }
        }
        RecordBody::AuditChallenge { requested_time, .. } => validate_time(*requested_time)?,
        RecordBody::AuditAttestation {
            observed_object_id,
            observed_length,
            success,
            verified_time,
            auditor_identifier,
            object_id,
            ..
        } => {
            validate_time(*verified_time)?;
            bounded_identifier(auditor_identifier, 96)?;
            if observed_object_id.is_some() != observed_length.is_some()
                || (*success && *observed_object_id != Some(*object_id))
                || observed_length
                    .is_some_and(|length| length == 0 || length > MAX_OBJECT_BYTES as u64)
            {
                return Err(CustodyError::InvalidRecord);
            }
        }
        RecordBody::RepairAttestation {
            coordinator_identifier,
            repaired_time,
            ..
        } => {
            bounded_identifier(coordinator_identifier, 96)?;
            validate_time(*repaired_time)?;
        }
    }
    Ok(())
}

fn validate_time(value: u64) -> Result<(), CustodyError> {
    if value > MAX_SAFE_UINT {
        return Err(CustodyError::InvalidRecord);
    }
    Ok(())
}

fn bounded_identifier(value: &str, maximum: usize) -> Result<(), CustodyError> {
    if value.is_empty() || value.len() > maximum || !value.is_ascii() {
        return Err(CustodyError::InvalidRecord);
    }
    Ok(())
}

fn encode_payload(issuer: Id, body: &RecordBody) -> Vec<u8> {
    let mut encoder = Encoder::new(Vec::new());
    encoder.array(6).expect("Vec writes are infallible");
    encoder
        .str("ion.custody")
        .expect("Vec writes are infallible");
    encoder.u8(0).expect("Vec writes are infallible");
    encoder.u8(1).expect("Vec writes are infallible");
    encoder.u8(body.kind()).expect("Vec writes are infallible");
    encoder.bytes(&issuer).expect("Vec writes are infallible");
    encode_body(&mut encoder, body);
    encoder.into_writer()
}

fn encode_body(encoder: &mut Encoder<Vec<u8>>, body: &RecordBody) {
    match body {
        RecordBody::AvailabilityRequest {
            object_id,
            object_length,
            retention_start,
            retention_end,
            replica_target,
            operator_diversity_target,
            delivery_class,
            maximum_resource_units,
            funding_kind,
            funding_reference,
        } => {
            encoder.array(10).expect("Vec writes are infallible");
            encode_id(encoder, object_id);
            encode_u64(encoder, *object_length);
            encode_u64(encoder, *retention_start);
            encode_u64(encoder, *retention_end);
            encoder
                .u8(*replica_target)
                .expect("Vec writes are infallible");
            encoder
                .u8(*operator_diversity_target)
                .expect("Vec writes are infallible");
            encode_text(encoder, delivery_class);
            encode_u64(encoder, *maximum_resource_units);
            encode_text(encoder, funding_kind);
            encode_optional_id(encoder, *funding_reference);
        }
        RecordBody::CustodyReceipt {
            request_id,
            object_id,
            object_length,
            retention_start,
            retention_end,
            service_class,
            audit_method,
            operator_identifier,
            upstream_identifier,
            funding_reference,
        } => {
            encoder.array(10).expect("Vec writes are infallible");
            encode_id(encoder, request_id);
            encode_id(encoder, object_id);
            encode_u64(encoder, *object_length);
            encode_u64(encoder, *retention_start);
            encode_u64(encoder, *retention_end);
            encode_text(encoder, service_class);
            encode_text(encoder, audit_method);
            encode_text(encoder, operator_identifier);
            encode_text(encoder, upstream_identifier);
            encode_optional_id(encoder, *funding_reference);
        }
        RecordBody::AuditChallenge {
            receipt_id,
            nonce,
            requested_time,
        } => {
            encoder.array(3).expect("Vec writes are infallible");
            encode_id(encoder, receipt_id);
            encode_id(encoder, nonce);
            encode_u64(encoder, *requested_time);
        }
        RecordBody::AuditAttestation {
            challenge_id,
            receipt_id,
            object_id,
            observed_object_id,
            observed_length,
            success,
            verified_time,
            auditor_identifier,
        } => {
            encoder.array(8).expect("Vec writes are infallible");
            encode_id(encoder, challenge_id);
            encode_id(encoder, receipt_id);
            encode_id(encoder, object_id);
            encode_optional_id(encoder, *observed_object_id);
            encode_optional_u64(encoder, *observed_length);
            encoder.bool(*success).expect("Vec writes are infallible");
            encode_u64(encoder, *verified_time);
            encode_text(encoder, auditor_identifier);
        }
        RecordBody::RepairAttestation {
            failed_audit_id,
            failed_receipt_id,
            source_receipt_id,
            replacement_receipt_id,
            object_id,
            coordinator_identifier,
            repaired_time,
        } => {
            encoder.array(7).expect("Vec writes are infallible");
            encode_id(encoder, failed_audit_id);
            encode_id(encoder, failed_receipt_id);
            encode_id(encoder, source_receipt_id);
            encode_id(encoder, replacement_receipt_id);
            encode_id(encoder, object_id);
            encode_text(encoder, coordinator_identifier);
            encode_u64(encoder, *repaired_time);
        }
    }
}

fn decode_body(decoder: &mut Decoder<'_>, kind: u8) -> Result<RecordBody, CustodyError> {
    match kind {
        0 => {
            exact_array(decoder, 10)?;
            Ok(RecordBody::AvailabilityRequest {
                object_id: decode_id(decoder)?,
                object_length: decoder.u64().map_err(invalid)?,
                retention_start: decoder.u64().map_err(invalid)?,
                retention_end: decoder.u64().map_err(invalid)?,
                replica_target: decoder.u8().map_err(invalid)?,
                operator_diversity_target: decoder.u8().map_err(invalid)?,
                delivery_class: decode_text(decoder)?,
                maximum_resource_units: decoder.u64().map_err(invalid)?,
                funding_kind: decode_text(decoder)?,
                funding_reference: decode_optional_id(decoder)?,
            })
        }
        1 => {
            exact_array(decoder, 10)?;
            Ok(RecordBody::CustodyReceipt {
                request_id: decode_id(decoder)?,
                object_id: decode_id(decoder)?,
                object_length: decoder.u64().map_err(invalid)?,
                retention_start: decoder.u64().map_err(invalid)?,
                retention_end: decoder.u64().map_err(invalid)?,
                service_class: decode_text(decoder)?,
                audit_method: decode_text(decoder)?,
                operator_identifier: decode_text(decoder)?,
                upstream_identifier: decode_text(decoder)?,
                funding_reference: decode_optional_id(decoder)?,
            })
        }
        2 => {
            exact_array(decoder, 3)?;
            Ok(RecordBody::AuditChallenge {
                receipt_id: decode_id(decoder)?,
                nonce: decode_id(decoder)?,
                requested_time: decoder.u64().map_err(invalid)?,
            })
        }
        3 => {
            exact_array(decoder, 8)?;
            Ok(RecordBody::AuditAttestation {
                challenge_id: decode_id(decoder)?,
                receipt_id: decode_id(decoder)?,
                object_id: decode_id(decoder)?,
                observed_object_id: decode_optional_id(decoder)?,
                observed_length: decode_optional_u64(decoder)?,
                success: decoder.bool().map_err(invalid)?,
                verified_time: decoder.u64().map_err(invalid)?,
                auditor_identifier: decode_text(decoder)?,
            })
        }
        4 => {
            exact_array(decoder, 7)?;
            Ok(RecordBody::RepairAttestation {
                failed_audit_id: decode_id(decoder)?,
                failed_receipt_id: decode_id(decoder)?,
                source_receipt_id: decode_id(decoder)?,
                replacement_receipt_id: decode_id(decoder)?,
                object_id: decode_id(decoder)?,
                coordinator_identifier: decode_text(decoder)?,
                repaired_time: decoder.u64().map_err(invalid)?,
            })
        }
        _ => Err(CustodyError::InvalidRecord),
    }
}

fn exact_array(decoder: &mut Decoder<'_>, length: u64) -> Result<(), CustodyError> {
    if decoder.array().map_err(invalid)? != Some(length) {
        return Err(CustodyError::InvalidRecord);
    }
    Ok(())
}

fn encode_envelope(payload: &[u8], signature: &[u8; 64]) -> Vec<u8> {
    let mut encoder = Encoder::new(Vec::new());
    encoder.array(2).expect("Vec writes are infallible");
    encoder.bytes(payload).expect("Vec writes are infallible");
    encoder.bytes(signature).expect("Vec writes are infallible");
    encoder.into_writer()
}

fn encode_id(encoder: &mut Encoder<Vec<u8>>, value: &Id) {
    encoder.bytes(value).expect("Vec writes are infallible");
}

fn encode_text(encoder: &mut Encoder<Vec<u8>>, value: &str) {
    encoder.str(value).expect("Vec writes are infallible");
}

fn encode_u64(encoder: &mut Encoder<Vec<u8>>, value: u64) {
    encoder.u64(value).expect("Vec writes are infallible");
}

fn encode_optional_id(encoder: &mut Encoder<Vec<u8>>, value: Option<Id>) {
    if let Some(value) = value {
        encode_id(encoder, &value);
    } else {
        encoder.null().expect("Vec writes are infallible");
    }
}

fn encode_optional_u64(encoder: &mut Encoder<Vec<u8>>, value: Option<u64>) {
    if let Some(value) = value {
        encode_u64(encoder, value);
    } else {
        encoder.null().expect("Vec writes are infallible");
    }
}

fn decode_id(decoder: &mut Decoder<'_>) -> Result<Id, CustodyError> {
    fixed(decoder.bytes().map_err(invalid)?)
}

fn decode_text(decoder: &mut Decoder<'_>) -> Result<String, CustodyError> {
    Ok(decoder.str().map_err(invalid)?.to_owned())
}

fn decode_optional_id(decoder: &mut Decoder<'_>) -> Result<Option<Id>, CustodyError> {
    if decoder.datatype().map_err(invalid)? == Type::Null {
        decoder.null().map_err(invalid)?;
        Ok(None)
    } else {
        Ok(Some(decode_id(decoder)?))
    }
}

fn decode_optional_u64(decoder: &mut Decoder<'_>) -> Result<Option<u64>, CustodyError> {
    if decoder.datatype().map_err(invalid)? == Type::Null {
        decoder.null().map_err(invalid)?;
        Ok(None)
    } else {
        Ok(Some(decoder.u64().map_err(invalid)?))
    }
}

fn signature_input(payload: &[u8]) -> Vec<u8> {
    [SIGNATURE_DOMAIN, payload].concat()
}

fn derive_record_id(bytes: &[u8]) -> Id {
    let mut hasher = Sha256::new();
    hasher.update(RECORD_ID_DOMAIN);
    hasher.update(bytes);
    hasher.finalize().into()
}

fn fixed<const N: usize>(bytes: &[u8]) -> Result<[u8; N], CustodyError> {
    bytes.try_into().map_err(|_| CustodyError::InvalidRecord)
}

fn invalid<T>(_: T) -> CustodyError {
    CustodyError::InvalidRecord
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn failed_custodian_is_audited_and_repaired_without_independence_overclaim() {
        let object = b"immutable Ion custody object";
        let object_id = derive_object_id(object);
        let request =
            create_availability_request(&[1; 32], object, 10, 1000, "quota-backed", Some([9; 32]))
                .expect("availability request");
        let mut custodian_a = Custodian::new([2; 32], "operator-a", "upstream-a").expect("a");
        let mut custodian_b = Custodian::new([3; 32], "operator-b", "upstream-b").expect("b");
        let mut custodian_c = Custodian::new([4; 32], "operator-c", "upstream-c").expect("c");
        let receipt_a = custodian_a
            .accept(&request.bytes, object)
            .expect("receipt a");
        let receipt_b = custodian_b
            .accept(&request.bytes, object)
            .expect("receipt b");
        let initial = assess_target(&request.bytes, &[&receipt_a.bytes, &receipt_b.bytes], 20)
            .expect("initial target");
        assert!(initial.target_met);
        assert_eq!(initial.independence_claim, INDEPENDENCE_LIMITATION);

        let successful_audit = run_retrieval_audit(
            &custodian_a,
            &receipt_a.bytes,
            [5; 32],
            20,
            &[6; 32],
            "third-party-auditor",
        )
        .expect("successful audit");
        assert!(successful_audit.success);

        custodian_a.simulate_loss(&object_id);
        let failed_audit = run_retrieval_audit(
            &custodian_a,
            &receipt_a.bytes,
            [7; 32],
            21,
            &[6; 32],
            "third-party-auditor",
        )
        .expect("failed audit");
        assert!(!failed_audit.success);

        let repair = repair_from_survivor(
            &request.bytes,
            &receipt_a.bytes,
            &failed_audit.challenge.bytes,
            &failed_audit.attestation.bytes,
            &receipt_b.bytes,
            &custodian_b,
            &mut custodian_c,
            &[8; 32],
            "placement-coordinator",
            22,
        )
        .expect("repair");
        let repaired = assess_target(
            &request.bytes,
            &[&receipt_b.bytes, &repair.replacement_receipt.bytes],
            22,
        )
        .expect("repaired target");
        assert!(repaired.target_met);
        assert_eq!(custodian_c.retrieve(&object_id), Some(object.as_slice()));
        assert_eq!(
            derive_object_id(custodian_c.retrieve(&object_id).expect("replacement bytes")),
            object_id
        );
        assert!(matches!(
            verify_record(&repair.repair_attestation.bytes).expect("repair verifies").body,
            RecordBody::RepairAttestation { object_id: repaired_id, .. } if repaired_id == object_id
        ));
    }
}
