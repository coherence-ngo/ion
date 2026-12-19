use base64::{Engine as _, engine::general_purpose::STANDARD};
use ion_core::{Core01SubjectStatus, Digest32, Disposition, event_id_from_complete_bytes};
use serde::{Deserialize, Serialize};
use thiserror::Error;

use super::{
    ClientError, DevicePairingResponse, DevicePairingResponseMetadata, EvidenceInput,
    MAX_EVIDENCE_EVENT_BYTES, PAIRING_STATUS, parse_device_pairing_response, reconstruct,
};

pub const PUBLIC_CONTINUITY_CAPSULE_SCHEMA: &str = "ion-client-public-continuity-capsule/1";
pub const DEVICE_PAIRING_RESPONSE_CAPSULE_SCHEMA: &str =
    "ion-client-device-pairing-response-capsule/1";
pub const PUBLIC_CONTINUITY_CAPSULE_WARNING: &str = "This file contains public exact Ion event evidence which may correlate an identity and its history. It contains no secret and is not proof of completeness, authority, current state, provider custody, membership, or recovery.";
pub const DEVICE_PAIRING_RESPONSE_CAPSULE_WARNING: &str = "This public wrapper and metadata transport exact Ion event evidence for device pairing. They are not authority or signing-review material; authority must be rederived from the exact signed events and reconstructed continuity.";

pub const MAX_PAIRING_CAPSULE_JSON_BYTES: usize = 25_165_824;
pub const MAX_PAIRING_CAPSULE_EVENTS: usize = 256;
pub const MAX_PAIRING_CAPSULE_DECODED_BYTES: usize = 16_777_216;
pub const ANDROID_MAX_INITIAL_CONTINUITY_EVENTS: usize = 127;
pub const ANDROID_MAX_INITIAL_CONTINUITY_BYTES: usize = 8_000_000;

#[derive(Debug, Error, Eq, PartialEq)]
pub enum PairingCapsuleError {
    #[error("pairing capsule exceeds the 25,165,824-byte JSON bound")]
    DocumentTooLarge,
    #[error("pairing capsule is not the exact closed typed JSON form")]
    JsonRejected,
    #[error("pairing capsule schema version is not admitted")]
    SchemaRejected,
    #[error("pairing capsule status is not admitted")]
    StatusRejected,
    #[error("pairing capsule warning is not the exact versioned warning")]
    WarningRejected,
    #[error("continuity capsule IdentityId is not canonical lowerhex")]
    IdentityIdRejected,
    #[error("pairing capsule must contain 1 through 256 events")]
    EventCountRejected,
    #[error("pairing capsule event byte length is outside 1 through 65,536")]
    EventByteLengthRejected,
    #[error("pairing capsule event byte_length does not match the decoded bytes")]
    EventByteLengthMismatch,
    #[error("pairing capsule decoded event bytes exceed 16,777,216 in aggregate")]
    DecodedBytesRejected,
    #[error("pairing capsule event base64 is not canonical padded RFC 4648 base64")]
    Base64Rejected,
    #[error("pairing capsule EventId is not canonical lowerhex")]
    EventIdRejected,
    #[error("pairing capsule EventId does not match the exact decoded event bytes")]
    EventIdMismatch,
    #[error("pairing capsule repeats an EventId")]
    DuplicateEventId,
    #[error("pairing capsule events are not strictly ordered by EventId")]
    EventOrderRejected,
    #[error("continuity capsule evidence was rejected by shared-engine reconstruction: {0}")]
    ContinuityEngineRejected(ClientError),
    #[error("continuity capsule is not exact settled evidence for only the named identity")]
    ContinuityEvidenceRejected,
    #[error("response capsule was rejected by the existing shared-engine response parser: {0}")]
    ResponseEngineRejected(ClientError),
    #[error("pairing capsule could not be encoded")]
    EncodingRejected,
    #[error("Android v0 admits at most 127 initial continuity events")]
    AndroidInitialEventCountRejected,
    #[error("Android v0 admits at most 8,000,000 initial decoded continuity bytes")]
    AndroidInitialDecodedBytesRejected,
    #[error("Android v0 requires pending plus response event counts to be at most 256")]
    AndroidPairingEventCountRejected,
}

impl PairingCapsuleError {
    /// Stable adapter-facing classification; error text is not a protocol value.
    pub const fn code(&self) -> &'static str {
        match self {
            Self::DocumentTooLarge => "pairing_capsule_document_too_large",
            Self::JsonRejected => "pairing_capsule_json_rejected",
            Self::SchemaRejected => "pairing_capsule_schema_rejected",
            Self::StatusRejected => "pairing_capsule_status_rejected",
            Self::WarningRejected => "pairing_capsule_warning_rejected",
            Self::IdentityIdRejected => "pairing_capsule_identity_id_rejected",
            Self::EventCountRejected => "pairing_capsule_event_count_rejected",
            Self::EventByteLengthRejected => "pairing_capsule_event_byte_length_rejected",
            Self::EventByteLengthMismatch => "pairing_capsule_event_byte_length_mismatch",
            Self::DecodedBytesRejected => "pairing_capsule_decoded_bytes_rejected",
            Self::Base64Rejected => "pairing_capsule_base64_rejected",
            Self::EventIdRejected => "pairing_capsule_event_id_rejected",
            Self::EventIdMismatch => "pairing_capsule_event_id_mismatch",
            Self::DuplicateEventId => "pairing_capsule_duplicate_event_id",
            Self::EventOrderRejected => "pairing_capsule_event_order_rejected",
            Self::ContinuityEngineRejected(_) => "pairing_capsule_continuity_engine_rejected",
            Self::ContinuityEvidenceRejected => "pairing_capsule_continuity_evidence_rejected",
            Self::ResponseEngineRejected(_) => "pairing_capsule_response_engine_rejected",
            Self::EncodingRejected => "pairing_capsule_encoding_rejected",
            Self::AndroidInitialEventCountRejected => {
                "android_pairing_initial_event_count_rejected"
            }
            Self::AndroidInitialDecodedBytesRejected => {
                "android_pairing_initial_decoded_bytes_rejected"
            }
            Self::AndroidPairingEventCountRejected => {
                "android_pairing_combined_event_count_rejected"
            }
        }
    }
}

/// Verified exact public continuity. The capsule assertion has already been
/// checked against fresh shared-engine reconstruction; it is not an authority
/// snapshot or a completeness claim.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct VerifiedPublicContinuityCapsule {
    identity_id: Digest32,
    events: Vec<Vec<u8>>,
    decoded_byte_length: usize,
}

impl VerifiedPublicContinuityCapsule {
    pub const fn identity_id(&self) -> Digest32 {
        self.identity_id
    }

    pub fn event_bytes(&self) -> &[Vec<u8>] {
        &self.events
    }

    pub fn into_event_bytes(self) -> Vec<Vec<u8>> {
        self.events
    }

    pub fn event_count(&self) -> usize {
        self.events.len()
    }

    pub const fn decoded_byte_length(&self) -> usize {
        self.decoded_byte_length
    }
}

#[derive(Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct PublicEventDocument {
    event_id: String,
    byte_length: u32,
    bytes_base64: String,
}

#[derive(Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct PublicContinuityCapsuleDocument {
    schema_version: String,
    status: String,
    identity_id: String,
    events: Vec<PublicEventDocument>,
    warning: String,
}

#[derive(Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct DevicePairingResponseCapsuleDocument {
    schema_version: String,
    status: String,
    metadata: DevicePairingResponseMetadata,
    events: Vec<PublicEventDocument>,
    warning: String,
}

/// Encode one public continuity document. Input order carries no meaning; the
/// writer rederives EventIds and emits their strict order with a final newline.
pub fn encode_public_continuity_capsule(
    identity_id: Digest32,
    event_bytes: &[Vec<u8>],
) -> Result<Vec<u8>, PairingCapsuleError> {
    let (events, decoded) = encode_public_events(event_bytes)?;
    let sorted_bytes: Vec<Vec<u8>> = events.iter().map(|event| event.bytes.clone()).collect();
    validate_continuity(identity_id, &sorted_bytes)?;
    debug_assert_eq!(decoded, sorted_bytes.iter().map(Vec::len).sum::<usize>());
    encode_document(&PublicContinuityCapsuleDocument {
        schema_version: PUBLIC_CONTINUITY_CAPSULE_SCHEMA.to_owned(),
        status: PAIRING_STATUS.to_owned(),
        identity_id: identity_id.to_string(),
        events: events
            .into_iter()
            .map(EncodedPublicEvent::into_document)
            .collect(),
        warning: PUBLIC_CONTINUITY_CAPSULE_WARNING.to_owned(),
    })
}

/// Decode and freshly reconstruct one exact continuity document.
pub fn decode_public_continuity_capsule(
    document_bytes: &[u8],
) -> Result<VerifiedPublicContinuityCapsule, PairingCapsuleError> {
    preflight_document(document_bytes)?;
    let document: PublicContinuityCapsuleDocument =
        serde_json::from_slice(document_bytes).map_err(|_| PairingCapsuleError::JsonRejected)?;
    if document.schema_version != PUBLIC_CONTINUITY_CAPSULE_SCHEMA {
        return Err(PairingCapsuleError::SchemaRejected);
    }
    if document.status != PAIRING_STATUS {
        return Err(PairingCapsuleError::StatusRejected);
    }
    if document.warning != PUBLIC_CONTINUITY_CAPSULE_WARNING {
        return Err(PairingCapsuleError::WarningRejected);
    }
    let identity_id = parse_digest(&document.identity_id, DigestField::Identity)?;
    let (events, decoded_byte_length) = decode_public_events(document.events)?;
    validate_continuity(identity_id, &events)?;
    Ok(VerifiedPublicContinuityCapsule {
        identity_id,
        events,
        decoded_byte_length,
    })
}

/// Encode only an already engine-verified response. The nested response
/// metadata remains the existing exact form; no pairing-request wrapper exists.
pub fn encode_device_pairing_response_capsule(
    response: &DevicePairingResponse,
) -> Result<Vec<u8>, PairingCapsuleError> {
    let raw_events: Vec<Vec<u8>> = response
        .public_events()
        .iter()
        .map(|event| event.bytes.clone())
        .collect();
    let (events, _) = encode_public_events(&raw_events)?;
    let sorted_bytes: Vec<Vec<u8>> = events.iter().map(|event| event.bytes.clone()).collect();
    parse_device_pairing_response(response.metadata().clone(), sorted_bytes)
        .map_err(PairingCapsuleError::ResponseEngineRejected)?;
    encode_document(&DevicePairingResponseCapsuleDocument {
        schema_version: DEVICE_PAIRING_RESPONSE_CAPSULE_SCHEMA.to_owned(),
        status: PAIRING_STATUS.to_owned(),
        metadata: response.metadata().clone(),
        events: events
            .into_iter()
            .map(EncodedPublicEvent::into_document)
            .collect(),
        warning: DEVICE_PAIRING_RESPONSE_CAPSULE_WARNING.to_owned(),
    })
}

/// Decode common event bindings, then delegate all response meaning to the
/// existing shared-engine response parser.
pub fn decode_device_pairing_response_capsule(
    document_bytes: &[u8],
) -> Result<DevicePairingResponse, PairingCapsuleError> {
    preflight_document(document_bytes)?;
    let document: DevicePairingResponseCapsuleDocument =
        serde_json::from_slice(document_bytes).map_err(|_| PairingCapsuleError::JsonRejected)?;
    if document.schema_version != DEVICE_PAIRING_RESPONSE_CAPSULE_SCHEMA {
        return Err(PairingCapsuleError::SchemaRejected);
    }
    if document.status != PAIRING_STATUS {
        return Err(PairingCapsuleError::StatusRejected);
    }
    if document.warning != DEVICE_PAIRING_RESPONSE_CAPSULE_WARNING {
        return Err(PairingCapsuleError::WarningRejected);
    }
    let (events, _) = decode_public_events(document.events)?;
    parse_device_pairing_response(document.metadata, events)
        .map_err(PairingCapsuleError::ResponseEngineRejected)
}

/// Apply Android v0's tighter initial-custody envelope after standalone decode.
pub fn enforce_android_initial_continuity_bounds(
    continuity: &VerifiedPublicContinuityCapsule,
) -> Result<(), PairingCapsuleError> {
    if continuity.event_count() > ANDROID_MAX_INITIAL_CONTINUITY_EVENTS {
        return Err(PairingCapsuleError::AndroidInitialEventCountRejected);
    }
    if continuity.decoded_byte_length() > ANDROID_MAX_INITIAL_CONTINUITY_BYTES {
        return Err(PairingCapsuleError::AndroidInitialDecodedBytesRejected);
    }
    Ok(())
}

/// Preflight the current engine's count-before-dedup completion behavior.
pub fn enforce_android_pairing_completion_event_bound(
    pending_event_count: usize,
    response_event_count: usize,
) -> Result<(), PairingCapsuleError> {
    if pending_event_count == 0
        || pending_event_count > ANDROID_MAX_INITIAL_CONTINUITY_EVENTS
        || response_event_count == 0
        || response_event_count > MAX_PAIRING_CAPSULE_EVENTS
        || pending_event_count
            .checked_add(response_event_count)
            .is_none_or(|count| count > MAX_PAIRING_CAPSULE_EVENTS)
    {
        return Err(PairingCapsuleError::AndroidPairingEventCountRejected);
    }
    Ok(())
}

struct EncodedPublicEvent {
    event_id: Digest32,
    bytes: Vec<u8>,
}

impl EncodedPublicEvent {
    fn into_document(self) -> PublicEventDocument {
        PublicEventDocument {
            event_id: self.event_id.to_string(),
            byte_length: self.bytes.len() as u32,
            bytes_base64: STANDARD.encode(self.bytes),
        }
    }
}

fn preflight_document(document_bytes: &[u8]) -> Result<(), PairingCapsuleError> {
    if document_bytes.len() > MAX_PAIRING_CAPSULE_JSON_BYTES {
        return Err(PairingCapsuleError::DocumentTooLarge);
    }
    Ok(())
}

fn encode_document<T: Serialize>(document: &T) -> Result<Vec<u8>, PairingCapsuleError> {
    let mut bytes =
        serde_json::to_vec_pretty(document).map_err(|_| PairingCapsuleError::EncodingRejected)?;
    bytes.push(b'\n');
    preflight_document(&bytes)?;
    Ok(bytes)
}

fn encode_public_events(
    event_bytes: &[Vec<u8>],
) -> Result<(Vec<EncodedPublicEvent>, usize), PairingCapsuleError> {
    validate_event_count(event_bytes.len())?;
    let mut decoded_byte_length = 0_usize;
    let mut events = Vec::with_capacity(event_bytes.len());
    for bytes in event_bytes {
        validate_event_byte_length(bytes.len())?;
        decoded_byte_length = add_decoded_bytes(decoded_byte_length, bytes.len())?;
        let event_id =
            event_id_from_complete_bytes(bytes).ok_or(PairingCapsuleError::EventIdMismatch)?;
        events.push(EncodedPublicEvent {
            event_id,
            bytes: bytes.clone(),
        });
    }
    events.sort_by_key(|event| event.event_id);
    if events
        .windows(2)
        .any(|pair| pair[0].event_id == pair[1].event_id)
    {
        return Err(PairingCapsuleError::DuplicateEventId);
    }
    Ok((events, decoded_byte_length))
}

fn decode_public_events(
    documents: Vec<PublicEventDocument>,
) -> Result<(Vec<Vec<u8>>, usize), PairingCapsuleError> {
    validate_event_count(documents.len())?;
    let mut declared_decoded_bytes = 0_usize;
    for document in &documents {
        let declared = document.byte_length as usize;
        validate_event_byte_length(declared)?;
        declared_decoded_bytes = add_decoded_bytes(declared_decoded_bytes, declared)?;
        let expected_base64_length = 4 * declared.div_ceil(3);
        if document.bytes_base64.len() != expected_base64_length {
            return Err(PairingCapsuleError::Base64Rejected);
        }
    }

    let mut decoded_byte_length = 0_usize;
    let mut previous_id = None;
    let mut events = Vec::with_capacity(documents.len());
    for document in documents {
        let declared_id = parse_digest(&document.event_id, DigestField::Event)?;
        match previous_id {
            Some(previous) if declared_id == previous => {
                return Err(PairingCapsuleError::DuplicateEventId);
            }
            Some(previous) if declared_id < previous => {
                return Err(PairingCapsuleError::EventOrderRejected);
            }
            _ => {}
        }
        let bytes = STANDARD
            .decode(document.bytes_base64.as_bytes())
            .map_err(|_| PairingCapsuleError::Base64Rejected)?;
        if STANDARD.encode(&bytes) != document.bytes_base64 {
            return Err(PairingCapsuleError::Base64Rejected);
        }
        if bytes.len() != document.byte_length as usize {
            return Err(PairingCapsuleError::EventByteLengthMismatch);
        }
        let derived_id =
            event_id_from_complete_bytes(&bytes).ok_or(PairingCapsuleError::EventIdMismatch)?;
        if derived_id != declared_id {
            return Err(PairingCapsuleError::EventIdMismatch);
        }
        decoded_byte_length = add_decoded_bytes(decoded_byte_length, bytes.len())?;
        previous_id = Some(declared_id);
        events.push(bytes);
    }
    debug_assert_eq!(decoded_byte_length, declared_decoded_bytes);
    Ok((events, decoded_byte_length))
}

fn validate_event_count(count: usize) -> Result<(), PairingCapsuleError> {
    if !(1..=MAX_PAIRING_CAPSULE_EVENTS).contains(&count) {
        return Err(PairingCapsuleError::EventCountRejected);
    }
    Ok(())
}

fn validate_event_byte_length(length: usize) -> Result<(), PairingCapsuleError> {
    if !(1..=MAX_EVIDENCE_EVENT_BYTES).contains(&length) {
        return Err(PairingCapsuleError::EventByteLengthRejected);
    }
    Ok(())
}

fn add_decoded_bytes(total: usize, next: usize) -> Result<usize, PairingCapsuleError> {
    total
        .checked_add(next)
        .filter(|total| *total <= MAX_PAIRING_CAPSULE_DECODED_BYTES)
        .ok_or(PairingCapsuleError::DecodedBytesRejected)
}

#[derive(Clone, Copy)]
enum DigestField {
    Identity,
    Event,
}

impl DigestField {
    const fn error(self) -> PairingCapsuleError {
        match self {
            Self::Identity => PairingCapsuleError::IdentityIdRejected,
            Self::Event => PairingCapsuleError::EventIdRejected,
        }
    }
}

fn parse_digest(value: &str, field: DigestField) -> Result<Digest32, PairingCapsuleError> {
    if value.len() != 64 {
        return Err(field.error());
    }
    let mut bytes = [0_u8; 32];
    for (index, pair) in value.as_bytes().chunks_exact(2).enumerate() {
        let high = lower_hex_nibble(pair[0]).ok_or_else(|| field.error())?;
        let low = lower_hex_nibble(pair[1]).ok_or_else(|| field.error())?;
        bytes[index] = (high << 4) | low;
    }
    Ok(Digest32::new(bytes))
}

const fn lower_hex_nibble(byte: u8) -> Option<u8> {
    match byte {
        b'0'..=b'9' => Some(byte - b'0'),
        b'a'..=b'f' => Some(byte - b'a' + 10),
        _ => None,
    }
}

fn validate_continuity(
    identity_id: Digest32,
    events: &[Vec<u8>],
) -> Result<(), PairingCapsuleError> {
    let labels: Vec<String> = (0..events.len())
        .map(|index| format!("public-continuity-{index}"))
        .collect();
    let inputs: Vec<_> = events
        .iter()
        .zip(&labels)
        .map(|(bytes, label)| EvidenceInput { label, bytes })
        .collect();
    // Preserve the engine's own evidence admission before reconstruction.
    let admitted = super::merge_evidence(&[], &inputs)
        .map_err(PairingCapsuleError::ContinuityEngineRejected)?;
    let reconstruction =
        reconstruct(&admitted).map_err(PairingCapsuleError::ContinuityEngineRejected)?;
    let [identity] = reconstruction.identities.as_slice() else {
        return Err(PairingCapsuleError::ContinuityEvidenceRejected);
    };
    if reconstruction.status != Core01SubjectStatus::Settled
        || identity.identity_id != identity_id
        || identity.status != Core01SubjectStatus::Settled
        || reconstruction.evidence_event_ids.len() != admitted.len()
        || reconstruction.event_results.len() != admitted.len()
        || identity.profile.status == Core01SubjectStatus::Conflicting
        || identity
            .records
            .iter()
            .any(|record| record.status == Core01SubjectStatus::Conflicting)
        || identity
            .release_projects
            .iter()
            .any(|project| project.status == Core01SubjectStatus::Conflicting)
        || reconstruction.event_results.iter().any(|result| {
            result.event_id.is_none()
                || result.identity_id != Some(identity_id)
                || result.kind.is_none()
                || !result.missing_dependencies.is_empty()
                || !matches!(
                    result.disposition,
                    Disposition::AcceptAuthorityWithinScope | Disposition::AcceptWithoutAuthority
                )
        })
    {
        return Err(PairingCapsuleError::ContinuityEvidenceRejected);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use std::fmt::Write as _;

    use super::*;
    use ed25519_dalek::SigningKey;
    use ion_core::{
        Core00DelegationDraft, create_core_0_0_delegation, create_core_0_0_identity,
        identity_id_from_genesis, key_id,
    };

    use crate::{DEVICE_PERMITTED_KINDS, PAIRING_RESPONSE_SCHEMA, PAIRING_RESPONSE_WARNING};

    struct Fixture {
        identity_id: Digest32,
        device_key_id: Digest32,
        device_public_key: [u8; 32],
        delegation_event_id: Digest32,
        events: Vec<Vec<u8>>,
    }

    fn fixture(root_byte: u8, device_byte: u8) -> Fixture {
        let root_seed = [root_byte; 32];
        let device_seed = [device_byte; 32];
        let genesis = create_core_0_0_identity(&root_seed, &[root_byte.wrapping_add(1); 32])
            .expect("genesis");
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
                permitted_event_kinds: DEVICE_PERMITTED_KINDS
                    .iter()
                    .map(ToString::to_string)
                    .collect(),
                scope: None,
                expires_at_ms: None,
            },
            &root_seed,
        )
        .expect("delegation");
        Fixture {
            identity_id,
            device_key_id,
            device_public_key,
            delegation_event_id: delegation.event_id,
            events: vec![delegation.bytes, genesis.bytes],
        }
    }

    fn response_fixture() -> DevicePairingResponse {
        let mut fixture = fixture(0x51, 0x52);
        fixture
            .events
            .sort_by_key(|bytes| event_id_from_complete_bytes(bytes).expect("EventId"));
        parse_device_pairing_response(
            DevicePairingResponseMetadata {
                delegation_event_id: fixture.delegation_event_id.to_string(),
                delegation_path: format!("events/{}.cbor", fixture.delegation_event_id),
                device_key_id: fixture.device_key_id.to_string(),
                device_public_key_hex: hex(&fixture.device_public_key),
                identity_id: fixture.identity_id.to_string(),
                request_id: "53".repeat(32),
                schema_version: PAIRING_RESPONSE_SCHEMA.to_owned(),
                status: PAIRING_STATUS.to_owned(),
                warning: PAIRING_RESPONSE_WARNING.to_owned(),
            },
            fixture.events,
        )
        .expect("valid response")
    }

    fn hex(bytes: &[u8]) -> String {
        let mut encoded = String::with_capacity(bytes.len() * 2);
        for byte in bytes {
            write!(&mut encoded, "{byte:02x}").expect("writing to a String cannot fail");
        }
        encoded
    }

    fn as_json(bytes: &[u8]) -> serde_json::Value {
        serde_json::from_slice(bytes).expect("capsule JSON")
    }

    #[test]
    fn continuity_round_trip_reconstructs_and_emits_locked_public_form() {
        let fixture = fixture(0x11, 0x12);
        let encoded = encode_public_continuity_capsule(fixture.identity_id, &fixture.events)
            .expect("encode continuity");
        assert_eq!(encoded.last(), Some(&b'\n'));
        let json = as_json(&encoded);
        assert_eq!(json["schema_version"], PUBLIC_CONTINUITY_CAPSULE_SCHEMA);
        assert_eq!(json["status"], PAIRING_STATUS);
        assert_eq!(json["warning"], PUBLIC_CONTINUITY_CAPSULE_WARNING);
        let ids: Vec<_> = json["events"]
            .as_array()
            .expect("events")
            .iter()
            .map(|event| event["event_id"].as_str().expect("EventId"))
            .collect();
        assert!(ids.windows(2).all(|pair| pair[0] < pair[1]));

        let decoded = decode_public_continuity_capsule(&encoded).expect("decode continuity");
        assert_eq!(decoded.identity_id(), fixture.identity_id);
        assert_eq!(decoded.event_count(), 2);
        assert_eq!(
            decoded.decoded_byte_length(),
            decoded.event_bytes().iter().map(Vec::len).sum::<usize>()
        );
    }

    #[test]
    fn continuity_refuses_closed_json_and_every_exact_event_binding_mutation() {
        let fixture = fixture(0x21, 0x22);
        let encoded = encode_public_continuity_capsule(fixture.identity_id, &fixture.events)
            .expect("encode continuity");

        let mut unknown = as_json(&encoded);
        unknown["unexpected"] = serde_json::Value::Bool(true);
        assert_eq!(
            decode_public_continuity_capsule(&serde_json::to_vec(&unknown).unwrap())
                .expect_err("unknown field"),
            PairingCapsuleError::JsonRejected
        );

        let text = String::from_utf8(encoded.clone()).unwrap();
        let duplicate = text.replacen(
            "  \"status\": \"proposed-unratified\",\n",
            "  \"status\": \"proposed-unratified\",\n  \"status\": \"proposed-unratified\",\n",
            1,
        );
        assert_eq!(
            decode_public_continuity_capsule(duplicate.as_bytes()).expect_err("duplicate field"),
            PairingCapsuleError::JsonRejected
        );

        let mut noncanonical_base64 = as_json(&encoded);
        noncanonical_base64["events"][0]["bytes_base64"]
            .as_str()
            .map(|value| format!("{value}="))
            .map(serde_json::Value::String)
            .map(|value| noncanonical_base64["events"][0]["bytes_base64"] = value)
            .expect("base64 string");
        assert_eq!(
            decode_public_continuity_capsule(&serde_json::to_vec(&noncanonical_base64).unwrap())
                .expect_err("noncanonical base64"),
            PairingCapsuleError::Base64Rejected
        );

        let mut wrong_length = as_json(&encoded);
        let length = wrong_length["events"][0]["byte_length"].as_u64().unwrap();
        wrong_length["events"][0]["byte_length"] = (length + 1).into();
        assert_eq!(
            decode_public_continuity_capsule(&serde_json::to_vec(&wrong_length).unwrap())
                .expect_err("wrong length"),
            PairingCapsuleError::EventByteLengthMismatch
        );

        let mut wrong_id = as_json(&encoded);
        wrong_id["events"][0]["event_id"] = serde_json::Value::String("00".repeat(32));
        assert_eq!(
            decode_public_continuity_capsule(&serde_json::to_vec(&wrong_id).unwrap())
                .expect_err("substituted EventId"),
            PairingCapsuleError::EventIdMismatch
        );

        let mut duplicate_event = as_json(&encoded);
        duplicate_event["events"][1] = duplicate_event["events"][0].clone();
        assert_eq!(
            decode_public_continuity_capsule(&serde_json::to_vec(&duplicate_event).unwrap())
                .expect_err("duplicate EventId"),
            PairingCapsuleError::DuplicateEventId
        );

        let mut out_of_order = as_json(&encoded);
        out_of_order["events"].as_array_mut().unwrap().swap(0, 1);
        assert_eq!(
            decode_public_continuity_capsule(&serde_json::to_vec(&out_of_order).unwrap())
                .expect_err("EventId order"),
            PairingCapsuleError::EventOrderRejected
        );
    }

    #[test]
    fn continuity_refuses_mixed_identity_evidence() {
        let first = fixture(0x31, 0x32);
        let second = fixture(0x41, 0x42);
        let mut mixed = first.events;
        mixed.extend(second.events);
        assert_eq!(
            encode_public_continuity_capsule(first.identity_id, &mixed)
                .expect_err("mixed identity"),
            PairingCapsuleError::ContinuityEvidenceRejected
        );
    }

    #[test]
    fn continuity_refuses_closed_envelope_and_cheap_parser_bounds() {
        let fixture = fixture(0x43, 0x44);
        let encoded = encode_public_continuity_capsule(fixture.identity_id, &fixture.events)
            .expect("encode continuity");

        for (field, replacement, expected) in [
            (
                "schema_version",
                serde_json::Value::String("ion-client-public-continuity-capsule/2".to_owned()),
                PairingCapsuleError::SchemaRejected,
            ),
            (
                "status",
                serde_json::Value::String("adopted".to_owned()),
                PairingCapsuleError::StatusRejected,
            ),
            (
                "warning",
                serde_json::Value::String("looks public".to_owned()),
                PairingCapsuleError::WarningRejected,
            ),
            (
                "identity_id",
                serde_json::Value::String(fixture.identity_id.to_string().to_uppercase()),
                PairingCapsuleError::IdentityIdRejected,
            ),
        ] {
            let mut changed = as_json(&encoded);
            changed[field] = replacement;
            assert_eq!(
                decode_public_continuity_capsule(&serde_json::to_vec(&changed).unwrap())
                    .expect_err("closed envelope mutation"),
                expected
            );
        }

        let mut uppercase_event_id = as_json(&encoded);
        let event_id = uppercase_event_id["events"][0]["event_id"]
            .as_str()
            .expect("EventId")
            .to_uppercase();
        uppercase_event_id["events"][0]["event_id"] = event_id.into();
        assert_eq!(
            decode_public_continuity_capsule(&serde_json::to_vec(&uppercase_event_id).unwrap(),)
                .expect_err("uppercase EventId"),
            PairingCapsuleError::EventIdRejected
        );

        assert_eq!(
            encode_public_continuity_capsule(fixture.identity_id, &[])
                .expect_err("empty event list"),
            PairingCapsuleError::EventCountRejected
        );
        assert_eq!(
            encode_public_continuity_capsule(
                fixture.identity_id,
                &vec![vec![1]; MAX_PAIRING_CAPSULE_EVENTS + 1],
            )
            .expect_err("event count overflow"),
            PairingCapsuleError::EventCountRejected
        );
        assert_eq!(
            encode_public_continuity_capsule(fixture.identity_id, &[Vec::new()])
                .expect_err("empty event bytes"),
            PairingCapsuleError::EventByteLengthRejected
        );
        assert_eq!(
            encode_public_continuity_capsule(
                fixture.identity_id,
                &[vec![0; MAX_EVIDENCE_EVENT_BYTES + 1]],
            )
            .expect_err("event byte overflow"),
            PairingCapsuleError::EventByteLengthRejected
        );
    }

    #[test]
    fn response_round_trip_defers_nested_meaning_to_existing_parser() {
        let response = response_fixture();
        let encoded = encode_device_pairing_response_capsule(&response).expect("encode response");
        assert_eq!(encoded.last(), Some(&b'\n'));
        let json = as_json(&encoded);
        assert_eq!(
            json["schema_version"],
            DEVICE_PAIRING_RESPONSE_CAPSULE_SCHEMA
        );
        assert_eq!(json["status"], PAIRING_STATUS);
        assert_eq!(json["warning"], DEVICE_PAIRING_RESPONSE_CAPSULE_WARNING);

        let decoded = decode_device_pairing_response_capsule(&encoded).expect("decode response");
        assert_eq!(decoded.metadata(), response.metadata());
        assert_eq!(decoded.public_events(), response.public_events());

        let mut substituted = as_json(&encoded);
        substituted["metadata"]["device_key_id"] = serde_json::Value::String("00".repeat(32));
        let error =
            decode_device_pairing_response_capsule(&serde_json::to_vec(&substituted).unwrap())
                .err()
                .expect("existing response parser must reject substituted metadata");
        assert_eq!(
            error,
            PairingCapsuleError::ResponseEngineRejected(ClientError::PairingResponseRejected)
        );
    }

    #[test]
    fn android_contextual_bounds_refuse_without_truncation() {
        let admitted = VerifiedPublicContinuityCapsule {
            identity_id: Digest32::new([0; 32]),
            events: vec![vec![1]; ANDROID_MAX_INITIAL_CONTINUITY_EVENTS],
            decoded_byte_length: ANDROID_MAX_INITIAL_CONTINUITY_BYTES,
        };
        enforce_android_initial_continuity_bounds(&admitted).expect("exact Android bounds");
        let too_many = VerifiedPublicContinuityCapsule {
            identity_id: admitted.identity_id,
            events: vec![vec![1]; ANDROID_MAX_INITIAL_CONTINUITY_EVENTS + 1],
            decoded_byte_length: 1,
        };
        assert_eq!(
            enforce_android_initial_continuity_bounds(&too_many).expect_err("event cap"),
            PairingCapsuleError::AndroidInitialEventCountRejected
        );
        let too_large = VerifiedPublicContinuityCapsule {
            identity_id: admitted.identity_id,
            events: vec![vec![1]],
            decoded_byte_length: ANDROID_MAX_INITIAL_CONTINUITY_BYTES + 1,
        };
        assert_eq!(
            enforce_android_initial_continuity_bounds(&too_large).expect_err("byte cap"),
            PairingCapsuleError::AndroidInitialDecodedBytesRejected
        );
        enforce_android_pairing_completion_event_bound(127, 128)
            .expect("pending plus response under engine pre-dedup cap");
        assert_eq!(
            enforce_android_pairing_completion_event_bound(127, 130).expect_err("combined cap"),
            PairingCapsuleError::AndroidPairingEventCountRejected
        );
    }
}
