use std::{cmp::Ordering, collections::BTreeSet};

use ed25519_dalek::{Signature, VerifyingKey};
use minicbor::Encoder;
use sha2::{Digest, Sha256};

use crate::cbor::{
    Budget, CborError, DispatchLocation, ErrorKind, Limits, Value, array_index_path_at_offset,
    canonical_key_cmp, decode_canonical_with_budget, decode_dispatch_version, encode_canonical,
    map_get_u64,
};
use crate::model::{
    AlgorithmSubresult, AuthorityDimension, AuthorityState, ComputedIdentifiers,
    CryptographyDimension, CryptographyState, DeclaredVersions, DelegatedSigningKeyProjection,
    DelegationProjection, DeviceEventAuthority, Digest32, DigestSubresult, Disposition,
    EventInViewRequest, EvidenceSummary, EvidenceViewId, ExtensionRef, FixtureInputSubject,
    GenesisProjection, IdentifierSubresult, ObservationDimension, ObservationState,
    PreservedUnsupportedSubject, PrimaryVerdict, Projection, RawEventInput, Reason, ReasonCode,
    ReconstructedState, RejectedSubject, RootSigningKeyProjection, SemanticsDimension,
    SemanticsState, SignatureSubresult, SignerHeads, StateDimension, StateProjection,
    SubjectReference, SyntaxDimension, SyntaxState, TypedReference, VerificationContext,
    VerificationOperation, VerificationResult, VersionedIdentifier, WireVersion,
};

pub const SIGNATURE_DOMAIN: &[u8] = b"ion:event:signature:v0\0";
pub const EVENT_ID_DOMAIN: &[u8] = b"ion:event:id:v0\0";
pub const IDENTITY_ID_DOMAIN: &[u8] = b"ion:identity:id:v0\0";
pub const KEY_FINGERPRINT_DOMAIN: &[u8] = b"ion:key:fingerprint:v0\0";
pub const KEY_ID_DOMAIN: &[u8] = b"ion:key:id:v0\0";
pub const EVIDENCE_VIEW_ID_DOMAIN: &[u8] = b"ion:conformance:evidence-view:v0\0";
/// Hard Preview 0 object-count limit for one Gate 1 request.
pub const GATE1_MAX_INPUT_OBJECTS: usize = 1_024;
/// Hard Preview 0 aggregate encoded-byte limit for one Gate 1 request.
pub const GATE1_MAX_INPUT_BYTES: u64 = 16_777_216;

const MAX_EVENT_BYTES: usize = 65_536;
const MAX_PAYLOAD_BYTES: usize = 61_440;
const MAX_BODY_BYTES: usize = 32_768;
const MAX_EXTENSION_BYTES: usize = 8_192;
const MAX_SAFE_UINT: u64 = 9_007_199_254_740_991;
const PROTECTED_ED25519: &[u8] = &[0xa1, 0x01, 0x27];
const COSE_KEY_PREFIX: &[u8] = &[0xa4, 0x01, 0x01, 0x03, 0x27, 0x20, 0x06, 0x21, 0x58, 0x20];
const ED25519_ORDER_LE: [u8; 32] = [
    0xed, 0xd3, 0xf5, 0x5c, 0x1a, 0x63, 0x12, 0x58, 0xd6, 0x9c, 0xf7, 0xa2, 0xde, 0xf9, 0xde, 0x14,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x10,
];

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct RequestFootprint {
    object_count: usize,
    aggregate_bytes: u64,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum RequestBound {
    ObjectCount,
    AggregateBytes,
}

fn preflight_event_inputs(inputs: &[RawEventInput<'_>]) -> Result<RequestFootprint, RequestBound> {
    if inputs.len() > GATE1_MAX_INPUT_OBJECTS {
        return Err(RequestBound::ObjectCount);
    }

    let mut aggregate_bytes = 0_u64;
    for input in inputs {
        let byte_length =
            u64::try_from(input.bytes().len()).map_err(|_| RequestBound::AggregateBytes)?;
        aggregate_bytes = aggregate_bytes
            .checked_add(byte_length)
            .ok_or(RequestBound::AggregateBytes)?;
        if aggregate_bytes > GATE1_MAX_INPUT_BYTES {
            return Err(RequestBound::AggregateBytes);
        }
    }

    Ok(RequestFootprint {
        object_count: inputs.len(),
        aggregate_bytes,
    })
}

fn has_duplicate_input_labels(inputs: &[RawEventInput<'_>]) -> bool {
    let mut labels = BTreeSet::new();
    inputs
        .iter()
        .any(|input| !labels.insert(input.label().as_str()))
}

#[derive(Clone, Debug)]
struct Envelope<'a> {
    algorithm: i128,
    payload_bytes: &'a [u8],
    signature: [u8; 64],
}

#[derive(Clone, Debug)]
struct ExtensionData<'a> {
    id: &'a str,
    major: u16,
    minor: u16,
}

impl ExtensionData<'_> {
    fn to_public(&self) -> ExtensionRef {
        ExtensionRef {
            id: self.id.to_owned(),
            major: self.major,
            minor: self.minor,
        }
    }
}

#[derive(Clone, Debug)]
struct Payload<'a> {
    profile_id: &'a str,
    profile_major: u16,
    profile_minor: u16,
    event_kind: &'a str,
    issuer_identity: Option<Digest32>,
    signing_key_ref: Option<Digest32>,
    signer_sequence: u64,
    signer_previous: Option<Digest32>,
    scope: Option<Digest32>,
    capability_proofs_len: usize,
    set_semantics_invalid: bool,
    body: Value<'a>,
    critical_extensions: Vec<ExtensionData<'a>>,
    optional_extensions: Vec<ExtensionData<'a>>,
}

#[derive(Clone, Debug)]
struct DelegationBody {
    device_public_key: [u8; 32],
    permitted_kinds: Vec<String>,
    expires_at_ms: Option<u64>,
}

#[derive(Clone, Debug)]
struct Failure {
    code: ReasonCode,
    path: String,
}

impl Failure {
    fn new(code: ReasonCode, path: impl Into<String>) -> Self {
        Self {
            code,
            path: path.into(),
        }
    }
}

fn sha256(parts: &[&[u8]]) -> Digest32 {
    let mut hasher = Sha256::new();
    for part in parts {
        hasher.update(part);
    }
    Digest32::new(hasher.finalize().into())
}

fn hash_event_id(complete_event_bytes: &[u8]) -> Digest32 {
    sha256(&[EVENT_ID_DOMAIN, complete_event_bytes])
}

fn derive_evidence_view_id<'a>(
    input_bytes: impl IntoIterator<Item = &'a [u8]>,
) -> Option<EvidenceViewId> {
    let mut records = Vec::new();
    for bytes in input_bytes {
        let byte_length = u64::try_from(bytes.len()).ok()?;
        records.push((sha256(&[bytes]), byte_length));
    }
    let input_count = u32::try_from(records.len()).ok()?;
    records.sort_by(|left, right| (left.0, left.1).cmp(&(right.0, right.1)));

    let mut hasher = Sha256::new();
    hasher.update(EVIDENCE_VIEW_ID_DOMAIN);
    hasher.update(input_count.to_be_bytes());
    for (digest, byte_length) in records {
        hasher.update(byte_length.to_be_bytes());
        hasher.update(digest.as_bytes());
    }
    Some(EvidenceViewId::new(Digest32::new(hasher.finalize().into())))
}

/// Derives ADR 0010's order-independent, multiplicity-preserving identity.
///
/// The Gate 1 object-count and aggregate-byte limits are enforced before this
/// helper hashes any input. [`verify_event_in_view`] independently repeats that
/// admission-before-hashing order when it checks the declared value.
pub fn evidence_view_id_from_inputs(inputs: &[RawEventInput<'_>]) -> Option<EvidenceViewId> {
    preflight_event_inputs(inputs).ok()?;
    derive_evidence_view_id(inputs.iter().map(|input| input.bytes()))
}

/// Returns an Ion EventId only when the bytes cross the generic supported-v0
/// structural and deterministic threshold. Signature and later semantics do not
/// affect availability; malformed and unsupported-wire inputs return `None`.
pub fn event_id_from_complete_bytes(complete_event_bytes: &[u8]) -> Option<Digest32> {
    if complete_event_bytes.len() > MAX_EVENT_BYTES {
        return None;
    }
    let evidence_view_id = derive_evidence_view_id(std::iter::once(complete_event_bytes))?;
    verify_event(
        complete_event_bytes,
        &VerificationContext::default(),
        evidence_view_id,
    )
    .event_id
}

pub fn identity_id_from_genesis(genesis_event_id: Digest32) -> Digest32 {
    sha256(&[IDENTITY_ID_DOMAIN, genesis_event_id.as_bytes()])
}

fn descriptor_bytes(public_key: &[u8; 32]) -> [u8; 42] {
    let mut bytes = [0_u8; 42];
    bytes[..COSE_KEY_PREFIX.len()].copy_from_slice(COSE_KEY_PREFIX);
    bytes[COSE_KEY_PREFIX.len()..].copy_from_slice(public_key);
    bytes
}

pub fn key_fingerprint(public_key: &[u8; 32]) -> Digest32 {
    sha256(&[KEY_FINGERPRINT_DOMAIN, &descriptor_bytes(public_key)])
}

pub fn key_id(identity_id: Digest32, public_key: &[u8; 32]) -> Digest32 {
    let fingerprint = key_fingerprint(public_key);
    sha256(&[
        KEY_ID_DOMAIN,
        identity_id.as_bytes(),
        fingerprint.as_bytes(),
    ])
}

pub fn signature_structure(payload_bytes: &[u8]) -> Vec<u8> {
    let mut encoder = Encoder::new(Vec::new());
    encoder.array(4).expect("Vec writes are infallible");
    encoder
        .str("Signature1")
        .expect("Vec writes are infallible");
    encoder
        .bytes(PROTECTED_ED25519)
        .expect("Vec writes are infallible");
    encoder
        .bytes(SIGNATURE_DOMAIN)
        .expect("Vec writes are infallible");
    encoder
        .bytes(payload_bytes)
        .expect("Vec writes are infallible");
    encoder.into_writer()
}

fn safe_input_label(context: &VerificationContext) -> String {
    let label = context.input_label.as_deref().unwrap_or("input");
    let valid = !label.is_empty()
        && label.len() <= 128
        && label.as_bytes()[0].is_ascii_alphanumeric()
        && label
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'_' | b'/' | b'-'));
    if valid {
        label.to_owned()
    } else {
        "input".to_owned()
    }
}

fn result_subject(context: &VerificationContext, event_id: Option<Digest32>) -> SubjectReference {
    event_id.map_or_else(
        || {
            SubjectReference::FixtureInput(FixtureInputSubject {
                fixture_input_label: safe_input_label(context),
            })
        },
        |event_id| SubjectReference::Typed(TypedReference::event_id(event_id)),
    )
}

fn reason_subject(context: &VerificationContext) -> Option<SubjectReference> {
    Some(result_subject(context, None))
}

fn subject_sort_key(subject: Option<&SubjectReference>) -> String {
    match subject {
        None => String::new(),
        Some(SubjectReference::FixtureInput(subject)) => {
            format!("fixture_input_label:{}", subject.fixture_input_label)
        }
        Some(SubjectReference::VerificationRequest(subject)) => format!(
            "verification_request_label:{}",
            subject.verification_request_label
        ),
        Some(SubjectReference::Typed(reference)) => {
            format!("{}:{}", reference.reference_type.as_str(), reference.digest)
        }
    }
}

fn normalize_reasons(reasons: &mut Vec<Reason>) {
    reasons.sort_by(|left, right| {
        (
            left.code.as_str(),
            subject_sort_key(left.subject.as_ref()),
            left.path.as_deref().unwrap_or(""),
        )
            .cmp(&(
                right.code.as_str(),
                subject_sort_key(right.subject.as_ref()),
                right.path.as_deref().unwrap_or(""),
            ))
    });
    reasons.dedup();
}

fn versioned(extension: &ExtensionRef) -> VersionedIdentifier {
    VersionedIdentifier {
        id: extension.id.clone(),
        major: extension.major,
        minor: extension.minor,
    }
}

fn normalized_versions(
    extensions: impl IntoIterator<Item = ExtensionRef>,
) -> Vec<VersionedIdentifier> {
    let mut versions: Vec<_> = extensions
        .into_iter()
        .map(|extension| versioned(&extension))
        .collect();
    versions.sort_by(|left, right| {
        (&left.id, left.major, left.minor).cmp(&(&right.id, right.major, right.minor))
    });
    versions.dedup();
    versions
}

fn with_declared_profile(
    mut report: VerificationResult,
    payload: &Payload<'_>,
) -> VerificationResult {
    let declared = declared_profile(payload);
    report.protocol_version.profiles = vec![declared.clone()];
    if report.semantics.state != SemanticsState::NotEvaluated {
        report.semantics.profile = Some(declared);
    }
    report
}

fn with_declared_profile_only(
    mut report: VerificationResult,
    payload: &Payload<'_>,
) -> VerificationResult {
    report.protocol_version.profiles = vec![declared_profile(payload)];
    report.semantics.profile = None;
    report
}

fn declared_profile(payload: &Payload<'_>) -> VersionedIdentifier {
    VersionedIdentifier {
        id: payload.profile_id.to_owned(),
        major: payload.profile_major,
        minor: payload.profile_minor,
    }
}

fn declared_profile_from_payload_bytes(payload_bytes: &[u8]) -> Option<VersionedIdentifier> {
    let mut budget = Budget::default();
    let value =
        decode_canonical_with_budget(payload_bytes, 2, Limits::payload(), &mut budget).ok()?;
    let pairs = value.as_map()?;
    let profile = map_get_u64(pairs, 1)?.as_array()?;
    if profile.len() != 3 {
        return None;
    }
    let id = profile[0].as_text()?;
    if !valid_identifier(id, 96) {
        return None;
    }
    Some(VersionedIdentifier {
        id: id.to_owned(),
        major: u16::try_from(profile[1].as_u64()?).ok()?,
        minor: u16::try_from(profile[2].as_u64()?).ok()?,
    })
}

#[allow(clippy::too_many_arguments)]
fn schema_state_projection(
    context: &VerificationContext,
    subject: &SubjectReference,
    event_id: Option<Digest32>,
    primary_verdict: PrimaryVerdict,
    disposition: Disposition,
    reconstructed_state: ReconstructedState,
    preserved_optional_extensions: &[VersionedIdentifier],
    projection: Option<&Projection>,
) -> StateProjection {
    let mut state = StateProjection::default();
    if reconstructed_state == ReconstructedState::NotEvaluated {
        return state;
    }
    if let (Some(event_id), Some(projection)) = (event_id, projection) {
        state.accepted_event_ids.push(event_id);
        match projection {
            Projection::IdentityGenesis(genesis) => {
                state.identity_id = Some(genesis.identity_id);
                state.genesis_event_id = Some(genesis.genesis_event_id);
                state.root_signing_keys.push(RootSigningKeyProjection {
                    key_id: genesis.root_key_id,
                    key_fingerprint: genesis.root_key_fingerprint,
                    canonical_descriptor_hex: hex::encode(descriptor_bytes(
                        &genesis.root_public_key,
                    )),
                    genesis_event_id: genesis.genesis_event_id,
                    head_event_ids: vec![genesis.genesis_event_id],
                });
                state.known_signer_heads.push(SignerHeads {
                    key_id: genesis.root_key_id,
                    head_event_ids: vec![genesis.genesis_event_id],
                });
            }
            Projection::KeyDelegation(delegation) => {
                let signer = context
                    .signer
                    .expect("a verified delegation retains its settled root signer");
                let predecessor = context
                    .predecessor
                    .expect("a verified delegation retains its settled genesis predecessor");
                state.accepted_event_ids.push(predecessor.event_id);
                state.accepted_event_ids.sort();
                state.accepted_event_ids.dedup();
                state.identity_id = Some(delegation.identity_id);
                state.genesis_event_id = Some(predecessor.event_id);
                state.root_signing_keys.push(RootSigningKeyProjection {
                    key_id: signer.key_id,
                    key_fingerprint: key_fingerprint(&signer.public_key),
                    canonical_descriptor_hex: hex::encode(descriptor_bytes(&signer.public_key)),
                    genesis_event_id: predecessor.event_id,
                    head_event_ids: vec![delegation.delegation_event_id],
                });
                state
                    .delegated_signing_keys
                    .push(DelegatedSigningKeyProjection {
                        key_id: delegation.device_key_id,
                        key_fingerprint: key_fingerprint(&delegation.device_public_key),
                        canonical_descriptor_hex: hex::encode(descriptor_bytes(
                            &delegation.device_public_key,
                        )),
                        permitted_event_kinds: delegation.permitted_event_kinds.clone(),
                        scope: delegation.scope,
                        expires_at_ms: delegation.expires_at_ms,
                        parent_root_key_id: delegation.parent_root_key_id,
                        delegation_event_id: delegation.delegation_event_id,
                        device_event_authority: DeviceEventAuthority::NotEvaluated,
                    });
                state.known_signer_heads.push(SignerHeads {
                    key_id: delegation.parent_root_key_id,
                    head_event_ids: vec![delegation.delegation_event_id],
                });
            }
        }
    } else if event_id.is_some()
        && disposition == Disposition::Reject
        && !matches!(
            primary_verdict,
            PrimaryVerdict::InvalidSignature | PrimaryVerdict::IdentifierMismatch
        )
    {
        state.rejected_subjects.push(RejectedSubject {
            subject: subject.clone(),
            primary_verdict,
        });
    } else if event_id.is_some()
        && matches!(
            disposition,
            Disposition::PreserveWithoutSemanticClaim | Disposition::RejectUnsupported
        )
    {
        state
            .preserved_unsupported_subjects
            .push(PreservedUnsupportedSubject {
                subject: subject.clone(),
                profiles: Vec::new(),
                extensions: preserved_optional_extensions.to_vec(),
            });
    }
    state
}

fn continuation_context(projection: Option<&Projection>) -> Option<VerificationContext> {
    let Some(Projection::IdentityGenesis(genesis)) = projection else {
        return None;
    };
    Some(VerificationContext {
        signer: Some(crate::model::ResolvedSigner {
            identity_id: genesis.identity_id,
            key_id: genesis.root_key_id,
            public_key: genesis.root_public_key,
        }),
        predecessor: Some(crate::model::Predecessor {
            event_id: genesis.genesis_event_id,
            identity_id: genesis.identity_id,
            key_id: genesis.root_key_id,
            signer_sequence: 0,
        }),
        input_label: None,
        evidence_view_id: None,
    })
}

fn supplied_references(context: &VerificationContext) -> Vec<TypedReference> {
    let mut supplied = Vec::new();
    if let Some(predecessor) = context.predecessor {
        supplied.push(TypedReference::event_id(predecessor.event_id));
    }
    if let Some(signer) = context.signer {
        supplied.push(TypedReference::key_id(signer.key_id));
    }
    supplied.sort_by(|left, right| {
        (left.reference_type.as_str(), left.digest)
            .cmp(&(right.reference_type.as_str(), right.digest))
    });
    supplied.dedup();
    supplied
}

fn crypto_dimension(
    event_id: Option<Digest32>,
    state: CryptographyState,
    primary_verdict: PrimaryVerdict,
    primary_reason_code: ReasonCode,
) -> CryptographyDimension {
    let identifier_state = if event_id.is_some() {
        CryptographyState::Valid
    } else {
        CryptographyState::NotEvaluated
    };
    let algorithm_forbidden = primary_reason_code == ReasonCode::CryptoAlgorithmForbidden;
    let (algorithm_state, signature_state, cose_algorithm) = if algorithm_forbidden {
        (
            CryptographyState::Invalid,
            CryptographyState::NotEvaluated,
            None,
        )
    } else if primary_verdict == PrimaryVerdict::InvalidSignature {
        (
            CryptographyState::Valid,
            CryptographyState::Invalid,
            Some(-8),
        )
    } else if state == CryptographyState::Valid {
        (CryptographyState::Valid, CryptographyState::Valid, Some(-8))
    } else if event_id.is_some() {
        (
            CryptographyState::Valid,
            CryptographyState::NotEvaluated,
            Some(-8),
        )
    } else {
        (
            CryptographyState::NotEvaluated,
            CryptographyState::NotEvaluated,
            None,
        )
    };
    CryptographyDimension {
        state,
        identifier: IdentifierSubresult {
            state: identifier_state,
            claimed: None,
            computed: event_id
                .map(|event_id| SubjectReference::Typed(TypedReference::event_id(event_id))),
        },
        digest: DigestSubresult {
            state: CryptographyState::NotEvaluated,
            claimed: None,
            computed: None,
        },
        algorithm: AlgorithmSubresult {
            state: algorithm_state,
            cose_algorithm,
        },
        signature: SignatureSubresult {
            state: signature_state,
        },
    }
}

#[allow(clippy::too_many_arguments)]
fn result(
    context: &VerificationContext,
    event_id: Option<Digest32>,
    primary_verdict: PrimaryVerdict,
    primary_reason_code: ReasonCode,
    mut reasons: Vec<Reason>,
    syntax: SyntaxState,
    cryptography: CryptographyState,
    semantics: SemanticsState,
    observation: ObservationState,
    authority: AuthorityState,
    state: ReconstructedState,
    disposition: Disposition,
    preserved_optional_extensions: Vec<ExtensionRef>,
    projection: Option<Projection>,
) -> VerificationResult {
    let subject = result_subject(context, event_id);
    let preserved_optional_extensions =
        if cryptography == CryptographyState::Valid && semantics != SemanticsState::NotEvaluated {
            normalized_versions(preserved_optional_extensions)
        } else {
            Vec::new()
        };
    for index in 0..preserved_optional_extensions.len() {
        let path = format!("payload.optional_extensions/{index}");
        reasons.push(Reason::new(
            ReasonCode::SemanticsOptionalExtensionPreserved,
            Some(subject.clone()),
            Some(&path),
        ));
    }
    for reason in &mut reasons {
        reason.subject = Some(subject.clone());
    }
    if !reasons
        .iter()
        .any(|reason| reason.code == primary_reason_code)
    {
        reasons.push(Reason::new(
            primary_reason_code,
            Some(subject.clone()),
            None,
        ));
    }
    normalize_reasons(&mut reasons);
    let core_profile = VersionedIdentifier {
        id: "ion.core".to_owned(),
        major: 0,
        minor: 0,
    };
    let state_projection = schema_state_projection(
        context,
        &subject,
        event_id,
        primary_verdict,
        disposition,
        state,
        &preserved_optional_extensions,
        projection.as_ref(),
    );
    let continuation_context = continuation_context(projection.as_ref());
    let (identity_id, key_id_value, fingerprint) = match projection.as_ref() {
        Some(Projection::IdentityGenesis(genesis)) => (
            Some(genesis.identity_id),
            Some(genesis.root_key_id),
            Some(genesis.root_key_fingerprint),
        ),
        Some(Projection::KeyDelegation(delegation)) => (
            Some(delegation.identity_id),
            Some(delegation.device_key_id),
            Some(key_fingerprint(&delegation.device_public_key)),
        ),
        None => (None, None, None),
    };
    let operation_limitations = vec![
        "completeness_not_globally_provable".to_owned(),
        "device_event_authority_outside_gate1_minimum".to_owned(),
    ];
    VerificationResult {
        schema_version: "0.0.1-dev",
        taxonomy_version: "0.0.1-dev",
        verification_operation: VerificationOperation::VerifyEvent,
        subject,
        protocol_version: DeclaredVersions {
            wire: Some(WireVersion { major: 0, minor: 0 }),
            profiles: if event_id.is_some() {
                vec![core_profile.clone()]
            } else {
                Vec::new()
            },
        },
        computed_identifiers: ComputedIdentifiers {
            event_id,
            identity_id,
            key_id: key_id_value,
            key_fingerprint: fingerprint,
            blob_digest: None,
        },
        event_id,
        primary_verdict,
        primary_reason_code,
        reasons,
        syntax: SyntaxDimension { state: syntax },
        cryptography: crypto_dimension(
            event_id,
            cryptography,
            primary_verdict,
            primary_reason_code,
        ),
        semantics: SemanticsDimension {
            state: semantics,
            profile: (event_id.is_some() && semantics != SemanticsState::NotEvaluated)
                .then_some(core_profile),
            unsupported_profiles: Vec::new(),
            preserved_optional_extensions,
            rejected_critical_extensions: Vec::new(),
        },
        observation: ObservationDimension {
            state: observation,
            policy_reference: None,
            accepted_evidence_ids: Vec::new(),
            rejected_evidence_ids: Vec::new(),
        },
        authority: AuthorityDimension {
            state: authority,
            scope: None,
        },
        state: StateDimension {
            state,
            projection: state_projection,
        },
        disposition,
        evidence: EvidenceSummary {
            evidence_view_id: context
                .evidence_view_id
                .expect("public verification entry points bind an EvidenceViewId"),
            supplied_reference_ids: supplied_references(context),
            missing_reference_ids: Vec::new(),
            unverified_reference_ids: Vec::new(),
            complete_for_requested_operation: matches!(
                (primary_verdict, state),
                (
                    verdict,
                    ReconstructedState::NotEvaluated
                        | ReconstructedState::Reconstructed
                        | ReconstructedState::Conflicting
                ) if !matches!(verdict, PrimaryVerdict::Unverified | PrimaryVerdict::Unobserved)
            ),
        },
        operation_limitations,
        projection,
        continuation_context,
        role_conformance_evidence_eligible: false,
    }
}

fn malformed_result(
    context: &VerificationContext,
    code: ReasonCode,
    path: &str,
    wire: Option<WireVersion>,
) -> VerificationResult {
    let noncanonical = code == ReasonCode::SyntaxNoncanonicalEncoding;
    let mut report = result(
        context,
        None,
        if noncanonical {
            PrimaryVerdict::Noncanonical
        } else {
            PrimaryVerdict::Malformed
        },
        code,
        vec![Reason::new(code, reason_subject(context), Some(path))],
        if noncanonical {
            SyntaxState::Noncanonical
        } else {
            SyntaxState::Malformed
        },
        CryptographyState::NotEvaluated,
        SemanticsState::NotEvaluated,
        ObservationState::NotEvaluated,
        AuthorityState::NotEvaluated,
        ReconstructedState::NotEvaluated,
        Disposition::Reject,
        Vec::new(),
        None,
    );
    report.protocol_version.wire = wire;
    report
}

fn cbor_reason(error: &CborError) -> ReasonCode {
    match error.kind {
        ErrorKind::BoundExceeded => ReasonCode::SyntaxBoundExceeded,
        ErrorKind::DecodeFailed => ReasonCode::SyntaxDecodeFailed,
        ErrorKind::DuplicateField => ReasonCode::SyntaxDuplicateField,
        ErrorKind::FieldTypeInvalid => ReasonCode::SyntaxFieldTypeInvalid,
        ErrorKind::RequiredFieldMissing => ReasonCode::SyntaxRequiredFieldMissing,
        ErrorKind::TrailingData => ReasonCode::SyntaxTrailingData,
        ErrorKind::NonCanonical => ReasonCode::SyntaxNoncanonicalEncoding,
    }
}

fn syntax_failure(context: &VerificationContext, failure: Failure) -> VerificationResult {
    let disclose_declarations = failure.code == ReasonCode::SyntaxNoncanonicalEncoding;
    malformed_result(
        context,
        failure.code,
        if disclose_declarations {
            "event"
        } else {
            &failure.path
        },
        disclose_declarations.then_some(WireVersion { major: 0, minor: 0 }),
    )
}

fn digest32(value: &Value<'_>, path: &'static str) -> Result<Digest32, Failure> {
    let bytes = value
        .as_bytes()
        .ok_or_else(|| Failure::new(ReasonCode::SyntaxFieldTypeInvalid, path))?;
    let bytes = <[u8; 32]>::try_from(bytes)
        .map_err(|_| Failure::new(ReasonCode::SyntaxFieldTypeInvalid, path))?;
    Ok(Digest32::new(bytes))
}

fn optional_digest32(value: &Value<'_>, path: &'static str) -> Result<Option<Digest32>, Failure> {
    if matches!(value, Value::Null) {
        Ok(None)
    } else {
        digest32(value, path).map(Some)
    }
}

fn exact_u16(value: &Value<'_>, path: &str) -> Result<u16, Failure> {
    value
        .as_u64()
        .and_then(|value| u16::try_from(value).ok())
        .ok_or_else(|| Failure::new(ReasonCode::SyntaxFieldTypeInvalid, path))
}

fn safe_uint(value: &Value<'_>, path: &'static str) -> Result<u64, Failure> {
    let value = value
        .as_u64()
        .ok_or_else(|| Failure::new(ReasonCode::SyntaxFieldTypeInvalid, path))?;
    if value > MAX_SAFE_UINT {
        return Err(Failure::new(ReasonCode::SyntaxBoundExceeded, path));
    }
    Ok(value)
}

fn valid_identifier(value: &str, max: usize) -> bool {
    let bytes = value.as_bytes();
    if !(3..=max).contains(&bytes.len()) || !bytes.is_ascii() {
        return false;
    }
    let mut segments = bytes.split(|byte| *byte == b'.');
    let Some(first) = segments.next() else {
        return false;
    };
    if first.is_empty()
        || !first[0].is_ascii_lowercase()
        || first[1..]
            .iter()
            .any(|byte| !(byte.is_ascii_lowercase() || byte.is_ascii_digit()))
    {
        return false;
    }
    let mut rest_count = 0_usize;
    for segment in segments {
        rest_count += 1;
        if segment.is_empty()
            || !segment[0].is_ascii_lowercase()
            || segment[1..]
                .iter()
                .any(|byte| !(byte.is_ascii_lowercase() || byte.is_ascii_digit() || *byte == b'-'))
        {
            return false;
        }
    }
    rest_count > 0
}

fn exact_payload_map<'a>(value: &'a Value<'a>) -> Result<&'a [(Value<'a>, Value<'a>)], Failure> {
    let pairs = value
        .as_map()
        .ok_or_else(|| Failure::new(ReasonCode::SyntaxFieldTypeInvalid, "payload"))?;
    for (key, _) in pairs {
        if key.as_u64().is_none() {
            return Err(Failure::new(
                ReasonCode::SyntaxFieldTypeInvalid,
                "payload.key",
            ));
        }
    }
    Ok(pairs)
}

fn parse_envelope<'a>(
    input: &'a [u8],
    budget: &mut Budget,
) -> Result<(Envelope<'a>, Value<'a>), Failure> {
    let outer = decode_canonical_with_budget(input, 0, Limits::envelope(), budget)
        .map_err(|error| Failure::new(cbor_reason(&error), "event"))?;
    let Value::Tag(18, tagged) = outer else {
        return Err(Failure::new(
            ReasonCode::SyntaxFieldTypeInvalid,
            "event.cose_tag",
        ));
    };
    let items = tagged
        .as_array()
        .ok_or_else(|| Failure::new(ReasonCode::SyntaxFieldTypeInvalid, "event.cose_sign1"))?;
    if items.len() != 4 {
        return Err(Failure::new(
            ReasonCode::SyntaxFieldTypeInvalid,
            "event.cose_sign1",
        ));
    }
    let protected_bytes = items[0]
        .as_bytes()
        .ok_or_else(|| Failure::new(ReasonCode::SyntaxFieldTypeInvalid, "event.protected"))?;
    let unprotected = items[1]
        .as_map()
        .ok_or_else(|| Failure::new(ReasonCode::SyntaxFieldTypeInvalid, "event.unprotected"))?;
    if !unprotected.is_empty() {
        return Err(Failure::new(
            ReasonCode::SyntaxFieldTypeInvalid,
            "event.unprotected",
        ));
    }
    let payload_bytes = items[2]
        .as_bytes()
        .ok_or_else(|| Failure::new(ReasonCode::SyntaxFieldTypeInvalid, "event.payload"))?;
    if payload_bytes.is_empty() || payload_bytes.len() > MAX_PAYLOAD_BYTES {
        return Err(Failure::new(
            ReasonCode::SyntaxBoundExceeded,
            "event.payload",
        ));
    }
    let signature = items[3]
        .as_bytes()
        .ok_or_else(|| Failure::new(ReasonCode::SyntaxFieldTypeInvalid, "event.signature"))?;
    let signature = <[u8; 64]>::try_from(signature)
        .map_err(|_| Failure::new(ReasonCode::SyntaxFieldTypeInvalid, "event.signature"))?;

    let protected = decode_canonical_with_budget(protected_bytes, 2, Limits::payload(), budget)
        .map_err(|error| Failure::new(cbor_reason(&error), "event.protected"))?;
    let protected = protected
        .as_map()
        .ok_or_else(|| Failure::new(ReasonCode::SyntaxFieldTypeInvalid, "event.protected"))?;
    let Some((_, algorithm_value)) = protected.iter().find(|(key, _)| key.as_u64() == Some(1))
    else {
        return Err(Failure::new(
            ReasonCode::SyntaxRequiredFieldMissing,
            "event.protected.alg",
        ));
    };
    if protected.len() != 1 {
        return Err(Failure::new(
            ReasonCode::SyntaxFieldTypeInvalid,
            "event.protected",
        ));
    }
    let algorithm = match algorithm_value {
        Value::Unsigned(value) => i128::from(*value),
        Value::Negative(encoded) => -1_i128 - i128::from(*encoded),
        _ => {
            return Err(Failure::new(
                ReasonCode::SyntaxFieldTypeInvalid,
                "event.protected.alg",
            ));
        }
    };

    let payload = decode_canonical_with_budget(payload_bytes, 2, Limits::payload(), budget)
        .map_err(|error| Failure::new(cbor_reason(&error), "payload"))?;

    Ok((
        Envelope {
            algorithm,
            payload_bytes,
            signature,
        },
        payload,
    ))
}

fn validate_ion_map_keys(value: &Value<'_>) -> Result<(), Failure> {
    match value {
        Value::Array(values) => {
            for value in values {
                validate_ion_map_keys(value)?;
            }
        }
        Value::Map(pairs) => {
            for (key, value) in pairs {
                if !matches!(
                    key,
                    Value::Unsigned(_) | Value::Negative(_) | Value::Bytes(_) | Value::Text(_)
                ) {
                    return Err(Failure::new(
                        ReasonCode::SyntaxFieldTypeInvalid,
                        "payload.embedded.map_key",
                    ));
                }
                validate_ion_map_keys(value)?;
            }
        }
        Value::Tag(_, _) => {
            return Err(Failure::new(
                ReasonCode::SyntaxFieldTypeInvalid,
                "payload.embedded.tag",
            ));
        }
        _ => {}
    }
    Ok(())
}

fn values_are_strictly_sorted(values: &[Value<'_>]) -> bool {
    values
        .windows(2)
        .all(|pair| canonical_key_cmp(&pair[0], &pair[1]) == Ordering::Less)
}

fn validate_relationships(value: &Value<'_>) -> Result<bool, Failure> {
    let relationships = value
        .as_array()
        .ok_or_else(|| Failure::new(ReasonCode::SyntaxFieldTypeInvalid, "payload.relationships"))?;
    if relationships.len() > 32 {
        return Err(Failure::new(
            ReasonCode::SyntaxBoundExceeded,
            "payload.relationships",
        ));
    }
    for relationship in relationships {
        let fields = relationship.as_array().ok_or_else(|| {
            Failure::new(
                ReasonCode::SyntaxFieldTypeInvalid,
                "payload.relationships[]",
            )
        })?;
        if fields.len() != 3 {
            return Err(Failure::new(
                ReasonCode::SyntaxFieldTypeInvalid,
                "payload.relationships[]",
            ));
        }
        let kind = fields[0].as_text().ok_or_else(|| {
            Failure::new(
                ReasonCode::SyntaxFieldTypeInvalid,
                "payload.relationships[].kind",
            )
        })?;
        if !valid_identifier(kind, 64) {
            return Err(Failure::new(
                ReasonCode::SyntaxFieldTypeInvalid,
                "payload.relationships[].kind",
            ));
        }
        if !matches!(fields[1].as_u64(), Some(0..=3)) {
            return Err(Failure::new(
                ReasonCode::SyntaxFieldTypeInvalid,
                "payload.relationships[].target_type",
            ));
        }
        digest32(&fields[2], "payload.relationships[].target_digest")?;
    }
    Ok(values_are_strictly_sorted(relationships))
}

fn validate_capabilities(value: &Value<'_>) -> Result<(usize, bool), Failure> {
    let capabilities = value.as_array().ok_or_else(|| {
        Failure::new(
            ReasonCode::SyntaxFieldTypeInvalid,
            "payload.capability_proofs",
        )
    })?;
    if capabilities.len() > 16 {
        return Err(Failure::new(
            ReasonCode::SyntaxBoundExceeded,
            "payload.capability_proofs",
        ));
    }
    for capability in capabilities {
        digest32(capability, "payload.capability_proofs[]")?;
    }
    Ok((capabilities.len(), values_are_strictly_sorted(capabilities)))
}

fn extension_key_bytes(fields: &[Value<'_>]) -> Vec<u8> {
    encode_canonical(&Value::Array(vec![
        fields[0].clone(),
        fields[1].clone(),
        fields[2].clone(),
    ]))
}

fn parse_extensions<'a>(
    value: &'a Value<'a>,
    maximum: usize,
    path: &'static str,
    budget: &mut Budget,
) -> Result<(Vec<ExtensionData<'a>>, bool), Failure> {
    let entries = value
        .as_array()
        .ok_or_else(|| Failure::new(ReasonCode::SyntaxFieldTypeInvalid, path))?;
    if entries.len() > maximum {
        return Err(Failure::new(ReasonCode::SyntaxBoundExceeded, path));
    }
    let mut parsed = Vec::with_capacity(entries.len());
    let mut prior_key: Option<Vec<u8>> = None;
    let mut strictly_sorted = true;
    for (index, entry) in entries.iter().enumerate() {
        let entry_path = format!("{path}/{index}");
        let fields = entry
            .as_array()
            .ok_or_else(|| Failure::new(ReasonCode::SyntaxFieldTypeInvalid, entry_path.clone()))?;
        if fields.len() != 4 {
            return Err(Failure::new(ReasonCode::SyntaxFieldTypeInvalid, entry_path));
        }
        let value_path = format!("{entry_path}/3");
        let id = fields[0].as_text().ok_or_else(|| {
            Failure::new(
                ReasonCode::SyntaxFieldTypeInvalid,
                format!("{entry_path}/0"),
            )
        })?;
        if !valid_identifier(id, 96) {
            return Err(Failure::new(
                ReasonCode::SyntaxFieldTypeInvalid,
                format!("{entry_path}/0"),
            ));
        }
        let major_path = format!("{entry_path}/1");
        let minor_path = format!("{entry_path}/2");
        let major = exact_u16(&fields[1], &major_path)?;
        let minor = exact_u16(&fields[2], &minor_path)?;
        let bytes = fields[3]
            .as_bytes()
            .ok_or_else(|| Failure::new(ReasonCode::SyntaxFieldTypeInvalid, value_path.clone()))?;
        if bytes.is_empty() || bytes.len() > MAX_EXTENSION_BYTES {
            return Err(Failure::new(ReasonCode::SyntaxBoundExceeded, value_path));
        }
        let embedded = decode_canonical_with_budget(bytes, 5, Limits::ion_value(), budget)
            .map_err(|error| Failure::new(cbor_reason(&error), value_path.clone()))?;
        validate_ion_map_keys(&embedded)?;

        let key = extension_key_bytes(fields);
        if let Some(prior) = &prior_key {
            if prior >= &key {
                strictly_sorted = false;
            }
        }
        prior_key = Some(key);
        parsed.push(ExtensionData { id, major, minor });
    }
    Ok((parsed, strictly_sorted))
}

fn parse_supported_payload<'a>(
    value: &'a Value<'a>,
    budget: &mut Budget,
) -> Result<Payload<'a>, Failure> {
    let pairs = exact_payload_map(value)?;
    if pairs.len() < 14 {
        let missing = (0_u64..=13)
            .find(|key| map_get_u64(pairs, *key).is_none())
            .expect("a short 14-field map is missing an integer field");
        return Err(Failure::new(
            ReasonCode::SyntaxRequiredFieldMissing,
            format!("payload/{missing}"),
        ));
    }
    if pairs.len() > 14
        || pairs
            .iter()
            .any(|(key, _)| !matches!(key.as_u64(), Some(0..=13)))
    {
        return Err(Failure::new(ReasonCode::SyntaxFieldTypeInvalid, "payload"));
    }
    let field = |key, path| {
        map_get_u64(pairs, key)
            .ok_or_else(|| Failure::new(ReasonCode::SyntaxRequiredFieldMissing, path))
    };

    let profile = field(1, "payload.profile")?
        .as_array()
        .ok_or_else(|| Failure::new(ReasonCode::SyntaxFieldTypeInvalid, "payload.profile"))?;
    if profile.len() != 3 {
        return Err(Failure::new(
            ReasonCode::SyntaxFieldTypeInvalid,
            "payload.profile",
        ));
    }
    let profile_id = profile[0]
        .as_text()
        .ok_or_else(|| Failure::new(ReasonCode::SyntaxFieldTypeInvalid, "payload.profile.id"))?;
    if !valid_identifier(profile_id, 96) {
        return Err(Failure::new(
            ReasonCode::SyntaxFieldTypeInvalid,
            "payload.profile.id",
        ));
    }
    let profile_major = exact_u16(&profile[1], "payload.profile.major")?;
    let profile_minor = exact_u16(&profile[2], "payload.profile.minor")?;

    let event_kind = field(2, "payload.event_kind")?
        .as_text()
        .ok_or_else(|| Failure::new(ReasonCode::SyntaxFieldTypeInvalid, "payload.event_kind"))?;
    if !valid_identifier(event_kind, 64) {
        return Err(Failure::new(
            ReasonCode::SyntaxFieldTypeInvalid,
            "payload.event_kind",
        ));
    }
    let issuer_identity = optional_digest32(
        field(3, "payload.issuer_identity")?,
        "payload.issuer_identity",
    )?;
    let signing_key_ref = optional_digest32(
        field(4, "payload.signing_key_ref")?,
        "payload.signing_key_ref",
    )?;
    let signer_sequence = safe_uint(
        field(5, "payload.signer_sequence")?,
        "payload.signer_sequence",
    )?;
    let signer_previous = optional_digest32(
        field(6, "payload.signer_previous")?,
        "payload.signer_previous",
    )?;
    let scope = optional_digest32(field(7, "payload.scope")?, "payload.scope")?;
    safe_uint(
        field(8, "payload.authored_at_ms")?,
        "payload.authored_at_ms",
    )?;

    let body_bytes = field(9, "payload.body")?
        .as_bytes()
        .ok_or_else(|| Failure::new(ReasonCode::SyntaxFieldTypeInvalid, "payload.body"))?;
    if body_bytes.is_empty() || body_bytes.len() > MAX_BODY_BYTES {
        return Err(Failure::new(
            ReasonCode::SyntaxBoundExceeded,
            "payload.body",
        ));
    }
    let body = decode_canonical_with_budget(body_bytes, 3, Limits::ion_value(), budget).map_err(
        |error| {
            let mut path = String::from("payload.body");
            if error.kind == ErrorKind::BoundExceeded {
                if let Some(indices) = array_index_path_at_offset(body_bytes, error.offset) {
                    for index in indices {
                        path.push('/');
                        path.push_str(&index.to_string());
                    }
                }
            }
            Failure::new(cbor_reason(&error), path)
        },
    )?;
    validate_ion_map_keys(&body)?;

    let relationships_sorted = validate_relationships(field(10, "payload.relationships")?)?;
    let (capability_proofs_len, capabilities_sorted) =
        validate_capabilities(field(11, "payload.capability_proofs")?)?;
    let (critical_extensions, critical_sorted) = parse_extensions(
        field(12, "payload.critical_extensions")?,
        16,
        "payload.critical_extensions",
        budget,
    )?;
    let (optional_extensions, optional_sorted) = parse_extensions(
        field(13, "payload.optional_extensions")?,
        32,
        "payload.optional_extensions",
        budget,
    )?;
    let cross_array_duplicate = critical_extensions.iter().any(|critical| {
        optional_extensions.iter().any(|optional| {
            optional.id == critical.id
                && optional.major == critical.major
                && optional.minor == critical.minor
        })
    });
    let set_semantics_invalid = !relationships_sorted
        || !capabilities_sorted
        || !critical_sorted
        || !optional_sorted
        || cross_array_duplicate;

    Ok(Payload {
        profile_id,
        profile_major,
        profile_minor,
        event_kind,
        issuer_identity,
        signing_key_ref,
        signer_sequence,
        signer_previous,
        scope,
        capability_proofs_len,
        set_semantics_invalid,
        body,
        critical_extensions,
        optional_extensions,
    })
}

fn parse_key_descriptor(value: &Value<'_>, path: &'static str) -> Result<[u8; 32], Failure> {
    let pairs = value
        .as_map()
        .ok_or_else(|| Failure::new(ReasonCode::SemanticsSchemaInvalid, path))?;
    if pairs.len() != 4 {
        return Err(Failure::new(ReasonCode::SemanticsSchemaInvalid, path));
    }
    let find_signed = |wanted: i64| {
        pairs.iter().find_map(|(key, value)| {
            if key.as_i64() == Some(wanted) {
                Some(value)
            } else {
                None
            }
        })
    };
    if find_signed(1).and_then(Value::as_u64) != Some(1)
        || find_signed(3).and_then(Value::as_i64) != Some(-8)
        || find_signed(-1).and_then(Value::as_u64) != Some(6)
    {
        return Err(Failure::new(ReasonCode::SemanticsSchemaInvalid, path));
    }
    let public_key = find_signed(-2)
        .and_then(Value::as_bytes)
        .and_then(|bytes| <[u8; 32]>::try_from(bytes).ok())
        .ok_or_else(|| Failure::new(ReasonCode::SemanticsSchemaInvalid, path))?;
    if encode_canonical(value) != descriptor_bytes(&public_key) {
        return Err(Failure::new(ReasonCode::SemanticsSchemaInvalid, path));
    }
    Ok(public_key)
}

fn parse_genesis_body(body: &Value<'_>) -> Result<[u8; 32], Failure> {
    let pairs = body.as_map().ok_or_else(|| {
        Failure::new(
            ReasonCode::SemanticsSchemaInvalid,
            "payload.body.identity_genesis",
        )
    })?;
    if pairs.len() != 2
        || pairs
            .iter()
            .any(|(key, _)| !matches!(key.as_u64(), Some(0..=1)))
    {
        return Err(Failure::new(
            ReasonCode::SemanticsSchemaInvalid,
            "payload.body.identity_genesis",
        ));
    }
    let key = map_get_u64(pairs, 0).ok_or_else(|| {
        Failure::new(
            ReasonCode::SemanticsSchemaInvalid,
            "payload.body.identity_genesis.root_key",
        )
    })?;
    let public_key = parse_key_descriptor(key, "payload.body.identity_genesis.root_key")?;
    let nonce = map_get_u64(pairs, 1)
        .and_then(Value::as_bytes)
        .ok_or_else(|| {
            Failure::new(
                ReasonCode::SemanticsSchemaInvalid,
                "payload.body.identity_genesis.nonce",
            )
        })?;
    if nonce.len() != 32 {
        return Err(Failure::new(
            ReasonCode::SemanticsSchemaInvalid,
            "payload.body.identity_genesis.nonce",
        ));
    }
    Ok(public_key)
}

fn genesis_verification_key(body: &Value<'_>) -> Option<[u8; 32]> {
    let pairs = body.as_map()?;
    let descriptor = map_get_u64(pairs, 0)?;
    parse_key_descriptor(descriptor, "payload.body.identity_genesis.root_key").ok()
}

fn is_reserved_delegation_kind(kind: &str) -> bool {
    matches!(
        kind,
        "identity.genesis" | "key.delegate" | "key.revoke" | "key.rotate" | "identity.retire"
    )
}

fn parse_delegation_body(body: &Value<'_>) -> Result<DelegationBody, Failure> {
    let path = "payload.body.key_delegate";
    let pairs = body
        .as_map()
        .ok_or_else(|| Failure::new(ReasonCode::SemanticsSchemaInvalid, path))?;
    if pairs.len() != 3
        || pairs
            .iter()
            .any(|(key, _)| !matches!(key.as_u64(), Some(0..=2)))
    {
        return Err(Failure::new(ReasonCode::SemanticsSchemaInvalid, path));
    }
    let device_public_key = parse_key_descriptor(
        map_get_u64(pairs, 0)
            .ok_or_else(|| Failure::new(ReasonCode::SemanticsSchemaInvalid, path))?,
        "payload.body.key_delegate.device_key",
    )?;
    if strict_verification_key(&device_public_key).is_err() {
        return Err(Failure::new(
            ReasonCode::SemanticsDelegationInvalid,
            "payload.body.key_delegate.device_key",
        ));
    }
    let kinds = map_get_u64(pairs, 1)
        .and_then(Value::as_array)
        .ok_or_else(|| {
            Failure::new(
                ReasonCode::SemanticsSchemaInvalid,
                "payload.body.key_delegate.permitted_kinds",
            )
        })?;
    if kinds.is_empty() || kinds.len() > 128 {
        return Err(Failure::new(
            ReasonCode::SemanticsSchemaInvalid,
            "payload.body.key_delegate.permitted_kinds",
        ));
    }
    let mut permitted_kinds = Vec::with_capacity(kinds.len());
    let mut prior: Option<&str> = None;
    for kind in kinds {
        let kind = kind.as_text().ok_or_else(|| {
            Failure::new(
                ReasonCode::SemanticsSchemaInvalid,
                "payload.body.key_delegate.permitted_kinds",
            )
        })?;
        if !valid_identifier(kind, 64)
            || prior.is_some_and(|prior| prior.as_bytes() >= kind.as_bytes())
        {
            return Err(Failure::new(
                ReasonCode::SemanticsSchemaInvalid,
                "payload.body.key_delegate.permitted_kinds",
            ));
        }
        if is_reserved_delegation_kind(kind) {
            return Err(Failure::new(
                ReasonCode::SemanticsDelegationInvalid,
                "payload.body.key_delegate.permitted_kinds",
            ));
        }
        prior = Some(kind);
        permitted_kinds.push(kind.to_owned());
    }
    let expires_at_ms = match map_get_u64(pairs, 2) {
        Some(Value::Null) => None,
        Some(value) => {
            let value = value
                .as_u64()
                .filter(|value| *value <= MAX_SAFE_UINT)
                .ok_or_else(|| {
                    Failure::new(
                        ReasonCode::SemanticsSchemaInvalid,
                        "payload.body.key_delegate.expires_at_ms",
                    )
                })?;
            Some(value)
        }
        None => {
            return Err(Failure::new(
                ReasonCode::SemanticsSchemaInvalid,
                "payload.body.key_delegate.expires_at_ms",
            ));
        }
    };
    Ok(DelegationBody {
        device_public_key,
        permitted_kinds,
        expires_at_ms,
    })
}

fn scalar_is_canonical(scalar: &[u8; 32]) -> bool {
    for index in (0..32).rev() {
        match scalar[index].cmp(&ED25519_ORDER_LE[index]) {
            Ordering::Less => return true,
            Ordering::Greater => return false,
            Ordering::Equal => {}
        }
    }
    false
}

fn compressed_point_encoding_is_canonical(encoded: &[u8; 32]) -> bool {
    for index in (0..32).rev() {
        let coordinate = if index == 31 {
            encoded[index] & 0x7f
        } else {
            encoded[index]
        };
        let field_prime = match index {
            0 => 0xed,
            31 => 0x7f,
            _ => 0xff,
        };
        match coordinate.cmp(&field_prime) {
            Ordering::Less => return true,
            Ordering::Greater => return false,
            Ordering::Equal => {}
        }
    }
    false
}

fn strict_verification_key(bytes: &[u8; 32]) -> Result<VerifyingKey, ReasonCode> {
    if !compressed_point_encoding_is_canonical(bytes) {
        return Err(ReasonCode::CryptoSignatureInputInvalid);
    }
    let key =
        VerifyingKey::from_bytes(bytes).map_err(|_| ReasonCode::CryptoSignatureInputInvalid)?;
    if key.is_weak() {
        return Err(ReasonCode::CryptoSignatureInputInvalid);
    }
    Ok(key)
}

fn verify_strict_signature_at_path(
    public_key: &[u8; 32],
    public_key_path: &str,
    payload_bytes: &[u8],
    signature_bytes: &[u8; 64],
) -> Result<(), Failure> {
    let verifying_key =
        strict_verification_key(public_key).map_err(|code| Failure::new(code, public_key_path))?;
    let r_bytes: [u8; 32] = signature_bytes[..32]
        .try_into()
        .expect("a 64-byte signature always has a 32-byte R");
    strict_verification_key(&r_bytes).map_err(|code| Failure::new(code, "event.signature"))?;
    let scalar: [u8; 32] = signature_bytes[32..]
        .try_into()
        .expect("a 64-byte signature always has a 32-byte scalar");
    if !scalar_is_canonical(&scalar) {
        return Err(Failure::new(
            ReasonCode::CryptoSignatureInputInvalid,
            "event.signature",
        ));
    }
    let signature = Signature::from_bytes(signature_bytes);
    verifying_key
        .verify_strict(&signature_structure(payload_bytes), &signature)
        .map_err(|_| Failure::new(ReasonCode::CryptoSignatureInvalid, "event.signature"))
}

#[cfg(test)]
fn verify_strict_signature(
    public_key: &[u8; 32],
    payload_bytes: &[u8],
    signature_bytes: &[u8; 64],
) -> Result<(), ReasonCode> {
    verify_strict_signature_at_path(
        public_key,
        "event.signature",
        payload_bytes,
        signature_bytes,
    )
    .map_err(|failure| failure.code)
}

fn cross_field_failure(payload: &Payload<'_>) -> Option<Failure> {
    let is_genesis = payload.event_kind == "identity.genesis";
    if is_genesis {
        if payload.issuer_identity.is_some()
            || payload.signing_key_ref.is_some()
            || payload.signer_sequence != 0
            || payload.signer_previous.is_some()
            || payload.scope.is_some()
            || payload.capability_proofs_len != 0
        {
            return Some(Failure::new(
                ReasonCode::SemanticsSchemaInvalid,
                "payload.identity_genesis",
            ));
        }
    } else if payload.issuer_identity.is_none() || payload.signing_key_ref.is_none() {
        return Some(Failure::new(
            ReasonCode::SemanticsSchemaInvalid,
            "payload.signer",
        ));
    }

    None
}

fn signer_link_failure(payload: &Payload<'_>) -> Option<Failure> {
    if (payload.signer_sequence == 0) != payload.signer_previous.is_none() {
        return Some(Failure::new(
            ReasonCode::SemanticsSignerPreviousInvalid,
            "payload.signer_previous",
        ));
    }
    None
}

fn validate_predecessor(
    payload: &Payload<'_>,
    context: &VerificationContext,
) -> Result<(), Failure> {
    if payload.signer_sequence == 0 {
        return Ok(());
    }
    let Some(predecessor) = context.predecessor else {
        return Err(Failure::new(
            ReasonCode::EvidenceReferenceMissing,
            "payload.signer_previous",
        ));
    };
    let Some(expected_previous) = payload.signer_previous else {
        return Err(Failure::new(
            ReasonCode::SemanticsSignerPreviousInvalid,
            "payload.signer_previous",
        ));
    };
    if predecessor.event_id != expected_previous
        || Some(predecessor.identity_id) != payload.issuer_identity
        || Some(predecessor.key_id) != payload.signing_key_ref
    {
        return Err(Failure::new(
            ReasonCode::SemanticsSignerPreviousInvalid,
            "payload.signer_previous",
        ));
    }
    if predecessor
        .signer_sequence
        .checked_add(1)
        .filter(|sequence| *sequence == payload.signer_sequence)
        .is_none()
    {
        return Err(Failure::new(
            ReasonCode::SemanticsSignerSequenceInvalid,
            "payload.signer_sequence",
        ));
    }
    Ok(())
}

fn semantic_failure_result(
    context: &VerificationContext,
    event_id: Digest32,
    failure: Failure,
    cryptography: CryptographyState,
    optional: Vec<ExtensionRef>,
) -> VerificationResult {
    result(
        context,
        Some(event_id),
        PrimaryVerdict::SemanticInvalid,
        failure.code,
        vec![Reason::new(
            failure.code,
            reason_subject(context),
            Some(&failure.path),
        )],
        SyntaxState::Canonical,
        cryptography,
        SemanticsState::Invalid,
        ObservationState::NotEvaluated,
        AuthorityState::NotEvaluated,
        ReconstructedState::NotEvaluated,
        Disposition::Reject,
        optional,
        None,
    )
}

fn unverified_result(
    context: &VerificationContext,
    event_id: Digest32,
    failure: Failure,
    cryptography: CryptographyState,
    semantics: SemanticsState,
    optional: Vec<ExtensionRef>,
    mut unresolved_references: Vec<TypedReference>,
) -> VerificationResult {
    let reasons = vec![
        Reason::new(failure.code, reason_subject(context), Some(&failure.path)),
        Reason::new(ReasonCode::StateIncomplete, reason_subject(context), None),
    ];
    let mut report = result(
        context,
        Some(event_id),
        PrimaryVerdict::Unverified,
        failure.code,
        reasons,
        SyntaxState::Canonical,
        cryptography,
        semantics,
        ObservationState::NotEvaluated,
        AuthorityState::NotEvaluated,
        ReconstructedState::Incomplete,
        Disposition::PreservePendingEvidence,
        optional,
        None,
    );
    unresolved_references.sort_by(|left, right| {
        (left.reference_type.as_str(), left.digest)
            .cmp(&(right.reference_type.as_str(), right.digest))
    });
    unresolved_references.dedup();
    for reference in unresolved_references {
        match failure.code {
            ReasonCode::EvidenceReferenceMissing => {
                report
                    .evidence
                    .missing_reference_ids
                    .push(reference.clone());
            }
            ReasonCode::EvidenceReferenceUnverified => {
                report
                    .evidence
                    .unverified_reference_ids
                    .push(reference.clone());
            }
            _ => {}
        }
        report
            .state
            .projection
            .unresolved_dependencies
            .push(reference);
    }
    report
}

fn signature_failure_result(
    context: &VerificationContext,
    event_id: Digest32,
    failure: Failure,
    optional: Vec<ExtensionRef>,
) -> VerificationResult {
    result(
        context,
        Some(event_id),
        PrimaryVerdict::InvalidSignature,
        failure.code,
        vec![Reason::new(
            failure.code,
            reason_subject(context),
            Some(&failure.path),
        )],
        SyntaxState::Canonical,
        CryptographyState::Invalid,
        SemanticsState::NotEvaluated,
        ObservationState::NotEvaluated,
        AuthorityState::NotEvaluated,
        ReconstructedState::NotEvaluated,
        Disposition::Reject,
        optional,
        None,
    )
}

fn validate_context_signer(
    payload: &Payload<'_>,
    signer: crate::model::ResolvedSigner,
) -> Result<(), Failure> {
    if Some(signer.key_id) != payload.signing_key_ref {
        return Err(Failure::new(
            ReasonCode::EvidenceReferenceMissing,
            "payload.signing_key_ref",
        ));
    }
    debug_assert_eq!(
        key_id(signer.identity_id, &signer.public_key),
        signer.key_id,
        "opaque continuation contexts retain a derived identity-scoped key ID"
    );
    Ok(())
}

fn unresolved_context_references(
    payload: &Payload<'_>,
    context: &VerificationContext,
) -> Vec<TypedReference> {
    let mut references = Vec::new();
    if let Some(key_id) = payload.signing_key_ref {
        if context.signer.is_none_or(|signer| signer.key_id != key_id) {
            references.push(TypedReference::key_id(key_id));
        }
    }
    if payload.signer_sequence > 0 {
        if let Some(event_id) = payload.signer_previous {
            if context
                .predecessor
                .is_none_or(|predecessor| predecessor.event_id != event_id)
            {
                references.push(TypedReference::event_id(event_id));
            }
        }
    }
    references
}

fn request_failure(
    request: EventInViewRequest<'_>,
    code: ReasonCode,
    path: &'static str,
) -> VerificationResult {
    let mut context =
        VerificationContext::with_input_label(request.request_label().as_input_label());
    context.evidence_view_id = Some(request.evidence_view_id());
    let mut report = malformed_result(&context, code, path, None);
    let subject = SubjectReference::VerificationRequest(crate::model::VerificationRequestSubject {
        verification_request_label: request.request_label().as_str().to_owned(),
    });
    report.subject = subject.clone();
    for reason in &mut report.reasons {
        reason.subject = Some(subject.clone());
    }
    normalize_reasons(&mut report.reasons);
    let report = attach_claimed_event_id(report, request.claimed_event_id());
    finalize_conformance_result(report, request.evidence_view_id())
}

fn complete_for_requested_operation(report: &VerificationResult) -> bool {
    !matches!(
        report.primary_verdict,
        PrimaryVerdict::Unverified | PrimaryVerdict::Unobserved
    ) && report.state.state != ReconstructedState::Incomplete
}

fn finalize_conformance_result(
    mut report: VerificationResult,
    evidence_view_id: EvidenceViewId,
) -> VerificationResult {
    report.evidence.evidence_view_id = evidence_view_id;
    report.evidence.complete_for_requested_operation = complete_for_requested_operation(&report);
    report.role_conformance_evidence_eligible = true;
    report
}

fn attach_claimed_event_id(
    mut report: VerificationResult,
    claimed_event_id: Option<Digest32>,
) -> VerificationResult {
    let Some(claimed_event_id) = claimed_event_id else {
        return report;
    };
    report.cryptography.identifier.claimed = Some(SubjectReference::Typed(
        TypedReference::event_id(claimed_event_id),
    ));
    if report
        .event_id
        .is_some_and(|computed| computed != claimed_event_id)
    {
        debug_assert_eq!(
            report.cryptography.identifier.state,
            CryptographyState::Invalid,
            "every reached EventId mismatch is classified before result attachment"
        );
        debug_assert!(
            report
                .reasons
                .iter()
                .any(|reason| reason.code == ReasonCode::CryptoIdentifierMismatch),
            "every reached EventId mismatch retains its structured crypto reason"
        );
    }
    report
}

fn identifier_claim_mismatches(
    claimed_event_id: Option<Digest32>,
    computed_event_id: Digest32,
) -> Option<Digest32> {
    claimed_event_id.filter(|claimed| *claimed != computed_event_id)
}

fn clear_evidence_summary(report: &mut VerificationResult) {
    report.evidence.supplied_reference_ids.clear();
    report.evidence.missing_reference_ids.clear();
    report.evidence.unverified_reference_ids.clear();
    report.evidence.complete_for_requested_operation = false;
}

fn identifier_mismatch_result(
    context: &VerificationContext,
    event_id: Digest32,
    claimed_event_id: Digest32,
    signature_state: CryptographyState,
    forbidden_algorithm: Option<i128>,
) -> VerificationResult {
    let mut reasons = vec![Reason::new(
        ReasonCode::CryptoIdentifierMismatch,
        reason_subject(context),
        Some("request.claimed_subject"),
    )];
    if forbidden_algorithm.is_some() {
        reasons.push(Reason::new(
            ReasonCode::CryptoAlgorithmForbidden,
            reason_subject(context),
            Some("event.protected.alg"),
        ));
    }
    let mut report = result(
        context,
        Some(event_id),
        PrimaryVerdict::IdentifierMismatch,
        ReasonCode::CryptoIdentifierMismatch,
        reasons,
        SyntaxState::Canonical,
        CryptographyState::Invalid,
        SemanticsState::NotEvaluated,
        ObservationState::NotEvaluated,
        AuthorityState::NotEvaluated,
        ReconstructedState::NotEvaluated,
        Disposition::Reject,
        Vec::new(),
        None,
    );
    report.cryptography.identifier.state = CryptographyState::Invalid;
    report.cryptography.signature.state = signature_state;
    if let Some(algorithm) = forbidden_algorithm {
        report.cryptography.algorithm.state = CryptographyState::Invalid;
        report.cryptography.algorithm.cose_algorithm = i64::try_from(algorithm).ok();
        report.semantics.state = SemanticsState::Invalid;
        report.semantics.profile = None;
    }
    clear_evidence_summary(&mut report);
    attach_claimed_event_id(report, Some(claimed_event_id))
}

fn invalid_signature_with_identifier_mismatch(
    mut report: VerificationResult,
    claimed_event_id: Digest32,
) -> VerificationResult {
    report.cryptography.identifier.state = CryptographyState::Invalid;
    report.reasons.push(Reason::new(
        ReasonCode::CryptoIdentifierMismatch,
        Some(report.subject.clone()),
        Some("request.claimed_subject"),
    ));
    normalize_reasons(&mut report.reasons);
    clear_evidence_summary(&mut report);
    attach_claimed_event_id(report, Some(claimed_event_id))
}

/// Conformance-facing Gate 1 entry point for a closed, request-bound input view.
///
/// Aggregate admission is applied before hashing. Every admitted view then has
/// its EvidenceViewId independently recomputed before duplicate-label or subject
/// selection diagnostics. This Stage 1 API does not yet reconstruct remaining
/// inputs as evidence. The optional EventId is compared only with the identifier
/// derived from the selected bytes and never selects input or trust.
pub fn verify_event_in_view(request: EventInViewRequest<'_>) -> VerificationResult {
    if let Err(bound) = preflight_event_inputs(request.inputs()) {
        let path = match bound {
            RequestBound::ObjectCount => "request.input_objects",
            RequestBound::AggregateBytes => "request.input_bytes",
        };
        return request_failure(request, ReasonCode::SyntaxBoundExceeded, path);
    }
    let computed_evidence_view_id = derive_evidence_view_id(
        request.inputs().iter().map(|input| input.bytes()),
    )
    .expect("an admitted Gate 1 input slice always fits the EvidenceViewId count/length frame");
    if computed_evidence_view_id != request.evidence_view_id() {
        return request_failure(
            request,
            ReasonCode::SyntaxFieldTypeInvalid,
            "request.evidence_view_id",
        );
    }

    if has_duplicate_input_labels(request.inputs()) {
        return request_failure(
            request,
            ReasonCode::SyntaxDuplicateField,
            "request.input_labels",
        );
    }

    let Some(subject) = request.inputs().get(request.subject_index()).copied() else {
        return request_failure(
            request,
            ReasonCode::SyntaxFieldTypeInvalid,
            "request.subject_index",
        );
    };

    let mut context = VerificationContext::with_input_label(subject.label());
    context.evidence_view_id = Some(request.evidence_view_id());
    let report = verify_event_with_claim(subject.bytes(), &context, request.claimed_event_id());
    finalize_conformance_result(report, request.evidence_view_id())
}

/// Verifies one hostile byte slice under the unratified Preview 0 candidate.
///
/// The context supplies public predecessor/key evidence for non-genesis events.
/// It contains no clocks, providers, databases, transport state, or secret key
/// material. Unsupported event kinds, revocation, rotation, and observation are
/// preserved but never projected as authority. The caller declares the
/// single-input EvidenceViewId. Admitted inputs are independently recomputed.
/// An event-bound failure is returned without hashing the rejected bytes, so its
/// echoed declaration remains caller-trusted and the result is explicitly not
/// eligible as role conformance evidence. Use [`verify_event_in_view`] for the
/// closed conformance seam.
pub fn verify_event(
    input: &[u8],
    context: &VerificationContext,
    declared_evidence_view_id: EvidenceViewId,
) -> VerificationResult {
    let mut bound_context = context.clone();
    bound_context.evidence_view_id = Some(declared_evidence_view_id);
    if input.len() <= MAX_EVENT_BYTES {
        let computed_evidence_view_id = derive_evidence_view_id(std::iter::once(input))
            .expect("one admitted event always fits the EvidenceViewId count/length frame");
        if computed_evidence_view_id != declared_evidence_view_id {
            return malformed_result(
                &bound_context,
                ReasonCode::SyntaxFieldTypeInvalid,
                "request.evidence_view_id",
                None,
            );
        }
    }
    verify_event_with_claim(input, &bound_context, None)
}

fn verify_event_with_claim(
    input: &[u8],
    context: &VerificationContext,
    claimed_event_id: Option<Digest32>,
) -> VerificationResult {
    let report = verify_event_core(input, context, claimed_event_id);
    attach_claimed_event_id(report, claimed_event_id)
}

fn verify_event_core(
    input: &[u8],
    context: &VerificationContext,
    claimed_event_id: Option<Digest32>,
) -> VerificationResult {
    if input.len() > MAX_EVENT_BYTES {
        return malformed_result(context, ReasonCode::SyntaxBoundExceeded, "event", None);
    }

    let dispatch_frame = match decode_dispatch_version(input, MAX_EVENT_BYTES) {
        Ok(frame) => frame,
        Err(error) => {
            let path = match (error.location, error.error.kind) {
                (DispatchLocation::Payload, ErrorKind::BoundExceeded)
                | (DispatchLocation::WireVersion, ErrorKind::DuplicateField) => "payload",
                (DispatchLocation::Tag, ErrorKind::FieldTypeInvalid) => "event",
                (DispatchLocation::Envelope, _) => "event",
                (DispatchLocation::Tag, _) => "event.cose_tag",
                (DispatchLocation::Protected, _) => "event.protected",
                (DispatchLocation::Unprotected, _) => "event.unprotected",
                (DispatchLocation::Payload, _) => "event.payload",
                (DispatchLocation::WireVersion, _) => "payload.wire_version",
                (DispatchLocation::Signature, _) => "event.signature",
            };
            return malformed_result(context, cbor_reason(&error.error), path, None);
        }
    };
    let wire_version = dispatch_frame.version;
    if wire_version != (0, 0) {
        let mut report = result(
            context,
            None,
            PrimaryVerdict::UnsupportedProtocolVersion,
            ReasonCode::SemanticsProtocolVersionUnsupported,
            vec![Reason::new(
                ReasonCode::SemanticsProtocolVersionUnsupported,
                reason_subject(context),
                Some("payload.wire_version"),
            )],
            SyntaxState::Dispatchable,
            CryptographyState::NotEvaluated,
            SemanticsState::Unsupported,
            ObservationState::NotEvaluated,
            AuthorityState::NotEvaluated,
            ReconstructedState::NotEvaluated,
            Disposition::RejectUnsupported,
            Vec::new(),
            None,
        );
        report.protocol_version.wire = Some(WireVersion {
            major: wire_version.0,
            minor: wire_version.1,
        });
        return report;
    }

    if dispatch_frame.payload.len() > MAX_PAYLOAD_BYTES {
        return malformed_result(context, ReasonCode::SyntaxBoundExceeded, "payload", None);
    }

    let declaration_only_profile =
        declared_profile_from_payload_bytes(dispatch_frame.payload.as_ref());

    let mut budget = Budget::default();
    let (envelope, payload_value) = match parse_envelope(input, &mut budget) {
        Ok(value) => value,
        Err(failure) => {
            let disclose_profile = failure.code == ReasonCode::SyntaxNoncanonicalEncoding;
            let mut report = syntax_failure(context, failure);
            if disclose_profile {
                if let Some(profile) = declaration_only_profile.clone() {
                    report.protocol_version.profiles = vec![profile];
                    report.semantics.profile = None;
                }
            }
            return report;
        }
    };

    let payload = match parse_supported_payload(&payload_value, &mut budget) {
        Ok(payload) => payload,
        Err(failure) => {
            let disclose_profile = failure.code == ReasonCode::SyntaxNoncanonicalEncoding;
            let mut report = syntax_failure(context, failure);
            if disclose_profile {
                if let Some(profile) = declaration_only_profile {
                    report.protocol_version.profiles = vec![profile];
                    report.semantics.profile = None;
                }
            }
            return report;
        }
    };
    let event_id = hash_event_id(input);

    if envelope.algorithm != -8 {
        if let Some(claimed_event_id) = identifier_claim_mismatches(claimed_event_id, event_id) {
            return with_declared_profile_only(
                identifier_mismatch_result(
                    context,
                    event_id,
                    claimed_event_id,
                    CryptographyState::NotEvaluated,
                    Some(envelope.algorithm),
                ),
                &payload,
            );
        }
        let mut report = semantic_failure_result(
            context,
            event_id,
            Failure::new(ReasonCode::CryptoAlgorithmForbidden, "event.protected.alg"),
            CryptographyState::Invalid,
            Vec::new(),
        );
        report.cryptography.algorithm.cose_algorithm = i64::try_from(envelope.algorithm).ok();
        return with_declared_profile_only(report, &payload);
    }
    debug_assert_eq!(PROTECTED_ED25519, &[0xa1, 0x01, 0x27]);

    let core_profile = payload.profile_id == "ion.core"
        && payload.profile_major == 0
        && payload.profile_minor == 0;

    let mut genesis_public_key = None;
    let mut genesis_body_result = None;
    let mut delegation_body_result = None;
    if core_profile && payload.event_kind == "identity.genesis" {
        let body_result = parse_genesis_body(&payload.body);
        genesis_public_key = body_result
            .as_ref()
            .ok()
            .copied()
            .or_else(|| genesis_verification_key(&payload.body));
        genesis_body_result = Some(body_result);
    }

    if payload.event_kind != "identity.genesis"
        && (payload.issuer_identity.is_none() || payload.signing_key_ref.is_none())
    {
        if let Some(claimed_event_id) = identifier_claim_mismatches(claimed_event_id, event_id) {
            return with_declared_profile(
                identifier_mismatch_result(
                    context,
                    event_id,
                    claimed_event_id,
                    CryptographyState::NotEvaluated,
                    None,
                ),
                &payload,
            );
        }
        return with_declared_profile(
            semantic_failure_result(
                context,
                event_id,
                Failure::new(ReasonCode::SemanticsSchemaInvalid, "payload.signer"),
                CryptographyState::NotEvaluated,
                Vec::new(),
            ),
            &payload,
        );
    }

    let verification_key = if core_profile && payload.event_kind == "identity.genesis" {
        let Some(key) = genesis_public_key else {
            if let Some(claimed_event_id) = identifier_claim_mismatches(claimed_event_id, event_id)
            {
                return with_declared_profile(
                    identifier_mismatch_result(
                        context,
                        event_id,
                        claimed_event_id,
                        CryptographyState::NotEvaluated,
                        None,
                    ),
                    &payload,
                );
            }
            let failure = genesis_body_result
                .expect("core genesis always records its body result")
                .expect_err("a missing verification key cannot accompany a valid genesis body");
            return with_declared_profile(
                semantic_failure_result(
                    context,
                    event_id,
                    failure,
                    CryptographyState::NotEvaluated,
                    Vec::new(),
                ),
                &payload,
            );
        };
        key
    } else {
        let Some(signer) = context.signer else {
            if let Some(claimed_event_id) = identifier_claim_mismatches(claimed_event_id, event_id)
            {
                return with_declared_profile(
                    identifier_mismatch_result(
                        context,
                        event_id,
                        claimed_event_id,
                        CryptographyState::NotEvaluated,
                        None,
                    ),
                    &payload,
                );
            }
            return with_declared_profile(
                unverified_result(
                    context,
                    event_id,
                    Failure::new(
                        ReasonCode::EvidenceReferenceMissing,
                        "payload.signing_key_ref",
                    ),
                    CryptographyState::NotEvaluated,
                    SemanticsState::NotEvaluated,
                    Vec::new(),
                    unresolved_context_references(&payload, context),
                ),
                &payload,
            );
        };
        if let Err(failure) = validate_context_signer(&payload, signer) {
            if let Some(claimed_event_id) = identifier_claim_mismatches(claimed_event_id, event_id)
            {
                return with_declared_profile(
                    identifier_mismatch_result(
                        context,
                        event_id,
                        claimed_event_id,
                        CryptographyState::NotEvaluated,
                        None,
                    ),
                    &payload,
                );
            }
            return with_declared_profile(
                unverified_result(
                    context,
                    event_id,
                    failure,
                    CryptographyState::NotEvaluated,
                    SemanticsState::NotEvaluated,
                    Vec::new(),
                    unresolved_context_references(&payload, context),
                ),
                &payload,
            );
        }
        signer.public_key
    };

    let public_key_path = if core_profile && payload.event_kind == "identity.genesis" {
        "payload.body.root_key.x"
    } else {
        "payload.signing_key_ref"
    };
    if let Err(failure) = verify_strict_signature_at_path(
        &verification_key,
        public_key_path,
        envelope.payload_bytes,
        &envelope.signature,
    ) {
        let report = signature_failure_result(context, event_id, failure, Vec::new());
        let report = if let Some(claimed_event_id) =
            identifier_claim_mismatches(claimed_event_id, event_id)
        {
            invalid_signature_with_identifier_mismatch(report, claimed_event_id)
        } else {
            report
        };
        return with_declared_profile(report, &payload);
    }

    if let Some(claimed_event_id) = identifier_claim_mismatches(claimed_event_id, event_id) {
        return with_declared_profile(
            identifier_mismatch_result(
                context,
                event_id,
                claimed_event_id,
                CryptographyState::Valid,
                None,
            ),
            &payload,
        );
    }

    let optional: Vec<ExtensionRef> = payload
        .optional_extensions
        .iter()
        .map(ExtensionData::to_public)
        .collect();

    if core_profile && payload.event_kind == "key.delegate" {
        delegation_body_result = Some(parse_delegation_body(&payload.body));
    }

    if core_profile && !matches!(payload.event_kind, "identity.genesis" | "key.delegate") {
        return with_declared_profile(
            result(
                context,
                Some(event_id),
                PrimaryVerdict::UnsupportedEventKind,
                ReasonCode::SemanticsEventKindUnsupported,
                vec![Reason::new(
                    ReasonCode::SemanticsEventKindUnsupported,
                    reason_subject(context),
                    Some("payload.event_kind"),
                )],
                SyntaxState::Canonical,
                CryptographyState::Valid,
                SemanticsState::Unsupported,
                ObservationState::NotEvaluated,
                AuthorityState::NotEvaluated,
                ReconstructedState::NotEvaluated,
                Disposition::PreserveWithoutSemanticClaim,
                optional,
                None,
            ),
            &payload,
        );
    }

    if payload.event_kind != "identity.genesis"
        && context
            .signer
            .is_some_and(|signer| Some(signer.identity_id) != payload.issuer_identity)
    {
        let code = if core_profile && payload.event_kind == "key.delegate" {
            ReasonCode::SemanticsDelegationInvalid
        } else {
            ReasonCode::SemanticsSchemaInvalid
        };
        return with_declared_profile(
            semantic_failure_result(
                context,
                event_id,
                Failure::new(code, "payload.issuer_identity"),
                CryptographyState::Valid,
                optional,
            ),
            &payload,
        );
    }

    if let Some(failure) = signer_link_failure(&payload) {
        return with_declared_profile(
            semantic_failure_result(
                context,
                event_id,
                failure,
                CryptographyState::Valid,
                optional,
            ),
            &payload,
        );
    }

    if core_profile {
        if let Some(failure) = cross_field_failure(&payload) {
            return with_declared_profile(
                semantic_failure_result(
                    context,
                    event_id,
                    failure,
                    CryptographyState::Valid,
                    optional,
                ),
                &payload,
            );
        }
    }

    if payload.set_semantics_invalid {
        return with_declared_profile(
            semantic_failure_result(
                context,
                event_id,
                Failure::new(ReasonCode::SemanticsSchemaInvalid, "payload.sets"),
                CryptographyState::Valid,
                optional,
            ),
            &payload,
        );
    }

    if let Some(Err(failure)) = genesis_body_result {
        return with_declared_profile(
            semantic_failure_result(
                context,
                event_id,
                failure,
                CryptographyState::Valid,
                optional,
            ),
            &payload,
        );
    }

    let mut delegation_body = None;
    if let Some(body_result) = delegation_body_result {
        match body_result {
            Ok(body) => delegation_body = Some(body),
            Err(failure) => {
                return with_declared_profile(
                    semantic_failure_result(
                        context,
                        event_id,
                        failure,
                        CryptographyState::Valid,
                        optional,
                    ),
                    &payload,
                );
            }
        }
    }

    if core_profile && payload.event_kind == "key.delegate" && payload.signer_sequence == 0 {
        return with_declared_profile(
            semantic_failure_result(
                context,
                event_id,
                Failure::new(
                    ReasonCode::SemanticsSignerSequenceInvalid,
                    "payload.signer_sequence",
                ),
                CryptographyState::Valid,
                optional,
            ),
            &payload,
        );
    }

    let predecessor_failure = validate_predecessor(&payload, context).err();
    if let Some(failure) = predecessor_failure.as_ref() {
        if !matches!(
            failure.code,
            ReasonCode::EvidenceReferenceMissing | ReasonCode::EvidenceReferenceUnverified
        ) {
            return with_declared_profile(
                semantic_failure_result(
                    context,
                    event_id,
                    failure.clone(),
                    CryptographyState::Valid,
                    optional,
                ),
                &payload,
            );
        }
    }

    if let Some(body) = delegation_body.as_ref() {
        let signer = context
            .signer
            .expect("a verified key.delegate has a resolved signer");
        if body.device_public_key == signer.public_key {
            return with_declared_profile(
                semantic_failure_result(
                    context,
                    event_id,
                    Failure::new(
                        ReasonCode::SemanticsDelegationInvalid,
                        "payload.body.key_delegate",
                    ),
                    CryptographyState::Valid,
                    optional,
                ),
                &payload,
            );
        }
    }

    if !payload.critical_extensions.is_empty() {
        let declared_profile = VersionedIdentifier {
            id: payload.profile_id.to_owned(),
            major: payload.profile_major,
            minor: payload.profile_minor,
        };
        let mut reasons = payload
            .critical_extensions
            .iter()
            .enumerate()
            .map(|(index, _)| {
                let path = format!("payload.critical_extensions/{index}");
                Reason::new(
                    ReasonCode::SemanticsCriticalExtensionUnsupported,
                    reason_subject(context),
                    Some(&path),
                )
            })
            .collect::<Vec<_>>();
        if !core_profile {
            reasons.push(Reason::new(
                ReasonCode::SemanticsProfileUnsupported,
                reason_subject(context),
                Some("payload.profile"),
            ));
        }
        let mut report = result(
            context,
            Some(event_id),
            PrimaryVerdict::UnsupportedCriticalExtension,
            ReasonCode::SemanticsCriticalExtensionUnsupported,
            reasons,
            SyntaxState::Canonical,
            CryptographyState::Valid,
            SemanticsState::Unsupported,
            ObservationState::NotEvaluated,
            AuthorityState::NotEvaluated,
            ReconstructedState::NotEvaluated,
            Disposition::Reject,
            optional,
            None,
        );
        report.semantics.rejected_critical_extensions = normalized_versions(
            payload
                .critical_extensions
                .iter()
                .map(ExtensionData::to_public),
        );
        if !core_profile {
            report.semantics.unsupported_profiles = vec![declared_profile];
        }
        return with_declared_profile(report, &payload);
    }

    if !core_profile {
        let declared_profile = VersionedIdentifier {
            id: payload.profile_id.to_owned(),
            major: payload.profile_major,
            minor: payload.profile_minor,
        };
        let mut report = result(
            context,
            Some(event_id),
            PrimaryVerdict::UnsupportedProfile,
            ReasonCode::SemanticsProfileUnsupported,
            vec![Reason::new(
                ReasonCode::SemanticsProfileUnsupported,
                reason_subject(context),
                Some("payload.profile"),
            )],
            SyntaxState::Canonical,
            CryptographyState::Valid,
            SemanticsState::Unsupported,
            ObservationState::NotEvaluated,
            AuthorityState::NotEvaluated,
            ReconstructedState::NotEvaluated,
            Disposition::PreserveWithoutSemanticClaim,
            optional,
            None,
        );
        report.protocol_version.profiles = vec![declared_profile.clone()];
        report.semantics.profile = Some(declared_profile.clone());
        report.semantics.unsupported_profiles = vec![declared_profile.clone()];
        if let Some(preserved) = report
            .state
            .projection
            .preserved_unsupported_subjects
            .first_mut()
        {
            preserved.profiles = vec![declared_profile];
        }
        return report;
    }

    if let Some(failure) = predecessor_failure {
        return with_declared_profile(
            unverified_result(
                context,
                event_id,
                failure,
                CryptographyState::Valid,
                SemanticsState::Valid,
                optional,
                payload
                    .signer_previous
                    .map(TypedReference::event_id)
                    .into_iter()
                    .collect(),
            ),
            &payload,
        );
    }

    let projection = if let Some(root_public_key) = genesis_public_key {
        let identity_id = identity_id_from_genesis(event_id);
        Some(Projection::IdentityGenesis(GenesisProjection {
            genesis_event_id: event_id,
            identity_id,
            root_key_fingerprint: key_fingerprint(&root_public_key),
            root_key_id: key_id(identity_id, &root_public_key),
            root_public_key,
        }))
    } else {
        let signer = context
            .signer
            .expect("non-genesis signature verification requires a resolved signer");
        let body =
            delegation_body.expect("the only supported non-genesis event kind is key.delegate");
        if body.device_public_key == signer.public_key {
            return with_declared_profile(
                semantic_failure_result(
                    context,
                    event_id,
                    Failure::new(
                        ReasonCode::SemanticsDelegationInvalid,
                        "payload.body.key_delegate.device_key",
                    ),
                    CryptographyState::Valid,
                    optional,
                ),
                &payload,
            );
        }
        Some(Projection::KeyDelegation(DelegationProjection {
            delegation_event_id: event_id,
            identity_id: signer.identity_id,
            parent_root_key_id: signer.key_id,
            device_key_id: key_id(signer.identity_id, &body.device_public_key),
            device_public_key: body.device_public_key,
            permitted_event_kinds: body.permitted_kinds,
            scope: payload.scope,
            expires_at_ms: body.expires_at_ms,
        }))
    };

    let reasons = vec![Reason::new(
        ReasonCode::AuthorityNotRequested,
        reason_subject(context),
        Some("request.claimed_action_and_scope"),
    )];
    let mut report = result(
        context,
        Some(event_id),
        PrimaryVerdict::ValidNonAuthoritative,
        ReasonCode::AuthorityNotRequested,
        reasons,
        SyntaxState::Canonical,
        CryptographyState::Valid,
        SemanticsState::Valid,
        ObservationState::NotRequired,
        AuthorityState::NotRequested,
        ReconstructedState::Reconstructed,
        Disposition::AcceptWithoutAuthority,
        optional,
        projection,
    );
    // A verified delegation advances the root signer's causal chain without
    // changing the signer. Expose only the already-established root facts plus
    // the exact verified event/sequence; callers still cannot manufacture this
    // opaque context or substitute a device key.
    if matches!(report.projection, Some(Projection::KeyDelegation(_))) {
        let signer = context
            .signer
            .expect("a verified key.delegate has a resolved root signer");
        report.continuation_context = Some(VerificationContext {
            signer: Some(signer),
            predecessor: Some(crate::model::Predecessor {
                event_id,
                identity_id: signer.identity_id,
                key_id: signer.key_id,
                signer_sequence: payload.signer_sequence,
            }),
            input_label: None,
            evidence_view_id: None,
        });
    }
    report
}

#[cfg(test)]
mod tests {
    use ed25519_dalek::{Signer, SigningKey};

    use super::*;
    use crate::model::{InputLabel, RequestLabel};

    fn value_map(entries: Vec<(Value<'static>, Value<'static>)>) -> Value<'static> {
        Value::Map(entries)
    }

    fn descriptor(public_key: [u8; 32]) -> Value<'static> {
        let public_key = Box::leak(Box::new(public_key));
        value_map(vec![
            (Value::Unsigned(1), Value::Unsigned(1)),
            (Value::Unsigned(3), Value::Negative(7)),
            (Value::Negative(0), Value::Unsigned(6)),
            (Value::Negative(1), Value::Bytes(public_key)),
        ])
    }

    #[derive(Clone)]
    struct PayloadParts {
        profile: &'static str,
        kind: &'static str,
        issuer: Option<Digest32>,
        signing_key: Option<Digest32>,
        sequence: u64,
        previous: Option<Digest32>,
        scope: Option<Digest32>,
        body: Value<'static>,
    }

    fn optional_digest(value: Option<Digest32>) -> Value<'static> {
        value.map_or(Value::Null, |digest| {
            Value::Bytes(Box::leak(Box::new(digest.into_bytes())))
        })
    }

    fn payload_value(parts: PayloadParts, wire_minor: u64) -> Value<'static> {
        let body = encode_canonical(&parts.body);
        let body = Box::leak(body.into_boxed_slice());
        value_map(vec![
            (
                Value::Unsigned(0),
                Value::Array(vec![Value::Unsigned(0), Value::Unsigned(wire_minor)]),
            ),
            (
                Value::Unsigned(1),
                Value::Array(vec![
                    Value::Text(parts.profile),
                    Value::Unsigned(0),
                    Value::Unsigned(0),
                ]),
            ),
            (Value::Unsigned(2), Value::Text(parts.kind)),
            (Value::Unsigned(3), optional_digest(parts.issuer)),
            (Value::Unsigned(4), optional_digest(parts.signing_key)),
            (Value::Unsigned(5), Value::Unsigned(parts.sequence)),
            (Value::Unsigned(6), optional_digest(parts.previous)),
            (Value::Unsigned(7), optional_digest(parts.scope)),
            (Value::Unsigned(8), Value::Unsigned(1_777_777_777_777)),
            (Value::Unsigned(9), Value::Bytes(body)),
            (Value::Unsigned(10), Value::Array(Vec::new())),
            (Value::Unsigned(11), Value::Array(Vec::new())),
            (Value::Unsigned(12), Value::Array(Vec::new())),
            (Value::Unsigned(13), Value::Array(Vec::new())),
        ])
    }

    fn complete_event_with_algorithm(
        payload: &Value<'static>,
        signing_key: &SigningKey,
        algorithm: i128,
    ) -> Vec<u8> {
        let payload_bytes = encode_canonical(payload);
        let protected = encode_canonical(&value_map(vec![(
            Value::Unsigned(1),
            if algorithm >= 0 {
                Value::Unsigned(algorithm as u64)
            } else {
                Value::Negative((-1 - algorithm) as u64)
            },
        )]));
        let signature = if algorithm == -8 {
            signing_key
                .sign(&signature_structure(&payload_bytes))
                .to_bytes()
        } else {
            [0xa5; 64]
        };
        encode_canonical(&Value::Tag(
            18,
            Box::new(Value::Array(vec![
                Value::Bytes(Box::leak(protected.into_boxed_slice())),
                Value::Map(Vec::new()),
                Value::Bytes(Box::leak(payload_bytes.into_boxed_slice())),
                Value::Bytes(Box::leak(Box::new(signature))),
            ])),
        ))
    }

    fn opaque_dispatch_bytes(payload_bytes: &[u8]) -> Vec<u8> {
        encode_canonical(&Value::Tag(
            18,
            Box::new(Value::Array(vec![
                Value::Null,
                Value::Bool(true),
                Value::Bytes(Box::leak(payload_bytes.to_vec().into_boxed_slice())),
                Value::Text("opaque.signature"),
            ])),
        ))
    }

    fn opaque_dispatch_event(payload: &Value<'static>) -> Vec<u8> {
        opaque_dispatch_bytes(&encode_canonical(payload))
    }

    fn indefinite_dispatch_event(minor: u8) -> Vec<u8> {
        let payload = [
            0xbf, 0x00, 0x9f, 0x18, 0x00, 0x18, minor, 0xff, 0x01, 0x9f, 0x01, 0xff, 0xff,
        ];
        let mut event = vec![
            0xd8, 0x12, // non-shortest tag 18
            0x9f, // indefinite four-item outer array
            0xbf, 0xff, // indefinite empty first value
            0x7f, 0x61, b'x', 0xff, // chunked text second value
            0x5f, 0x45, // chunked payload bstr, first five bytes
        ];
        event.extend_from_slice(&payload[..5]);
        event.push(0x48);
        event.extend_from_slice(&payload[5..]);
        event.extend_from_slice(&[
            0xff, // payload bstr break
            0x9f, 0xff, // indefinite empty fourth value
            0xff, // outer array break
        ]);
        event
    }

    fn unsigned_genesis_payload(signing_key: &SigningKey) -> Value<'static> {
        let public_key = signing_key.verifying_key().to_bytes();
        let nonce = Box::leak(Box::new([9_u8; 32]));
        let body = value_map(vec![
            (Value::Unsigned(0), descriptor(public_key)),
            (Value::Unsigned(1), Value::Bytes(nonce)),
        ]);
        payload_value(
            PayloadParts {
                profile: "ion.core",
                kind: "identity.genesis",
                issuer: None,
                signing_key: None,
                sequence: 0,
                previous: None,
                scope: None,
                body,
            },
            0,
        )
    }

    fn replace_payload_field(payload: &mut Value<'static>, key: u64, replacement: Value<'static>) {
        let pairs = match payload {
            Value::Map(pairs) => pairs,
            _ => panic!("fixture payload must be a map"),
        };
        let value = pairs
            .iter_mut()
            .find_map(|(candidate, value)| (candidate.as_u64() == Some(key)).then_some(value))
            .expect("fixture field exists");
        *value = replacement;
    }

    fn emit_report(report: &VerificationResult) {
        println!(
            "{}",
            serde_json::to_string(report).expect("verification result serializes")
        );
    }

    fn evidence_view_for_single(bytes: &[u8]) -> EvidenceViewId {
        derive_evidence_view_id(std::iter::once(bytes))
            .expect("one test input has a representable EvidenceViewId")
    }

    fn verify_single(bytes: &[u8], context: &VerificationContext) -> VerificationResult {
        verify_event(bytes, context, evidence_view_for_single(bytes))
    }

    fn genesis_fixture() -> (SigningKey, Vec<u8>, VerificationResult) {
        let signing_key = SigningKey::from_bytes(&[7_u8; 32]);
        let payload = unsigned_genesis_payload(&signing_key);
        let bytes = complete_event_with_algorithm(&payload, &signing_key, -8);
        let result = verify_single(&bytes, &VerificationContext::default());
        (signing_key, bytes, result)
    }

    fn verify_with_claimed_event_id(
        bytes: &[u8],
        claimed_event_id: Digest32,
    ) -> VerificationResult {
        let request_label =
            RequestLabel::new("request/claim-cross-product").expect("valid request label");
        let input_label = InputLabel::new("input/subject").expect("valid input label");
        let inputs = [RawEventInput::new(input_label, bytes)];
        let evidence_view_id =
            evidence_view_id_from_inputs(&inputs).expect("one input has an evidence view");
        verify_event_in_view(
            EventInViewRequest::new(request_label, &inputs, 0, evidence_view_id)
                .with_claimed_event_id(claimed_event_id),
        )
    }

    fn assert_preserved_request_claim(report: &VerificationResult, claim: Digest32) {
        assert_eq!(
            report.cryptography.identifier.claimed,
            Some(SubjectReference::Typed(TypedReference::event_id(claim)))
        );
        assert_eq!(report.cryptography.identifier.computed, None);
        assert!(
            !report
                .reasons
                .iter()
                .any(|reason| { reason.code == ReasonCode::CryptoIdentifierMismatch })
        );
    }

    fn assert_no_later_claims(report: &VerificationResult) {
        assert_eq!(report.computed_identifiers.identity_id, None);
        assert_eq!(report.computed_identifiers.key_id, None);
        assert_eq!(report.computed_identifiers.key_fingerprint, None);
        assert_eq!(report.computed_identifiers.blob_digest, None);
        let expected_semantics = if report
            .reasons
            .iter()
            .any(|reason| reason.code == ReasonCode::CryptoAlgorithmForbidden)
        {
            SemanticsState::Invalid
        } else {
            SemanticsState::NotEvaluated
        };
        assert_eq!(report.semantics.state, expected_semantics);
        assert_eq!(report.semantics.profile, None);
        assert!(report.semantics.unsupported_profiles.is_empty());
        assert!(report.semantics.preserved_optional_extensions.is_empty());
        assert!(report.semantics.rejected_critical_extensions.is_empty());
        assert_eq!(report.observation.state, ObservationState::NotEvaluated);
        assert_eq!(report.observation.policy_reference, None);
        assert!(report.observation.accepted_evidence_ids.is_empty());
        assert!(report.observation.rejected_evidence_ids.is_empty());
        assert_eq!(report.authority.state, AuthorityState::NotEvaluated);
        assert_eq!(report.authority.scope, None);
        assert_eq!(report.state.state, ReconstructedState::NotEvaluated);
        assert_eq!(report.state.projection, StateProjection::default());
        assert!(report.evidence.supplied_reference_ids.is_empty());
        assert!(report.evidence.missing_reference_ids.is_empty());
        assert!(report.evidence.unverified_reference_ids.is_empty());
        assert_eq!(report.continuation_context(), None);
        assert_eq!(report.projection, None);
    }

    #[test]
    fn canonical_genesis_verifies_and_derives_all_identifiers() {
        let (signing_key, bytes, result) = genesis_fixture();
        assert_eq!(
            result.primary_verdict,
            PrimaryVerdict::ValidNonAuthoritative
        );
        assert!(!result.is_role_conformance_evidence_eligible());
        assert_eq!(result.event_id, Some(hash_event_id(&bytes)));
        let Projection::IdentityGenesis(projection) = result.projection.expect("projection") else {
            panic!("expected genesis projection");
        };
        assert_eq!(
            projection.identity_id,
            identity_id_from_genesis(projection.genesis_event_id)
        );
        assert_eq!(
            projection.root_key_fingerprint,
            key_fingerprint(&signing_key.verifying_key().to_bytes())
        );
        assert_eq!(
            projection.root_key_id,
            key_id(
                projection.identity_id,
                &signing_key.verifying_key().to_bytes()
            )
        );
        assert_eq!(
            projection.genesis_event_id.to_string(),
            "bdc33a813590b2ce9e93918691c82fa653608082c4a3d644abbdc3bee07a3f6d"
        );
        assert_eq!(
            projection.identity_id.to_string(),
            "aedce7cf93fa65a512aee8751ade9243990c2a803c1cf8a7900b6033477f420a"
        );
        assert_eq!(
            projection.root_key_fingerprint.to_string(),
            "1bac6aa0d15ca2f655cbc70b46b7925f227084980e60e7839efa527f999661f3"
        );
        assert_eq!(
            projection.root_key_id.to_string(),
            "a5296b266fc94abd00415b4dc748de69744d29f81af084bf320825693cfa5306"
        );
    }

    #[test]
    fn invalid_signature_retains_event_id() {
        let (_, mut bytes, valid) = genesis_fixture();
        *bytes.last_mut().expect("event has signature") ^= 1;
        let result = verify_single(&bytes, &VerificationContext::default());
        assert_eq!(result.primary_verdict, PrimaryVerdict::InvalidSignature);
        assert!(result.event_id.is_some());
        assert_ne!(result.event_id, valid.event_id);
        emit_report(&result);

        let signing_key = SigningKey::from_bytes(&[7_u8; 32]);
        let mut payload = unsigned_genesis_payload(&signing_key);
        let extension_value = Box::leak(vec![0xf6].into_boxed_slice());
        replace_payload_field(
            &mut payload,
            13,
            Value::Array(vec![Value::Array(vec![
                Value::Text("test.hint"),
                Value::Unsigned(0),
                Value::Unsigned(0),
                Value::Bytes(extension_value),
            ])]),
        );
        let mut bytes = complete_event_with_algorithm(&payload, &signing_key, -8);
        *bytes.last_mut().expect("event has signature") ^= 1;
        let result = verify_single(&bytes, &VerificationContext::default());
        assert_eq!(result.primary_verdict, PrimaryVerdict::InvalidSignature);
        assert_eq!(result.semantics.state, SemanticsState::NotEvaluated);
        assert!(result.semantics.preserved_optional_extensions.is_empty());
    }

    #[test]
    fn recoverable_genesis_key_preserves_signature_precedence() {
        let signing_key = SigningKey::from_bytes(&[7_u8; 32]);
        let body = value_map(vec![
            (
                Value::Unsigned(0),
                descriptor(signing_key.verifying_key().to_bytes()),
            ),
            (
                Value::Unsigned(1),
                Value::Bytes(Box::leak(Box::new([9_u8; 31]))),
            ),
        ]);
        let payload = payload_value(
            PayloadParts {
                profile: "ion.core",
                kind: "identity.genesis",
                issuer: None,
                signing_key: None,
                sequence: 0,
                previous: None,
                scope: None,
                body,
            },
            0,
        );

        let mut bytes = complete_event_with_algorithm(&payload, &signing_key, -8);
        let semantic = verify_single(&bytes, &VerificationContext::default());
        assert_eq!(semantic.primary_verdict, PrimaryVerdict::SemanticInvalid);
        assert_eq!(
            semantic.cryptography.signature.state,
            CryptographyState::Valid
        );

        *bytes.last_mut().expect("event has signature") ^= 1;
        let signature = verify_single(&bytes, &VerificationContext::default());
        assert_eq!(signature.primary_verdict, PrimaryVerdict::InvalidSignature);
        assert_eq!(signature.semantics.state, SemanticsState::NotEvaluated);
    }

    #[test]
    fn forbidden_algorithm_retains_id_without_signature_evaluation() {
        let signing_key = SigningKey::from_bytes(&[7_u8; 32]);
        let public_key = signing_key.verifying_key().to_bytes();
        let body = value_map(vec![
            (Value::Unsigned(0), descriptor(public_key)),
            (
                Value::Unsigned(1),
                Value::Bytes(Box::leak(Box::new([9_u8; 32]))),
            ),
        ]);
        let payload = payload_value(
            PayloadParts {
                profile: "ion.core",
                kind: "identity.genesis",
                issuer: None,
                signing_key: None,
                sequence: 0,
                previous: None,
                scope: None,
                body,
            },
            0,
        );
        let mut bytes = complete_event_with_algorithm(&payload, &signing_key, -7);
        let first = verify_single(&bytes, &VerificationContext::default());
        *bytes.last_mut().expect("signature byte") ^= 0xff;
        let second = verify_single(&bytes, &VerificationContext::default());
        assert_eq!(first.primary_verdict, PrimaryVerdict::SemanticInvalid);
        assert_eq!(
            first.primary_reason_code,
            ReasonCode::CryptoAlgorithmForbidden
        );
        assert!(first.event_id.is_some());
        assert_eq!(
            second.primary_reason_code,
            ReasonCode::CryptoAlgorithmForbidden
        );
        emit_report(&first);
    }

    #[test]
    fn unsupported_wire_tuple_has_no_protocol_id() {
        let signing_key = SigningKey::from_bytes(&[7_u8; 32]);
        let payload = payload_value(
            PayloadParts {
                profile: "ion.core",
                kind: "identity.genesis",
                issuer: None,
                signing_key: None,
                sequence: 0,
                previous: None,
                scope: None,
                body: Value::Null,
            },
            1,
        );
        let bytes = complete_event_with_algorithm(&payload, &signing_key, -8);
        let result = verify_single(&bytes, &VerificationContext::default());
        assert_eq!(
            result.primary_verdict,
            PrimaryVerdict::UnsupportedProtocolVersion
        );
        assert_eq!(result.event_id, None);
        assert_eq!(result.syntax.state, SyntaxState::Dispatchable);
        emit_report(&result);

        let opaque = opaque_dispatch_event(&payload);
        let opaque_result = verify_single(&opaque, &VerificationContext::default());
        assert_eq!(
            opaque_result.primary_verdict,
            PrimaryVerdict::UnsupportedProtocolVersion
        );
        assert_eq!(opaque_result.event_id, None);

        let mut noncanonical = opaque;
        assert_eq!(noncanonical[0], 0xd2);
        noncanonical.splice(0..1, [0xd8, 0x12]);
        let noncanonical_result = verify_single(&noncanonical, &VerificationContext::default());
        assert_eq!(
            noncanonical_result.primary_verdict,
            PrimaryVerdict::UnsupportedProtocolVersion
        );
        assert_eq!(noncanonical_result.syntax.state, SyntaxState::Dispatchable);

        let mut maximum = payload_value(
            PayloadParts {
                profile: "ion.core",
                kind: "identity.genesis",
                issuer: None,
                signing_key: None,
                sequence: 0,
                previous: None,
                scope: None,
                body: Value::Null,
            },
            65_535,
        );
        replace_payload_field(
            &mut maximum,
            0,
            Value::Array(vec![Value::Unsigned(65_535), Value::Unsigned(65_535)]),
        );
        let maximum = opaque_dispatch_event(&maximum);
        let maximum = verify_single(&maximum, &VerificationContext::default());
        assert_eq!(
            maximum.protocol_version.wire,
            Some(WireVersion {
                major: 65_535,
                minor: 65_535
            })
        );
    }

    #[test]
    fn duplicate_dispatch_key_is_malformed_without_v0_claims() {
        let payload = value_map(vec![
            (
                Value::Unsigned(0),
                Value::Array(vec![Value::Unsigned(0), Value::Unsigned(1)]),
            ),
            (
                Value::Unsigned(0),
                Value::Array(vec![Value::Unsigned(9), Value::Unsigned(9)]),
            ),
        ]);
        let bytes = opaque_dispatch_event(&payload);
        let result = verify_single(&bytes, &VerificationContext::default());
        assert_eq!(result.primary_verdict, PrimaryVerdict::Malformed);
        assert_eq!(result.primary_reason_code, ReasonCode::SyntaxDuplicateField);
        assert_eq!(result.event_id, None);
        assert_eq!(result.protocol_version.wire, None);

        let bytes = opaque_dispatch_bytes(&[0xa2, 0x01, 0xf6, 0x00, 0x82, 0x00, 0x01]);
        let result = verify_single(&bytes, &VerificationContext::default());
        assert_eq!(result.primary_verdict, PrimaryVerdict::Malformed);
        assert_eq!(
            result.primary_reason_code,
            ReasonCode::SyntaxFieldTypeInvalid
        );
        assert_eq!(result.event_id, None);
        assert_eq!(result.protocol_version.wire, None);

        let payload = value_map(vec![(
            Value::Unsigned(0),
            Value::Array(vec![Value::Unsigned(0), Value::Unsigned(1)]),
        )]);
        let mut trailing = opaque_dispatch_event(&payload);
        trailing.push(0x00);
        let result = verify_single(&trailing, &VerificationContext::default());
        assert_eq!(result.primary_verdict, PrimaryVerdict::Malformed);
        assert_eq!(result.primary_reason_code, ReasonCode::SyntaxTrailingData);
        assert_eq!(result.protocol_version.wire, None);
    }

    #[test]
    fn generic_dispatch_accepts_indefinite_and_chunked_representations() {
        let unknown = verify_single(
            &indefinite_dispatch_event(1),
            &VerificationContext::default(),
        );
        assert_eq!(
            unknown.primary_verdict,
            PrimaryVerdict::UnsupportedProtocolVersion
        );
        assert_eq!(unknown.syntax.state, SyntaxState::Dispatchable);
        assert_eq!(unknown.event_id, None);

        let supported = verify_single(
            &indefinite_dispatch_event(0),
            &VerificationContext::default(),
        );
        assert_eq!(supported.primary_verdict, PrimaryVerdict::Noncanonical);
        assert_eq!(supported.event_id, None);
        assert_eq!(
            supported.protocol_version.wire,
            Some(WireVersion { major: 0, minor: 0 })
        );
    }

    #[test]
    fn generic_dispatch_defers_the_v0_payload_bound() {
        let padding: &'static [u8] =
            Box::leak(vec![0_u8; MAX_PAYLOAD_BYTES + 60].into_boxed_slice());
        let unknown_payload = value_map(vec![
            (
                Value::Unsigned(0),
                Value::Array(vec![Value::Unsigned(0), Value::Unsigned(1)]),
            ),
            (Value::Unsigned(1), Value::Bytes(padding)),
        ]);
        let unknown_bytes = opaque_dispatch_event(&unknown_payload);
        assert!(unknown_bytes.len() <= MAX_EVENT_BYTES);
        let unknown = verify_single(&unknown_bytes, &VerificationContext::default());
        assert_eq!(
            unknown.primary_verdict,
            PrimaryVerdict::UnsupportedProtocolVersion
        );

        let signing_key = SigningKey::from_bytes(&[7_u8; 32]);
        let mut supported_payload = unsigned_genesis_payload(&signing_key);
        replace_payload_field(&mut supported_payload, 9, Value::Bytes(padding));
        let supported_bytes = complete_event_with_algorithm(&supported_payload, &signing_key, -8);
        assert!(supported_bytes.len() <= MAX_EVENT_BYTES);
        let supported = verify_single(&supported_bytes, &VerificationContext::default());
        assert_eq!(supported.primary_verdict, PrimaryVerdict::Malformed);
        assert_eq!(
            supported.primary_reason_code,
            ReasonCode::SyntaxBoundExceeded
        );
        assert_eq!(supported.protocol_version.wire, None);
    }

    #[test]
    fn noncanonical_input_has_no_protocol_id() {
        let (_, bytes, _) = genesis_fixture();
        let mut noncanonical = bytes.clone();
        assert_eq!(noncanonical[0], 0xd2);
        noncanonical.splice(0..1, [0xd8, 0x12]);
        let result = verify_single(&noncanonical, &VerificationContext::default());
        assert_eq!(result.primary_verdict, PrimaryVerdict::Noncanonical);
        assert_eq!(result.event_id, None);
        assert_eq!(
            result.protocol_version.wire,
            Some(WireVersion { major: 0, minor: 0 })
        );
        emit_report(&result);
    }

    #[test]
    fn strict_scalar_and_weak_point_inputs_are_rejected() {
        let (_, bytes, _) = genesis_fixture();
        let mut budget = Budget::default();
        let outer = decode_canonical_with_budget(&bytes, 0, Limits::envelope(), &mut budget)
            .expect("fixture parses");
        let Value::Tag(_, tagged) = outer else {
            panic!("tag")
        };
        let items = tagged.as_array().expect("array");
        let payload = items[2].as_bytes().expect("payload");
        let mut signature: [u8; 64] = items[3]
            .as_bytes()
            .expect("signature")
            .try_into()
            .expect("64");
        signature[32..].copy_from_slice(&ED25519_ORDER_LE);
        let key = SigningKey::from_bytes(&[7_u8; 32])
            .verifying_key()
            .to_bytes();
        assert_eq!(
            verify_strict_signature(&key, payload, &signature),
            Err(ReasonCode::CryptoSignatureInputInvalid)
        );

        let weak_key = [0_u8; 32];
        assert!(verify_strict_signature(&weak_key, payload, &signature).is_err());

        let mut x_zero_with_sign_bit = [0_u8; 32];
        x_zero_with_sign_bit[0] = 1;
        x_zero_with_sign_bit[31] = 0x80;
        assert_eq!(
            strict_verification_key(&x_zero_with_sign_bit),
            Err(ReasonCode::CryptoSignatureInputInvalid)
        );

        let mut noncanonical_y = [0xff_u8; 32];
        noncanonical_y[0] = 0xf0;
        noncanonical_y[31] = 0x7f;
        assert_eq!(
            strict_verification_key(&noncanonical_y),
            Err(ReasonCode::CryptoSignatureInputInvalid)
        );
        signature[32..].fill(0);
        signature[..32].copy_from_slice(&noncanonical_y);
        assert_eq!(
            verify_strict_signature(&key, payload, &signature),
            Err(ReasonCode::CryptoSignatureInputInvalid)
        );
    }

    #[test]
    fn duplicate_protocol_set_members_retain_id_then_fail_semantics() {
        let signing_key = SigningKey::from_bytes(&[7_u8; 32]);
        let digest = Box::leak(Box::new([4_u8; 32]));
        let relationship = Value::Array(vec![
            Value::Text("social.link"),
            Value::Unsigned(0),
            Value::Bytes(digest),
        ]);
        let extension_value = Box::leak(vec![0xf6].into_boxed_slice());
        let extension = Value::Array(vec![
            Value::Text("test.hint"),
            Value::Unsigned(0),
            Value::Unsigned(0),
            Value::Bytes(extension_value),
        ]);
        let mutations = [
            (10, Value::Array(vec![relationship.clone(), relationship])),
            (
                11,
                Value::Array(vec![Value::Bytes(digest), Value::Bytes(digest)]),
            ),
        ];
        for (field, replacement) in mutations {
            let mut payload = unsigned_genesis_payload(&signing_key);
            replace_payload_field(&mut payload, field, replacement);
            let bytes = complete_event_with_algorithm(&payload, &signing_key, -8);
            let report = verify_single(&bytes, &VerificationContext::default());
            assert!(report.event_id.is_some());
            assert_eq!(report.primary_verdict, PrimaryVerdict::SemanticInvalid);
            assert_eq!(
                report.primary_reason_code,
                ReasonCode::SemanticsSchemaInvalid
            );
        }

        let mut payload = unsigned_genesis_payload(&signing_key);
        replace_payload_field(&mut payload, 12, Value::Array(vec![extension.clone()]));
        replace_payload_field(&mut payload, 13, Value::Array(vec![extension]));
        let bytes = complete_event_with_algorithm(&payload, &signing_key, -8);
        let report = verify_single(&bytes, &VerificationContext::default());
        assert!(report.event_id.is_some());
        assert_eq!(report.primary_verdict, PrimaryVerdict::SemanticInvalid);
        assert_eq!(
            report.primary_reason_code,
            ReasonCode::SemanticsSchemaInvalid
        );
        emit_report(&report);
    }

    #[test]
    fn complete_input_bound_fails_without_protocol_id_or_input_hash() {
        let report = verify_event(
            &vec![0_u8; MAX_EVENT_BYTES + 1],
            &VerificationContext::default(),
            EvidenceViewId::new(Digest32::new([0x55_u8; 32])),
        );
        assert_eq!(report.primary_verdict, PrimaryVerdict::Malformed);
        assert_eq!(report.primary_reason_code, ReasonCode::SyntaxBoundExceeded);
        assert_eq!(report.event_id, None);
        assert_eq!(report.protocol_version.wire, None);
        assert_eq!(
            report.evidence.evidence_view_id,
            EvidenceViewId::new(Digest32::new([0x55_u8; 32]))
        );
        assert!(!report.is_role_conformance_evidence_eligible());
        emit_report(&report);
    }

    #[test]
    fn duplicate_payload_map_key_has_no_protocol_id() {
        let signing_key = SigningKey::from_bytes(&[7_u8; 32]);
        let mut payload = unsigned_genesis_payload(&signing_key);
        let Value::Map(pairs) = &mut payload else {
            panic!("fixture payload map");
        };
        pairs.push((Value::Unsigned(13), Value::Array(Vec::new())));
        let bytes = complete_event_with_algorithm(&payload, &signing_key, -8);
        let report = verify_single(&bytes, &VerificationContext::default());
        assert_eq!(report.primary_verdict, PrimaryVerdict::Malformed);
        assert_eq!(report.primary_reason_code, ReasonCode::SyntaxDuplicateField);
        assert_eq!(report.event_id, None);
        assert_eq!(report.protocol_version.wire, None);
    }

    #[test]
    fn wire_version_component_over_uint16_is_malformed() {
        let signing_key = SigningKey::from_bytes(&[7_u8; 32]);
        let mut payload = unsigned_genesis_payload(&signing_key);
        replace_payload_field(
            &mut payload,
            0,
            Value::Array(vec![Value::Unsigned(0), Value::Unsigned(65_536)]),
        );
        let bytes = complete_event_with_algorithm(&payload, &signing_key, -8);
        let report = verify_single(&bytes, &VerificationContext::default());
        assert_eq!(report.primary_verdict, PrimaryVerdict::Malformed);
        assert_eq!(report.primary_reason_code, ReasonCode::SyntaxBoundExceeded);
        assert_eq!(report.event_id, None);
        assert_eq!(report.protocol_version.wire, None);
    }

    #[test]
    fn valid_delegation_projects_only_gate_one_fields() {
        let (root_signing_key, _, genesis_result) = genesis_fixture();
        let context = genesis_result
            .continuation_context()
            .expect("valid genesis yields an opaque continuation");
        let Projection::IdentityGenesis(genesis) =
            genesis_result.projection.expect("genesis projection")
        else {
            panic!("genesis projection");
        };
        let device_signing_key = SigningKey::from_bytes(&[11_u8; 32]);
        let body = value_map(vec![
            (
                Value::Unsigned(0),
                descriptor(device_signing_key.verifying_key().to_bytes()),
            ),
            (
                Value::Unsigned(1),
                Value::Array(vec![
                    Value::Text("profile.update"),
                    Value::Text("social.post"),
                ]),
            ),
            (Value::Unsigned(2), Value::Unsigned(1_900_000_000_000)),
        ]);
        let scope = Digest32::new([3_u8; 32]);
        let payload = payload_value(
            PayloadParts {
                profile: "ion.core",
                kind: "key.delegate",
                issuer: Some(genesis.identity_id),
                signing_key: Some(genesis.root_key_id),
                sequence: 1,
                previous: Some(genesis.genesis_event_id),
                scope: Some(scope),
                body,
            },
            0,
        );
        let bytes = complete_event_with_algorithm(&payload, &root_signing_key, -8);
        let result = verify_single(&bytes, &context);
        assert_eq!(
            result.primary_verdict,
            PrimaryVerdict::ValidNonAuthoritative
        );
        let Projection::KeyDelegation(delegation) = result.projection.as_ref().expect("delegation")
        else {
            panic!("delegation projection");
        };
        assert_eq!(delegation.scope, Some(scope));
        assert_eq!(
            delegation.permitted_event_kinds,
            ["profile.update", "social.post"]
        );
        assert_eq!(delegation.expires_at_ms, Some(1_900_000_000_000));
        assert_eq!(result.evidence.supplied_reference_ids.len(), 2);
        let event_id = result.event_id.expect("valid delegation has an event ID");
        assert_eq!(result.state.projection.accepted_event_ids, {
            let mut accepted = vec![genesis.genesis_event_id, event_id];
            accepted.sort();
            accepted
        });
        assert_eq!(
            result.state.projection.genesis_event_id,
            Some(genesis.genesis_event_id)
        );
        assert_eq!(result.state.projection.root_signing_keys.len(), 1);
        assert_eq!(
            result.state.projection.root_signing_keys[0].head_event_ids,
            [event_id]
        );
        assert_eq!(
            result.state.projection.root_signing_keys[0].key_id,
            genesis.root_key_id
        );
        assert_eq!(
            delegation.device_key_id,
            key_id(
                genesis.identity_id,
                &device_signing_key.verifying_key().to_bytes()
            )
        );
        emit_report(&result);

        let duplicate_kind_body = value_map(vec![
            (
                Value::Unsigned(0),
                descriptor(device_signing_key.verifying_key().to_bytes()),
            ),
            (
                Value::Unsigned(1),
                Value::Array(vec![Value::Text("social.post"), Value::Text("social.post")]),
            ),
            (Value::Unsigned(2), Value::Unsigned(1_900_000_000_000)),
        ]);
        let duplicate_kind_payload = payload_value(
            PayloadParts {
                profile: "ion.core",
                kind: "key.delegate",
                issuer: Some(genesis.identity_id),
                signing_key: Some(genesis.root_key_id),
                sequence: 1,
                previous: Some(genesis.genesis_event_id),
                scope: Some(scope),
                body: duplicate_kind_body,
            },
            0,
        );
        let duplicate_kind_bytes =
            complete_event_with_algorithm(&duplicate_kind_payload, &root_signing_key, -8);
        let duplicate_kind_report = verify_single(&duplicate_kind_bytes, &context);
        assert!(duplicate_kind_report.event_id.is_some());
        assert_eq!(
            duplicate_kind_report.primary_reason_code,
            ReasonCode::SemanticsSchemaInvalid
        );

        let weak_key_body = value_map(vec![
            (Value::Unsigned(0), descriptor([0_u8; 32])),
            (
                Value::Unsigned(1),
                Value::Array(vec![Value::Text("social.post")]),
            ),
            (Value::Unsigned(2), Value::Null),
        ]);
        let weak_key_payload = payload_value(
            PayloadParts {
                profile: "ion.core",
                kind: "key.delegate",
                issuer: Some(genesis.identity_id),
                signing_key: Some(genesis.root_key_id),
                sequence: 1,
                previous: Some(genesis.genesis_event_id),
                scope: None,
                body: weak_key_body,
            },
            0,
        );
        let weak_key_bytes =
            complete_event_with_algorithm(&weak_key_payload, &root_signing_key, -8);
        let weak_key_report = verify_single(&weak_key_bytes, &context);
        assert_eq!(
            weak_key_report.primary_verdict,
            PrimaryVerdict::SemanticInvalid
        );
        assert_eq!(
            weak_key_report.primary_reason_code,
            ReasonCode::SemanticsDelegationInvalid
        );

        let wrong_identity_body = value_map(vec![
            (
                Value::Unsigned(0),
                descriptor(device_signing_key.verifying_key().to_bytes()),
            ),
            (
                Value::Unsigned(1),
                Value::Array(vec![Value::Text("social.post")]),
            ),
            (Value::Unsigned(2), Value::Null),
        ]);
        let wrong_identity_payload = payload_value(
            PayloadParts {
                profile: "ion.core",
                kind: "key.delegate",
                issuer: Some(Digest32::new([99_u8; 32])),
                signing_key: Some(genesis.root_key_id),
                sequence: 1,
                previous: Some(genesis.genesis_event_id),
                scope: None,
                body: wrong_identity_body,
            },
            0,
        );
        let wrong_identity_bytes =
            complete_event_with_algorithm(&wrong_identity_payload, &root_signing_key, -8);
        let wrong_identity = verify_single(&wrong_identity_bytes, &context);
        assert_eq!(
            wrong_identity.primary_verdict,
            PrimaryVerdict::SemanticInvalid
        );
        assert_eq!(
            wrong_identity.primary_reason_code,
            ReasonCode::SemanticsDelegationInvalid
        );
        assert_eq!(wrong_identity.cryptography.state, CryptographyState::Valid);
    }

    #[test]
    fn normalized_reports_cover_supported_branch_boundaries() {
        let (root_signing_key, _, genesis_result) = genesis_fixture();
        let context = genesis_result
            .continuation_context()
            .expect("valid genesis yields an opaque continuation");
        let Projection::IdentityGenesis(genesis) =
            genesis_result.projection.expect("genesis projection")
        else {
            panic!("genesis projection");
        };

        for (profile, expected) in [
            ("ion.core", PrimaryVerdict::UnsupportedEventKind),
            ("other.profile", PrimaryVerdict::UnsupportedProfile),
        ] {
            let payload = payload_value(
                PayloadParts {
                    profile,
                    kind: "social.post",
                    issuer: Some(genesis.identity_id),
                    signing_key: Some(genesis.root_key_id),
                    sequence: 1,
                    previous: Some(genesis.genesis_event_id),
                    scope: None,
                    body: Value::Null,
                },
                0,
            );
            let bytes = complete_event_with_algorithm(&payload, &root_signing_key, -8);
            let report = verify_single(&bytes, &context);
            assert_eq!(report.primary_verdict, expected);
            emit_report(&report);
        }

        let unknown_profile_sequence_zero = payload_value(
            PayloadParts {
                profile: "other.profile",
                kind: "key.delegate",
                issuer: Some(genesis.identity_id),
                signing_key: Some(genesis.root_key_id),
                sequence: 0,
                previous: None,
                scope: None,
                body: Value::Null,
            },
            0,
        );
        let unknown_profile_sequence_zero =
            complete_event_with_algorithm(&unknown_profile_sequence_zero, &root_signing_key, -8);
        let unknown_profile_sequence_zero = verify_single(&unknown_profile_sequence_zero, &context);
        assert_eq!(
            unknown_profile_sequence_zero.primary_verdict,
            PrimaryVerdict::UnsupportedProfile
        );

        let extension_value: &'static [u8] = Box::leak(vec![0xf6].into_boxed_slice());
        let critical_extension = Value::Array(vec![
            Value::Text("test.hint"),
            Value::Unsigned(0),
            Value::Unsigned(0),
            Value::Bytes(extension_value),
        ]);
        let mut critical_payload = unsigned_genesis_payload(&root_signing_key);
        replace_payload_field(
            &mut critical_payload,
            12,
            Value::Array(vec![critical_extension]),
        );
        let critical_bytes =
            complete_event_with_algorithm(&critical_payload, &root_signing_key, -8);
        let critical = verify_single(&critical_bytes, &VerificationContext::default());
        assert_eq!(
            critical.primary_verdict,
            PrimaryVerdict::UnsupportedCriticalExtension
        );
        emit_report(&critical);

        let mut multi_fault_payload = payload_value(
            PayloadParts {
                profile: "other.profile",
                kind: "key.delegate",
                issuer: Some(genesis.identity_id),
                signing_key: Some(genesis.root_key_id),
                sequence: 1,
                previous: Some(genesis.genesis_event_id),
                scope: None,
                body: Value::Null,
            },
            0,
        );
        replace_payload_field(
            &mut multi_fault_payload,
            12,
            Value::Array(vec![Value::Array(vec![
                Value::Text("test.hint"),
                Value::Unsigned(0),
                Value::Unsigned(0),
                Value::Bytes(extension_value),
            ])]),
        );
        let multi_fault_bytes =
            complete_event_with_algorithm(&multi_fault_payload, &root_signing_key, -8);
        let multi_fault = verify_single(&multi_fault_bytes, &context);
        assert_eq!(
            multi_fault.primary_verdict,
            PrimaryVerdict::UnsupportedCriticalExtension
        );
        assert_eq!(
            multi_fault
                .reasons
                .iter()
                .map(|reason| reason.code)
                .collect::<Vec<_>>(),
            [
                ReasonCode::SemanticsCriticalExtensionUnsupported,
                ReasonCode::SemanticsProfileUnsupported,
            ]
        );
        assert_eq!(multi_fault.semantics.unsupported_profiles.len(), 1);
        emit_report(&multi_fault);

        let device_signing_key = SigningKey::from_bytes(&[13_u8; 32]);
        let delegation_body = value_map(vec![
            (
                Value::Unsigned(0),
                descriptor(device_signing_key.verifying_key().to_bytes()),
            ),
            (
                Value::Unsigned(1),
                Value::Array(vec![Value::Text("social.post")]),
            ),
            (Value::Unsigned(2), Value::Null),
        ]);
        let delegation_payload = payload_value(
            PayloadParts {
                profile: "ion.core",
                kind: "key.delegate",
                issuer: Some(genesis.identity_id),
                signing_key: Some(genesis.root_key_id),
                sequence: 1,
                previous: Some(genesis.genesis_event_id),
                scope: None,
                body: delegation_body,
            },
            0,
        );
        let delegation_bytes =
            complete_event_with_algorithm(&delegation_payload, &root_signing_key, -8);
        let unverified = verify_single(&delegation_bytes, &VerificationContext::default());
        assert_eq!(unverified.primary_verdict, PrimaryVerdict::Unverified);
        assert_eq!(unverified.semantics.state, SemanticsState::NotEvaluated);
        assert_eq!(unverified.authority.state, AuthorityState::NotEvaluated);
        assert_eq!(unverified.evidence.missing_reference_ids.len(), 2);
        assert_eq!(
            unverified.state.projection.unresolved_dependencies,
            unverified.evidence.missing_reference_ids
        );
        assert!(
            unverified
                .reasons
                .iter()
                .any(|reason| reason.code == ReasonCode::StateIncomplete)
        );
        emit_report(&unverified);
    }

    #[test]
    fn raw_input_labels_are_bounded_fixture_metadata() {
        let label = InputLabel::new("fixture/event-001").expect("valid label");
        assert_eq!(label.as_str(), "fixture/event-001");
        assert_eq!(
            VerificationContext::with_input_label(label)
                .input_label
                .as_deref(),
            Some("fixture/event-001")
        );
        for invalid in ["", ".hidden", "not allowed", "méta"] {
            assert!(InputLabel::new(invalid).is_err(), "accepted {invalid:?}");
        }
        assert!(InputLabel::new(&"a".repeat(128)).is_ok());
        assert!(InputLabel::new(&"a".repeat(129)).is_err());
    }

    fn digest_from_hex(value: &str) -> Digest32 {
        let bytes: [u8; 32] = hex::decode(value)
            .expect("test digest is hex")
            .try_into()
            .expect("test digest is 32 bytes");
        Digest32::new(bytes)
    }

    fn verify_materialized_fixture(bytes: &[u8]) -> VerificationResult {
        let request_label = RequestLabel::new("request/exact-six").expect("valid request label");
        let input_label = InputLabel::new("subject-event").expect("valid input label");
        let inputs = [RawEventInput::new(input_label, bytes)];
        let evidence_view_id =
            evidence_view_id_from_inputs(&inputs).expect("fixture is inside request bounds");
        verify_event_in_view(EventInViewRequest::new(
            request_label,
            &inputs,
            0,
            evidence_view_id,
        ))
    }

    #[test]
    fn first_six_materialized_fixtures_have_exact_adr_0010_paths_and_state() {
        let core_profile = VersionedIdentifier {
            id: "ion.core".to_owned(),
            major: 0,
            minor: 0,
        };
        let fixtures: &[(&[u8], PrimaryVerdict, ReasonCode, &str, &str)] = &[
            (
                include_bytes!(concat!(
                    env!("CARGO_MANIFEST_DIR"),
                    "/../../tests/fixtures/gate-1/materialization/ION-G1-FX-VALID-GENESIS-001/v1/event.cbor"
                )),
                PrimaryVerdict::ValidNonAuthoritative,
                ReasonCode::AuthorityNotRequested,
                "/request/claimed_action_and_scope",
                "27117bd9394e095a034c5ef708a383aa349bc70be09c4ec2adc1e16c322d397e",
            ),
            (
                include_bytes!(concat!(
                    env!("CARGO_MANIFEST_DIR"),
                    "/../../tests/fixtures/gate-1/materialization/ION-G1-FX-MALFORMED-TRUNCATED-001/v1/event.cbor"
                )),
                PrimaryVerdict::Malformed,
                ReasonCode::SyntaxDecodeFailed,
                "/envelope/signature",
                "dde5e91b33750c2129c53aff48271dbba0bfd3a825cd36d82deb2d66172364d3",
            ),
            (
                include_bytes!(concat!(
                    env!("CARGO_MANIFEST_DIR"),
                    "/../../tests/fixtures/gate-1/materialization/ION-G1-FX-NONCANONICAL-NONSHORTEST-001/v1/event.cbor"
                )),
                PrimaryVerdict::Noncanonical,
                ReasonCode::SyntaxNoncanonicalEncoding,
                "/envelope",
                "aa55e7ab812dedb8fb19a9ba69bca531801d4ffa09a5e9a1392a37cb632382a6",
            ),
            (
                include_bytes!(concat!(
                    env!("CARGO_MANIFEST_DIR"),
                    "/../../tests/fixtures/gate-1/materialization/ION-G1-FX-UNSUPPORTED-WIRE-001/v1/event.cbor"
                )),
                PrimaryVerdict::UnsupportedProtocolVersion,
                ReasonCode::SemanticsProtocolVersionUnsupported,
                "/payload/wire_version",
                "fa21f18e55237142915d59b9a36a650b423b5c727ee4fda7d8467676a692b345",
            ),
            (
                include_bytes!(concat!(
                    env!("CARGO_MANIFEST_DIR"),
                    "/../../tests/fixtures/gate-1/materialization/ION-G1-FX-ALGORITHM-FORBIDDEN-INTEGER-001/v1/event.cbor"
                )),
                PrimaryVerdict::SemanticInvalid,
                ReasonCode::CryptoAlgorithmForbidden,
                "/envelope/protected/alg",
                "42efd701b408702697eeeef23ea30587b1cecac8e7a7324d39213cbd27b3eb8c",
            ),
            (
                include_bytes!(concat!(
                    env!("CARGO_MANIFEST_DIR"),
                    "/../../tests/fixtures/gate-1/materialization/ION-G1-FX-CRYPTO-SIGNATURE-MUTATION-001/v1/event.cbor"
                )),
                PrimaryVerdict::InvalidSignature,
                ReasonCode::CryptoSignatureInvalid,
                "/envelope/signature",
                "cd4ef6b42d7fcf5a906f1d8a877854ff01953cb35778a17cc5bd6937c115d62a",
            ),
        ];

        for (index, (bytes, verdict, code, path, evidence_hex)) in fixtures.iter().enumerate() {
            let report = verify_materialized_fixture(bytes);
            assert_eq!(report.primary_verdict, *verdict, "fixture index {index}");
            assert_eq!(report.primary_reason_code, *code, "fixture index {index}");
            let primary_reason = report
                .reasons
                .iter()
                .find(|reason| reason.code == *code)
                .expect("primary reason is present");
            assert_eq!(
                primary_reason.path.as_deref(),
                Some(*path),
                "fixture index {index}"
            );
            assert_eq!(
                report.evidence.evidence_view_id,
                EvidenceViewId::new(digest_from_hex(evidence_hex)),
                "fixture index {index}"
            );
            assert!(report.evidence.complete_for_requested_operation);
            assert_eq!(
                report.operation_limitations,
                [
                    "completeness_not_globally_provable",
                    "device_event_authority_outside_gate1_minimum",
                ]
            );
            assert!(report.is_role_conformance_evidence_eligible());
            if index == 0 {
                assert_eq!(report.state.state, ReconstructedState::Reconstructed);
                assert_ne!(report.state.projection, StateProjection::default());
                assert_eq!(report.protocol_version.profiles, [core_profile.clone()]);
                assert_eq!(report.semantics.profile, Some(core_profile.clone()));
            } else {
                assert_eq!(report.state.state, ReconstructedState::NotEvaluated);
                assert_eq!(report.state.projection, StateProjection::default());
            }

            match index {
                1 => {
                    assert_eq!(report.protocol_version.wire, None);
                    assert!(report.protocol_version.profiles.is_empty());
                }
                2 | 4 | 5 => {
                    assert_eq!(
                        report.protocol_version.wire,
                        Some(WireVersion { major: 0, minor: 0 })
                    );
                    assert_eq!(report.protocol_version.profiles, [core_profile.clone()]);
                    assert_eq!(report.semantics.profile, None);
                }
                3 => {
                    assert_eq!(
                        report.protocol_version.wire,
                        Some(WireVersion { major: 0, minor: 1 })
                    );
                    assert!(report.protocol_version.profiles.is_empty());
                    assert_eq!(report.semantics.profile, None);
                }
                _ => {}
            }
            emit_report(&report);
        }
    }

    #[test]
    fn evidence_view_derivation_is_order_independent_and_multiplicity_preserving() {
        let a = [b'a'];
        let bb = [b'b', b'b'];
        let label_a = InputLabel::new("input/a").expect("valid label");
        let label_b = InputLabel::new("input/b").expect("valid label");
        let label_a_copy = InputLabel::new("input/a-copy").expect("valid label");
        let ab = [
            RawEventInput::new(label_a, &a),
            RawEventInput::new(label_b, &bb),
        ];
        let ba = [
            RawEventInput::new(label_b, &bb),
            RawEventInput::new(label_a, &a),
        ];
        let aba = [
            RawEventInput::new(label_a, &a),
            RawEventInput::new(label_b, &bb),
            RawEventInput::new(label_a_copy, &a),
        ];

        let ab_id = evidence_view_id_from_inputs(&ab).expect("bounded view");
        assert_eq!(
            ab_id,
            evidence_view_id_from_inputs(&ba).expect("bounded view")
        );
        assert_eq!(
            ab_id,
            EvidenceViewId::new(digest_from_hex(
                "731720f9880b49857808ca9f7aef6f070af799c73f4b1e2ccacae7c78676b2ff"
            ))
        );
        assert_eq!(
            evidence_view_id_from_inputs(&aba).expect("bounded view"),
            EvidenceViewId::new(digest_from_hex(
                "942b37be83e6863a0641fb8962a6c16a50e3f293dfb69c256a6e6080d7c55f69"
            ))
        );
        assert_ne!(
            ab_id,
            evidence_view_id_from_inputs(&aba).expect("bounded view")
        );

        let json = serde_json::to_value(ab_id).expect("EvidenceViewId serializes");
        assert_eq!(json["type"], "evidence_view_id");
        assert_eq!(json["hex"], ab_id.digest().to_string());
    }

    #[test]
    fn admitted_evidence_view_mismatch_is_rejected_but_bounds_still_win_first() {
        let request_label = RequestLabel::new("request/evidence-view").expect("valid label");
        let input_label = InputLabel::new("input/subject").expect("valid label");
        let bytes = [0xf6];
        let inputs = [RawEventInput::new(input_label, &bytes)];
        let wrong_view = EvidenceViewId::new(Digest32::new([0_u8; 32]));
        let claim = Digest32::new([0x33_u8; 32]);
        let mismatch = verify_event_in_view(
            EventInViewRequest::new(request_label, &inputs, 0, wrong_view)
                .with_claimed_event_id(claim),
        );
        assert_eq!(mismatch.primary_verdict, PrimaryVerdict::Malformed);
        assert_eq!(
            mismatch.primary_reason_code,
            ReasonCode::SyntaxFieldTypeInvalid
        );
        assert_eq!(
            mismatch.reasons[0].path.as_deref(),
            Some("/request/evidence_view_id")
        );
        assert_eq!(mismatch.evidence.evidence_view_id, wrong_view);
        assert!(mismatch.evidence.complete_for_requested_operation);
        assert!(mismatch.is_role_conformance_evidence_eligible());
        assert_preserved_request_claim(&mismatch, claim);

        let repeated_label = InputLabel::new("input/repeated").expect("valid label");
        let duplicate_inputs = [
            RawEventInput::new(repeated_label, &[0_u8]),
            RawEventInput::new(repeated_label, &[1_u8]),
        ];
        let duplicate_with_wrong_view = verify_event_in_view(
            EventInViewRequest::new(request_label, &duplicate_inputs, 0, wrong_view)
                .with_claimed_event_id(claim),
        );
        assert_eq!(
            duplicate_with_wrong_view.primary_reason_code,
            ReasonCode::SyntaxFieldTypeInvalid
        );
        assert_eq!(
            duplicate_with_wrong_view.reasons[0].path.as_deref(),
            Some("/request/evidence_view_id")
        );
        assert_preserved_request_claim(&duplicate_with_wrong_view, claim);

        let bad_selection_with_wrong_view = verify_event_in_view(
            EventInViewRequest::new(request_label, &inputs, usize::MAX, wrong_view)
                .with_claimed_event_id(claim),
        );
        assert_eq!(
            bad_selection_with_wrong_view.primary_reason_code,
            ReasonCode::SyntaxFieldTypeInvalid
        );
        assert_eq!(
            bad_selection_with_wrong_view.reasons[0].path.as_deref(),
            Some("/request/evidence_view_id")
        );
        assert_preserved_request_claim(&bad_selection_with_wrong_view, claim);

        let correct_view = evidence_view_id_from_inputs(&inputs).expect("bounded view");
        let bad_selection = verify_event_in_view(
            EventInViewRequest::new(request_label, &inputs, usize::MAX, correct_view)
                .with_claimed_event_id(claim),
        );
        assert_eq!(
            bad_selection.primary_reason_code,
            ReasonCode::SyntaxFieldTypeInvalid
        );
        assert_eq!(
            bad_selection.reasons[0].path.as_deref(),
            Some("/request/subject_index")
        );
        assert_preserved_request_claim(&bad_selection, claim);

        let labels = (0..=GATE1_MAX_INPUT_OBJECTS)
            .map(|index| format!("input/over-bound-{index}"))
            .collect::<Vec<_>>();
        let over_bound = labels
            .iter()
            .map(|label| RawEventInput::new(InputLabel::new(label).expect("valid label"), &[]))
            .collect::<Vec<_>>();
        assert_eq!(evidence_view_id_from_inputs(&over_bound), None);
        let bound_failure = verify_event_in_view(
            EventInViewRequest::new(request_label, &over_bound, 0, wrong_view)
                .with_claimed_event_id(claim),
        );
        assert_eq!(
            bound_failure.primary_reason_code,
            ReasonCode::SyntaxBoundExceeded
        );
        assert_eq!(
            bound_failure.reasons[0].path.as_deref(),
            Some("/request/input_objects")
        );
        assert_eq!(bound_failure.evidence.evidence_view_id, wrong_view);
        assert_preserved_request_claim(&bound_failure, claim);
    }

    #[test]
    fn duplicate_input_labels_are_request_failures_not_input_subjects() {
        let request_label =
            RequestLabel::new("request/duplicate-label").expect("valid request label");
        let duplicate_label = InputLabel::new("input/repeated").expect("valid input label");
        let first = [0_u8];
        let second = [1_u8];
        let inputs = [
            RawEventInput::new(duplicate_label, &first),
            RawEventInput::new(duplicate_label, &second),
        ];
        let declared_view = evidence_view_id_from_inputs(&inputs).expect("bounded view");
        let claim = Digest32::new([0x44_u8; 32]);
        let report = verify_event_in_view(
            EventInViewRequest::new(request_label, &inputs, 0, declared_view)
                .with_claimed_event_id(claim),
        );

        assert_eq!(report.primary_verdict, PrimaryVerdict::Malformed);
        assert_eq!(report.primary_reason_code, ReasonCode::SyntaxDuplicateField);
        assert_eq!(report.event_id, None);
        assert_eq!(
            report.subject,
            SubjectReference::VerificationRequest(crate::model::VerificationRequestSubject {
                verification_request_label: "request/duplicate-label".to_owned(),
            })
        );
        assert_eq!(report.reasons.len(), 1);
        assert_eq!(report.reasons[0].subject, Some(report.subject.clone()));
        assert_eq!(
            report.reasons[0].path.as_deref(),
            Some("/request/input_labels")
        );
        let json = serde_json::to_string(&report).expect("request failure serializes");
        assert!(json.contains("verification_request_label"));
        assert!(!json.contains("fixture_input_label"));
        assert_preserved_request_claim(&report, claim);
        emit_report(&report);
    }

    #[test]
    fn request_object_bound_counts_duplicates_before_deduplication() {
        let request_label =
            RequestLabel::new("request/duplicate-bound").expect("valid request label");
        let at_limit_labels = (0..GATE1_MAX_INPUT_OBJECTS)
            .map(|index| format!("input/duplicate-{index}"))
            .collect::<Vec<_>>();
        let at_limit = at_limit_labels
            .iter()
            .map(|label| RawEventInput::new(InputLabel::new(label).expect("valid label"), &[]))
            .collect::<Vec<_>>();
        assert_eq!(
            preflight_event_inputs(&at_limit),
            Ok(RequestFootprint {
                object_count: GATE1_MAX_INPUT_OBJECTS,
                aggregate_bytes: 0,
            })
        );

        let over_limit_labels = (0..=GATE1_MAX_INPUT_OBJECTS)
            .map(|index| format!("input/duplicate-{index}"))
            .collect::<Vec<_>>();
        let over_limit = over_limit_labels
            .iter()
            .map(|label| RawEventInput::new(InputLabel::new(label).expect("valid label"), &[]))
            .collect::<Vec<_>>();
        assert_eq!(
            preflight_event_inputs(&over_limit),
            Err(RequestBound::ObjectCount)
        );
        let declared_view = EvidenceViewId::new(Digest32::new([0_u8; 32]));
        let report = verify_event_in_view(EventInViewRequest::new(
            request_label,
            &over_limit,
            0,
            declared_view,
        ));
        assert_eq!(report.primary_verdict, PrimaryVerdict::Malformed);
        assert_eq!(report.primary_reason_code, ReasonCode::SyntaxBoundExceeded);
        assert_eq!(report.event_id, None);
        assert_eq!(report.state.state, ReconstructedState::NotEvaluated);
        assert!(report.state.projection.accepted_event_ids.is_empty());
    }

    #[test]
    fn request_byte_bound_accepts_exact_limit_and_rejects_one_more() {
        const CHUNK_BYTES: usize = 16_384;
        let request_label = RequestLabel::new("request/byte-bound").expect("valid request label");
        let chunk = vec![0_u8; CHUNK_BYTES];
        let larger_chunk = vec![0_u8; CHUNK_BYTES + 1];
        let labels = (0..GATE1_MAX_INPUT_OBJECTS)
            .map(|index| format!("input/repeated-chunk-{index}"))
            .collect::<Vec<_>>();
        let at_limit = labels
            .iter()
            .map(|label| RawEventInput::new(InputLabel::new(label).expect("valid label"), &chunk))
            .collect::<Vec<_>>();
        assert_eq!(
            preflight_event_inputs(&at_limit),
            Ok(RequestFootprint {
                object_count: GATE1_MAX_INPUT_OBJECTS,
                aggregate_bytes: GATE1_MAX_INPUT_BYTES,
            })
        );
        let at_limit_view =
            evidence_view_id_from_inputs(&at_limit).expect("bounded inputs have an evidence view");
        let admitted = verify_event_in_view(EventInViewRequest::new(
            request_label,
            &at_limit,
            0,
            at_limit_view,
        ));
        assert_ne!(
            admitted.primary_reason_code,
            ReasonCode::SyntaxBoundExceeded,
            "the exact aggregate limit must reach selected-subject parsing"
        );

        let mut over_limit = at_limit;
        over_limit[0] = RawEventInput::new(
            InputLabel::new(&labels[0]).expect("valid label"),
            &larger_chunk,
        );
        assert_eq!(
            preflight_event_inputs(&over_limit),
            Err(RequestBound::AggregateBytes)
        );
        let rejected = verify_event_in_view(
            EventInViewRequest::new(request_label, &over_limit, 0, at_limit_view)
                .with_claimed_event_id(Digest32::new([0x45_u8; 32])),
        );
        assert_eq!(rejected.primary_verdict, PrimaryVerdict::Malformed);
        assert_eq!(
            rejected.primary_reason_code,
            ReasonCode::SyntaxBoundExceeded
        );
        assert_eq!(rejected.event_id, None);
        assert!(rejected.state.projection.accepted_event_ids.is_empty());
        assert_preserved_request_claim(&rejected, Digest32::new([0x45_u8; 32]));
        assert!(rejected.is_role_conformance_evidence_eligible());
    }

    #[test]
    fn claimed_event_id_cannot_select_input_or_create_continuation() {
        let first_key = SigningKey::from_bytes(&[7_u8; 32]);
        let first_payload = unsigned_genesis_payload(&first_key);
        let first_bytes = complete_event_with_algorithm(&first_payload, &first_key, -8);
        let first_event_id = hash_event_id(&first_bytes);

        let second_key = SigningKey::from_bytes(&[8_u8; 32]);
        let second_payload = unsigned_genesis_payload(&second_key);
        let second_bytes = complete_event_with_algorithm(&second_payload, &second_key, -8);
        let second_event_id = hash_event_id(&second_bytes);
        assert_ne!(first_event_id, second_event_id);

        let request_label = RequestLabel::new("request/claimed-id").expect("valid request label");
        let first_label = InputLabel::new("input/first").expect("valid label");
        let second_label = InputLabel::new("input/second").expect("valid label");
        let inputs = [
            RawEventInput::new(first_label, &first_bytes),
            RawEventInput::new(second_label, &second_bytes),
        ];
        let evidence_view_id =
            evidence_view_id_from_inputs(&inputs).expect("bounded inputs have an evidence view");
        let report = verify_event_in_view(
            EventInViewRequest::new(request_label, &inputs, 1, evidence_view_id)
                .with_claimed_event_id(first_event_id),
        );

        assert_eq!(report.event_id, Some(second_event_id));
        assert_eq!(report.computed_identifiers.event_id, Some(second_event_id));
        assert_eq!(
            report.cryptography.identifier.claimed,
            Some(SubjectReference::Typed(TypedReference::event_id(
                first_event_id
            )))
        );
        assert_eq!(
            report.cryptography.identifier.computed,
            Some(SubjectReference::Typed(TypedReference::event_id(
                second_event_id
            )))
        );
        assert_eq!(report.primary_verdict, PrimaryVerdict::IdentifierMismatch);
        assert_eq!(
            report.primary_reason_code,
            ReasonCode::CryptoIdentifierMismatch
        );
        assert_eq!(report.disposition, Disposition::Reject);
        assert_eq!(report.continuation_context(), None);
        assert_eq!(report.projection, None);
        assert!(report.state.projection.accepted_event_ids.is_empty());
        assert!(report.evidence.supplied_reference_ids.is_empty());
        assert_no_later_claims(&report);
        assert_eq!(
            report.operation_limitations,
            [
                "completeness_not_globally_provable",
                "device_event_authority_outside_gate1_minimum",
            ]
        );
    }

    #[test]
    fn claimed_event_id_cross_product_stops_at_the_reached_layer() {
        let wrong_claim = Digest32::new([0x42; 32]);
        let (root_key, valid_genesis_bytes, genesis_result) = genesis_fixture();
        assert_ne!(hash_event_id(&valid_genesis_bytes), wrong_claim);

        let valid = verify_with_claimed_event_id(&valid_genesis_bytes, wrong_claim);
        assert_eq!(valid.primary_verdict, PrimaryVerdict::IdentifierMismatch);
        assert_eq!(
            valid
                .reasons
                .iter()
                .map(|reason| reason.code)
                .collect::<Vec<_>>(),
            [ReasonCode::CryptoIdentifierMismatch]
        );
        assert_eq!(valid.cryptography.signature.state, CryptographyState::Valid);
        assert_no_later_claims(&valid);
        emit_report(&valid);

        let mut invalid_signature_bytes = valid_genesis_bytes.clone();
        *invalid_signature_bytes
            .last_mut()
            .expect("event has signature") ^= 1;
        let invalid_signature = verify_with_claimed_event_id(&invalid_signature_bytes, wrong_claim);
        assert_eq!(
            invalid_signature.primary_verdict,
            PrimaryVerdict::InvalidSignature
        );
        assert_eq!(
            invalid_signature.primary_reason_code,
            ReasonCode::CryptoSignatureInvalid
        );
        assert_eq!(
            invalid_signature
                .reasons
                .iter()
                .map(|reason| reason.code)
                .collect::<Vec<_>>(),
            [
                ReasonCode::CryptoIdentifierMismatch,
                ReasonCode::CryptoSignatureInvalid,
            ]
        );
        assert_no_later_claims(&invalid_signature);
        emit_report(&invalid_signature);

        let forbidden_payload = unsigned_genesis_payload(&root_key);
        let forbidden_bytes = complete_event_with_algorithm(&forbidden_payload, &root_key, -7);
        let forbidden = verify_with_claimed_event_id(&forbidden_bytes, wrong_claim);
        assert_eq!(
            forbidden.primary_verdict,
            PrimaryVerdict::IdentifierMismatch
        );
        assert_eq!(
            forbidden
                .reasons
                .iter()
                .map(|reason| reason.code)
                .collect::<Vec<_>>(),
            [
                ReasonCode::CryptoAlgorithmForbidden,
                ReasonCode::CryptoIdentifierMismatch,
            ]
        );
        assert_eq!(
            forbidden.cryptography.algorithm.state,
            CryptographyState::Invalid
        );
        assert_eq!(
            forbidden.cryptography.signature.state,
            CryptographyState::NotEvaluated
        );
        assert_no_later_claims(&forbidden);
        emit_report(&forbidden);

        let Projection::IdentityGenesis(genesis) =
            genesis_result.projection.expect("genesis projection")
        else {
            panic!("genesis projection");
        };
        let device_key = SigningKey::from_bytes(&[23_u8; 32]);
        let delegation_body = value_map(vec![
            (
                Value::Unsigned(0),
                descriptor(device_key.verifying_key().to_bytes()),
            ),
            (
                Value::Unsigned(1),
                Value::Array(vec![Value::Text("social.post")]),
            ),
            (Value::Unsigned(2), Value::Null),
        ]);
        let delegation_payload = payload_value(
            PayloadParts {
                profile: "ion.core",
                kind: "key.delegate",
                issuer: Some(genesis.identity_id),
                signing_key: Some(genesis.root_key_id),
                sequence: 1,
                previous: Some(genesis.genesis_event_id),
                scope: None,
                body: delegation_body,
            },
            0,
        );
        let delegation_bytes = complete_event_with_algorithm(&delegation_payload, &root_key, -8);
        let formerly_unverified = verify_with_claimed_event_id(&delegation_bytes, wrong_claim);
        assert_eq!(
            formerly_unverified.primary_verdict,
            PrimaryVerdict::IdentifierMismatch
        );
        assert_eq!(
            formerly_unverified
                .reasons
                .iter()
                .map(|reason| reason.code)
                .collect::<Vec<_>>(),
            [ReasonCode::CryptoIdentifierMismatch]
        );
        assert_eq!(
            formerly_unverified.cryptography.signature.state,
            CryptographyState::NotEvaluated
        );
        assert_no_later_claims(&formerly_unverified);
        emit_report(&formerly_unverified);

        let mut optional_payload = unsigned_genesis_payload(&root_key);
        let extension_value = Box::leak(vec![0xf6].into_boxed_slice());
        replace_payload_field(
            &mut optional_payload,
            13,
            Value::Array(vec![Value::Array(vec![
                Value::Text("test.hint"),
                Value::Unsigned(0),
                Value::Unsigned(0),
                Value::Bytes(extension_value),
            ])]),
        );
        let optional_bytes = complete_event_with_algorithm(&optional_payload, &root_key, -8);
        let optional = verify_with_claimed_event_id(&optional_bytes, wrong_claim);
        assert_eq!(optional.primary_verdict, PrimaryVerdict::IdentifierMismatch);
        assert_eq!(
            optional
                .reasons
                .iter()
                .map(|reason| reason.code)
                .collect::<Vec<_>>(),
            [ReasonCode::CryptoIdentifierMismatch]
        );
        assert_no_later_claims(&optional);
        emit_report(&optional);

        let malformed = verify_with_claimed_event_id(&[0xff], wrong_claim);
        assert_eq!(malformed.primary_verdict, PrimaryVerdict::Malformed);
        assert_eq!(malformed.event_id, None);
        assert!(
            !malformed
                .reasons
                .iter()
                .any(|reason| reason.code == ReasonCode::CryptoIdentifierMismatch)
        );
        assert_eq!(
            malformed.cryptography.identifier.claimed,
            Some(SubjectReference::Typed(TypedReference::event_id(
                wrong_claim
            )))
        );
        assert_no_later_claims(&malformed);
        emit_report(&malformed);

        let mut noncanonical_bytes = valid_genesis_bytes.clone();
        assert_eq!(noncanonical_bytes[0], 0xd2);
        noncanonical_bytes.splice(0..1, [0xd8, 0x12]);
        let noncanonical = verify_with_claimed_event_id(&noncanonical_bytes, wrong_claim);
        assert_eq!(noncanonical.primary_verdict, PrimaryVerdict::Noncanonical);
        assert_eq!(noncanonical.event_id, None);
        assert!(
            !noncanonical
                .reasons
                .iter()
                .any(|reason| reason.code == ReasonCode::CryptoIdentifierMismatch)
        );
        assert_no_later_claims(&noncanonical);
        emit_report(&noncanonical);

        let unsupported_payload = payload_value(
            PayloadParts {
                profile: "ion.core",
                kind: "identity.genesis",
                issuer: None,
                signing_key: None,
                sequence: 0,
                previous: None,
                scope: None,
                body: Value::Null,
            },
            1,
        );
        let unsupported_bytes = complete_event_with_algorithm(&unsupported_payload, &root_key, -8);
        let unsupported = verify_with_claimed_event_id(&unsupported_bytes, wrong_claim);
        assert_eq!(
            unsupported.primary_verdict,
            PrimaryVerdict::UnsupportedProtocolVersion
        );
        assert_eq!(unsupported.event_id, None);
        assert_eq!(unsupported.semantics.state, SemanticsState::Unsupported);
        assert_eq!(unsupported.authority.state, AuthorityState::NotEvaluated);
        assert_eq!(unsupported.state.state, ReconstructedState::NotEvaluated);
        assert!(unsupported.evidence.supplied_reference_ids.is_empty());
        assert!(
            !unsupported
                .reasons
                .iter()
                .any(|reason| reason.code == ReasonCode::CryptoIdentifierMismatch)
        );
        assert_eq!(
            unsupported.cryptography.identifier.claimed,
            Some(SubjectReference::Typed(TypedReference::event_id(
                wrong_claim
            )))
        );
        emit_report(&unsupported);
    }

    #[test]
    fn normalized_result_serializes_registry_codes_not_library_errors() {
        let (_, _, result) = genesis_fixture();
        let json = serde_json::to_string(&result).expect("serialize result");
        assert!(json.contains("ION.VERIFY.AUTHORITY.NOT_REQUESTED"));
        assert!(!json.contains("ed25519"));
        emit_report(&result);
    }
}
