use std::fmt;

use serde::{Serialize, ser::SerializeStruct};

#[derive(Clone, Copy, Eq, Hash, Ord, PartialEq, PartialOrd)]
pub struct Digest32(pub(crate) [u8; 32]);

impl Digest32 {
    pub const fn new(bytes: [u8; 32]) -> Self {
        Self(bytes)
    }

    pub const fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }

    pub const fn into_bytes(self) -> [u8; 32] {
        self.0
    }
}

impl From<[u8; 32]> for Digest32 {
    fn from(value: [u8; 32]) -> Self {
        Self(value)
    }
}

impl fmt::Debug for Digest32 {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(&hex::encode(self.0))
    }
}

impl fmt::Display for Digest32 {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(&hex::encode(self.0))
    }
}

impl Serialize for Digest32 {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: serde::Serializer,
    {
        serializer.serialize_str(&hex::encode(self.0))
    }
}

/// A bounded fixture-local label for input that may not acquire a protocol ID.
///
/// Labels are diagnostic metadata only. They are never used to resolve an Ion
/// reference, select a signing key, or establish authority.
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub struct InputLabel<'a>(&'a str);

impl<'a> InputLabel<'a> {
    pub fn new(label: &'a str) -> Result<Self, InvalidInputLabel> {
        let mut bytes = label.bytes();
        let valid = label.len() <= 128
            && bytes
                .next()
                .is_some_and(|byte| byte.is_ascii_alphanumeric())
            && bytes.all(|byte| {
                byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'_' | b'/' | b'-')
            });
        valid.then_some(Self(label)).ok_or(InvalidInputLabel)
    }

    pub const fn as_str(self) -> &'a str {
        self.0
    }
}

impl<'a> TryFrom<&'a str> for InputLabel<'a> {
    type Error = InvalidInputLabel;

    fn try_from(value: &'a str) -> Result<Self, Self::Error> {
        Self::new(value)
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct InvalidInputLabel;

impl fmt::Display for InvalidInputLabel {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(
            "input label must be 1-128 ASCII letters, digits, '.', '_', '/', or '-', and start with a letter or digit",
        )
    }
}

impl std::error::Error for InvalidInputLabel {}

/// A diagnostic label for the request itself, distinct from every raw input.
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub struct RequestLabel<'a>(InputLabel<'a>);

impl<'a> RequestLabel<'a> {
    pub fn new(label: &'a str) -> Result<Self, InvalidInputLabel> {
        InputLabel::new(label).map(Self)
    }

    pub const fn as_str(self) -> &'a str {
        self.0.as_str()
    }

    /// Returns the same already-validated bytes for bounded diagnostics.
    pub const fn as_input_label(self) -> InputLabel<'a> {
        self.0
    }
}

impl<'a> TryFrom<&'a str> for RequestLabel<'a> {
    type Error = InvalidInputLabel;

    fn try_from(value: &'a str) -> Result<Self, Self::Error> {
        Self::new(value)
    }
}

/// One borrowed, hostile event input in a declared evidence view.
///
/// The bytes and label carry no verification status. In particular, this type
/// cannot inject a resolved signer or a verified predecessor.
#[derive(Clone, Copy, Eq, PartialEq)]
pub struct RawEventInput<'a> {
    label: InputLabel<'a>,
    bytes: &'a [u8],
}

impl fmt::Debug for RawEventInput<'_> {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("RawEventInput")
            .field("label", &self.label)
            .field("byte_length", &self.bytes.len())
            .finish()
    }
}

impl<'a> RawEventInput<'a> {
    pub const fn new(label: InputLabel<'a>, bytes: &'a [u8]) -> Self {
        Self { label, bytes }
    }

    pub const fn label(self) -> InputLabel<'a> {
        self.label
    }

    pub const fn bytes(self) -> &'a [u8] {
        self.bytes
    }
}

/// A narrow Preview 0 request for one locally selected event in raw input.
///
/// Stage 1 checks the whole input slice against Gate 1 aggregate limits, then
/// recomputes the mandatory declared EvidenceViewId before it runs the existing
/// single-event verifier for `subject_index`. Other objects are not yet
/// reconstructed as evidence. `claimed_event_id` is only a claim about the
/// selected bytes; it never selects an input or resolves trust. A conformance
/// adapter resolves its unique `subject_input_label` to this local index before
/// constructing the request.
#[derive(Clone, Copy)]
pub struct EventInViewRequest<'a> {
    request_label: RequestLabel<'a>,
    inputs: &'a [RawEventInput<'a>],
    subject_index: usize,
    evidence_view_id: EvidenceViewId,
    claimed_event_id: Option<Digest32>,
}

impl fmt::Debug for EventInViewRequest<'_> {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("EventInViewRequest")
            .field("request_label", &self.request_label)
            .field("input_count", &self.inputs.len())
            .field("subject_index", &self.subject_index)
            .field("evidence_view_id", &self.evidence_view_id)
            .field("claimed_event_id", &self.claimed_event_id)
            .finish()
    }
}

impl<'a> EventInViewRequest<'a> {
    pub const fn new(
        request_label: RequestLabel<'a>,
        inputs: &'a [RawEventInput<'a>],
        subject_index: usize,
        evidence_view_id: EvidenceViewId,
    ) -> Self {
        Self {
            request_label,
            inputs,
            subject_index,
            evidence_view_id,
            claimed_event_id: None,
        }
    }

    pub const fn with_claimed_event_id(mut self, claimed_event_id: Digest32) -> Self {
        self.claimed_event_id = Some(claimed_event_id);
        self
    }

    pub const fn request_label(self) -> RequestLabel<'a> {
        self.request_label
    }

    pub const fn inputs(self) -> &'a [RawEventInput<'a>] {
        self.inputs
    }

    pub const fn subject_index(self) -> usize {
        self.subject_index
    }

    pub const fn evidence_view_id(self) -> EvidenceViewId {
        self.evidence_view_id
    }

    pub const fn claimed_event_id(self) -> Option<Digest32> {
        self.claimed_event_id
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum VerificationOperation {
    #[serde(rename = "event.verify")]
    VerifyEvent,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum SyntaxState {
    NotEvaluated,
    Dispatchable,
    Malformed,
    Noncanonical,
    Canonical,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum CryptographyState {
    NotEvaluated,
    Invalid,
    Unsupported,
    Valid,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum SemanticsState {
    NotEvaluated,
    Invalid,
    Unsupported,
    Valid,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum ObservationState {
    NotRequired,
    NotEvaluated,
    Unobserved,
    Observed,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum AuthorityState {
    NotRequested,
    NotEvaluated,
    Unverified,
    NonAuthoritative,
    AuthoritativeWithinScope,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum ReconstructedState {
    NotEvaluated,
    Incomplete,
    Reconstructed,
    Conflicting,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum PrimaryVerdict {
    Malformed,
    Noncanonical,
    UnsupportedProtocolVersion,
    UnsupportedAlgorithm,
    InvalidSignature,
    IdentifierMismatch,
    UnsupportedEventKind,
    SemanticInvalid,
    UnsupportedCriticalExtension,
    UnsupportedProfile,
    Conflicting,
    Unobserved,
    Unverified,
    ValidNonAuthoritative,
    ValidAuthoritativeWithinScope,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Disposition {
    Reject,
    RejectUnsupported,
    PreserveWithoutSemanticClaim,
    PreserveConflict,
    PreservePendingEvidence,
    AcceptWithoutAuthority,
    AcceptAuthorityWithinScope,
}

#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq, Serialize)]
pub enum ReasonCode {
    #[serde(rename = "ION.VERIFY.SYNTAX.BOUND_EXCEEDED")]
    SyntaxBoundExceeded,
    #[serde(rename = "ION.VERIFY.SYNTAX.DECODE_FAILED")]
    SyntaxDecodeFailed,
    #[serde(rename = "ION.VERIFY.SYNTAX.DUPLICATE_FIELD")]
    SyntaxDuplicateField,
    #[serde(rename = "ION.VERIFY.SYNTAX.REQUIRED_FIELD_MISSING")]
    SyntaxRequiredFieldMissing,
    #[serde(rename = "ION.VERIFY.SYNTAX.FIELD_TYPE_INVALID")]
    SyntaxFieldTypeInvalid,
    #[serde(rename = "ION.VERIFY.SYNTAX.TRAILING_DATA")]
    SyntaxTrailingData,
    #[serde(rename = "ION.VERIFY.SYNTAX.NONCANONICAL_ENCODING")]
    SyntaxNoncanonicalEncoding,
    #[serde(rename = "ION.VERIFY.CRYPTO.SIGNATURE_INVALID")]
    CryptoSignatureInvalid,
    #[serde(rename = "ION.VERIFY.CRYPTO.SIGNATURE_INPUT_INVALID")]
    CryptoSignatureInputInvalid,
    #[serde(rename = "ION.VERIFY.CRYPTO.IDENTIFIER_MISMATCH")]
    CryptoIdentifierMismatch,
    #[serde(rename = "ION.VERIFY.CRYPTO.DIGEST_MISMATCH")]
    CryptoDigestMismatch,
    #[serde(rename = "ION.VERIFY.CRYPTO.ALGORITHM_UNSUPPORTED")]
    CryptoAlgorithmUnsupported,
    #[serde(rename = "ION.VERIFY.CRYPTO.ALGORITHM_FORBIDDEN")]
    CryptoAlgorithmForbidden,
    #[serde(rename = "ION.VERIFY.SEMANTICS.SCHEMA_INVALID")]
    SemanticsSchemaInvalid,
    #[serde(rename = "ION.VERIFY.SEMANTICS.PROTOCOL_VERSION_UNSUPPORTED")]
    SemanticsProtocolVersionUnsupported,
    #[serde(rename = "ION.VERIFY.SEMANTICS.EVENT_KIND_UNSUPPORTED")]
    SemanticsEventKindUnsupported,
    #[serde(rename = "ION.VERIFY.SEMANTICS.CRITICAL_EXTENSION_UNSUPPORTED")]
    SemanticsCriticalExtensionUnsupported,
    #[serde(rename = "ION.VERIFY.SEMANTICS.OPTIONAL_EXTENSION_PRESERVED")]
    SemanticsOptionalExtensionPreserved,
    #[serde(rename = "ION.VERIFY.SEMANTICS.PROFILE_UNSUPPORTED")]
    SemanticsProfileUnsupported,
    #[serde(rename = "ION.VERIFY.SEMANTICS.UNKNOWN_AUTHORITY_FORBIDDEN")]
    SemanticsUnknownAuthorityForbidden,
    #[serde(rename = "ION.VERIFY.SEMANTICS.SIGNER_SEQUENCE_INVALID")]
    SemanticsSignerSequenceInvalid,
    #[serde(rename = "ION.VERIFY.SEMANTICS.SIGNER_PREVIOUS_INVALID")]
    SemanticsSignerPreviousInvalid,
    #[serde(rename = "ION.VERIFY.SEMANTICS.DELEGATION_INVALID")]
    SemanticsDelegationInvalid,
    #[serde(rename = "ION.VERIFY.OBSERVATION.REQUIRED_EVIDENCE_MISSING")]
    ObservationRequiredEvidenceMissing,
    #[serde(rename = "ION.VERIFY.OBSERVATION.EVIDENCE_INVALID")]
    ObservationEvidenceInvalid,
    #[serde(rename = "ION.VERIFY.OBSERVATION.EFFECTIVE_TIME_UNRESOLVED")]
    ObservationEffectiveTimeUnresolved,
    #[serde(rename = "ION.VERIFY.EVIDENCE.REFERENCE_MISSING")]
    EvidenceReferenceMissing,
    #[serde(rename = "ION.VERIFY.EVIDENCE.REFERENCE_UNVERIFIED")]
    EvidenceReferenceUnverified,
    #[serde(rename = "ION.VERIFY.AUTHORITY.PROOF_MISSING")]
    AuthorityProofMissing,
    #[serde(rename = "ION.VERIFY.AUTHORITY.NOT_REQUESTED")]
    AuthorityNotRequested,
    #[serde(rename = "ION.VERIFY.AUTHORITY.CLAIM_NON_AUTHORITATIVE")]
    AuthorityClaimNonAuthoritative,
    #[serde(rename = "ION.VERIFY.AUTHORITY.ACTION_NOT_GRANTED")]
    AuthorityActionNotGranted,
    #[serde(rename = "ION.VERIFY.AUTHORITY.SCOPE_MISMATCH")]
    AuthorityScopeMismatch,
    #[serde(rename = "ION.VERIFY.AUTHORITY.EXPIRED")]
    AuthorityExpired,
    #[serde(rename = "ION.VERIFY.AUTHORITY.REVOKED")]
    AuthorityRevoked,
    #[serde(rename = "ION.VERIFY.AUTHORITY.WITHIN_SCOPE")]
    AuthorityWithinScope,
    #[serde(rename = "ION.VERIFY.STATE.COMPETING_HEADS")]
    StateCompetingHeads,
    #[serde(rename = "ION.VERIFY.STATE.INCOMPLETE")]
    StateIncomplete,
}

impl ReasonCode {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::SyntaxBoundExceeded => "ION.VERIFY.SYNTAX.BOUND_EXCEEDED",
            Self::SyntaxDecodeFailed => "ION.VERIFY.SYNTAX.DECODE_FAILED",
            Self::SyntaxDuplicateField => "ION.VERIFY.SYNTAX.DUPLICATE_FIELD",
            Self::SyntaxRequiredFieldMissing => "ION.VERIFY.SYNTAX.REQUIRED_FIELD_MISSING",
            Self::SyntaxFieldTypeInvalid => "ION.VERIFY.SYNTAX.FIELD_TYPE_INVALID",
            Self::SyntaxTrailingData => "ION.VERIFY.SYNTAX.TRAILING_DATA",
            Self::SyntaxNoncanonicalEncoding => "ION.VERIFY.SYNTAX.NONCANONICAL_ENCODING",
            Self::CryptoSignatureInvalid => "ION.VERIFY.CRYPTO.SIGNATURE_INVALID",
            Self::CryptoSignatureInputInvalid => "ION.VERIFY.CRYPTO.SIGNATURE_INPUT_INVALID",
            Self::CryptoIdentifierMismatch => "ION.VERIFY.CRYPTO.IDENTIFIER_MISMATCH",
            Self::CryptoDigestMismatch => "ION.VERIFY.CRYPTO.DIGEST_MISMATCH",
            Self::CryptoAlgorithmUnsupported => "ION.VERIFY.CRYPTO.ALGORITHM_UNSUPPORTED",
            Self::CryptoAlgorithmForbidden => "ION.VERIFY.CRYPTO.ALGORITHM_FORBIDDEN",
            Self::SemanticsSchemaInvalid => "ION.VERIFY.SEMANTICS.SCHEMA_INVALID",
            Self::SemanticsProtocolVersionUnsupported => {
                "ION.VERIFY.SEMANTICS.PROTOCOL_VERSION_UNSUPPORTED"
            }
            Self::SemanticsEventKindUnsupported => "ION.VERIFY.SEMANTICS.EVENT_KIND_UNSUPPORTED",
            Self::SemanticsCriticalExtensionUnsupported => {
                "ION.VERIFY.SEMANTICS.CRITICAL_EXTENSION_UNSUPPORTED"
            }
            Self::SemanticsOptionalExtensionPreserved => {
                "ION.VERIFY.SEMANTICS.OPTIONAL_EXTENSION_PRESERVED"
            }
            Self::SemanticsProfileUnsupported => "ION.VERIFY.SEMANTICS.PROFILE_UNSUPPORTED",
            Self::SemanticsUnknownAuthorityForbidden => {
                "ION.VERIFY.SEMANTICS.UNKNOWN_AUTHORITY_FORBIDDEN"
            }
            Self::SemanticsSignerSequenceInvalid => "ION.VERIFY.SEMANTICS.SIGNER_SEQUENCE_INVALID",
            Self::SemanticsSignerPreviousInvalid => "ION.VERIFY.SEMANTICS.SIGNER_PREVIOUS_INVALID",
            Self::SemanticsDelegationInvalid => "ION.VERIFY.SEMANTICS.DELEGATION_INVALID",
            Self::ObservationRequiredEvidenceMissing => {
                "ION.VERIFY.OBSERVATION.REQUIRED_EVIDENCE_MISSING"
            }
            Self::ObservationEvidenceInvalid => "ION.VERIFY.OBSERVATION.EVIDENCE_INVALID",
            Self::ObservationEffectiveTimeUnresolved => {
                "ION.VERIFY.OBSERVATION.EFFECTIVE_TIME_UNRESOLVED"
            }
            Self::EvidenceReferenceMissing => "ION.VERIFY.EVIDENCE.REFERENCE_MISSING",
            Self::EvidenceReferenceUnverified => "ION.VERIFY.EVIDENCE.REFERENCE_UNVERIFIED",
            Self::AuthorityProofMissing => "ION.VERIFY.AUTHORITY.PROOF_MISSING",
            Self::AuthorityNotRequested => "ION.VERIFY.AUTHORITY.NOT_REQUESTED",
            Self::AuthorityClaimNonAuthoritative => "ION.VERIFY.AUTHORITY.CLAIM_NON_AUTHORITATIVE",
            Self::AuthorityActionNotGranted => "ION.VERIFY.AUTHORITY.ACTION_NOT_GRANTED",
            Self::AuthorityScopeMismatch => "ION.VERIFY.AUTHORITY.SCOPE_MISMATCH",
            Self::AuthorityExpired => "ION.VERIFY.AUTHORITY.EXPIRED",
            Self::AuthorityRevoked => "ION.VERIFY.AUTHORITY.REVOKED",
            Self::AuthorityWithinScope => "ION.VERIFY.AUTHORITY.WITHIN_SCOPE",
            Self::StateCompetingHeads => "ION.VERIFY.STATE.COMPETING_HEADS",
            Self::StateIncomplete => "ION.VERIFY.STATE.INCOMPLETE",
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum ReferenceType {
    EventId,
    IdentityId,
    KeyId,
    KeyFingerprint,
    BlobDigest,
}

impl ReferenceType {
    pub(crate) const fn as_str(self) -> &'static str {
        match self {
            Self::EventId => "event_id",
            Self::IdentityId => "identity_id",
            Self::KeyId => "key_id",
            Self::KeyFingerprint => "key_fingerprint",
            Self::BlobDigest => "blob_digest",
        }
    }
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct TypedReference {
    #[serde(rename = "type")]
    pub reference_type: ReferenceType,
    #[serde(rename = "hex")]
    pub digest: Digest32,
}

/// Conformance-only identity of the exact, bounded transported input multiset.
///
/// This is deliberately not a [`TypedReference`]: it is neither an Ion object
/// identifier nor a protocol reference. Its JSON representation is the closed
/// ADR 0010 object `{ "type": "evidence_view_id", "hex": "..." }`.
#[derive(Clone, Copy, Debug, Eq, Hash, Ord, PartialEq, PartialOrd)]
pub struct EvidenceViewId(Digest32);

impl EvidenceViewId {
    pub const fn new(digest: Digest32) -> Self {
        Self(digest)
    }

    pub const fn digest(self) -> Digest32 {
        self.0
    }
}

impl Serialize for EvidenceViewId {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: serde::Serializer,
    {
        let mut value = serializer.serialize_struct("EvidenceViewId", 2)?;
        value.serialize_field("type", "evidence_view_id")?;
        value.serialize_field("hex", &self.0)?;
        value.end()
    }
}

impl TypedReference {
    pub const fn event_id(digest: Digest32) -> Self {
        Self {
            reference_type: ReferenceType::EventId,
            digest,
        }
    }

    pub const fn identity_id(digest: Digest32) -> Self {
        Self {
            reference_type: ReferenceType::IdentityId,
            digest,
        }
    }

    pub const fn key_id(digest: Digest32) -> Self {
        Self {
            reference_type: ReferenceType::KeyId,
            digest,
        }
    }
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct FixtureInputSubject {
    pub fixture_input_label: String,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct VerificationRequestSubject {
    pub verification_request_label: String,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
#[serde(untagged)]
pub enum SubjectReference {
    Typed(TypedReference),
    FixtureInput(FixtureInputSubject),
    VerificationRequest(VerificationRequestSubject),
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize)]
pub struct WireVersion {
    pub major: u16,
    pub minor: u16,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct VersionedIdentifier {
    pub id: String,
    pub major: u16,
    pub minor: u16,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct DeclaredVersions {
    pub wire: Option<WireVersion>,
    pub profiles: Vec<VersionedIdentifier>,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct Reason {
    pub code: ReasonCode,
    pub subject: Option<SubjectReference>,
    pub path: Option<String>,
}

impl Reason {
    pub(crate) fn new(
        code: ReasonCode,
        subject: Option<SubjectReference>,
        path: Option<&str>,
    ) -> Self {
        Self {
            code,
            subject,
            path: path.map(canonical_reason_path),
        }
    }
}

fn canonical_reason_path(path: &str) -> String {
    if path.starts_with('/') {
        return path.to_owned();
    }

    let logical = match path {
        "event" | "event.cose_sign1" => "envelope",
        "event.cose_tag" => "envelope.tag",
        "event.protected" => "envelope.protected",
        "event.unprotected" => "envelope.unprotected",
        "event.payload" => "envelope.payload",
        "event.signature" | "signature" => "envelope.signature",
        path if path.starts_with("event.protected.") => {
            return format!(
                "/envelope/protected/{}",
                path.trim_start_matches("event.protected.")
                    .replace("[]", "/items")
                    .replace('.', "/")
            );
        }
        path => path,
    };
    format!("/{}", logical.replace("[]", "/items").replace('.', "/"))
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct ExtensionRef {
    pub id: String,
    pub major: u16,
    pub minor: u16,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct GenesisProjection {
    pub genesis_event_id: Digest32,
    pub identity_id: Digest32,
    pub root_key_fingerprint: Digest32,
    pub root_key_id: Digest32,
    pub root_public_key: [u8; 32],
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct DelegationProjection {
    pub delegation_event_id: Digest32,
    pub identity_id: Digest32,
    pub parent_root_key_id: Digest32,
    pub device_key_id: Digest32,
    pub device_public_key: [u8; 32],
    pub permitted_event_kinds: Vec<String>,
    pub scope: Option<Digest32>,
    pub expires_at_ms: Option<u64>,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum Projection {
    IdentityGenesis(GenesisProjection),
    KeyDelegation(DelegationProjection),
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct SyntaxDimension {
    pub state: SyntaxState,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct IdentifierSubresult {
    pub state: CryptographyState,
    pub claimed: Option<SubjectReference>,
    pub computed: Option<SubjectReference>,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct DigestSubresult {
    pub state: CryptographyState,
    pub claimed: Option<Digest32>,
    pub computed: Option<Digest32>,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct AlgorithmSubresult {
    pub state: CryptographyState,
    pub cose_algorithm: Option<i64>,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct SignatureSubresult {
    pub state: CryptographyState,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct CryptographyDimension {
    pub state: CryptographyState,
    pub identifier: IdentifierSubresult,
    pub digest: DigestSubresult,
    pub algorithm: AlgorithmSubresult,
    pub signature: SignatureSubresult,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct SemanticsDimension {
    pub state: SemanticsState,
    pub profile: Option<VersionedIdentifier>,
    pub unsupported_profiles: Vec<VersionedIdentifier>,
    pub preserved_optional_extensions: Vec<VersionedIdentifier>,
    pub rejected_critical_extensions: Vec<VersionedIdentifier>,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct ObservationDimension {
    pub state: ObservationState,
    pub policy_reference: Option<SubjectReference>,
    pub accepted_evidence_ids: Vec<TypedReference>,
    pub rejected_evidence_ids: Vec<TypedReference>,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct AuthorityScope {
    pub action: String,
    pub resource: Option<SubjectReference>,
    pub constraints: Vec<String>,
    pub profile: Option<VersionedIdentifier>,
    pub effective_time_basis: Option<SubjectReference>,
    pub expires_at_ms: Option<u64>,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct AuthorityDimension {
    pub state: AuthorityState,
    pub scope: Option<AuthorityScope>,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct ComputedIdentifiers {
    pub event_id: Option<Digest32>,
    pub identity_id: Option<Digest32>,
    pub key_id: Option<Digest32>,
    pub key_fingerprint: Option<Digest32>,
    pub blob_digest: Option<Digest32>,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct RootSigningKeyProjection {
    pub key_id: Digest32,
    pub key_fingerprint: Digest32,
    pub canonical_descriptor_hex: String,
    pub genesis_event_id: Digest32,
    pub head_event_ids: Vec<Digest32>,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum DeviceEventAuthority {
    NotEvaluated,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct DelegatedSigningKeyProjection {
    pub key_id: Digest32,
    pub key_fingerprint: Digest32,
    pub canonical_descriptor_hex: String,
    pub permitted_event_kinds: Vec<String>,
    pub scope: Option<Digest32>,
    pub expires_at_ms: Option<u64>,
    pub parent_root_key_id: Digest32,
    pub delegation_event_id: Digest32,
    pub device_event_authority: DeviceEventAuthority,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct RejectedSubject {
    pub subject: SubjectReference,
    pub primary_verdict: PrimaryVerdict,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct PreservedUnsupportedSubject {
    pub subject: SubjectReference,
    pub profiles: Vec<VersionedIdentifier>,
    pub extensions: Vec<VersionedIdentifier>,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct SignerHeads {
    pub key_id: Digest32,
    pub head_event_ids: Vec<Digest32>,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct CompetingHeads {
    pub key_id: Digest32,
    pub head_event_ids: Vec<Digest32>,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct StateProjection {
    pub accepted_event_ids: Vec<Digest32>,
    pub rejected_subjects: Vec<RejectedSubject>,
    pub preserved_unsupported_subjects: Vec<PreservedUnsupportedSubject>,
    pub identity_id: Option<Digest32>,
    pub genesis_event_id: Option<Digest32>,
    pub root_signing_keys: Vec<RootSigningKeyProjection>,
    pub delegated_signing_keys: Vec<DelegatedSigningKeyProjection>,
    pub revoked_signing_key_ids: Vec<Digest32>,
    pub known_signer_heads: Vec<SignerHeads>,
    pub competing_heads: Vec<CompetingHeads>,
    pub unresolved_dependencies: Vec<TypedReference>,
    pub device_event_authority: DeviceEventAuthority,
}

impl Default for StateProjection {
    fn default() -> Self {
        Self {
            accepted_event_ids: Vec::new(),
            rejected_subjects: Vec::new(),
            preserved_unsupported_subjects: Vec::new(),
            identity_id: None,
            genesis_event_id: None,
            root_signing_keys: Vec::new(),
            delegated_signing_keys: Vec::new(),
            revoked_signing_key_ids: Vec::new(),
            known_signer_heads: Vec::new(),
            competing_heads: Vec::new(),
            unresolved_dependencies: Vec::new(),
            device_event_authority: DeviceEventAuthority::NotEvaluated,
        }
    }
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct StateDimension {
    pub state: ReconstructedState,
    pub projection: StateProjection,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct EvidenceSummary {
    pub evidence_view_id: EvidenceViewId,
    pub supplied_reference_ids: Vec<TypedReference>,
    pub missing_reference_ids: Vec<TypedReference>,
    pub unverified_reference_ids: Vec<TypedReference>,
    pub complete_for_requested_operation: bool,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct VerificationResult {
    pub schema_version: &'static str,
    pub taxonomy_version: &'static str,
    pub verification_operation: VerificationOperation,
    pub subject: SubjectReference,
    pub protocol_version: DeclaredVersions,
    pub computed_identifiers: ComputedIdentifiers,
    #[serde(skip)]
    pub event_id: Option<Digest32>,
    pub primary_verdict: PrimaryVerdict,
    pub primary_reason_code: ReasonCode,
    pub reasons: Vec<Reason>,
    pub syntax: SyntaxDimension,
    pub cryptography: CryptographyDimension,
    pub semantics: SemanticsDimension,
    pub observation: ObservationDimension,
    pub authority: AuthorityDimension,
    pub state: StateDimension,
    pub disposition: Disposition,
    pub evidence: EvidenceSummary,
    pub operation_limitations: Vec<String>,
    #[serde(skip)]
    pub projection: Option<Projection>,
    #[serde(skip)]
    pub(crate) continuation_context: Option<VerificationContext>,
    #[serde(skip)]
    pub(crate) role_conformance_evidence_eligible: bool,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct ResolvedSigner {
    pub(crate) identity_id: Digest32,
    pub(crate) key_id: Digest32,
    pub(crate) public_key: [u8; 32],
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct Predecessor {
    pub(crate) event_id: Digest32,
    pub(crate) identity_id: Digest32,
    pub(crate) key_id: Digest32,
    pub(crate) signer_sequence: u64,
}

#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct VerificationContext {
    pub(crate) signer: Option<ResolvedSigner>,
    pub(crate) predecessor: Option<Predecessor>,
    /// A fixture-local label used only when hostile bytes have no protocol ID.
    pub(crate) input_label: Option<String>,
    /// Bound by a public verification entry point after resource admission.
    pub(crate) evidence_view_id: Option<EvidenceViewId>,
}

impl VerificationContext {
    /// Creates an evidence-free context with a diagnostic label for hostile
    /// bytes that cannot safely acquire a protocol identifier.
    pub fn with_input_label(label: InputLabel<'_>) -> Self {
        Self {
            input_label: Some(label.as_str().to_owned()),
            ..Self::default()
        }
    }
}

impl VerificationResult {
    /// Returns an opaque, verified continuation only when this result safely
    /// established the signer and predecessor facts needed for the next event.
    pub fn continuation_context(&self) -> Option<VerificationContext> {
        self.continuation_context.clone()
    }

    /// True only for results returned by the closed, request-bound
    /// [`crate::verify_event_in_view`] conformance entry point.
    ///
    /// Shape-valid lower-level diagnostics are deliberately not sufficient
    /// role evidence because they do not bind the full sealed request seam.
    pub const fn is_role_conformance_evidence_eligible(&self) -> bool {
        self.role_conformance_evidence_eligible
    }
}
