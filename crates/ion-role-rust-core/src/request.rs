use std::collections::HashSet;

use serde::{Deserialize, Serialize};

use crate::error::{AdapterError, Result};

pub(crate) const SCHEMA_VERSION: &str = "0.0.1-dev";
pub(crate) const ROLE_ID: &str = "rust-core";
pub(crate) const OPERATION_LIMITATIONS: [&str; 2] = [
    "completeness_not_globally_provable",
    "device_event_authority_outside_gate1_minimum",
];
pub(crate) const HOST_MAXIMUM_INPUT_OBJECTS: usize = 1_025;
pub(crate) const HOST_MAXIMUM_INPUT_BYTES: u64 = 16_777_217;
pub(crate) const MAXIMUM_INPUT_BYTES: u64 = 16_777_216;
const MAXIMUM_CASES: usize = 88;
const MAXIMUM_SAFE_INTEGER: u64 = 9_007_199_254_740_991;

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct RoleRunRequest {
    pub(crate) schema_version: String,
    pub(crate) role_id: String,
    pub(crate) run_id: String,
    pub(crate) boundary_declaration: BoundaryDeclaration,
    pub(crate) cases: Vec<RunCase>,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct BoundaryDeclaration {
    opaque_keys_generated_by_csprng: bool,
    opaque_keys_derived_from_fixture_ids_or_digests: bool,
    case_order_randomly_permuted: bool,
    fixture_metadata_available_to_semantic_path: bool,
    expected_results_available_to_semantic_path: bool,
    collector_mapping_available_to_semantic_path: bool,
    collector_mapping_release_condition: String,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct RunCase {
    pub(crate) run_case_key: String,
    pub(crate) verification_request_label: String,
    pub(crate) input_objects: Vec<InputObject>,
    pub(crate) verification_request: VerificationRequest,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct InputObject {
    pub(crate) transport_object_key: String,
    pub(crate) transport_path: String,
    pub(crate) fixture_input_label: String,
    media_type: String,
    pub(crate) byte_length: u64,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct VerificationRequest {
    schema_version: String,
    operation: String,
    pub(crate) subject_input_label: String,
    protocol_version: WireVersion,
    profiles: Vec<VersionedIdentifier>,
    state_requirement: String,
    pub(crate) claimed_subject: Option<EventIdReference>,
    pub(crate) claimed_action_and_scope: Option<AuthorityScope>,
    pub(crate) claimed_authority_dependency: Option<ClaimedAuthorityDependency>,
    pub(crate) required_references: Option<Vec<RequiredReference>>,
    observation_requirement: ObservationRequirement,
    pub(crate) supplied_reference_ids: Vec<TypedReference>,
    pub(crate) evidence_view_id: EvidenceViewId,
    pub(crate) evaluation_point_ms: Option<u64>,
    resource_limits: ResourceLimits,
    operation_limitations: Vec<String>,
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
struct WireVersion {
    major: u16,
    minor: u16,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
struct VersionedIdentifier {
    id: String,
    major: u16,
    minor: u16,
}

#[derive(Clone, Debug, Deserialize, Eq, Ord, PartialEq, PartialOrd, Serialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct EventIdReference {
    #[serde(rename = "type")]
    reference_type: EventIdType,
    pub(crate) hex: String,
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, Ord, PartialEq, PartialOrd, Serialize)]
enum EventIdType {
    #[serde(rename = "event_id")]
    EventId,
}

#[derive(Clone, Debug, Deserialize, Eq, Ord, PartialEq, PartialOrd, Serialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct ClaimedAuthorityDependency {
    kind: AuthorityDependencyKind,
    extension: ExtensionSelector,
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, Ord, PartialEq, PartialOrd, Serialize)]
enum AuthorityDependencyKind {
    #[serde(rename = "selected_subject_optional_extension")]
    SelectedSubjectOptionalExtension,
}

#[derive(Clone, Debug, Deserialize, Eq, Ord, PartialEq, PartialOrd, Serialize)]
#[serde(deny_unknown_fields)]
struct ExtensionSelector {
    id: String,
    major: u16,
    minor: u16,
}

#[derive(Clone, Debug, Deserialize, Eq, Ord, PartialEq, PartialOrd, Serialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct RequiredReference {
    kind: SelectedSubjectReferenceKind,
    reference: EventIdReference,
    purpose: ReferencePurpose,
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, Ord, PartialEq, PartialOrd, Serialize)]
enum SelectedSubjectReferenceKind {
    #[serde(rename = "selected_subject_reference")]
    SelectedSubjectReference,
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, Ord, PartialEq, PartialOrd, Serialize)]
enum ReferencePurpose {
    #[serde(rename = "claimed_authority_evaluation")]
    ClaimedAuthorityEvaluation,
    #[serde(rename = "state_reconstruction")]
    StateReconstruction,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct EvidenceViewId {
    #[serde(rename = "type")]
    evidence_type: EvidenceViewType,
    pub(crate) hex: String,
}

#[derive(Clone, Copy, Debug, Deserialize, Serialize)]
enum EvidenceViewType {
    #[serde(rename = "evidence_view_id")]
    EvidenceViewId,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct AuthorityScope {
    action: String,
    resource: Option<SubjectReference>,
    constraints: Vec<String>,
    profile: Option<VersionedIdentifier>,
    effective_time_basis: Option<SubjectReference>,
    expires_at_ms: Option<u64>,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(untagged)]
enum SubjectReference {
    Typed(TypedReference),
    FixtureInput(FixtureInputSubject),
    VerificationRequest(VerificationRequestSubject),
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct FixtureInputSubject {
    fixture_input_label: String,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct VerificationRequestSubject {
    verification_request_label: String,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct TypedReference {
    #[serde(rename = "type")]
    reference_type: ReferenceType,
    hex: String,
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
enum ReferenceType {
    EventId,
    IdentityId,
    KeyId,
    KeyFingerprint,
    BlobDigest,
}

impl ReferenceType {
    const fn as_str(self) -> &'static str {
        match self {
            Self::EventId => "event_id",
            Self::IdentityId => "identity_id",
            Self::KeyId => "key_id",
            Self::KeyFingerprint => "key_fingerprint",
            Self::BlobDigest => "blob_digest",
        }
    }
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct ObservationRequirement {
    required: bool,
    policy_reference: Option<SubjectReference>,
    eligible_observer_ids: Vec<TypedReference>,
    minimum_distinct_observers: u16,
    accepted_receipt_kinds: Vec<String>,
    maximum_clock_uncertainty_ms: Option<u64>,
}

#[derive(Clone, Copy, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct ResourceLimits {
    maximum_input_objects: u64,
    maximum_aggregate_input_bytes: u64,
    maximum_decoded_items: u64,
    maximum_nesting_depth: u64,
    maximum_reference_count: u64,
    maximum_evidence_events: u64,
}

impl RoleRunRequest {
    pub(crate) fn validate(&self) -> Result<()> {
        require(
            self.schema_version == SCHEMA_VERSION,
            "unsupported request schema",
        )?;
        require(self.role_id == ROLE_ID, "request role is not rust-core")?;
        require(is_opaque_key(&self.run_id), "invalid opaque run key")?;
        self.boundary_declaration.validate()?;
        require(
            (1..=MAXIMUM_CASES).contains(&self.cases.len()),
            "request case count is outside the closed bound",
        )?;

        let mut global_keys = HashSet::from([self.run_id.as_str()]);
        let mut global_paths = HashSet::new();
        for case in &self.cases {
            require(
                is_opaque_key(&case.run_case_key),
                "invalid opaque run-case key",
            )?;
            require(
                global_keys.insert(&case.run_case_key),
                "opaque key is reused within the request",
            )?;
            case.validate(&mut global_keys, &mut global_paths)?;
        }
        Ok(())
    }
}

impl BoundaryDeclaration {
    fn validate(&self) -> Result<()> {
        require(
            self.opaque_keys_generated_by_csprng,
            "boundary does not declare CSPRNG opaque keys",
        )?;
        require(
            !self.opaque_keys_derived_from_fixture_ids_or_digests,
            "boundary declares derived opaque keys",
        )?;
        require(
            self.case_order_randomly_permuted,
            "boundary does not declare random case permutation",
        )?;
        require(
            !self.fixture_metadata_available_to_semantic_path
                && !self.expected_results_available_to_semantic_path
                && !self.collector_mapping_available_to_semantic_path,
            "boundary exposes withheld answer or mapping material",
        )?;
        require(
            self.collector_mapping_release_condition == "after_response_digest_captured",
            "boundary mapping release condition is invalid",
        )
    }
}

impl RunCase {
    fn validate<'a>(
        &'a self,
        global_keys: &mut HashSet<&'a str>,
        global_paths: &mut HashSet<&'a str>,
    ) -> Result<()> {
        require(
            self.verification_request_label == "request",
            "verification request label is not generic",
        )?;
        require(
            (1..=HOST_MAXIMUM_INPUT_OBJECTS).contains(&self.input_objects.len()),
            "input object count exceeds the corpus-host bound",
        )?;
        let mut labels = HashSet::new();
        let mut aggregate = 0_u64;
        for (index, input) in self.input_objects.iter().enumerate() {
            input.validate(index)?;
            require(
                global_keys.insert(&input.transport_object_key),
                "opaque key is reused within the request",
            )?;
            require(
                global_paths.insert(&input.transport_path),
                "opaque transport path is reused within the request",
            )?;
            require(
                labels.insert(input.fixture_input_label.as_str()),
                "input label is duplicated within a case",
            )?;
            aggregate = aggregate
                .checked_add(input.byte_length)
                .ok_or_else(|| AdapterError::new("input byte-length sum overflowed"))?;
        }
        require(
            aggregate <= HOST_MAXIMUM_INPUT_BYTES,
            "input byte-length sum exceeds the corpus-host bound",
        )?;
        self.verification_request
            .validate(&labels, self.input_objects.len())
    }

    pub(crate) fn is_base_single_input_capability(&self) -> bool {
        let request = &self.verification_request;
        self.input_objects.len() == 1
            && self.input_objects[0].fixture_input_label == "input-0001.bin"
            && request.subject_input_label == "input-0001.bin"
            && request.schema_version == SCHEMA_VERSION
            && request.claimed_subject.is_none()
            && request.claimed_action_and_scope.is_none()
            && request.claimed_authority_dependency.is_none()
            && request.required_references.is_none()
            && request.observation_requirement.is_not_required_empty()
            && request.supplied_reference_ids.is_empty()
            && request.evaluation_point_ms.is_none()
            && request.resource_limits.maximum_reference_count == 0
            && request.resource_limits.maximum_evidence_events == 0
    }
}

impl InputObject {
    fn validate(&self, index: usize) -> Result<()> {
        require(
            is_opaque_key(&self.transport_object_key),
            "invalid opaque transport-object key",
        )?;
        require(
            self.transport_path == format!("objects/{}.bin", self.transport_object_key),
            "transport path does not bind its opaque key",
        )?;
        require(
            self.fixture_input_label == format!("input-{:04}.bin", index + 1),
            "input label is not the required positional generic label",
        )?;
        require(
            self.media_type == "application/octet-stream",
            "input media type is not application/octet-stream",
        )?;
        require(
            self.byte_length <= MAXIMUM_INPUT_BYTES,
            "individual input length exceeds its host bound",
        )
    }
}

impl VerificationRequest {
    fn validate(&self, labels: &HashSet<&str>, input_count: usize) -> Result<()> {
        require(
            self.schema_version == SCHEMA_VERSION
                || self.schema_version == "0.0.2-dev"
                || self.schema_version == "0.0.3-dev",
            "unsupported verification schema",
        )?;
        if self.schema_version == SCHEMA_VERSION {
            require(
                self.claimed_authority_dependency.is_none() && self.required_references.is_none(),
                "the 0.0.1-dev request contract admits no D-series carrier fields",
            )?;
        }
        if self.schema_version == "0.0.2-dev" {
            require(
                self.required_references.is_none(),
                "the 0.0.2-dev request contract admits no required references",
            )?;
        }
        if self.schema_version == "0.0.3-dev" {
            let references = self
                .required_references
                .as_ref()
                .ok_or_else(|| AdapterError::new("0.0.3-dev requests name required references"))?;
            require(
                (1..=1_024).contains(&references.len()),
                "required references are outside their declared bound",
            )?;
            require(
                references.windows(2).all(|pair| {
                    (pair[0].purpose, &pair[0].reference.hex)
                        < (pair[1].purpose, &pair[1].reference.hex)
                }),
                "required references must be sorted and unique",
            )?;
            for reference in references {
                require(
                    is_hex32(&reference.reference.hex),
                    "required reference EventId is not lowercase hex32",
                )?;
            }
        }
        if let Some(dependency) = &self.claimed_authority_dependency {
            require(
                is_versioned_identifier(&dependency.extension.id),
                "authority dependency extension identifier is outside its grammar",
            )?;
        }
        require(
            self.operation == "event.verify",
            "operation is outside the closed registry",
        )?;
        require(
            labels.contains(self.subject_input_label.as_str()),
            "subject input label does not select exactly one input",
        )?;
        require(
            self.protocol_version == WireVersion { major: 0, minor: 0 },
            "verification target is not wire 0.0",
        )?;
        require(
            self.profiles
                == [VersionedIdentifier {
                    id: "ion.core".to_owned(),
                    major: 0,
                    minor: 0,
                }],
            "verification target is not ion.core@0.0",
        )?;
        require(
            self.state_requirement == "gate1_normalized",
            "state requirement is not gate1_normalized",
        )?;
        if let Some(claim) = &self.claimed_subject {
            require(
                is_hex32(&claim.hex),
                "claimed EventId is not lowercase hex32",
            )?;
        }
        if let Some(scope) = &self.claimed_action_and_scope {
            scope.validate(labels)?;
        }
        self.observation_requirement.validate(labels)?;
        validate_typed_reference_set(&self.supplied_reference_ids)?;
        require(
            self.supplied_reference_ids.len() as u64
                <= self.resource_limits.maximum_reference_count,
            "supplied reference count exceeds its declared cap",
        )?;
        require(
            is_hex32(&self.evidence_view_id.hex),
            "EvidenceViewId is not lowercase hex32",
        )?;
        if let Some(point) = self.evaluation_point_ms {
            require(
                point <= MAXIMUM_SAFE_INTEGER,
                "evaluation point exceeds uint53",
            )?;
        }
        self.resource_limits.validate()?;
        let evidence_events = input_count.saturating_sub(1) as u64;
        require(
            evidence_events <= self.resource_limits.maximum_evidence_events,
            "non-subject input count exceeds its declared cap",
        )?;
        require(
            self.operation_limitations == OPERATION_LIMITATIONS.map(str::to_owned),
            "operation limitations differ from the closed registry",
        )
    }
}

impl AuthorityScope {
    fn validate(&self, labels: &HashSet<&str>) -> Result<()> {
        require(
            is_action_identifier(&self.action),
            "claimed action has an invalid identifier",
        )?;
        if let Some(resource) = &self.resource {
            resource.validate(labels)?;
        }
        validate_sorted_unique_strings(&self.constraints, 1, 1_024)?;
        if let Some(profile) = &self.profile {
            require(
                is_versioned_identifier(&profile.id),
                "authority profile identifier is invalid",
            )?;
        }
        if let Some(basis) = &self.effective_time_basis {
            basis.validate(labels)?;
        }
        if let Some(expiry) = self.expires_at_ms {
            require(
                expiry <= MAXIMUM_SAFE_INTEGER,
                "authority expiry exceeds uint53",
            )?;
        }
        Ok(())
    }
}

impl SubjectReference {
    fn validate(&self, labels: &HashSet<&str>) -> Result<()> {
        match self {
            Self::Typed(reference) => validate_typed_reference(reference),
            Self::FixtureInput(subject) => require(
                labels.contains(subject.fixture_input_label.as_str()),
                "local fixture-input reference is outside its opaque case",
            ),
            Self::VerificationRequest(subject) => require(
                subject.verification_request_label == "request",
                "local verification-request reference is not generic",
            ),
        }
    }
}

impl ObservationRequirement {
    fn validate(&self, labels: &HashSet<&str>) -> Result<()> {
        if let Some(reference) = &self.policy_reference {
            reference.validate(labels)?;
        }
        validate_typed_reference_set(&self.eligible_observer_ids)?;
        validate_sorted_unique_strings(&self.accepted_receipt_kinds, 3, 64)?;
        for kind in &self.accepted_receipt_kinds {
            require(
                is_versioned_identifier(kind),
                "observation receipt kind is invalid",
            )?;
        }
        if let Some(uncertainty) = self.maximum_clock_uncertainty_ms {
            require(
                uncertainty <= MAXIMUM_SAFE_INTEGER,
                "clock uncertainty exceeds uint53",
            )?;
        }
        if self.required {
            require(
                self.policy_reference.is_some(),
                "required observation lacks a policy",
            )?;
            require(
                !self.eligible_observer_ids.is_empty(),
                "required observation lacks eligible observers",
            )?;
            require(
                self.minimum_distinct_observers > 0
                    && usize::from(self.minimum_distinct_observers)
                        <= self.eligible_observer_ids.len(),
                "required observer threshold is invalid",
            )?;
            require(
                !self.accepted_receipt_kinds.is_empty(),
                "required observation lacks receipt kinds",
            )
        } else {
            require(
                self.is_not_required_empty(),
                "non-required observation contains policy semantics",
            )
        }
    }

    fn is_not_required_empty(&self) -> bool {
        !self.required
            && self.policy_reference.is_none()
            && self.eligible_observer_ids.is_empty()
            && self.minimum_distinct_observers == 0
            && self.accepted_receipt_kinds.is_empty()
            && self.maximum_clock_uncertainty_ms.is_none()
    }
}

impl ResourceLimits {
    fn validate(&self) -> Result<()> {
        require(
            self.maximum_input_objects == 1_024,
            "maximum_input_objects changed",
        )?;
        require(
            self.maximum_aggregate_input_bytes == 16_777_216,
            "maximum_aggregate_input_bytes changed",
        )?;
        require(
            self.maximum_decoded_items == 2_048,
            "maximum_decoded_items changed",
        )?;
        require(
            self.maximum_nesting_depth == 16,
            "maximum_nesting_depth changed",
        )?;
        require(
            self.maximum_reference_count <= 1_024,
            "maximum_reference_count exceeds Gate 1",
        )?;
        require(
            self.maximum_evidence_events <= 1_024,
            "maximum_evidence_events exceeds Gate 1",
        )
    }
}

fn validate_typed_reference_set(references: &[TypedReference]) -> Result<()> {
    let mut previous: Option<(&str, &str)> = None;
    for reference in references {
        validate_typed_reference(reference)?;
        let key = (reference.reference_type.as_str(), reference.hex.as_str());
        if previous.is_some_and(|prior| prior >= key) {
            return Err(AdapterError::new(
                "typed-reference set is duplicate or not canonically sorted",
            ));
        }
        previous = Some(key);
    }
    Ok(())
}

fn validate_typed_reference(reference: &TypedReference) -> Result<()> {
    require(
        is_hex32(&reference.hex),
        "typed reference is not lowercase hex32",
    )
}

fn validate_sorted_unique_strings(values: &[String], minimum: usize, maximum: usize) -> Result<()> {
    let mut previous: Option<&str> = None;
    for value in values {
        require(
            (minimum..=maximum).contains(&value.chars().count()),
            "string-set member length is invalid",
        )?;
        if previous.is_some_and(|prior| prior >= value.as_str()) {
            return Err(AdapterError::new(
                "string set is duplicate or not canonically sorted",
            ));
        }
        previous = Some(value);
    }
    Ok(())
}

fn is_opaque_key(value: &str) -> bool {
    is_hex32(value) && value.bytes().any(|byte| byte != b'0')
}

fn is_hex32(value: &str) -> bool {
    value.len() == 64
        && value
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
}

fn is_versioned_identifier(value: &str) -> bool {
    if !(3..=96).contains(&value.len()) {
        return false;
    }
    let mut segments = value.split('.');
    let Some(first) = segments.next() else {
        return false;
    };
    if first.is_empty()
        || !first.as_bytes()[0].is_ascii_lowercase()
        || !first
            .bytes()
            .all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit())
    {
        return false;
    }
    let mut count = 1;
    for segment in segments {
        count += 1;
        if segment.is_empty()
            || !segment.as_bytes()[0].is_ascii_lowercase()
            || !segment
                .bytes()
                .all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'-')
        {
            return false;
        }
    }
    count >= 2
}

fn is_action_identifier(value: &str) -> bool {
    if value.is_empty() || value.len() > 96 || !value.as_bytes()[0].is_ascii_lowercase() {
        return false;
    }
    let mut previous_separator = false;
    for byte in value.bytes() {
        if byte.is_ascii_lowercase() || byte.is_ascii_digit() {
            previous_separator = false;
        } else if matches!(byte, b'.' | b'_' | b'-') && !previous_separator {
            previous_separator = true;
        } else {
            return false;
        }
    }
    !previous_separator
}

fn require(condition: bool, message: &str) -> Result<()> {
    condition
        .then_some(())
        .ok_or_else(|| AdapterError::new(message))
}
