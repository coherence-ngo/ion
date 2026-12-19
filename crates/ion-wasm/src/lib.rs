#![forbid(unsafe_code)]
//! A service-free WebAssembly-facing adapter for the current single-input
//! Gate 1 [`ion_core::verify_event_in_view`] slice.
//!
//! The host supplies the exact event octets, both diagnostic labels, and the
//! declared EvidenceViewId. This crate performs no I/O and knows nothing about
//! fixtures, expected results, providers, or private review state. It is
//! implementation evidence for an unratified API, not a WebAssembly role
//! conformance claim.

use std::{collections::BTreeSet, fmt};

use ion_core::{
    CUSTODY_0_2_PROFILE, Core01Evidence, Custody02AuditOutcome, Custody02Body,
    Custody02DeliveryClass, Custody02Draft, Custody02Evidence, Custody02FundingKind,
    Custody02ObjectKind, Custody02ProviderBindingEvidence, Custody02ReleaseReason,
    DEV_NAMESPACE_0_2_PROFILE, DEV_NAMESPACE_0_3_PROFILE, DevNamespace02Action, DevNamespace02Body,
    DevNamespace02Draft, DevNamespace02Evidence, DevNamespace03Action, DevNamespace03Body,
    DevNamespace03Draft, DevNamespace03Evidence, Digest32, EventInViewRequest, EvidenceViewId,
    InputLabel, MODERATION_0_2_PROFILE, Moderation02Action, Moderation02Body, Moderation02Category,
    Moderation02Comparator, Moderation02Condition, Moderation02Draft, Moderation02Evidence,
    Moderation02Rule, Moderation02Score, RawEventInput, RequestLabel, inspect_profile_references,
    reconstruct_core_0_1, reconstruct_custody_0_2, reconstruct_dev_namespace_0_2,
    reconstruct_dev_namespace_0_3, reconstruct_moderation_0_2, sign_custody_0_2_event,
    sign_dev_namespace_0_2_event, sign_dev_namespace_0_3_event, sign_moderation_0_2_event,
};
use serde::{Deserialize, Serialize};
use zeroize::Zeroize;

/// A host-boundary failure that occurs before or after Ion Core verification.
///
/// Event syntax, cryptography, and semantics failures are not adapter errors;
/// they remain full [`ion_core::VerificationResult`] values serialized as JSON.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum AdapterError {
    InvalidRequestLabel,
    InvalidInputLabel,
    InvalidEvidenceViewId,
    InvalidReconstructionRequest,
    InvalidSigningRequest,
    ReferenceInspectionFailed,
    UnsupportedProfile,
    ReconstructionFailed,
    SigningFailed,
    ResultSerialization,
}

impl fmt::Display for AdapterError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(match self {
            Self::InvalidRequestLabel => "request label is invalid",
            Self::InvalidInputLabel => "input label is invalid",
            Self::InvalidEvidenceViewId => {
                "EvidenceViewId must be exactly 64 lowercase hexadecimal characters"
            }
            Self::InvalidReconstructionRequest => {
                "reconstruction labels, lengths, or byte framing are invalid"
            }
            Self::InvalidSigningRequest => "profile signing request is invalid",
            Self::ReferenceInspectionFailed => {
                "profile reference inspection rejected the exact event bytes"
            }
            Self::UnsupportedProfile => "profile is not in the supported profile registry",
            Self::ReconstructionFailed => "reconstruction input bounds were exceeded",
            Self::SigningFailed => "profile signing request failed closed validation",
            Self::ResultSerialization => "Ion verification result could not be serialized",
        })
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct DevNamespace02JsonDraft {
    issuer_identity: String,
    signing_key_ref: String,
    signer_sequence: u64,
    signer_previous: RequiredNullableDigest,
    namespace_id: RequiredNullableDigest,
    authored_at_ms: u64,
    capability_proofs: Vec<String>,
    body: DevNamespace02JsonBody,
}

#[derive(Deserialize)]
#[serde(transparent)]
struct RequiredNullableDigest(Option<String>);

#[derive(Deserialize)]
#[serde(tag = "kind", deny_unknown_fields)]
enum DevNamespace02JsonBody {
    #[serde(rename = "namespace.genesis")]
    Genesis {
        nonce: String,
        constitution_digest: String,
        controller_key_ref: String,
        controller_attribution: String,
        mandatory_label: String,
    },
    #[serde(rename = "namespace.amend")]
    NamespaceAmend {
        expected_previous: String,
        constitution_digest: String,
    },
    #[serde(rename = "capability.grant")]
    CapabilityGrant {
        grant_nonce: String,
        grantee_identity: String,
        grantee_key_ref: String,
        action: DevNamespace02JsonAction,
        scope_path: Vec<String>,
        controller_attribution: String,
        constitution_event_id: String,
    },
    #[serde(rename = "capability.revoke")]
    CapabilityRevoke { grant_event_id: String },
    #[serde(rename = "capability.exercise")]
    CapabilityExercise {
        grant_event_id: String,
        action: DevNamespace02JsonAction,
        scope_path: Vec<String>,
        subject: String,
    },
}

#[derive(Clone, Copy, Deserialize)]
#[serde(rename_all = "snake_case")]
enum DevNamespace02JsonAction {
    Participate,
    Publish,
    Moderate,
    Sponsor,
}

impl From<DevNamespace02JsonAction> for DevNamespace02Action {
    fn from(value: DevNamespace02JsonAction) -> Self {
        match value {
            DevNamespace02JsonAction::Participate => Self::Participate,
            DevNamespace02JsonAction::Publish => Self::Publish,
            DevNamespace02JsonAction::Moderate => Self::Moderate,
            DevNamespace02JsonAction::Sponsor => Self::Sponsor,
        }
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct DevNamespace03JsonDraft {
    issuer_identity: String,
    signing_key_ref: String,
    signer_sequence: u64,
    signer_previous: RequiredNullableDigest,
    namespace_id: RequiredNullableDigest,
    authored_at_ms: u64,
    capability_proofs: Vec<String>,
    body: DevNamespace03JsonBody,
}

#[derive(Deserialize)]
#[serde(transparent)]
struct RequiredNullableU64(Option<u64>);

#[derive(Deserialize)]
#[serde(tag = "kind", deny_unknown_fields)]
enum DevNamespace03JsonBody {
    #[serde(rename = "namespace.genesis")]
    Genesis {
        nonce: String,
        constitution_digest: String,
        initial_controller_identity: String,
        initial_controller_key_ref: String,
        controller_attribution: String,
        mandatory_label: String,
    },
    #[serde(rename = "namespace.amend")]
    NamespaceAmend {
        expected_previous: String,
        constitution_digest: String,
        controller_state_event_id: String,
    },
    #[serde(rename = "namespace.controller-succeed")]
    ControllerSucceed {
        expected_controller_state_event_id: String,
        constitution_event_id: String,
        successor_controller_identity: String,
        successor_controller_key_ref: String,
        succession_nonce: String,
        successor_attribution: String,
        successor_acceptance: String,
    },
    #[serde(rename = "capability.grant")]
    CapabilityGrant(DevNamespace03JsonGrant),
    #[serde(rename = "capability.revoke")]
    CapabilityRevoke {
        grant_event_id: String,
        controller_state_event_id: String,
    },
    #[serde(rename = "capability.exercise")]
    CapabilityExercise {
        grant_event_id: String,
        action: DevNamespace03JsonAction,
        scope_path: Vec<String>,
        subject: String,
    },
}

#[derive(Deserialize)]
#[serde(untagged)]
enum DevNamespace03JsonGrant {
    Root(DevNamespace03JsonRootGrant),
    Child(DevNamespace03JsonChildGrant),
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct DevNamespace03JsonRootGrant {
    grant_nonce: String,
    grantee_identity: String,
    grantee_delegation_key_ref: String,
    grantee_exercise_key_ref: String,
    actions: Vec<DevNamespace03JsonAction>,
    scope_path: Vec<String>,
    remaining_depth: u8,
    expires_at_ms: RequiredNullableU64,
    constitution_event_id: String,
    controller_state_event_id: String,
    controller_attribution: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct DevNamespace03JsonChildGrant {
    grant_nonce: String,
    parent_grant_event_id: String,
    grantee_identity: String,
    grantee_delegation_key_ref: String,
    grantee_exercise_key_ref: String,
    actions: Vec<DevNamespace03JsonAction>,
    scope_path: Vec<String>,
    remaining_depth: u8,
    expires_at_ms: RequiredNullableU64,
}

#[derive(Clone, Copy, Deserialize)]
#[serde(rename_all = "snake_case")]
enum DevNamespace03JsonAction {
    Participate,
    Publish,
    Moderate,
    Sponsor,
}

impl From<DevNamespace03JsonAction> for DevNamespace03Action {
    fn from(value: DevNamespace03JsonAction) -> Self {
        match value {
            DevNamespace03JsonAction::Participate => Self::Participate,
            DevNamespace03JsonAction::Publish => Self::Publish,
            DevNamespace03JsonAction::Moderate => Self::Moderate,
            DevNamespace03JsonAction::Sponsor => Self::Sponsor,
        }
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Moderation02JsonDraft {
    issuer_identity: String,
    signing_key_ref: String,
    signer_sequence: u64,
    signer_previous: RequiredNullableDigest,
    authored_at_ms: u64,
    core_delegation_proof: String,
    body: Moderation02JsonBody,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Custody02JsonDraft {
    issuer_identity: String,
    signing_key_ref: String,
    signer_sequence: u64,
    signer_previous: RequiredNullableDigest,
    authored_at_ms: u64,
    capability_proofs: Vec<String>,
    body: Custody02JsonBody,
}

#[derive(Deserialize)]
#[serde(tag = "kind", deny_unknown_fields)]
enum Custody02JsonBody {
    #[serde(rename = "availability.request")]
    AvailabilityRequest {
        request_nonce: String,
        object_kind: Custody02JsonObjectKind,
        object_id: String,
        byte_length: u64,
        retention_duration_ms: u64,
        replica_target: u8,
        operator_diversity_target: u8,
        delivery_class: Custody02JsonDeliveryClass,
        maximum_resource_units: u64,
        funding_kind: Custody02JsonFundingKind,
        sponsor_or_contract: RequiredNullableDigest,
    },
    #[serde(rename = "custody.receipt")]
    CustodyReceipt {
        request_event_id: String,
        provider_id: String,
        manifest_id: String,
        object_kind: Custody02JsonObjectKind,
        object_id: String,
        byte_length: u64,
        retention_start_ms: u64,
        retention_end_ms: u64,
        service_class: String,
        operator_disclosure: String,
        upstream_disclosures: Vec<String>,
        funding_reference: RequiredNullableDigest,
        limitation: String,
    },
    #[serde(rename = "custody.audit")]
    CustodyAudit {
        receipt_event_id: String,
        custodian_provider_id: String,
        auditor_provider_id: String,
        auditor_manifest_id: String,
        object_id: String,
        byte_length: u64,
        challenge_nonce: String,
        outcome: Custody02JsonAuditOutcome,
        observed_object_id: RequiredNullableDigest,
        observed_byte_length: u64,
        observed_at_ms: u64,
    },
    #[serde(rename = "custody.release")]
    CustodyRelease {
        receipt_event_id: String,
        provider_id: String,
        manifest_id: String,
        released_at_ms: u64,
        reason: Custody02JsonReleaseReason,
    },
    #[serde(rename = "custody.repair")]
    CustodyRepair {
        failed_audit_event_id: String,
        surviving_receipt_event_id: String,
        replacement_receipt_event_id: String,
        coordinator_provider_id: String,
        coordinator_manifest_id: String,
        object_id: String,
        byte_length: u64,
        repaired_at_ms: u64,
        limitation: String,
    },
}

#[derive(Clone, Copy, Deserialize)]
#[serde(rename_all = "snake_case")]
enum Custody02JsonObjectKind {
    Event,
    Blob,
}

impl From<Custody02JsonObjectKind> for Custody02ObjectKind {
    fn from(value: Custody02JsonObjectKind) -> Self {
        match value {
            Custody02JsonObjectKind::Event => Self::Event,
            Custody02JsonObjectKind::Blob => Self::Blob,
        }
    }
}

#[derive(Clone, Copy, Deserialize)]
#[serde(rename_all = "snake_case")]
enum Custody02JsonDeliveryClass {
    PreserveOnly,
    DirectReference,
}

impl From<Custody02JsonDeliveryClass> for Custody02DeliveryClass {
    fn from(value: Custody02JsonDeliveryClass) -> Self {
        match value {
            Custody02JsonDeliveryClass::PreserveOnly => Self::PreserveOnly,
            Custody02JsonDeliveryClass::DirectReference => Self::DirectReference,
        }
    }
}

#[derive(Clone, Copy, Deserialize)]
#[serde(rename_all = "snake_case")]
enum Custody02JsonFundingKind {
    Provider,
    User,
    Sponsor,
    Donated,
    Quota,
}

impl From<Custody02JsonFundingKind> for Custody02FundingKind {
    fn from(value: Custody02JsonFundingKind) -> Self {
        match value {
            Custody02JsonFundingKind::Provider => Self::Provider,
            Custody02JsonFundingKind::User => Self::User,
            Custody02JsonFundingKind::Sponsor => Self::Sponsor,
            Custody02JsonFundingKind::Donated => Self::Donated,
            Custody02JsonFundingKind::Quota => Self::Quota,
        }
    }
}

#[derive(Clone, Copy, Deserialize)]
#[serde(rename_all = "snake_case")]
enum Custody02JsonAuditOutcome {
    Passed,
    Failed,
}

impl From<Custody02JsonAuditOutcome> for Custody02AuditOutcome {
    fn from(value: Custody02JsonAuditOutcome) -> Self {
        match value {
            Custody02JsonAuditOutcome::Passed => Self::Passed,
            Custody02JsonAuditOutcome::Failed => Self::Failed,
        }
    }
}

#[derive(Clone, Copy, Deserialize)]
#[serde(rename_all = "snake_case")]
enum Custody02JsonReleaseReason {
    Requested,
    TermEnded,
    ProviderPolicy,
}

impl From<Custody02JsonReleaseReason> for Custody02ReleaseReason {
    fn from(value: Custody02JsonReleaseReason) -> Self {
        match value {
            Custody02JsonReleaseReason::Requested => Self::Requested,
            Custody02JsonReleaseReason::TermEnded => Self::TermEnded,
            Custody02JsonReleaseReason::ProviderPolicy => Self::ProviderPolicy,
        }
    }
}

#[derive(Deserialize)]
#[serde(tag = "kind", deny_unknown_fields)]
enum Moderation02JsonBody {
    #[serde(rename = "classification.attest")]
    ClassificationAttest {
        target_event: String,
        classifier_identifier: String,
        model_version: String,
        scores: Vec<Moderation02JsonScore>,
        uncertainty_basis_points: u16,
        evidence_references: Vec<String>,
        inference_settings_digest: String,
        created_time: u64,
    },
    #[serde(rename = "policy.publish")]
    PolicyPublish {
        policy_identifier: String,
        policy_version: u16,
        context: String,
        rules: Vec<Moderation02JsonRule>,
        default_action: Moderation02JsonAction,
        appeal_route: String,
        activated_time: u64,
    },
    #[serde(rename = "policy.decision")]
    PolicyDecision {
        target_event: String,
        policy_event_id: String,
        attestation_event_id: String,
        context: String,
        action: Moderation02JsonAction,
        reason_codes: Vec<String>,
        automatic: bool,
        created_time: u64,
    },
    #[serde(rename = "appeal.submit")]
    AppealSubmit {
        decision_event_id: String,
        statement_digest: String,
        requested_action: Moderation02JsonAction,
        created_time: u64,
    },
    #[serde(rename = "review.decision")]
    ReviewDecision {
        decision_event_id: String,
        appeal_event_id: RequiredNullableDigest,
        outcome: Moderation02JsonAction,
        reason_codes: Vec<String>,
        reviewer_identifier: String,
        created_time: u64,
    },
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Moderation02JsonScore {
    category: Moderation02JsonCategory,
    basis_points: u16,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Moderation02JsonCondition {
    category: Moderation02JsonCategory,
    comparator: Moderation02JsonComparator,
    threshold_basis_points: u16,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Moderation02JsonRule {
    conditions: Vec<Moderation02JsonCondition>,
    action: Moderation02JsonAction,
    reason_code: String,
}

#[derive(Clone, Copy, Deserialize)]
#[serde(rename_all = "snake_case")]
enum Moderation02JsonCategory {
    GraphicInjury,
    PersonalAddress,
    TargetedThreat,
    DocumentaryContext,
}

impl From<Moderation02JsonCategory> for Moderation02Category {
    fn from(value: Moderation02JsonCategory) -> Self {
        match value {
            Moderation02JsonCategory::GraphicInjury => Self::GraphicInjury,
            Moderation02JsonCategory::PersonalAddress => Self::PersonalAddress,
            Moderation02JsonCategory::TargetedThreat => Self::TargetedThreat,
            Moderation02JsonCategory::DocumentaryContext => Self::DocumentaryContext,
        }
    }
}

#[derive(Clone, Copy, Deserialize)]
#[serde(rename_all = "snake_case")]
enum Moderation02JsonComparator {
    AtLeast,
    LessThan,
}

impl From<Moderation02JsonComparator> for Moderation02Comparator {
    fn from(value: Moderation02JsonComparator) -> Self {
        match value {
            Moderation02JsonComparator::AtLeast => Self::AtLeast,
            Moderation02JsonComparator::LessThan => Self::LessThan,
        }
    }
}

#[derive(Clone, Copy, Deserialize)]
#[serde(rename_all = "snake_case")]
enum Moderation02JsonAction {
    Accept,
    Label,
    Quarantine,
    Escalate,
    Refuse,
}

impl From<Moderation02JsonAction> for Moderation02Action {
    fn from(value: Moderation02JsonAction) -> Self {
        match value {
            Moderation02JsonAction::Accept => Self::Accept,
            Moderation02JsonAction::Label => Self::Label,
            Moderation02JsonAction::Quarantine => Self::Quarantine,
            Moderation02JsonAction::Escalate => Self::Escalate,
            Moderation02JsonAction::Refuse => Self::Refuse,
        }
    }
}

#[derive(Serialize)]
struct SignedProfileJson<'a, T> {
    profile: &'static str,
    event_id: Digest32,
    bytes_hex: String,
    review: &'a T,
}

struct SecretSeed([u8; 32]);

impl Drop for SecretSeed {
    fn drop(&mut self) {
        self.0.zeroize();
    }
}

fn parse_digest_hex(value: &str) -> Result<Digest32, AdapterError> {
    if value.len() != 64
        || !value
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
    {
        return Err(AdapterError::InvalidSigningRequest);
    }
    let bytes: [u8; 32] = hex::decode(value)
        .map_err(|_| AdapterError::InvalidSigningRequest)?
        .try_into()
        .map_err(|_| AdapterError::InvalidSigningRequest)?;
    Ok(Digest32::new(bytes))
}

fn parse_optional_digest(value: Option<String>) -> Result<Option<Digest32>, AdapterError> {
    value.as_deref().map(parse_digest_hex).transpose()
}

fn parse_fixed_hex<const LENGTH: usize>(value: &str) -> Result<[u8; LENGTH], AdapterError> {
    if value.len() != LENGTH * 2
        || !value
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
    {
        return Err(AdapterError::InvalidSigningRequest);
    }
    hex::decode(value)
        .map_err(|_| AdapterError::InvalidSigningRequest)?
        .try_into()
        .map_err(|_| AdapterError::InvalidSigningRequest)
}

fn convert_dev_namespace_draft(
    value: DevNamespace02JsonDraft,
) -> Result<DevNamespace02Draft, AdapterError> {
    let body = match value.body {
        DevNamespace02JsonBody::Genesis {
            nonce,
            constitution_digest,
            controller_key_ref,
            controller_attribution,
            mandatory_label,
        } => DevNamespace02Body::Genesis {
            nonce: parse_digest_hex(&nonce)?.into_bytes(),
            constitution_digest: parse_digest_hex(&constitution_digest)?,
            controller_key_ref: parse_digest_hex(&controller_key_ref)?,
            controller_attribution,
            mandatory_label,
        },
        DevNamespace02JsonBody::NamespaceAmend {
            expected_previous,
            constitution_digest,
        } => DevNamespace02Body::NamespaceAmend {
            expected_previous: parse_digest_hex(&expected_previous)?,
            constitution_digest: parse_digest_hex(&constitution_digest)?,
        },
        DevNamespace02JsonBody::CapabilityGrant {
            grant_nonce,
            grantee_identity,
            grantee_key_ref,
            action,
            scope_path,
            controller_attribution,
            constitution_event_id,
        } => DevNamespace02Body::CapabilityGrant {
            grant_nonce: parse_digest_hex(&grant_nonce)?.into_bytes(),
            grantee_identity: parse_digest_hex(&grantee_identity)?,
            grantee_key_ref: parse_digest_hex(&grantee_key_ref)?,
            action: action.into(),
            scope_path,
            controller_attribution,
            constitution_event_id: parse_digest_hex(&constitution_event_id)?,
        },
        DevNamespace02JsonBody::CapabilityRevoke { grant_event_id } => {
            DevNamespace02Body::CapabilityRevoke {
                grant_event_id: parse_digest_hex(&grant_event_id)?,
            }
        }
        DevNamespace02JsonBody::CapabilityExercise {
            grant_event_id,
            action,
            scope_path,
            subject,
        } => DevNamespace02Body::CapabilityExercise {
            grant_event_id: parse_digest_hex(&grant_event_id)?,
            action: action.into(),
            scope_path,
            subject: parse_digest_hex(&subject)?,
        },
    };
    Ok(DevNamespace02Draft {
        issuer_identity: parse_digest_hex(&value.issuer_identity)?,
        signing_key_ref: parse_digest_hex(&value.signing_key_ref)?,
        signer_sequence: value.signer_sequence,
        signer_previous: parse_optional_digest(value.signer_previous.0)?,
        namespace_id: parse_optional_digest(value.namespace_id.0)?,
        authored_at_ms: value.authored_at_ms,
        capability_proofs: value
            .capability_proofs
            .iter()
            .map(|proof| parse_digest_hex(proof))
            .collect::<Result<_, _>>()?,
        body,
    })
}

fn convert_dev_namespace_0_3_draft(
    value: DevNamespace03JsonDraft,
) -> Result<DevNamespace03Draft, AdapterError> {
    let body = match value.body {
        DevNamespace03JsonBody::Genesis {
            nonce,
            constitution_digest,
            initial_controller_identity,
            initial_controller_key_ref,
            controller_attribution,
            mandatory_label,
        } => DevNamespace03Body::Genesis {
            nonce: parse_fixed_hex(&nonce)?,
            constitution_digest: parse_digest_hex(&constitution_digest)?,
            initial_controller_identity: parse_digest_hex(&initial_controller_identity)?,
            initial_controller_key_ref: parse_digest_hex(&initial_controller_key_ref)?,
            controller_attribution,
            mandatory_label,
        },
        DevNamespace03JsonBody::NamespaceAmend {
            expected_previous,
            constitution_digest,
            controller_state_event_id,
        } => DevNamespace03Body::NamespaceAmend {
            expected_previous: parse_digest_hex(&expected_previous)?,
            constitution_digest: parse_digest_hex(&constitution_digest)?,
            controller_state_event_id: parse_digest_hex(&controller_state_event_id)?,
        },
        DevNamespace03JsonBody::ControllerSucceed {
            expected_controller_state_event_id,
            constitution_event_id,
            successor_controller_identity,
            successor_controller_key_ref,
            succession_nonce,
            successor_attribution,
            successor_acceptance,
        } => DevNamespace03Body::ControllerSucceed {
            expected_controller_state_event_id: parse_digest_hex(
                &expected_controller_state_event_id,
            )?,
            constitution_event_id: parse_digest_hex(&constitution_event_id)?,
            successor_controller_identity: parse_digest_hex(&successor_controller_identity)?,
            successor_controller_key_ref: parse_digest_hex(&successor_controller_key_ref)?,
            succession_nonce: parse_fixed_hex(&succession_nonce)?,
            successor_attribution,
            successor_acceptance: parse_fixed_hex(&successor_acceptance)?,
        },
        DevNamespace03JsonBody::CapabilityGrant(DevNamespace03JsonGrant::Root(grant)) => {
            DevNamespace03Body::RootGrant {
                grant_nonce: parse_fixed_hex(&grant.grant_nonce)?,
                grantee_identity: parse_digest_hex(&grant.grantee_identity)?,
                grantee_delegation_key_ref: parse_digest_hex(&grant.grantee_delegation_key_ref)?,
                grantee_exercise_key_ref: parse_digest_hex(&grant.grantee_exercise_key_ref)?,
                actions: grant.actions.into_iter().map(Into::into).collect(),
                scope_path: grant.scope_path,
                remaining_depth: grant.remaining_depth,
                expires_at_ms: grant.expires_at_ms.0,
                constitution_event_id: parse_digest_hex(&grant.constitution_event_id)?,
                controller_state_event_id: parse_digest_hex(&grant.controller_state_event_id)?,
                controller_attribution: grant.controller_attribution,
            }
        }
        DevNamespace03JsonBody::CapabilityGrant(DevNamespace03JsonGrant::Child(grant)) => {
            DevNamespace03Body::ChildGrant {
                grant_nonce: parse_fixed_hex(&grant.grant_nonce)?,
                parent_grant_event_id: parse_digest_hex(&grant.parent_grant_event_id)?,
                grantee_identity: parse_digest_hex(&grant.grantee_identity)?,
                grantee_delegation_key_ref: parse_digest_hex(&grant.grantee_delegation_key_ref)?,
                grantee_exercise_key_ref: parse_digest_hex(&grant.grantee_exercise_key_ref)?,
                actions: grant.actions.into_iter().map(Into::into).collect(),
                scope_path: grant.scope_path,
                remaining_depth: grant.remaining_depth,
                expires_at_ms: grant.expires_at_ms.0,
            }
        }
        DevNamespace03JsonBody::CapabilityRevoke {
            grant_event_id,
            controller_state_event_id,
        } => DevNamespace03Body::CapabilityRevoke {
            grant_event_id: parse_digest_hex(&grant_event_id)?,
            controller_state_event_id: parse_digest_hex(&controller_state_event_id)?,
        },
        DevNamespace03JsonBody::CapabilityExercise {
            grant_event_id,
            action,
            scope_path,
            subject,
        } => DevNamespace03Body::CapabilityExercise {
            grant_event_id: parse_digest_hex(&grant_event_id)?,
            action: action.into(),
            scope_path,
            subject: parse_digest_hex(&subject)?,
        },
    };
    Ok(DevNamespace03Draft {
        issuer_identity: parse_digest_hex(&value.issuer_identity)?,
        signing_key_ref: parse_digest_hex(&value.signing_key_ref)?,
        signer_sequence: value.signer_sequence,
        signer_previous: parse_optional_digest(value.signer_previous.0)?,
        namespace_id: parse_optional_digest(value.namespace_id.0)?,
        authored_at_ms: value.authored_at_ms,
        capability_proofs: value
            .capability_proofs
            .iter()
            .map(|proof| parse_digest_hex(proof))
            .collect::<Result<_, _>>()?,
        body,
    })
}

fn convert_moderation_draft(
    value: Moderation02JsonDraft,
) -> Result<Moderation02Draft, AdapterError> {
    let body = match value.body {
        Moderation02JsonBody::ClassificationAttest {
            target_event,
            classifier_identifier,
            model_version,
            scores,
            uncertainty_basis_points,
            evidence_references,
            inference_settings_digest,
            created_time,
        } => Moderation02Body::ClassificationAttest {
            target_event: parse_digest_hex(&target_event)?,
            classifier_identifier,
            model_version,
            scores: scores
                .into_iter()
                .map(|score| Moderation02Score {
                    category: score.category.into(),
                    basis_points: score.basis_points,
                })
                .collect(),
            uncertainty_basis_points,
            evidence_references: evidence_references
                .iter()
                .map(|reference| parse_digest_hex(reference))
                .collect::<Result<_, _>>()?,
            inference_settings_digest: parse_digest_hex(&inference_settings_digest)?,
            created_time,
        },
        Moderation02JsonBody::PolicyPublish {
            policy_identifier,
            policy_version,
            context,
            rules,
            default_action,
            appeal_route,
            activated_time,
        } => Moderation02Body::PolicyPublish {
            policy_identifier,
            policy_version,
            context,
            rules: rules
                .into_iter()
                .map(|rule| Moderation02Rule {
                    conditions: rule
                        .conditions
                        .into_iter()
                        .map(|condition| Moderation02Condition {
                            category: condition.category.into(),
                            comparator: condition.comparator.into(),
                            threshold_basis_points: condition.threshold_basis_points,
                        })
                        .collect(),
                    action: rule.action.into(),
                    reason_code: rule.reason_code,
                })
                .collect(),
            default_action: default_action.into(),
            appeal_route,
            activated_time,
        },
        Moderation02JsonBody::PolicyDecision {
            target_event,
            policy_event_id,
            attestation_event_id,
            context,
            action,
            reason_codes,
            automatic,
            created_time,
        } => Moderation02Body::PolicyDecision {
            target_event: parse_digest_hex(&target_event)?,
            policy_event_id: parse_digest_hex(&policy_event_id)?,
            attestation_event_id: parse_digest_hex(&attestation_event_id)?,
            context,
            action: action.into(),
            reason_codes,
            automatic,
            created_time,
        },
        Moderation02JsonBody::AppealSubmit {
            decision_event_id,
            statement_digest,
            requested_action,
            created_time,
        } => Moderation02Body::AppealSubmit {
            decision_event_id: parse_digest_hex(&decision_event_id)?,
            statement_digest: parse_digest_hex(&statement_digest)?,
            requested_action: requested_action.into(),
            created_time,
        },
        Moderation02JsonBody::ReviewDecision {
            decision_event_id,
            appeal_event_id,
            outcome,
            reason_codes,
            reviewer_identifier,
            created_time,
        } => Moderation02Body::ReviewDecision {
            decision_event_id: parse_digest_hex(&decision_event_id)?,
            appeal_event_id: parse_optional_digest(appeal_event_id.0)?,
            outcome: outcome.into(),
            reason_codes,
            reviewer_identifier,
            created_time,
        },
    };
    Ok(Moderation02Draft {
        issuer_identity: parse_digest_hex(&value.issuer_identity)?,
        signing_key_ref: parse_digest_hex(&value.signing_key_ref)?,
        signer_sequence: value.signer_sequence,
        signer_previous: parse_optional_digest(value.signer_previous.0)?,
        authored_at_ms: value.authored_at_ms,
        core_delegation_proof: parse_digest_hex(&value.core_delegation_proof)?,
        body,
    })
}

fn convert_custody_draft(value: Custody02JsonDraft) -> Result<Custody02Draft, AdapterError> {
    let body = match value.body {
        Custody02JsonBody::AvailabilityRequest {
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
        } => Custody02Body::AvailabilityRequest {
            request_nonce: parse_digest_hex(&request_nonce)?.into_bytes(),
            object_kind: object_kind.into(),
            object_id: parse_digest_hex(&object_id)?,
            byte_length,
            retention_duration_ms,
            replica_target,
            operator_diversity_target,
            delivery_class: delivery_class.into(),
            maximum_resource_units,
            funding_kind: funding_kind.into(),
            sponsor_or_contract: parse_optional_digest(sponsor_or_contract.0)?,
        },
        Custody02JsonBody::CustodyReceipt {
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
        } => Custody02Body::CustodyReceipt {
            request_event_id: parse_digest_hex(&request_event_id)?,
            provider_id: parse_digest_hex(&provider_id)?,
            manifest_id: parse_digest_hex(&manifest_id)?,
            object_kind: object_kind.into(),
            object_id: parse_digest_hex(&object_id)?,
            byte_length,
            retention_start_ms,
            retention_end_ms,
            service_class,
            operator_disclosure,
            upstream_disclosures,
            funding_reference: parse_optional_digest(funding_reference.0)?,
            limitation,
        },
        Custody02JsonBody::CustodyAudit {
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
        } => Custody02Body::CustodyAudit {
            receipt_event_id: parse_digest_hex(&receipt_event_id)?,
            custodian_provider_id: parse_digest_hex(&custodian_provider_id)?,
            auditor_provider_id: parse_digest_hex(&auditor_provider_id)?,
            auditor_manifest_id: parse_digest_hex(&auditor_manifest_id)?,
            object_id: parse_digest_hex(&object_id)?,
            byte_length,
            challenge_nonce: parse_digest_hex(&challenge_nonce)?.into_bytes(),
            outcome: outcome.into(),
            observed_object_id: parse_optional_digest(observed_object_id.0)?,
            observed_byte_length,
            observed_at_ms,
        },
        Custody02JsonBody::CustodyRelease {
            receipt_event_id,
            provider_id,
            manifest_id,
            released_at_ms,
            reason,
        } => Custody02Body::CustodyRelease {
            receipt_event_id: parse_digest_hex(&receipt_event_id)?,
            provider_id: parse_digest_hex(&provider_id)?,
            manifest_id: parse_digest_hex(&manifest_id)?,
            released_at_ms,
            reason: reason.into(),
        },
        Custody02JsonBody::CustodyRepair {
            failed_audit_event_id,
            surviving_receipt_event_id,
            replacement_receipt_event_id,
            coordinator_provider_id,
            coordinator_manifest_id,
            object_id,
            byte_length,
            repaired_at_ms,
            limitation,
        } => Custody02Body::CustodyRepair {
            failed_audit_event_id: parse_digest_hex(&failed_audit_event_id)?,
            surviving_receipt_event_id: parse_digest_hex(&surviving_receipt_event_id)?,
            replacement_receipt_event_id: parse_digest_hex(&replacement_receipt_event_id)?,
            coordinator_provider_id: parse_digest_hex(&coordinator_provider_id)?,
            coordinator_manifest_id: parse_digest_hex(&coordinator_manifest_id)?,
            object_id: parse_digest_hex(&object_id)?,
            byte_length,
            repaired_at_ms,
            limitation,
        },
    };
    Ok(Custody02Draft {
        issuer_identity: parse_digest_hex(&value.issuer_identity)?,
        signing_key_ref: parse_digest_hex(&value.signing_key_ref)?,
        signer_sequence: value.signer_sequence,
        signer_previous: parse_optional_digest(value.signer_previous.0)?,
        authored_at_ms: value.authored_at_ms,
        capability_proofs: value
            .capability_proofs
            .iter()
            .map(|proof| parse_digest_hex(proof))
            .collect::<Result<_, _>>()?,
        body,
    })
}

struct FramedProviderBinding<'a> {
    label: String,
    public_key: [u8; 32],
    signed_manifest_payload: &'a [u8],
    manifest_signature: [u8; 64],
    identity_genesis_bytes: &'a [u8],
}

#[allow(clippy::too_many_arguments)]
fn framed_provider_bindings<'a>(
    labels_json: &str,
    manifest_lengths_json: &str,
    concatenated_public_keys: &[u8],
    concatenated_manifest_payloads: &'a [u8],
    concatenated_manifest_signatures: &[u8],
    genesis_lengths_json: &str,
    concatenated_identity_genesis_bytes: &'a [u8],
) -> Result<Vec<FramedProviderBinding<'a>>, AdapterError> {
    let manifests = framed_evidence(
        labels_json,
        manifest_lengths_json,
        concatenated_manifest_payloads,
        32,
    )?;
    let genesis = framed_evidence(
        labels_json,
        genesis_lengths_json,
        concatenated_identity_genesis_bytes,
        32,
    )?;
    if manifests.len() != genesis.len()
        || concatenated_public_keys.len() != manifests.len().saturating_mul(32)
        || concatenated_manifest_signatures.len() != manifests.len().saturating_mul(64)
        || manifests.iter().any(|(_, bytes)| bytes.len() > 65_536)
        || genesis.iter().any(|(_, bytes)| bytes.len() > 65_536)
    {
        return Err(AdapterError::InvalidReconstructionRequest);
    }
    manifests
        .into_iter()
        .zip(genesis)
        .enumerate()
        .map(
            |(
                index,
                ((label, signed_manifest_payload), (genesis_label, identity_genesis_bytes)),
            )| {
                if label != genesis_label {
                    return Err(AdapterError::InvalidReconstructionRequest);
                }
                let public_key = concatenated_public_keys[index * 32..(index + 1) * 32]
                    .try_into()
                    .map_err(|_| AdapterError::InvalidReconstructionRequest)?;
                let manifest_signature = concatenated_manifest_signatures
                    [index * 64..(index + 1) * 64]
                    .try_into()
                    .map_err(|_| AdapterError::InvalidReconstructionRequest)?;
                Ok(FramedProviderBinding {
                    label,
                    public_key,
                    signed_manifest_payload,
                    manifest_signature,
                    identity_genesis_bytes,
                })
            },
        )
        .collect()
}

fn framed_evidence<'a>(
    labels_json: &str,
    lengths_json: &str,
    concatenated_event_bytes: &'a [u8],
    maximum_objects: usize,
) -> Result<Vec<(String, &'a [u8])>, AdapterError> {
    let maximum_labels_json = maximum_objects.saturating_mul(132).saturating_add(2);
    let maximum_lengths_json = maximum_objects.saturating_mul(24).saturating_add(2);
    if labels_json.len() > maximum_labels_json || lengths_json.len() > maximum_lengths_json {
        return Err(AdapterError::InvalidReconstructionRequest);
    }
    let labels: Vec<String> = serde_json::from_str(labels_json)
        .map_err(|_| AdapterError::InvalidReconstructionRequest)?;
    let lengths: Vec<usize> = serde_json::from_str(lengths_json)
        .map_err(|_| AdapterError::InvalidReconstructionRequest)?;
    if labels.len() != lengths.len() || labels.len() > maximum_objects {
        return Err(AdapterError::InvalidReconstructionRequest);
    }
    let mut unique = BTreeSet::new();
    if labels
        .iter()
        .any(|label| InputLabel::new(label).is_err() || !unique.insert(label.as_str()))
    {
        return Err(AdapterError::InvalidReconstructionRequest);
    }
    let total = lengths
        .iter()
        .try_fold(0_usize, |sum, length| sum.checked_add(*length));
    if total != Some(concatenated_event_bytes.len()) {
        return Err(AdapterError::InvalidReconstructionRequest);
    }
    let mut cursor = 0_usize;
    Ok(labels
        .into_iter()
        .zip(lengths)
        .map(|(label, length)| {
            let next = cursor + length;
            let item = (label, &concatenated_event_bytes[cursor..next]);
            cursor = next;
            item
        })
        .collect())
}

/// Reconstructs the proposed `ion.core@0.1` state from one bounded, framed
/// exact-byte evidence set. Labels are diagnostic only. Blob and release-trust
/// facts are intentionally absent from this provider-admission boundary.
pub fn reconstruct_core_0_1_json(
    labels_json: &str,
    lengths_json: &str,
    concatenated_event_bytes: &[u8],
) -> Result<String, AdapterError> {
    let framed = framed_evidence(labels_json, lengths_json, concatenated_event_bytes, 1_024)?;
    let evidence: Vec<_> = framed
        .iter()
        .map(|(label, bytes)| Core01Evidence { label, bytes })
        .collect();
    let result = reconstruct_core_0_1(&evidence, &[], &[])
        .map_err(|_| AdapterError::ReconstructionFailed)?;
    serde_json::to_string(&result).map_err(|_| AdapterError::ResultSerialization)
}

/// Reconstructs a profile selected from the closed public registry. Both Core
/// authority and profile inputs are exact byte evidence; callers cannot supply
/// a fabricated authority projection.
#[allow(clippy::too_many_arguments)]
pub fn reconstruct_profile_json(
    profile: &str,
    core_labels_json: &str,
    core_lengths_json: &str,
    concatenated_core_bytes: &[u8],
    profile_labels_json: &str,
    profile_lengths_json: &str,
    concatenated_profile_bytes: &[u8],
    provider_labels_json: &str,
    provider_manifest_lengths_json: &str,
    concatenated_provider_public_keys: &[u8],
    concatenated_provider_manifest_payloads: &[u8],
    concatenated_provider_manifest_signatures: &[u8],
    provider_genesis_lengths_json: &str,
    concatenated_provider_identity_genesis_bytes: &[u8],
) -> Result<String, AdapterError> {
    if !matches!(
        profile,
        DEV_NAMESPACE_0_2_PROFILE
            | DEV_NAMESPACE_0_3_PROFILE
            | MODERATION_0_2_PROFILE
            | CUSTODY_0_2_PROFILE
    ) {
        return Err(AdapterError::UnsupportedProfile);
    }
    let core_framed = framed_evidence(
        core_labels_json,
        core_lengths_json,
        concatenated_core_bytes,
        1_024,
    )?;
    let profile_framed = framed_evidence(
        profile_labels_json,
        profile_lengths_json,
        concatenated_profile_bytes,
        256,
    )?;
    let core: Vec<_> = core_framed
        .iter()
        .map(|(label, bytes)| Core01Evidence { label, bytes })
        .collect();
    let provider_framed = framed_provider_bindings(
        provider_labels_json,
        provider_manifest_lengths_json,
        concatenated_provider_public_keys,
        concatenated_provider_manifest_payloads,
        concatenated_provider_manifest_signatures,
        provider_genesis_lengths_json,
        concatenated_provider_identity_genesis_bytes,
    )?;
    if profile != CUSTODY_0_2_PROFILE && !provider_framed.is_empty() {
        return Err(AdapterError::InvalidReconstructionRequest);
    }
    match profile {
        DEV_NAMESPACE_0_2_PROFILE => {
            let evidence: Vec<_> = profile_framed
                .iter()
                .map(|(label, bytes)| DevNamespace02Evidence { label, bytes })
                .collect();
            let result = reconstruct_dev_namespace_0_2(&evidence, &core)
                .map_err(|_| AdapterError::ReconstructionFailed)?;
            serde_json::to_string(&result).map_err(|_| AdapterError::ResultSerialization)
        }
        DEV_NAMESPACE_0_3_PROFILE => {
            let evidence: Vec<_> = profile_framed
                .iter()
                .map(|(label, bytes)| DevNamespace03Evidence { label, bytes })
                .collect();
            let result = reconstruct_dev_namespace_0_3(&evidence, &core)
                .map_err(|_| AdapterError::ReconstructionFailed)?;
            serde_json::to_string(&result).map_err(|_| AdapterError::ResultSerialization)
        }
        MODERATION_0_2_PROFILE => {
            let evidence: Vec<_> = profile_framed
                .iter()
                .map(|(label, bytes)| Moderation02Evidence { label, bytes })
                .collect();
            let result = reconstruct_moderation_0_2(&evidence, &core)
                .map_err(|_| AdapterError::ReconstructionFailed)?;
            serde_json::to_string(&result).map_err(|_| AdapterError::ResultSerialization)
        }
        CUSTODY_0_2_PROFILE => {
            let evidence: Vec<_> = profile_framed
                .iter()
                .map(|(label, bytes)| Custody02Evidence { label, bytes })
                .collect();
            let provider_evidence: Vec<_> = provider_framed
                .iter()
                .map(|binding| Custody02ProviderBindingEvidence {
                    label: &binding.label,
                    public_key: binding.public_key,
                    signed_manifest_payload: binding.signed_manifest_payload,
                    manifest_signature: binding.manifest_signature,
                    identity_genesis_bytes: binding.identity_genesis_bytes,
                })
                .collect();
            let result = reconstruct_custody_0_2(&evidence, &core, &provider_evidence)
                .map_err(|_| AdapterError::ReconstructionFailed)?;
            serde_json::to_string(&result).map_err(|_| AdapterError::ResultSerialization)
        }
        _ => Err(AdapterError::UnsupportedProfile),
    }
}

/// Signs one draft selected from the same closed profile registry and returns
/// the exact event bytes plus the Core-produced human review material. The
/// caller supplies the 32-byte seed out-of-band from JSON.
pub fn sign_profile_json(
    profile: &str,
    draft_json: &str,
    signing_seed: &mut [u8],
) -> Result<String, AdapterError> {
    let valid_seed_length = signing_seed.len() == 32;
    let mut seed = SecretSeed([0_u8; 32]);
    if valid_seed_length {
        seed.0.copy_from_slice(signing_seed);
    }
    // This slice is the WASM linear-memory copy. Erase it before parsing,
    // dispatch, or any fallible profile work; SecretSeed clears the local copy.
    signing_seed.zeroize();
    if !valid_seed_length || draft_json.len() > 32_768 {
        return Err(AdapterError::InvalidSigningRequest);
    }
    match profile {
        DEV_NAMESPACE_0_2_PROFILE => {
            let json_draft: DevNamespace02JsonDraft = serde_json::from_str(draft_json)
                .map_err(|_| AdapterError::InvalidSigningRequest)?;
            let draft = convert_dev_namespace_draft(json_draft)?;
            let signed = sign_dev_namespace_0_2_event(&draft, &seed.0)
                .map_err(|_| AdapterError::SigningFailed)?;
            serde_json::to_string(&SignedProfileJson {
                profile: DEV_NAMESPACE_0_2_PROFILE,
                event_id: signed.event_id,
                bytes_hex: hex::encode(&signed.bytes),
                review: &signed.review,
            })
            .map_err(|_| AdapterError::ResultSerialization)
        }
        DEV_NAMESPACE_0_3_PROFILE => {
            let json_draft: DevNamespace03JsonDraft = serde_json::from_str(draft_json)
                .map_err(|_| AdapterError::InvalidSigningRequest)?;
            let draft = convert_dev_namespace_0_3_draft(json_draft)?;
            let signed = sign_dev_namespace_0_3_event(&draft, &seed.0)
                .map_err(|_| AdapterError::SigningFailed)?;
            serde_json::to_string(&SignedProfileJson {
                profile: DEV_NAMESPACE_0_3_PROFILE,
                event_id: signed.event_id,
                bytes_hex: hex::encode(&signed.bytes),
                review: &signed.review,
            })
            .map_err(|_| AdapterError::ResultSerialization)
        }
        MODERATION_0_2_PROFILE => {
            let json_draft: Moderation02JsonDraft = serde_json::from_str(draft_json)
                .map_err(|_| AdapterError::InvalidSigningRequest)?;
            let draft = convert_moderation_draft(json_draft)?;
            let signed = sign_moderation_0_2_event(&draft, &seed.0)
                .map_err(|_| AdapterError::SigningFailed)?;
            serde_json::to_string(&SignedProfileJson {
                profile: MODERATION_0_2_PROFILE,
                event_id: signed.event_id,
                bytes_hex: hex::encode(&signed.bytes),
                review: &signed.review,
            })
            .map_err(|_| AdapterError::ResultSerialization)
        }
        CUSTODY_0_2_PROFILE => {
            let json_draft: Custody02JsonDraft = serde_json::from_str(draft_json)
                .map_err(|_| AdapterError::InvalidSigningRequest)?;
            let draft = convert_custody_draft(json_draft)?;
            let signed =
                sign_custody_0_2_event(&draft, &seed.0).map_err(|_| AdapterError::SigningFailed)?;
            serde_json::to_string(&SignedProfileJson {
                profile: CUSTODY_0_2_PROFILE,
                event_id: signed.event_id,
                bytes_hex: hex::encode(&signed.bytes),
                review: &signed.review,
            })
            .map_err(|_| AdapterError::ResultSerialization)
        }
        _ => Err(AdapterError::UnsupportedProfile),
    }
}

impl std::error::Error for AdapterError {}

fn parse_evidence_view_id(value: &str) -> Result<EvidenceViewId, AdapterError> {
    if value.len() != 64
        || !value
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
    {
        return Err(AdapterError::InvalidEvidenceViewId);
    }

    let digest: [u8; 32] = hex::decode(value)
        .map_err(|_| AdapterError::InvalidEvidenceViewId)?
        .try_into()
        .map_err(|_| AdapterError::InvalidEvidenceViewId)?;
    Ok(EvidenceViewId::new(Digest32::new(digest)))
}

/// Verifies one exact event byte slice in one explicitly declared input view.
///
/// A well-formed host call always returns Ion Core's full verification result,
/// including request-level rejections such as an EvidenceViewId mismatch.
/// Malformed labels, malformed identifier text, or serialization failures
/// return [`AdapterError`] and never produce a substitute verification result.
pub fn verify_event_in_view_json(
    request_label: &str,
    input_label: &str,
    event_bytes: &[u8],
    evidence_view_id_hex: &str,
) -> Result<String, AdapterError> {
    let request_label =
        RequestLabel::new(request_label).map_err(|_| AdapterError::InvalidRequestLabel)?;
    let input_label = InputLabel::new(input_label).map_err(|_| AdapterError::InvalidInputLabel)?;
    let evidence_view_id = parse_evidence_view_id(evidence_view_id_hex)?;
    let inputs = [RawEventInput::new(input_label, event_bytes)];
    let result = ion_core::verify_event_in_view(EventInViewRequest::new(
        request_label,
        &inputs,
        0,
        evidence_view_id,
    ));

    serde_json::to_string(&result).map_err(|_| AdapterError::ResultSerialization)
}

/// Derives ADR 0018's closed typed reference index from one exact canonical
/// event. This operation intentionally performs no signature or authority
/// evaluation.
pub fn inspect_profile_references_json(
    input_label: &str,
    event_bytes: &[u8],
) -> Result<String, AdapterError> {
    let result = inspect_profile_references(input_label, event_bytes)
        .map_err(|_| AdapterError::ReferenceInspectionFailed)?;
    serde_json::to_string(&result).map_err(|_| AdapterError::ResultSerialization)
}

/// JavaScript export available in a `wasm32` build.
#[cfg(target_arch = "wasm32")]
#[wasm_bindgen::prelude::wasm_bindgen(js_name = verifyEventInViewJson)]
pub fn wasm_verify_event_in_view_json(
    request_label: &str,
    input_label: &str,
    event_bytes: &[u8],
    evidence_view_id_hex: &str,
) -> Result<String, wasm_bindgen::JsValue> {
    verify_event_in_view_json(
        request_label,
        input_label,
        event_bytes,
        evidence_view_id_hex,
    )
    .map_err(|error| wasm_bindgen::JsValue::from_str(&error.to_string()))
}

/// JavaScript exact-byte reference-inspection export available in WASM builds.
#[cfg(target_arch = "wasm32")]
#[wasm_bindgen::prelude::wasm_bindgen(js_name = inspectProfileReferencesJson)]
pub fn wasm_inspect_profile_references_json(
    input_label: &str,
    event_bytes: &[u8],
) -> Result<String, wasm_bindgen::JsValue> {
    inspect_profile_references_json(input_label, event_bytes)
        .map_err(|error| wasm_bindgen::JsValue::from_str(&error.to_string()))
}

/// JavaScript Gate 2 reconstruction export available in a `wasm32` build.
#[cfg(target_arch = "wasm32")]
#[wasm_bindgen::prelude::wasm_bindgen(js_name = reconstructCore01Json)]
pub fn wasm_reconstruct_core_0_1_json(
    labels_json: &str,
    lengths_json: &str,
    concatenated_event_bytes: &[u8],
) -> Result<String, wasm_bindgen::JsValue> {
    reconstruct_core_0_1_json(labels_json, lengths_json, concatenated_event_bytes)
        .map_err(|error| wasm_bindgen::JsValue::from_str(&error.to_string()))
}

/// JavaScript profile-dispatch reconstruction export available in WASM builds.
#[cfg(target_arch = "wasm32")]
#[wasm_bindgen::prelude::wasm_bindgen(js_name = reconstructProfileJson)]
#[allow(clippy::too_many_arguments)]
pub fn wasm_reconstruct_profile_json(
    profile: &str,
    core_labels_json: &str,
    core_lengths_json: &str,
    concatenated_core_bytes: &[u8],
    profile_labels_json: &str,
    profile_lengths_json: &str,
    concatenated_profile_bytes: &[u8],
    provider_labels_json: &str,
    provider_manifest_lengths_json: &str,
    concatenated_provider_public_keys: &[u8],
    concatenated_provider_manifest_payloads: &[u8],
    concatenated_provider_manifest_signatures: &[u8],
    provider_genesis_lengths_json: &str,
    concatenated_provider_identity_genesis_bytes: &[u8],
) -> Result<String, wasm_bindgen::JsValue> {
    reconstruct_profile_json(
        profile,
        core_labels_json,
        core_lengths_json,
        concatenated_core_bytes,
        profile_labels_json,
        profile_lengths_json,
        concatenated_profile_bytes,
        provider_labels_json,
        provider_manifest_lengths_json,
        concatenated_provider_public_keys,
        concatenated_provider_manifest_payloads,
        concatenated_provider_manifest_signatures,
        provider_genesis_lengths_json,
        concatenated_provider_identity_genesis_bytes,
    )
    .map_err(|error| wasm_bindgen::JsValue::from_str(&error.to_string()))
}

/// JavaScript profile-dispatch signing export available in WASM builds.
#[cfg(target_arch = "wasm32")]
#[wasm_bindgen::prelude::wasm_bindgen(js_name = signProfileJson)]
pub fn wasm_sign_profile_json(
    profile: &str,
    draft_json: &str,
    signing_seed: &mut [u8],
) -> Result<String, wasm_bindgen::JsValue> {
    sign_profile_json(profile, draft_json, signing_seed)
        .map_err(|error| wasm_bindgen::JsValue::from_str(&error.to_string()))
}
