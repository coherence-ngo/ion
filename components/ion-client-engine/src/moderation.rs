use ion_core::{
    Core01Evidence, Core01SubjectStatus, Digest32, Disposition, GATE1_MAX_INPUT_BYTES,
    GATE1_MAX_INPUT_OBJECTS, Moderation02Action, Moderation02AuthorityScope, Moderation02Category,
    Moderation02Comparator, Moderation02Evidence, Moderation02MissingProcedure, Moderation02Reason,
    Moderation02ReconstructionError, Moderation02TruthStatus, inspect_profile_references,
    reconstruct_moderation_0_2,
};
use serde::Serialize;
use thiserror::Error;

use crate::EvidenceInput;

pub const MODERATION_INSPECTION_SCHEMA: &str = "ion.community-client-moderation-inspection@0.1";
pub const MODERATION_INSPECTION_WARNING: &str = "This view reconstructs selected exact public bytes under proposed, unratified ion.moderation@0.2. The profile status is not an overall pass or a winning action: individual invalid, conflicting, unsupported and pending results remain separate below. Classifications are attributed claims, not truth; decisions are issuer-specific deterministic results, not provider or community adoption or enforcement; and appeals and reviews remain pending because eligibility procedures are undefined. No chronology, winner or current action is selected.";
pub const MODERATION_INSPECTION_SOURCE_LABEL: &str = "Selected local evidence folder";
pub const MAX_MODERATION_EVENTS: usize = 256;
pub const MAX_MODERATION_EVENT_BYTES: usize = 65_536;
pub const MAX_MODERATION_AGGREGATE_BYTES: usize = 2 * 1024 * 1024;

const MODERATION_PROFILE: &str = "ion.moderation@0.2";
const CORE_PROFILES: [&str; 2] = ["ion.core@0.0", "ion.core@0.1"];

#[derive(Clone, Debug, Eq, PartialEq, Error)]
pub enum ModerationInspectionError {
    #[error("the selected moderation case contains no moderation event")]
    EmptyModerationEvidence,
    #[error("the selected moderation case exceeds an event-count bound")]
    EventCountBoundExceeded,
    #[error("the selected moderation case exceeds an aggregate byte bound")]
    AggregateByteBoundExceeded,
    #[error("the selected moderation case contains an unsupported or malformed event")]
    EventInspectionFailed,
    #[error("the selected event was assigned to the wrong closed profile set")]
    EventProfileMismatch,
    #[error("the selected moderation case could not be reconstructed")]
    ReconstructionFailed,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ModerationScoreSnapshot {
    pub category: Moderation02Category,
    pub score_basis_points: u16,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ModerationConditionSnapshot {
    pub category: Moderation02Category,
    pub comparator: Moderation02Comparator,
    pub threshold_basis_points: u16,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ModerationRuleSnapshot {
    pub conditions: Vec<ModerationConditionSnapshot>,
    pub action: Moderation02Action,
    pub reason_code: String,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ModerationAttestationSnapshot {
    pub event_id: String,
    pub target_event: String,
    pub classifier_identity: String,
    pub classifier_key_ref: String,
    pub classifier_identifier: String,
    pub model_version: String,
    pub scores: Vec<ModerationScoreSnapshot>,
    pub uncertainty_basis_points: u16,
    pub evidence_references: Vec<String>,
    pub inference_settings_digest: String,
    pub truth_status: Moderation02TruthStatus,
    pub provider_adopted: bool,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ModerationPolicySnapshot {
    pub event_id: String,
    pub issuer_identity: String,
    pub issuer_key_ref: String,
    pub policy_identifier: String,
    pub policy_version: u16,
    pub context: String,
    pub rules: Vec<ModerationRuleSnapshot>,
    pub default_action: Moderation02Action,
    pub appeal_route: String,
    pub provider_adopted: bool,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ModerationDecisionSnapshot {
    pub event_id: String,
    pub target_event: String,
    pub policy_event_id: String,
    pub attestation_event_id: String,
    pub issuer_identity: String,
    pub issuer_key_ref: String,
    pub action: Moderation02Action,
    pub reason_codes: Vec<String>,
    pub exact_evaluation: bool,
    pub provider_adopted: bool,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ModerationAppealSnapshot {
    pub event_id: String,
    pub decision_event_id: String,
    pub appellant_identity: String,
    pub statement_digest: String,
    pub requested_action: Moderation02Action,
    pub eligibility_established: bool,
    pub provider_adopted: bool,
    pub mutates_prior_events: bool,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ModerationReviewSnapshot {
    pub event_id: String,
    pub decision_event_id: String,
    pub appeal_event_id: Option<String>,
    pub reviewer_identity: String,
    pub outcome: Moderation02Action,
    pub reason_codes: Vec<String>,
    pub reviewer_identifier: String,
    pub eligibility_established: bool,
    pub provider_adopted: bool,
    pub mutates_prior_events: bool,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ModerationEventResultSnapshot {
    pub input_label: String,
    pub event_id: Option<String>,
    pub identity_id: Option<String>,
    pub signing_key_ref: Option<String>,
    pub signer_sequence: Option<u64>,
    pub signer_previous: Option<String>,
    pub kind: Option<String>,
    pub status: Core01SubjectStatus,
    pub authorized_signer: bool,
    pub profile_authoritative: bool,
    pub authority_scope: Moderation02AuthorityScope,
    pub disposition: Disposition,
    pub reason: Moderation02Reason,
    pub missing_dependencies: Vec<String>,
    pub missing_procedures: Vec<Moderation02MissingProcedure>,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ModerationInspectionSnapshot {
    pub schema: &'static str,
    pub profile: String,
    /// Aggregate reconstruction state only. This is never a winner or pass.
    pub status: Core01SubjectStatus,
    pub source_label: String,
    pub selected_event_count: usize,
    pub core_event_count: usize,
    pub moderation_event_count: usize,
    pub attestations: Vec<ModerationAttestationSnapshot>,
    pub policies: Vec<ModerationPolicySnapshot>,
    pub decisions: Vec<ModerationDecisionSnapshot>,
    pub appeals: Vec<ModerationAppealSnapshot>,
    pub reviews: Vec<ModerationReviewSnapshot>,
    pub event_results: Vec<ModerationEventResultSnapshot>,
    pub operation_limitations: Vec<String>,
    pub warning: &'static str,
}

fn digest(value: Digest32) -> String {
    value.to_string()
}

fn optional_digest(value: Option<Digest32>) -> Option<String> {
    value.map(digest)
}

fn inspect_closed_inputs(
    inputs: &[EvidenceInput<'_>],
    allowed_profiles: &[&str],
) -> Result<(), ModerationInspectionError> {
    for input in inputs {
        if input.bytes.is_empty() || input.bytes.len() > MAX_MODERATION_EVENT_BYTES {
            return Err(ModerationInspectionError::AggregateByteBoundExceeded);
        }
        let inspected = inspect_profile_references(input.label, input.bytes)
            .map_err(|_| ModerationInspectionError::EventInspectionFailed)?;
        if !allowed_profiles.contains(&inspected.profile) {
            return Err(ModerationInspectionError::EventProfileMismatch);
        }
    }
    Ok(())
}

fn checked_total(inputs: &[EvidenceInput<'_>]) -> Option<usize> {
    inputs
        .iter()
        .try_fold(0_usize, |total, input| total.checked_add(input.bytes.len()))
}

/// Produces a secret-free presentation projection from exact Core and
/// `ion.moderation@0.2` bytes. The canonical reducer is the only evaluator.
pub fn inspect_moderation_case(
    core_inputs: &[EvidenceInput<'_>],
    moderation_inputs: &[EvidenceInput<'_>],
) -> Result<ModerationInspectionSnapshot, ModerationInspectionError> {
    if moderation_inputs.is_empty() {
        return Err(ModerationInspectionError::EmptyModerationEvidence);
    }
    if core_inputs.len() > GATE1_MAX_INPUT_OBJECTS
        || moderation_inputs.len() > MAX_MODERATION_EVENTS
    {
        return Err(ModerationInspectionError::EventCountBoundExceeded);
    }
    if checked_total(core_inputs).is_none_or(|total| total as u64 > GATE1_MAX_INPUT_BYTES)
        || checked_total(moderation_inputs)
            .is_none_or(|total| total > MAX_MODERATION_AGGREGATE_BYTES)
    {
        return Err(ModerationInspectionError::AggregateByteBoundExceeded);
    }

    inspect_closed_inputs(core_inputs, &CORE_PROFILES)?;
    inspect_closed_inputs(moderation_inputs, &[MODERATION_PROFILE])?;

    let core_evidence: Vec<_> = core_inputs
        .iter()
        .map(|input| Core01Evidence {
            label: input.label,
            bytes: input.bytes,
        })
        .collect();
    let moderation_evidence: Vec<_> = moderation_inputs
        .iter()
        .map(|input| Moderation02Evidence {
            label: input.label,
            bytes: input.bytes,
        })
        .collect();
    let reconstruction =
        reconstruct_moderation_0_2(&moderation_evidence, &core_evidence).map_err(|error| {
            match error {
                Moderation02ReconstructionError::EventCountBoundExceeded => {
                    ModerationInspectionError::EventCountBoundExceeded
                }
                Moderation02ReconstructionError::AggregateByteBoundExceeded
                | Moderation02ReconstructionError::CoreEvidenceBoundExceeded => {
                    ModerationInspectionError::AggregateByteBoundExceeded
                }
            }
        })?;
    let mut operation_limitations = reconstruction.operation_limitations.clone();
    operation_limitations.extend([
        "selected_folder_not_globally_complete".to_owned(),
        "no_chronology_or_current_policy_selection".to_owned(),
    ]);

    Ok(ModerationInspectionSnapshot {
        schema: MODERATION_INSPECTION_SCHEMA,
        profile: reconstruction.profile,
        status: reconstruction.status,
        source_label: MODERATION_INSPECTION_SOURCE_LABEL.to_owned(),
        selected_event_count: core_inputs.len() + moderation_inputs.len(),
        core_event_count: core_inputs.len(),
        moderation_event_count: moderation_inputs.len(),
        attestations: reconstruction
            .attestations
            .into_iter()
            .map(|item| ModerationAttestationSnapshot {
                event_id: digest(item.event_id),
                target_event: digest(item.target_event),
                classifier_identity: digest(item.classifier_identity),
                classifier_key_ref: digest(item.classifier_key_ref),
                classifier_identifier: item.classifier_identifier,
                model_version: item.model_version,
                scores: item
                    .scores
                    .into_iter()
                    .map(|score| ModerationScoreSnapshot {
                        category: score.category,
                        score_basis_points: score.basis_points,
                    })
                    .collect(),
                uncertainty_basis_points: item.uncertainty_basis_points,
                evidence_references: item.evidence_references.into_iter().map(digest).collect(),
                inference_settings_digest: digest(item.inference_settings_digest),
                truth_status: item.truth_status,
                provider_adopted: item.provider_adopted,
            })
            .collect(),
        policies: reconstruction
            .policies
            .into_iter()
            .map(|item| ModerationPolicySnapshot {
                event_id: digest(item.event_id),
                issuer_identity: digest(item.issuer_identity),
                issuer_key_ref: digest(item.issuer_key_ref),
                policy_identifier: item.policy_identifier,
                policy_version: item.policy_version,
                context: item.context,
                rules: item
                    .rules
                    .into_iter()
                    .map(|rule| ModerationRuleSnapshot {
                        conditions: rule
                            .conditions
                            .into_iter()
                            .map(|condition| ModerationConditionSnapshot {
                                category: condition.category,
                                comparator: condition.comparator,
                                threshold_basis_points: condition.threshold_basis_points,
                            })
                            .collect(),
                        action: rule.action,
                        reason_code: rule.reason_code,
                    })
                    .collect(),
                default_action: item.default_action,
                appeal_route: item.appeal_route,
                provider_adopted: item.provider_adopted,
            })
            .collect(),
        decisions: reconstruction
            .decisions
            .into_iter()
            .map(|item| ModerationDecisionSnapshot {
                event_id: digest(item.event_id),
                target_event: digest(item.target_event),
                policy_event_id: digest(item.policy_event_id),
                attestation_event_id: digest(item.attestation_event_id),
                issuer_identity: digest(item.issuer_identity),
                issuer_key_ref: digest(item.issuer_key_ref),
                action: item.action,
                reason_codes: item.reason_codes,
                exact_evaluation: item.exact_evaluation,
                provider_adopted: item.provider_adopted,
            })
            .collect(),
        appeals: reconstruction
            .appeals
            .into_iter()
            .map(|item| ModerationAppealSnapshot {
                event_id: digest(item.event_id),
                decision_event_id: digest(item.decision_event_id),
                appellant_identity: digest(item.appellant_identity),
                statement_digest: digest(item.statement_digest),
                requested_action: item.requested_action,
                eligibility_established: item.eligibility_established,
                provider_adopted: item.provider_adopted,
                mutates_prior_events: item.mutates_prior_events,
            })
            .collect(),
        reviews: reconstruction
            .reviews
            .into_iter()
            .map(|item| ModerationReviewSnapshot {
                event_id: digest(item.event_id),
                decision_event_id: digest(item.decision_event_id),
                appeal_event_id: optional_digest(item.appeal_event_id),
                reviewer_identity: digest(item.reviewer_identity),
                outcome: item.outcome,
                reason_codes: item.reason_codes,
                reviewer_identifier: item.reviewer_identifier,
                eligibility_established: item.eligibility_established,
                provider_adopted: item.provider_adopted,
                mutates_prior_events: item.mutates_prior_events,
            })
            .collect(),
        event_results: reconstruction
            .event_results
            .into_iter()
            .map(|item| ModerationEventResultSnapshot {
                input_label: item.input_label,
                event_id: optional_digest(item.event_id),
                identity_id: optional_digest(item.identity_id),
                signing_key_ref: optional_digest(item.signing_key_ref),
                signer_sequence: item.signer_sequence,
                signer_previous: optional_digest(item.signer_previous),
                kind: item.kind,
                status: item.status,
                authorized_signer: item.authorized_signer,
                profile_authoritative: item.profile_authoritative,
                authority_scope: item.authority_scope,
                disposition: item.disposition,
                reason: item.reason,
                missing_dependencies: item.missing_dependencies.into_iter().map(digest).collect(),
                missing_procedures: item.missing_procedures,
            })
            .collect(),
        operation_limitations,
        warning: MODERATION_INSPECTION_WARNING,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use ed25519_dalek::SigningKey;
    use ion_core::{
        Core00DelegationDraft, Moderation02Body, Moderation02Draft, Moderation02Score,
        create_core_0_0_delegation, create_core_0_0_identity, identity_id_from_genesis, key_id,
        sign_moderation_0_2_event,
    };

    fn classifier_case() -> (Vec<Vec<u8>>, Vec<Vec<u8>>) {
        let root_seed = [11; 32];
        let device_seed = [12; 32];
        let genesis = create_core_0_0_identity(&root_seed, &[13; 32]).expect("genesis");
        let identity_id = identity_id_from_genesis(genesis.event_id);
        let root_key_ref = key_id(
            identity_id,
            &SigningKey::from_bytes(&root_seed)
                .verifying_key()
                .to_bytes(),
        );
        let delegation = create_core_0_0_delegation(
            &Core00DelegationDraft {
                issuer_identity: identity_id,
                root_key_ref,
                signer_sequence: 1,
                signer_previous: genesis.event_id,
                authored_at_ms: 1,
                device_public_key: SigningKey::from_bytes(&device_seed)
                    .verifying_key()
                    .to_bytes(),
                permitted_event_kinds: vec!["classification.attest".to_owned()],
                scope: None,
                expires_at_ms: None,
            },
            &root_seed,
        )
        .expect("delegation");
        let attestation = sign_moderation_0_2_event(
            &Moderation02Draft {
                issuer_identity: identity_id,
                signing_key_ref: key_id(
                    identity_id,
                    &SigningKey::from_bytes(&device_seed)
                        .verifying_key()
                        .to_bytes(),
                ),
                signer_sequence: 0,
                signer_previous: None,
                authored_at_ms: 2,
                core_delegation_proof: delegation.event_id,
                body: Moderation02Body::ClassificationAttest {
                    target_event: Digest32::new([90; 32]),
                    classifier_identifier: "local.test.classifier".to_owned(),
                    model_version: "test-1".to_owned(),
                    scores: vec![Moderation02Score {
                        category: Moderation02Category::TargetedThreat,
                        basis_points: 7_500,
                    }],
                    uncertainty_basis_points: 500,
                    evidence_references: Vec::new(),
                    inference_settings_digest: Digest32::new([91; 32]),
                    created_time: 2,
                },
            },
            &device_seed,
        )
        .expect("attestation");
        (
            vec![genesis.bytes, delegation.bytes],
            vec![attestation.bytes],
        )
    }

    #[test]
    fn snapshot_preserves_attribution_without_truth_or_adoption() {
        let (core_bytes, moderation_bytes) = classifier_case();
        let core_inputs: Vec<_> = core_bytes
            .iter()
            .enumerate()
            .map(|(index, bytes)| EvidenceInput {
                label: if index == 0 {
                    "core/genesis"
                } else {
                    "core/delegation"
                },
                bytes,
            })
            .collect();
        let moderation_inputs = [EvidenceInput {
            label: "moderation/attestation",
            bytes: &moderation_bytes[0],
        }];

        let snapshot =
            inspect_moderation_case(&core_inputs, &moderation_inputs).expect("inspect case");

        assert_eq!(snapshot.attestations.len(), 1);
        assert_eq!(
            snapshot.attestations[0].truth_status,
            Moderation02TruthStatus::Unestablished
        );
        assert!(!snapshot.attestations[0].provider_adopted);
        assert_eq!(snapshot.event_results.len(), 1);
        assert!(snapshot.event_results[0].authorized_signer);
        assert!(!snapshot.event_results[0].profile_authoritative);
        assert_eq!(
            snapshot.event_results[0].authority_scope,
            Moderation02AuthorityScope::SignerAttribution
        );
        let json = serde_json::to_value(&snapshot).expect("serialize snapshot");
        assert_eq!(json["selectedEventCount"], 3);
        assert_eq!(json["attestations"][0]["truthStatus"], "unestablished");
        assert!(json.get("winner").is_none());
        assert!(json.get("currentAction").is_none());
    }

    #[test]
    fn closed_profile_sets_and_bounds_fail_before_projection() {
        let (core_bytes, moderation_bytes) = classifier_case();
        let wrong_bucket = [EvidenceInput {
            label: "wrong/profile",
            bytes: &moderation_bytes[0],
        }];
        assert_eq!(
            inspect_moderation_case(&wrong_bucket, &wrong_bucket),
            Err(ModerationInspectionError::EventProfileMismatch)
        );

        let oversized = vec![0_u8; MAX_MODERATION_EVENT_BYTES + 1];
        let oversized_input = [EvidenceInput {
            label: "oversized/event",
            bytes: &oversized,
        }];
        let valid_core = [EvidenceInput {
            label: "core/genesis",
            bytes: &core_bytes[0],
        }];
        assert_eq!(
            inspect_moderation_case(&valid_core, &oversized_input),
            Err(ModerationInspectionError::AggregateByteBoundExceeded)
        );
    }
}
