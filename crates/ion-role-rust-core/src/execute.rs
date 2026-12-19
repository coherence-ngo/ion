use std::path::Path;

use ion_core::{
    Digest32, EventInViewRequest, EvidenceViewId as CoreEvidenceViewId, FixtureInputSubject,
    InputLabel, RawEventInput, RequestLabel, SubjectReference, VerificationOperation,
    VerificationRequestSubject, VerificationResult,
};
use serde::Serialize;
use serde_json::Value;
use sha2::{Digest, Sha256};

use crate::{
    custody::{SealedRunRoot, read_sealed_request},
    error::{AdapterError, Result},
    request::{OPERATION_LIMITATIONS, ROLE_ID, RoleRunRequest, RunCase},
    strict_json::{canonical_json_bytes, parse_canonical},
};

#[derive(Serialize)]
struct RoleRunResponse {
    schema_version: &'static str,
    role_id: &'static str,
    run_id: String,
    sealed_request_sha256: String,
    results: Vec<RunCaseResult>,
    skipped_run_case_keys: Vec<String>,
    crashed_run_case_keys: Vec<String>,
    timed_out_run_case_keys: Vec<String>,
    nondeterministic_run_case_keys: Vec<String>,
}

#[derive(Serialize)]
struct RunCaseResult {
    run_case_key: String,
    actual: VerificationResult,
}

struct OwnedInput {
    label: String,
    bytes: Vec<u8>,
}

pub fn execute_role(request_path: &Path, run_root: &Path) -> Result<Vec<u8>> {
    let request_bytes = read_sealed_request(request_path)?;
    let sealed_request_sha256 = hex::encode(Sha256::digest(&request_bytes));
    let request: RoleRunRequest = parse_canonical(&request_bytes, "sealed request")?;
    request.validate()?;
    let sealed_root = SealedRunRoot::prepare(run_root)?;
    sealed_root.validate_membership(&request)?;

    let mut results = Vec::new();
    let mut skipped = Vec::new();
    for case in &request.cases {
        if !case.is_base_single_input_capability() {
            skipped.push(case.run_case_key.clone());
            continue;
        }
        let inputs = read_case_inputs(&sealed_root, case)?;
        let actual = execute_supported_case(case, &inputs)?;
        validate_result_binding(case, &actual)?;
        results.push(RunCaseResult {
            run_case_key: case.run_case_key.clone(),
            actual,
        });
    }

    results.sort_by(|left, right| left.run_case_key.cmp(&right.run_case_key));
    skipped.sort_unstable();
    let response = RoleRunResponse {
        schema_version: crate::request::SCHEMA_VERSION,
        role_id: ROLE_ID,
        run_id: request.run_id,
        sealed_request_sha256,
        results,
        skipped_run_case_keys: skipped,
        crashed_run_case_keys: Vec::new(),
        timed_out_run_case_keys: Vec::new(),
        nondeterministic_run_case_keys: Vec::new(),
    };
    canonical_json_bytes(&response)
}

fn read_case_inputs(root: &SealedRunRoot, case: &RunCase) -> Result<Vec<OwnedInput>> {
    case.input_objects
        .iter()
        .map(|descriptor| {
            Ok(OwnedInput {
                label: descriptor.fixture_input_label.clone(),
                bytes: root.read_input(descriptor)?,
            })
        })
        .collect()
}

fn execute_supported_case(case: &RunCase, inputs: &[OwnedInput]) -> Result<VerificationResult> {
    let labels: Vec<_> = inputs
        .iter()
        .map(|input| {
            InputLabel::new(&input.label)
                .map_err(|error| AdapterError::context("core input-label binding", error))
        })
        .collect::<Result<_>>()?;
    let raw_inputs: Vec<_> = inputs
        .iter()
        .zip(&labels)
        .map(|(input, label)| RawEventInput::new(*label, &input.bytes))
        .collect();
    let evidence_bytes: [u8; 32] = hex::decode(&case.verification_request.evidence_view_id.hex)
        .map_err(|error| AdapterError::context("EvidenceViewId decoding", error))?
        .try_into()
        .map_err(|_| AdapterError::new("EvidenceViewId has the wrong byte length"))?;
    let evidence_view_id = CoreEvidenceViewId::new(Digest32::new(evidence_bytes));
    let request_label = RequestLabel::new(&case.verification_request_label)
        .map_err(|error| AdapterError::context("core request-label binding", error))?;
    let subject_index = raw_inputs
        .iter()
        .position(|input| {
            input.label().as_str() == case.verification_request.subject_input_label.as_str()
        })
        .ok_or_else(|| AdapterError::new("selected input disappeared after request validation"))?;
    let actual = ion_core::verify_event_in_view(EventInViewRequest::new(
        request_label,
        &raw_inputs,
        subject_index,
        evidence_view_id,
    ));
    require_role_eligibility(actual)
}

fn require_role_eligibility(actual: VerificationResult) -> Result<VerificationResult> {
    if !actual.is_role_conformance_evidence_eligible() {
        return Err(AdapterError::new(
            "ion-core returned a result that is ineligible for role evidence",
        ));
    }
    Ok(actual)
}

fn validate_result_binding(case: &RunCase, actual: &VerificationResult) -> Result<()> {
    let request = &case.verification_request;
    require_binding(
        actual.verification_operation == VerificationOperation::VerifyEvent,
        "result operation differs from the sealed request",
    )?;
    require_binding(
        actual.cryptography.identifier.claimed.is_none(),
        "result invented or retained an identifier claim",
    )?;
    require_binding(
        actual.evidence.supplied_reference_ids.is_empty(),
        "result supplied-reference set differs from the sealed request",
    )?;
    let evidence_bytes: [u8; 32] = hex::decode(&request.evidence_view_id.hex)
        .map_err(|error| AdapterError::context("EvidenceViewId binding", error))?
        .try_into()
        .map_err(|_| AdapterError::new("EvidenceViewId binding has the wrong length"))?;
    require_binding(
        actual.evidence.evidence_view_id == CoreEvidenceViewId::new(Digest32::new(evidence_bytes)),
        "result EvidenceViewId differs from the sealed request",
    )?;
    require_binding(
        actual.observation.policy_reference.is_none(),
        "result observation policy differs from the sealed request",
    )?;
    require_binding(
        actual.operation_limitations.len() == OPERATION_LIMITATIONS.len()
            && actual
                .operation_limitations
                .iter()
                .map(String::as_str)
                .eq(OPERATION_LIMITATIONS),
        "result operation limitations differ from the sealed request",
    )?;

    match (actual.computed_identifiers.event_id, &actual.subject) {
        (Some(event_id), SubjectReference::Typed(reference)) => {
            require_binding(
                reference.reference_type == ion_core::ReferenceType::EventId
                    && reference.digest == event_id,
                "EventId-bearing result has a different subject",
            )?;
        }
        (Some(_), _) => {
            return Err(AdapterError::new(
                "EventId-bearing result has a local rather than typed subject",
            ));
        }
        (None, subject) => {
            let primary_reasons: Vec<_> = actual
                .reasons
                .iter()
                .filter(|reason| reason.code == actual.primary_reason_code)
                .collect();
            require_binding(!primary_reasons.is_empty(), "primary reason is absent")?;
            let request_level = primary_reasons.iter().all(|reason| {
                reason
                    .path
                    .as_deref()
                    .is_some_and(|path| path == "/request" || path.starts_with("/request/"))
            });
            match (request_level, subject) {
                (
                    true,
                    SubjectReference::VerificationRequest(VerificationRequestSubject {
                        verification_request_label,
                    }),
                ) => require_binding(
                    verification_request_label == &case.verification_request_label,
                    "request-level result label differs from the sealed request",
                )?,
                (
                    false,
                    SubjectReference::FixtureInput(FixtureInputSubject {
                        fixture_input_label,
                    }),
                ) => require_binding(
                    fixture_input_label == &request.subject_input_label,
                    "event-level result label differs from the selected input",
                )?,
                _ => {
                    return Err(AdapterError::new(
                        "result subject level differs from its primary reason path",
                    ));
                }
            }
        }
    }

    let value = serde_json::to_value(actual)
        .map_err(|error| AdapterError::context("result label audit", error))?;
    validate_local_labels(
        &value,
        &request.subject_input_label,
        &case.verification_request_label,
    )
}

fn validate_local_labels(value: &Value, input_label: &str, request_label: &str) -> Result<()> {
    match value {
        Value::Array(values) => {
            for value in values {
                validate_local_labels(value, input_label, request_label)?;
            }
        }
        Value::Object(object) => {
            for (key, value) in object {
                if key == "fixture_input_label" {
                    require_binding(
                        value.as_str() == Some(input_label),
                        "result contains a fixture label outside the sealed input set",
                    )?;
                } else if key == "verification_request_label" {
                    require_binding(
                        value.as_str() == Some(request_label),
                        "result contains a request label outside the sealed case",
                    )?;
                } else {
                    validate_local_labels(value, input_label, request_label)?;
                }
            }
        }
        _ => {}
    }
    Ok(())
}

fn require_binding(condition: bool, message: &str) -> Result<()> {
    condition
        .then_some(())
        .ok_or_else(|| AdapterError::new(message))
}

#[cfg(test)]
mod tests {
    use ion_core::{
        InputLabel, RawEventInput, VerificationContext, evidence_view_id_from_inputs, verify_event,
    };

    use super::*;

    #[test]
    fn lower_level_diagnostic_result_cannot_cross_the_role_seam() {
        let bytes = [0xf6];
        let label = InputLabel::new("input-0001.bin").expect("valid generic label");
        let inputs = [RawEventInput::new(label, &bytes)];
        let evidence_view_id =
            evidence_view_id_from_inputs(&inputs).expect("single input is bounded");
        let context = VerificationContext::with_input_label(label);
        let diagnostic = verify_event(&bytes, &context, evidence_view_id);
        assert!(!diagnostic.is_role_conformance_evidence_eligible());
        assert!(require_role_eligibility(diagnostic).is_err());
    }
}
