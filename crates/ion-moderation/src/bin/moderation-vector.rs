use std::fs;

use ion_moderation::{
    Category, Comparator, Condition, ModerationAction, RecordBody, Rule, Score, evaluate_and_sign,
    sign_record,
};
use serde::{Deserialize, Serialize};

#[derive(Deserialize)]
struct Corpus {
    corpus_version: String,
    target_event: String,
    classifier: Classifier,
    policies: Vec<Policy>,
    appeal: Appeal,
    review: Review,
}

#[derive(Deserialize)]
struct Classifier {
    seed: String,
    identifier: String,
    model_version: String,
    scores: Vec<NamedScore>,
    uncertainty_basis_points: u16,
    evidence_references: Vec<String>,
    inference_settings_digest: String,
    created_time: u64,
}

#[derive(Deserialize)]
struct NamedScore {
    category: String,
    basis_points: u16,
}

#[derive(Deserialize)]
struct Policy {
    seed: String,
    identifier: String,
    version: u16,
    context: String,
    rules: Vec<NamedRule>,
    default_action: String,
    appeal_route: String,
    activated_time: u64,
    decision_time: u64,
    expected_action: String,
}

#[derive(Deserialize)]
struct NamedRule {
    conditions: Vec<NamedCondition>,
    action: String,
    reason_code: String,
}

#[derive(Deserialize)]
struct NamedCondition {
    category: String,
    comparator: String,
    threshold_basis_points: u16,
}

#[derive(Deserialize)]
struct Appeal {
    seed: String,
    policy_index: usize,
    statement_digest: String,
    requested_action: String,
    created_time: u64,
}

#[derive(Deserialize)]
struct Review {
    seed: String,
    reviewer_identifier: String,
    outcome: String,
    reason_codes: Vec<String>,
    created_time: u64,
}

#[derive(Serialize)]
struct Output {
    corpus_version: String,
    attestation_hex: String,
    attestation_id: String,
    policies: Vec<PolicyOutput>,
    appeal_hex: String,
    appeal_id: String,
    review_hex: String,
    review_id: String,
}

#[derive(Serialize)]
struct PolicyOutput {
    policy_hex: String,
    policy_id: String,
    action: ModerationAction,
    decision_hex: String,
    decision_id: String,
}

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let path = std::env::args()
        .nth(1)
        .ok_or("usage: moderation-vector CORPUS.json")?;
    let corpus: Corpus = serde_json::from_str(&fs::read_to_string(path)?)?;
    let target_event = id(&corpus.target_event)?;
    let classifier_seed = id(&corpus.classifier.seed)?;
    let attestation = sign_record(
        &RecordBody::Classification {
            target_event,
            classifier_identifier: corpus.classifier.identifier,
            model_version: corpus.classifier.model_version,
            scores: corpus
                .classifier
                .scores
                .into_iter()
                .map(|score| {
                    Ok(Score {
                        category: category(&score.category)?,
                        basis_points: score.basis_points,
                    })
                })
                .collect::<Result<_, String>>()?,
            uncertainty_basis_points: corpus.classifier.uncertainty_basis_points,
            evidence_references: corpus
                .classifier
                .evidence_references
                .iter()
                .map(|value| id(value))
                .collect::<Result<_, _>>()?,
            inference_settings_digest: id(&corpus.classifier.inference_settings_digest)?,
            created_time: corpus.classifier.created_time,
        },
        &classifier_seed,
    )?;

    let mut policies = Vec::new();
    for policy in corpus.policies {
        let seed = id(&policy.seed)?;
        let body = RecordBody::Policy {
            policy_identifier: policy.identifier,
            policy_version: policy.version,
            context: policy.context,
            rules: policy
                .rules
                .into_iter()
                .map(|rule| {
                    Ok(Rule {
                        conditions: rule
                            .conditions
                            .into_iter()
                            .map(|condition| {
                                Ok(Condition {
                                    category: category(&condition.category)?,
                                    comparator: comparator(&condition.comparator)?,
                                    threshold_basis_points: condition.threshold_basis_points,
                                })
                            })
                            .collect::<Result<_, String>>()?,
                        action: action(&rule.action)?,
                        reason_code: rule.reason_code,
                    })
                })
                .collect::<Result<_, String>>()?,
            default_action: action(&policy.default_action)?,
            appeal_route: policy.appeal_route,
            activated_time: policy.activated_time,
        };
        let signed_policy = sign_record(&body, &seed)?;
        let result = evaluate_and_sign(
            &signed_policy.bytes,
            &attestation.bytes,
            policy.decision_time,
            &seed,
        )?;
        if result.action != action(&policy.expected_action)? {
            return Err("corpus expected action does not match evaluation".into());
        }
        policies.push(PolicyOutput {
            policy_hex: hex::encode(&signed_policy.bytes),
            policy_id: hex::encode(signed_policy.record_id),
            action: result.action,
            decision_hex: hex::encode(&result.signed_decision.bytes),
            decision_id: hex::encode(result.signed_decision.record_id),
        });
    }

    let appealed = policies
        .get(corpus.appeal.policy_index)
        .ok_or("appeal policy index is out of range")?;
    let appeal = sign_record(
        &RecordBody::Appeal {
            decision_id: id(&appealed.decision_id)?,
            statement_digest: id(&corpus.appeal.statement_digest)?,
            requested_action: action(&corpus.appeal.requested_action)?,
            created_time: corpus.appeal.created_time,
        },
        &id(&corpus.appeal.seed)?,
    )?;
    let review = sign_record(
        &RecordBody::Review {
            decision_id: id(&appealed.decision_id)?,
            appeal_id: Some(appeal.record_id),
            outcome: action(&corpus.review.outcome)?,
            reason_codes: corpus.review.reason_codes,
            reviewer_identifier: corpus.review.reviewer_identifier,
            created_time: corpus.review.created_time,
        },
        &id(&corpus.review.seed)?,
    )?;

    println!(
        "{}",
        serde_json::to_string(&Output {
            corpus_version: corpus.corpus_version,
            attestation_hex: hex::encode(&attestation.bytes),
            attestation_id: hex::encode(attestation.record_id),
            policies,
            appeal_hex: hex::encode(&appeal.bytes),
            appeal_id: hex::encode(appeal.record_id),
            review_hex: hex::encode(&review.bytes),
            review_id: hex::encode(review.record_id),
        })?
    );
    Ok(())
}

fn id(value: &str) -> Result<[u8; 32], String> {
    hex::decode(value)
        .map_err(|error| error.to_string())?
        .try_into()
        .map_err(|_| "expected exactly 32 bytes of hex".to_owned())
}

fn category(value: &str) -> Result<Category, String> {
    match value {
        "graphic_injury" => Ok(Category::GraphicInjury),
        "personal_address" => Ok(Category::PersonalAddress),
        "targeted_threat" => Ok(Category::TargetedThreat),
        "documentary_context" => Ok(Category::DocumentaryContext),
        _ => Err(format!("unknown category: {value}")),
    }
}

fn comparator(value: &str) -> Result<Comparator, String> {
    match value {
        "at_least" => Ok(Comparator::AtLeast),
        "less_than" => Ok(Comparator::LessThan),
        _ => Err(format!("unknown comparator: {value}")),
    }
}

fn action(value: &str) -> Result<ModerationAction, String> {
    match value {
        "accept" => Ok(ModerationAction::Accept),
        "label" => Ok(ModerationAction::Label),
        "quarantine" => Ok(ModerationAction::Quarantine),
        "escalate" => Ok(ModerationAction::Escalate),
        "refuse" => Ok(ModerationAction::Refuse),
        _ => Err(format!("unknown action: {value}")),
    }
}
