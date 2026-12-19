use std::collections::{BTreeMap, BTreeSet};

use ion_core::{
    Core01Evidence, Core01RecordProjection, Core01SubjectStatus, Digest32, Disposition,
    event_id_from_complete_bytes, reconstruct_core_0_1,
};
use serde::Serialize;
use sha2::{Digest, Sha256};

use super::{
    ClientError, DiagnosticState, MAX_EVIDENCE_EVENT_BYTES, RelayReceiptSnapshot, diagnostic_state,
};

pub const PROVIDER_FEED_AUTHORED_CLAIM: &str = "signed_event_field_not_effective_time";
pub const PROVIDER_FEED_OBSERVED_CLAIM: &str = "signed_provider_receipt_not_global_time";
pub const PROVIDER_FEED_EFFECTIVE_PROCEDURE: &str = "ion.core@0.1 reconstruction";
pub const PROVIDER_FEED_EVIDENCE_OMISSION_CLAIM: &str =
    "selected_provider_supplied_events_only_omitted_events_unknown";
const PROVIDER_FEED_EVIDENCE_SET_DOMAIN: &[u8] = b"ion:client:selected-provider-evidence-set:v0\0";

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum ProviderFeedPublicationState {
    Current,
    Superseded,
    Retracted,
    Conflicting,
    Unverified,
    Unsupported,
    ValidNonAuthoritative,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ProviderFeedAuthoredSnapshot {
    pub at_ms: u64,
    pub claim: &'static str,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ProviderFeedObservedSnapshot {
    pub provider_id: String,
    pub at_ms: u64,
    pub claim: &'static str,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ProviderFeedEffectiveSnapshot {
    pub procedure: &'static str,
    pub state: ProviderFeedPublicationState,
    pub at_ms: Option<u64>,
}

/// Exact, bounded evidence provenance for one selected-provider reconstruction.
/// EventIds bind their complete bytes; absence from this set proves nothing.
#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ProviderFeedEvidenceSnapshot {
    pub evidence_set_digest: String,
    pub supplied_event_ids: Vec<String>,
    pub conflict_event_ids: Vec<String>,
    pub omission_claim: &'static str,
}

/// One feed card derived from exact bytes through Core. The provider receipt
/// contributes only the separately labelled observation clock. Publication
/// state is relative to the exact selected-provider evidence supplied; omitted
/// identity events remain unknown and may change absence-sensitive results.
#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ProviderFeedItemSnapshot {
    pub event_id: String,
    pub identity_id: String,
    pub record_key: Option<String>,
    pub display_name: Option<String>,
    pub profile_state: DiagnosticState,
    pub publication_state: ProviderFeedPublicationState,
    pub text: Option<String>,
    pub image_manifests: Vec<String>,
    pub authored: ProviderFeedAuthoredSnapshot,
    pub observed: ProviderFeedObservedSnapshot,
    pub effective: ProviderFeedEffectiveSnapshot,
    pub evidence: ProviderFeedEvidenceSnapshot,
    pub diagnostics: Vec<DiagnosticState>,
}

/// Read the signed issuer selector from one exact Core text publication. This
/// is only a route selector for obtaining more exact evidence; it does not
/// accept authority or return semantic content.
pub fn inspect_provider_feed_target_identity(
    bytes: &[u8],
    expected_event_id: Digest32,
) -> Result<Digest32, ClientError> {
    if bytes.is_empty()
        || bytes.len() > MAX_EVIDENCE_EVENT_BYTES
        || event_id_from_complete_bytes(bytes) != Some(expected_event_id)
    {
        return Err(ClientError::ProviderFeedEvidenceRejected);
    }
    let evidence = [Core01Evidence {
        label: "provider-feed-target",
        bytes,
    }];
    let reconstruction = reconstruct_core_0_1(&evidence, &[], &[])
        .map_err(|_| ClientError::ProviderFeedEvidenceRejected)?;
    let result = reconstruction
        .event_results
        .iter()
        .find(|result| result.event_id == Some(expected_event_id))
        .ok_or(ClientError::ProviderFeedEvidenceRejected)?;
    if result.kind.as_deref() != Some("content.text.publish") || result.authored_at_ms.is_none() {
        return Err(ClientError::ProviderFeedEvidenceRejected);
    }
    result
        .identity_id
        .ok_or(ClientError::ProviderFeedEvidenceRejected)
}

/// Reconstruct one provider-indexed publication from the bounded evidence set
/// the selected provider supplied for its signed issuer. Exact bytes, not the
/// unsigned identity-index evidence flags, decide every displayed field. This
/// does not prove the provider supplied every identity event.
pub fn reconstruct_provider_feed_item(
    indexed_event_bytes: &[u8],
    identity_event_bytes: &[Vec<u8>],
    receipt: &RelayReceiptSnapshot,
) -> Result<ProviderFeedItemSnapshot, ClientError> {
    let expected_event_id =
        parse_digest(receipt.event_id()).ok_or(ClientError::ProviderFeedEvidenceRejected)?;
    if indexed_event_bytes.len() != receipt.byte_length()
        || indexed_event_bytes.is_empty()
        || indexed_event_bytes.len() > MAX_EVIDENCE_EVENT_BYTES
        || event_id_from_complete_bytes(indexed_event_bytes) != Some(expected_event_id)
        || identity_event_bytes.len() > 1_024
    {
        return Err(ClientError::ProviderFeedEvidenceRejected);
    }

    let mut exact_by_id: BTreeMap<Digest32, &[u8]> = BTreeMap::new();
    for bytes in identity_event_bytes {
        if bytes.is_empty() || bytes.len() > MAX_EVIDENCE_EVENT_BYTES {
            return Err(ClientError::ProviderFeedEvidenceRejected);
        }
        let event_id =
            event_id_from_complete_bytes(bytes).ok_or(ClientError::ProviderFeedEvidenceRejected)?;
        if exact_by_id
            .insert(event_id, bytes.as_slice())
            .is_some_and(|existing| existing != bytes.as_slice())
        {
            return Err(ClientError::ProviderFeedEvidenceRejected);
        }
    }
    if exact_by_id.get(&expected_event_id).copied() != Some(indexed_event_bytes) {
        return Err(ClientError::ProviderFeedEvidenceRejected);
    }

    let labels: Vec<String> = (0..exact_by_id.len())
        .map(|index| format!("provider-feed-{index}"))
        .collect();
    let evidence: Vec<_> = exact_by_id
        .values()
        .zip(&labels)
        .map(|(bytes, label)| Core01Evidence { label, bytes })
        .collect();
    let reconstruction = reconstruct_core_0_1(&evidence, &[], &[])
        .map_err(|_| ClientError::ProviderFeedEvidenceRejected)?;
    let result = reconstruction
        .event_results
        .iter()
        .find(|result| result.event_id == Some(expected_event_id))
        .ok_or(ClientError::ProviderFeedEvidenceRejected)?;
    let identity_id = result
        .identity_id
        .ok_or(ClientError::ProviderFeedEvidenceRejected)?;
    let authored_at_ms = result
        .authored_at_ms
        .ok_or(ClientError::ProviderFeedEvidenceRejected)?;
    if result.kind.as_deref() != Some("content.text.publish") {
        return Err(ClientError::ProviderFeedEvidenceRejected);
    }
    let identity = reconstruction
        .identities
        .iter()
        .find(|identity| identity.identity_id == identity_id)
        .ok_or(ClientError::ProviderFeedEvidenceRejected)?;
    let record = identity.records.iter().find(|record| {
        record
            .publications
            .iter()
            .any(|publication| publication.event_id == expected_event_id)
    });
    let publication = record.and_then(|record| {
        record
            .publications
            .iter()
            .find(|publication| publication.event_id == expected_event_id)
    });
    let publication_state = publication_state(result, record, expected_event_id);
    let exposes_content = matches!(
        publication_state,
        ProviderFeedPublicationState::Current | ProviderFeedPublicationState::Superseded
    );
    let profile_state = diagnostic_state(identity.profile.status);
    let display_name = (identity.status == Core01SubjectStatus::Settled
        && identity.profile.status == Core01SubjectStatus::Settled)
        .then(|| identity.profile.display_name.clone())
        .flatten();

    let mut diagnostics = BTreeSet::new();
    diagnostics.insert(event_diagnostic(
        result.status,
        result.authoritative,
        result.disposition,
    ));
    diagnostics.insert(diagnostic_state(identity.status));
    diagnostics.insert(profile_state);
    if let Some(record) = record {
        diagnostics.insert(diagnostic_state(record.status));
    }
    let supplied_event_ids: Vec<_> = exact_by_id.keys().copied().collect();
    let mut conflict_event_ids = BTreeSet::new();
    if let Some(record) = record {
        if record.status == Core01SubjectStatus::Conflicting {
            conflict_event_ids.extend(record.contributing_event_ids.iter().copied());
        }
    }
    for device in &identity.devices {
        if device.authority_status == Core01SubjectStatus::Conflicting
            || (identity.status == Core01SubjectStatus::Conflicting
                && device.observed_head_event_ids.len() > 1)
        {
            conflict_event_ids.extend(device.observed_head_event_ids.iter().copied());
        }
    }
    conflict_event_ids.extend(
        reconstruction
            .event_results
            .iter()
            .filter(|candidate| {
                candidate.identity_id == Some(identity_id)
                    && candidate.status == Core01SubjectStatus::Conflicting
            })
            .filter_map(|candidate| candidate.event_id),
    );

    Ok(ProviderFeedItemSnapshot {
        event_id: receipt.event_id().to_owned(),
        identity_id: identity_id.to_string(),
        record_key: record.map(|record| record.record_key.to_string()),
        display_name,
        profile_state,
        publication_state,
        text: exposes_content
            .then(|| publication.map(|publication| publication.text.clone()))
            .flatten(),
        image_manifests: if exposes_content {
            publication
                .map(|publication| {
                    publication
                        .image_manifests
                        .iter()
                        .map(ToString::to_string)
                        .collect()
                })
                .unwrap_or_default()
        } else {
            Vec::new()
        },
        authored: ProviderFeedAuthoredSnapshot {
            at_ms: authored_at_ms,
            claim: PROVIDER_FEED_AUTHORED_CLAIM,
        },
        observed: ProviderFeedObservedSnapshot {
            provider_id: receipt.provider_id().to_owned(),
            at_ms: receipt.observed_at_ms(),
            claim: PROVIDER_FEED_OBSERVED_CLAIM,
        },
        effective: ProviderFeedEffectiveSnapshot {
            procedure: PROVIDER_FEED_EFFECTIVE_PROCEDURE,
            state: publication_state,
            at_ms: None,
        },
        evidence: ProviderFeedEvidenceSnapshot {
            evidence_set_digest: provider_feed_evidence_set_digest(&supplied_event_ids),
            supplied_event_ids: supplied_event_ids.iter().map(ToString::to_string).collect(),
            conflict_event_ids: conflict_event_ids
                .into_iter()
                .map(|id| id.to_string())
                .collect(),
            omission_claim: PROVIDER_FEED_EVIDENCE_OMISSION_CLAIM,
        },
        diagnostics: diagnostics.into_iter().collect(),
    })
}

fn provider_feed_evidence_set_digest(event_ids: &[Digest32]) -> String {
    let mut digest = Sha256::new();
    digest.update(PROVIDER_FEED_EVIDENCE_SET_DOMAIN);
    digest.update((event_ids.len() as u32).to_be_bytes());
    for event_id in event_ids {
        digest.update(event_id.as_bytes());
    }
    let bytes: [u8; 32] = digest.finalize().into();
    Digest32::new(bytes).to_string()
}

fn publication_state(
    result: &ion_core::Core01EventResult,
    record: Option<&Core01RecordProjection>,
    event_id: Digest32,
) -> ProviderFeedPublicationState {
    if result.status == Core01SubjectStatus::Unsupported {
        return ProviderFeedPublicationState::Unsupported;
    }
    if result.status == Core01SubjectStatus::Conflicting {
        return ProviderFeedPublicationState::Conflicting;
    }
    if result.status == Core01SubjectStatus::Unverified {
        return ProviderFeedPublicationState::Unverified;
    }
    if result.status == Core01SubjectStatus::Absent {
        return ProviderFeedPublicationState::Unverified;
    }
    if result.status == Core01SubjectStatus::Retracted {
        return ProviderFeedPublicationState::Retracted;
    }
    if !result.authoritative || result.disposition != Disposition::AcceptAuthorityWithinScope {
        return ProviderFeedPublicationState::ValidNonAuthoritative;
    }
    let Some(record) = record else {
        return ProviderFeedPublicationState::Unverified;
    };
    match record.status {
        Core01SubjectStatus::Conflicting => ProviderFeedPublicationState::Conflicting,
        Core01SubjectStatus::Unsupported => ProviderFeedPublicationState::Unsupported,
        Core01SubjectStatus::Unverified | Core01SubjectStatus::Absent => {
            ProviderFeedPublicationState::Unverified
        }
        Core01SubjectStatus::Retracted => ProviderFeedPublicationState::Retracted,
        Core01SubjectStatus::Settled if record.current_publication == Some(event_id) => {
            ProviderFeedPublicationState::Current
        }
        Core01SubjectStatus::Settled if record.current_publication.is_some() => {
            ProviderFeedPublicationState::Superseded
        }
        Core01SubjectStatus::Settled => ProviderFeedPublicationState::Retracted,
    }
}

fn event_diagnostic(
    status: Core01SubjectStatus,
    authoritative: bool,
    disposition: Disposition,
) -> DiagnosticState {
    if status == Core01SubjectStatus::Settled
        && authoritative
        && disposition == Disposition::AcceptAuthorityWithinScope
    {
        DiagnosticState::AuthoritativeWithinScope
    } else if status == Core01SubjectStatus::Settled {
        DiagnosticState::ValidNonAuthoritative
    } else {
        diagnostic_state(status)
    }
}

fn parse_digest(value: &str) -> Option<Digest32> {
    if value.len() != 64 {
        return None;
    }
    let mut bytes = [0_u8; 32];
    for (index, pair) in value.as_bytes().chunks_exact(2).enumerate() {
        bytes[index] = (nibble(pair[0])? << 4) | nibble(pair[1])?;
    }
    Some(Digest32::new(bytes))
}

const fn nibble(value: u8) -> Option<u8> {
    match value {
        b'0'..=b'9' => Some(value - b'0'),
        b'a'..=b'f' => Some(value - b'a' + 10),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use ed25519_dalek::SigningKey;
    use ion_core::{
        Core00DelegationDraft, Core01Body, Core01Draft, core_0_1_record_key,
        create_core_0_0_delegation, create_core_0_0_identity, identity_id_from_genesis, key_id,
        sign_core_0_1_event,
    };

    use super::*;

    #[test]
    fn exact_feed_item_keeps_authored_observed_and_effective_clocks_distinct() {
        let root_seed = [0x61_u8; 32];
        let device_seed = [0x62_u8; 32];
        let genesis = create_core_0_0_identity(&root_seed, &[0x63_u8; 32]).expect("genesis");
        let identity_id = identity_id_from_genesis(genesis.event_id);
        let root_key_id = key_id(
            identity_id,
            &SigningKey::from_bytes(&root_seed)
                .verifying_key()
                .to_bytes(),
        );
        let device_public = SigningKey::from_bytes(&device_seed)
            .verifying_key()
            .to_bytes();
        let device_key_id = key_id(identity_id, &device_public);
        let delegation = create_core_0_0_delegation(
            &Core00DelegationDraft {
                issuer_identity: identity_id,
                root_key_ref: root_key_id,
                signer_sequence: 1,
                signer_previous: genesis.event_id,
                authored_at_ms: 700,
                device_public_key: device_public,
                permitted_event_kinds: vec![
                    "content.retract".to_owned(),
                    "content.supersede".to_owned(),
                    "content.text.publish".to_owned(),
                ],
                scope: None,
                expires_at_ms: None,
            },
            &root_seed,
        )
        .expect("delegation");
        let publication = sign_core_0_1_event(
            &Core01Draft {
                issuer_identity: identity_id,
                signing_key_ref: device_key_id,
                signer_sequence: 0,
                signer_previous: None,
                authored_at_ms: 777,
                capability_proofs: vec![delegation.event_id],
                body: Core01Body::ContentTextPublish {
                    record_nonce: [0x64_u8; 32],
                    text: "A community-owned morning.".to_owned(),
                    image_manifests: Vec::new(),
                },
            },
            &device_seed,
        )
        .expect("publication");
        let receipt = crate::provider::relay_receipt_test_fixture(
            Digest32::new([0x65_u8; 32]).to_string(),
            publication.event_id.to_string(),
            publication.bytes.len(),
            999,
        );

        assert_eq!(
            inspect_provider_feed_target_identity(&publication.bytes, publication.event_id)
                .expect("identity selector"),
            identity_id
        );
        let evidence = vec![
            genesis.bytes.clone(),
            delegation.bytes.clone(),
            publication.bytes.clone(),
        ];
        let item = reconstruct_provider_feed_item(&publication.bytes, &evidence, &receipt)
            .expect("feed item");
        assert_eq!(item.identity_id, identity_id.to_string());
        assert_eq!(
            item.publication_state,
            ProviderFeedPublicationState::Current
        );
        assert_eq!(item.text.as_deref(), Some("A community-owned morning."));
        assert_eq!(item.authored.at_ms, 777);
        assert_eq!(item.observed.at_ms, 999);
        assert_eq!(item.effective.at_ms, None);
        assert_eq!(item.effective.state, ProviderFeedPublicationState::Current);
        assert_eq!(
            item.evidence.omission_claim,
            PROVIDER_FEED_EVIDENCE_OMISSION_CLAIM
        );
        assert!(item.evidence.conflict_event_ids.is_empty());
        assert!(item.evidence.supplied_event_ids.is_sorted());
        assert_eq!(item.evidence.supplied_event_ids.len(), 3);
        let encoded = serde_json::to_value(&item).expect("feed item serializes");
        assert_eq!(
            encoded["evidence"]["evidenceSetDigest"],
            item.evidence.evidence_set_digest
        );
        assert_eq!(
            encoded["evidence"]["omissionClaim"],
            PROVIDER_FEED_EVIDENCE_OMISSION_CLAIM
        );
        let mut reversed_evidence = evidence.clone();
        reversed_evidence.reverse();
        let reordered =
            reconstruct_provider_feed_item(&publication.bytes, &reversed_evidence, &receipt)
                .expect("evidence order does not alter projection");
        assert_eq!(reordered.evidence, item.evidence);

        let mut wrong_bytes = publication.bytes.clone();
        wrong_bytes.push(0);
        assert_eq!(
            reconstruct_provider_feed_item(&wrong_bytes, &evidence, &receipt),
            Err(ClientError::ProviderFeedEvidenceRejected)
        );

        let competing_one = sign_core_0_1_event(
            &Core01Draft {
                issuer_identity: identity_id,
                signing_key_ref: device_key_id,
                signer_sequence: 1,
                signer_previous: Some(publication.event_id),
                authored_at_ms: 778,
                capability_proofs: vec![delegation.event_id],
                body: Core01Body::ContentTextPublish {
                    record_nonce: [0x66_u8; 32],
                    text: "Competing branch one.".to_owned(),
                    image_manifests: Vec::new(),
                },
            },
            &device_seed,
        )
        .expect("first competing publication");
        let competing_two = sign_core_0_1_event(
            &Core01Draft {
                issuer_identity: identity_id,
                signing_key_ref: device_key_id,
                signer_sequence: 1,
                signer_previous: Some(publication.event_id),
                authored_at_ms: 779,
                capability_proofs: vec![delegation.event_id],
                body: Core01Body::ContentTextPublish {
                    record_nonce: [0x66_u8; 32],
                    text: "Competing branch two.".to_owned(),
                    image_manifests: Vec::new(),
                },
            },
            &device_seed,
        )
        .expect("second competing publication");
        let competing_receipt = crate::provider::relay_receipt_test_fixture(
            Digest32::new([0x65_u8; 32]).to_string(),
            competing_one.event_id.to_string(),
            competing_one.bytes.len(),
            1_000,
        );
        let competing_evidence = vec![
            genesis.bytes.clone(),
            delegation.bytes.clone(),
            publication.bytes.clone(),
            competing_one.bytes.clone(),
            competing_two.bytes.clone(),
        ];
        let conflicting = reconstruct_provider_feed_item(
            &competing_one.bytes,
            &competing_evidence,
            &competing_receipt,
        )
        .expect("competing signer heads remain visible");
        assert_eq!(
            conflicting.publication_state,
            ProviderFeedPublicationState::Conflicting
        );
        assert!(conflicting.evidence.conflict_event_ids.is_sorted());
        assert!(
            conflicting
                .evidence
                .conflict_event_ids
                .contains(&competing_one.event_id.to_string())
        );
        assert!(
            conflicting
                .evidence
                .conflict_event_ids
                .contains(&competing_two.event_id.to_string())
        );
        let unique: BTreeSet<_> = conflicting.evidence.conflict_event_ids.iter().collect();
        assert_eq!(unique.len(), conflicting.evidence.conflict_event_ids.len());
        let encoded_conflict =
            serde_json::to_value(&conflicting).expect("conflict feed item serializes");
        assert_eq!(
            encoded_conflict["evidence"]["conflictEventIds"],
            serde_json::to_value(&conflicting.evidence.conflict_event_ids)
                .expect("conflict EventIds serialize")
        );
        assert_eq!(
            encoded_conflict["evidence"]["suppliedEventIds"]
                .as_array()
                .map(Vec::len),
            Some(conflicting.evidence.supplied_event_ids.len())
        );
        assert_eq!(
            encoded_conflict["evidence"]["evidenceSetDigest"],
            conflicting.evidence.evidence_set_digest
        );
        assert_eq!(
            encoded_conflict["evidence"]["omissionClaim"],
            PROVIDER_FEED_EVIDENCE_OMISSION_CLAIM
        );
        assert!(encoded_conflict["text"].is_null());
        assert_eq!(encoded_conflict["publicationState"], "conflicting");

        let replacement = sign_core_0_1_event(
            &Core01Draft {
                issuer_identity: identity_id,
                signing_key_ref: device_key_id,
                signer_sequence: 1,
                signer_previous: Some(publication.event_id),
                authored_at_ms: 778,
                capability_proofs: vec![delegation.event_id],
                body: Core01Body::ContentTextPublish {
                    record_nonce: [0x64_u8; 32],
                    text: "A revised community morning.".to_owned(),
                    image_manifests: Vec::new(),
                },
            },
            &device_seed,
        )
        .expect("replacement");
        let supersede = sign_core_0_1_event(
            &Core01Draft {
                issuer_identity: identity_id,
                signing_key_ref: device_key_id,
                signer_sequence: 2,
                signer_previous: Some(replacement.event_id),
                authored_at_ms: 779,
                capability_proofs: vec![delegation.event_id],
                body: Core01Body::ContentSupersede {
                    record_key: core_0_1_record_key(identity_id, &[0x64_u8; 32]),
                    expected_current: publication.event_id,
                    replacement: replacement.event_id,
                },
            },
            &device_seed,
        )
        .expect("supersede");
        let superseded_evidence = vec![
            genesis.bytes.clone(),
            delegation.bytes.clone(),
            publication.bytes.clone(),
            replacement.bytes.clone(),
            supersede.bytes.clone(),
        ];
        let superseded =
            reconstruct_provider_feed_item(&publication.bytes, &superseded_evidence, &receipt)
                .expect("superseded card");
        assert_eq!(
            superseded.publication_state,
            ProviderFeedPublicationState::Superseded
        );
        assert_eq!(
            superseded.text.as_deref(),
            Some("A community-owned morning.")
        );

        let retract = sign_core_0_1_event(
            &Core01Draft {
                issuer_identity: identity_id,
                signing_key_ref: device_key_id,
                signer_sequence: 3,
                signer_previous: Some(supersede.event_id),
                authored_at_ms: 780,
                capability_proofs: vec![delegation.event_id],
                body: Core01Body::ContentRetract {
                    record_key: core_0_1_record_key(identity_id, &[0x64_u8; 32]),
                    expected_current: replacement.event_id,
                },
            },
            &device_seed,
        )
        .expect("retract");
        let retracted_evidence = vec![
            genesis.bytes,
            delegation.bytes,
            publication.bytes.clone(),
            replacement.bytes,
            supersede.bytes,
            retract.bytes,
        ];
        let retracted =
            reconstruct_provider_feed_item(&publication.bytes, &retracted_evidence, &receipt)
                .expect("retracted card");
        assert_eq!(
            retracted.publication_state,
            ProviderFeedPublicationState::Retracted
        );
        assert_eq!(retracted.text, None);
    }
}
