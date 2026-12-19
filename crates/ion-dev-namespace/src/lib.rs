#![forbid(unsafe_code)]
//! Non-normative Gate 6 development-namespace component experiment.
//! Its private envelope and identifiers are not Ion Core events or an Ion
//! profile; shared Core/SDK/continuity integration remains missing.

use std::collections::{BTreeMap, BTreeSet};

use ed25519_dalek::{Signer, SigningKey, VerifyingKey};
use minicbor::data::Type;
use minicbor::{Decoder, Encoder};
use serde::Serialize;
use sha2::{Digest, Sha256};
use thiserror::Error;

pub const REQUIRED_LABEL: &str =
    "Development or founder-controlled namespace. Not Ion Democratic Community Profile conformant.";
pub const MAX_DOCUMENTS: usize = 256;
pub const MAX_DOCUMENT_BYTES: usize = 8_192;
pub const MAX_AGGREGATE_BYTES: usize = 2 * 1024 * 1024;

const SIGNATURE_DOMAIN: &[u8] = b"ion:dev-namespace:signature:v0\0";
const EVENT_ID_DOMAIN: &[u8] = b"ion:dev-namespace:event-id:v0\0";
const NAMESPACE_ID_DOMAIN: &[u8] = b"ion:dev-namespace:id:v0\0";
const MAX_SAFE_UINT: u64 = 9_007_199_254_740_991;

type Id = [u8; 32];

#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd, Serialize)]
#[serde(rename_all = "snake_case")]
#[repr(u8)]
pub enum CapabilityAction {
    Participate = 0,
    Publish = 1,
    Moderate = 2,
    Sponsor = 3,
}

impl TryFrom<u8> for CapabilityAction {
    type Error = NamespaceError;

    fn try_from(value: u8) -> Result<Self, Self::Error> {
        match value {
            0 => Ok(Self::Participate),
            1 => Ok(Self::Publish),
            2 => Ok(Self::Moderate),
            3 => Ok(Self::Sponsor),
            _ => Err(NamespaceError::InvalidDocument),
        }
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum DocumentBody {
    Genesis {
        nonce: Id,
        constitution_digest: Id,
    },
    ConstitutionAmend {
        previous_constitution: Id,
        constitution_digest: Id,
    },
    CapabilityGrant {
        parent_grant: Option<Id>,
        grantee_public_key: Id,
        actions: Vec<CapabilityAction>,
        scope: Vec<String>,
        remaining_depth: u8,
        controller_attribution: String,
    },
    CapabilityRevoke {
        grant_event_id: Id,
    },
    CapabilityExercise {
        grant_event_id: Id,
        action: CapabilityAction,
        scope: Vec<String>,
        subject: Id,
    },
}

impl DocumentBody {
    const fn kind(&self) -> u8 {
        match self {
            Self::Genesis { .. } => 0,
            Self::ConstitutionAmend { .. } => 1,
            Self::CapabilityGrant { .. } => 2,
            Self::CapabilityRevoke { .. } => 3,
            Self::CapabilityExercise { .. } => 4,
        }
    }

    const fn kind_name(&self) -> &'static str {
        match self {
            Self::Genesis { .. } => "namespace.genesis",
            Self::ConstitutionAmend { .. } => "constitution.amend",
            Self::CapabilityGrant { .. } => "capability.grant",
            Self::CapabilityRevoke { .. } => "capability.revoke",
            Self::CapabilityExercise { .. } => "capability.exercise",
        }
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct DocumentDraft {
    pub namespace_id: Option<Id>,
    pub signer_sequence: u64,
    pub signer_previous: Option<Id>,
    pub body: DocumentBody,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct SignedDocument {
    pub event_id: Id,
    pub bytes: Vec<u8>,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum ProjectionStatus {
    Settled,
    Conflicting,
    Revoked,
    Rejected,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct GrantProjection {
    pub grant_event_id: String,
    pub parent_grant: Option<String>,
    pub grantee_public_key: String,
    pub actions: Vec<CapabilityAction>,
    pub scope: Vec<String>,
    pub remaining_depth: u8,
    pub controller_attribution: String,
    pub authority_lineage: Vec<String>,
    pub status: ProjectionStatus,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct ExerciseProjection {
    pub event_id: String,
    pub grant_event_id: String,
    pub action: CapabilityAction,
    pub scope: Vec<String>,
    pub subject: String,
    pub authority_lineage: Vec<String>,
    pub status: ProjectionStatus,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct EventProjection {
    pub event_id: String,
    pub kind: String,
    pub status: ProjectionStatus,
    pub detail: String,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct NamespaceProjection {
    pub profile: String,
    pub namespace_id: String,
    pub mandatory_label: String,
    pub status: ProjectionStatus,
    pub controller_public_key: String,
    pub constitution_head: String,
    pub grants: Vec<GrantProjection>,
    pub exercises: Vec<ExerciseProjection>,
    pub events: Vec<EventProjection>,
    pub limitations: Vec<String>,
}

#[derive(Debug, Error)]
pub enum NamespaceError {
    #[error("document count or aggregate bytes exceed the Gate 6 profile bounds")]
    AggregateBounds,
    #[error("document is not the exact bounded canonical profile form")]
    InvalidDocument,
    #[error("document signature is invalid")]
    InvalidSignature,
    #[error("the evidence set does not contain exactly one coherent namespace genesis")]
    GenesisInvalid,
    #[error("evidence contains a foreign namespace")]
    ForeignNamespace,
}

#[derive(Clone, Debug, Eq, PartialEq)]
struct ParsedDocument {
    event_id: Id,
    namespace_id: Option<Id>,
    signer_public_key: Id,
    signer_sequence: u64,
    signer_previous: Option<Id>,
    body: DocumentBody,
}

#[derive(Clone)]
struct GrantFact {
    parent: Option<Id>,
    grantee: Id,
    actions: Vec<CapabilityAction>,
    scope: Vec<String>,
    remaining_depth: u8,
    attribution: String,
    lineage: Vec<Id>,
}

pub fn create_namespace(
    controller_seed: &[u8; 32],
    nonce: Id,
    constitution_digest: Id,
) -> Result<SignedDocument, NamespaceError> {
    sign_document(
        &DocumentDraft {
            namespace_id: None,
            signer_sequence: 0,
            signer_previous: None,
            body: DocumentBody::Genesis {
                nonce,
                constitution_digest,
            },
        },
        controller_seed,
    )
}

pub fn sign_document(
    draft: &DocumentDraft,
    signer_seed: &[u8; 32],
) -> Result<SignedDocument, NamespaceError> {
    validate_draft(draft)?;
    let signing_key = SigningKey::from_bytes(signer_seed);
    let signer_public_key = signing_key.verifying_key().to_bytes();
    let payload = encode_payload(draft, signer_public_key);
    let signature = signing_key.sign(&signature_input(&payload)).to_bytes();
    let bytes = encode_envelope(&payload, &signature);
    if bytes.len() > MAX_DOCUMENT_BYTES {
        return Err(NamespaceError::InvalidDocument);
    }
    parse_document(&bytes)?;
    Ok(SignedDocument {
        event_id: event_id(&bytes),
        bytes,
    })
}

pub fn namespace_id_from_genesis(genesis_event_id: Id) -> Id {
    domain_digest(NAMESPACE_ID_DOMAIN, &genesis_event_id)
}

pub fn reconstruct(inputs: &[&[u8]]) -> Result<NamespaceProjection, NamespaceError> {
    if inputs.is_empty() || inputs.len() > MAX_DOCUMENTS {
        return Err(NamespaceError::AggregateBounds);
    }
    let aggregate = inputs.iter().try_fold(0_usize, |total, input| {
        total
            .checked_add(input.len())
            .filter(|value| *value <= MAX_AGGREGATE_BYTES)
    });
    if aggregate.is_none() {
        return Err(NamespaceError::AggregateBounds);
    }
    let mut parsed = BTreeMap::new();
    for input in inputs {
        let document = parse_document(input)?;
        parsed.entry(document.event_id).or_insert(document);
    }
    let genesis: Vec<_> = parsed
        .values()
        .filter(|document| matches!(document.body, DocumentBody::Genesis { .. }))
        .collect();
    let [genesis] = genesis.as_slice() else {
        return Err(NamespaceError::GenesisInvalid);
    };
    let namespace_id = namespace_id_from_genesis(genesis.event_id);
    if parsed.values().any(|document| {
        !matches!(document.body, DocumentBody::Genesis { .. })
            && document.namespace_id != Some(namespace_id)
    }) {
        return Err(NamespaceError::ForeignNamespace);
    }
    let controller = genesis.signer_public_key;

    let mut chain_valid = BTreeSet::from([genesis.event_id]);
    loop {
        let mut progressed = false;
        for document in parsed.values() {
            if chain_valid.contains(&document.event_id)
                || matches!(document.body, DocumentBody::Genesis { .. })
            {
                continue;
            }
            let valid = match (document.signer_sequence, document.signer_previous) {
                (0, None) => document.signer_public_key != controller,
                (sequence, Some(previous)) if sequence > 0 => {
                    parsed.get(&previous).is_some_and(|parent| {
                        chain_valid.contains(&previous)
                            && parent.signer_public_key == document.signer_public_key
                            && parent.signer_sequence + 1 == sequence
                    })
                }
                _ => false,
            };
            if valid {
                chain_valid.insert(document.event_id);
                progressed = true;
            }
        }
        if !progressed {
            break;
        }
    }

    let mut signer_edges: BTreeMap<(Id, Option<Id>), Vec<Id>> = BTreeMap::new();
    for document in parsed.values().filter(|document| {
        chain_valid.contains(&document.event_id)
            && !matches!(document.body, DocumentBody::Genesis { .. })
    }) {
        signer_edges
            .entry((document.signer_public_key, document.signer_previous))
            .or_default()
            .push(document.event_id);
    }
    let conflicted_signers: BTreeSet<_> = signer_edges
        .into_iter()
        .filter_map(|((signer, _), children)| (children.len() > 1).then_some(signer))
        .collect();

    let mut event_state: BTreeMap<Id, (ProjectionStatus, String)> = parsed
        .values()
        .map(|document| {
            (
                document.event_id,
                (
                    ProjectionStatus::Rejected,
                    "authority not established".to_owned(),
                ),
            )
        })
        .collect();
    event_state.insert(
        genesis.event_id,
        (
            ProjectionStatus::Settled,
            "founder-controlled namespace genesis".to_owned(),
        ),
    );

    let controller_authoritative = |document: &ParsedDocument| {
        document.signer_public_key == controller
            && chain_valid.contains(&document.event_id)
            && !conflicted_signers.contains(&controller)
    };

    let mut constitution_head = genesis.event_id;
    let mut constitution_conflict = false;
    loop {
        let candidates: Vec<_> = parsed
            .values()
            .filter(|document| {
                controller_authoritative(document)
                    && matches!(
                        document.body,
                        DocumentBody::ConstitutionAmend {
                            previous_constitution,
                            ..
                        } if previous_constitution == constitution_head
                    )
            })
            .collect();
        match candidates.as_slice() {
            [] => break,
            [amendment] => {
                constitution_head = amendment.event_id;
                event_state.insert(
                    amendment.event_id,
                    (
                        ProjectionStatus::Settled,
                        "controller-signed constitution transition".to_owned(),
                    ),
                );
            }
            _ => {
                constitution_conflict = true;
                for amendment in candidates {
                    event_state.insert(
                        amendment.event_id,
                        (
                            ProjectionStatus::Conflicting,
                            "competing constitution transitions".to_owned(),
                        ),
                    );
                }
                break;
            }
        }
    }

    let mut grants: BTreeMap<Id, GrantFact> = BTreeMap::new();
    loop {
        let mut progressed = false;
        for document in parsed.values() {
            if grants.contains_key(&document.event_id)
                || !chain_valid.contains(&document.event_id)
                || conflicted_signers.contains(&document.signer_public_key)
            {
                continue;
            }
            let DocumentBody::CapabilityGrant {
                parent_grant,
                grantee_public_key,
                actions,
                scope,
                remaining_depth,
                controller_attribution,
            } = &document.body
            else {
                continue;
            };
            let lineage = match parent_grant {
                None if document.signer_public_key == controller => Vec::new(),
                Some(parent_id) => {
                    let Some(parent) = grants.get(parent_id) else {
                        continue;
                    };
                    if document.signer_public_key != parent.grantee
                        || *remaining_depth >= parent.remaining_depth
                        || !actions.iter().all(|action| parent.actions.contains(action))
                        || !scope_within(&parent.scope, scope)
                    {
                        continue;
                    }
                    parent.lineage.clone()
                }
                _ => continue,
            };
            let mut lineage = lineage;
            lineage.push(document.event_id);
            grants.insert(
                document.event_id,
                GrantFact {
                    parent: *parent_grant,
                    grantee: *grantee_public_key,
                    actions: actions.clone(),
                    scope: scope.clone(),
                    remaining_depth: *remaining_depth,
                    attribution: controller_attribution.clone(),
                    lineage,
                },
            );
            event_state.insert(
                document.event_id,
                (
                    ProjectionStatus::Settled,
                    "capability lineage and attenuation settled".to_owned(),
                ),
            );
            progressed = true;
        }
        if !progressed {
            break;
        }
    }

    let revoked_roots: BTreeSet<_> = parsed
        .values()
        .filter_map(|document| match document.body {
            DocumentBody::CapabilityRevoke { grant_event_id }
                if controller_authoritative(document) && grants.contains_key(&grant_event_id) =>
            {
                event_state.insert(
                    document.event_id,
                    (
                        ProjectionStatus::Settled,
                        "controller-signed capability revocation".to_owned(),
                    ),
                );
                Some(grant_event_id)
            }
            _ => None,
        })
        .collect();
    let revoked: BTreeSet<_> = grants
        .iter()
        .filter_map(|(grant_id, grant)| {
            grant
                .lineage
                .iter()
                .any(|ancestor| revoked_roots.contains(ancestor))
                .then_some(*grant_id)
        })
        .collect();
    for grant_id in &revoked {
        event_state.insert(
            *grant_id,
            (
                ProjectionStatus::Revoked,
                "grant or ancestor revoked by controller".to_owned(),
            ),
        );
    }

    let mut exercises = Vec::new();
    for document in parsed.values() {
        let DocumentBody::CapabilityExercise {
            grant_event_id,
            action,
            ref scope,
            subject,
        } = document.body
        else {
            continue;
        };
        let fact = grants.get(&grant_event_id);
        let authoritative = chain_valid.contains(&document.event_id)
            && !conflicted_signers.contains(&document.signer_public_key)
            && fact.is_some_and(|grant| {
                document.signer_public_key == grant.grantee
                    && grant.actions.contains(&action)
                    && scope_within(&grant.scope, scope)
                    && !revoked.contains(&grant_event_id)
            });
        let status = if authoritative {
            ProjectionStatus::Settled
        } else {
            ProjectionStatus::Rejected
        };
        event_state.insert(
            document.event_id,
            (
                status,
                if authoritative {
                    "exercise is within the exact leaf capability".to_owned()
                } else {
                    "exercise exceeds, conflicts with, or descends from revoked authority"
                        .to_owned()
                },
            ),
        );
        exercises.push(ExerciseProjection {
            event_id: hex_id(document.event_id),
            grant_event_id: hex_id(grant_event_id),
            action,
            scope: scope.clone(),
            subject: hex_id(subject),
            authority_lineage: fact
                .map(|grant| grant.lineage.iter().copied().map(hex_id).collect())
                .unwrap_or_default(),
            status,
        });
    }
    exercises.sort_by(|left, right| left.event_id.cmp(&right.event_id));

    let mut grant_projections: Vec<_> = grants
        .iter()
        .map(|(grant_id, grant)| GrantProjection {
            grant_event_id: hex_id(*grant_id),
            parent_grant: grant.parent.map(hex_id),
            grantee_public_key: hex_id(grant.grantee),
            actions: grant.actions.clone(),
            scope: grant.scope.clone(),
            remaining_depth: grant.remaining_depth,
            controller_attribution: grant.attribution.clone(),
            authority_lineage: grant.lineage.iter().copied().map(hex_id).collect(),
            status: if revoked.contains(grant_id) {
                ProjectionStatus::Revoked
            } else {
                ProjectionStatus::Settled
            },
        })
        .collect();
    grant_projections.sort_by(|left, right| left.grant_event_id.cmp(&right.grant_event_id));

    let mut events: Vec<_> = parsed
        .values()
        .map(|document| {
            let (status, detail) = event_state.remove(&document.event_id).unwrap_or((
                ProjectionStatus::Rejected,
                "authority not established".to_owned(),
            ));
            EventProjection {
                event_id: hex_id(document.event_id),
                kind: document.body.kind_name().to_owned(),
                status,
                detail,
            }
        })
        .collect();
    events.sort_by(|left, right| left.event_id.cmp(&right.event_id));

    Ok(NamespaceProjection {
        profile: "ion.dev-namespace@0.1".to_owned(),
        namespace_id: hex_id(namespace_id),
        mandatory_label: REQUIRED_LABEL.to_owned(),
        status: if constitution_conflict || !conflicted_signers.is_empty() {
            ProjectionStatus::Conflicting
        } else {
            ProjectionStatus::Settled
        },
        controller_public_key: hex_id(controller),
        constitution_head: hex_id(constitution_head),
        grants: grant_projections,
        exercises,
        events,
        limitations: vec![
            "proposed_unratified_profile".to_owned(),
            "founder_control_is_not_democratic_governance".to_owned(),
            "no_money_coercion_voting_or_external_execution_actions".to_owned(),
            "complete_local_evidence_revocation_without_time_exceptions".to_owned(),
            "formal_attenuation_review_missing".to_owned(),
        ],
    })
}

fn validate_draft(draft: &DocumentDraft) -> Result<(), NamespaceError> {
    if draft.signer_sequence > MAX_SAFE_UINT {
        return Err(NamespaceError::InvalidDocument);
    }
    match &draft.body {
        DocumentBody::Genesis { .. }
            if draft.namespace_id.is_none()
                && draft.signer_sequence == 0
                && draft.signer_previous.is_none() => {}
        DocumentBody::Genesis { .. } => return Err(NamespaceError::InvalidDocument),
        DocumentBody::CapabilityGrant {
            actions,
            scope,
            remaining_depth,
            controller_attribution,
            ..
        } => {
            validate_actions(actions)?;
            validate_scope(scope)?;
            if *remaining_depth > 4 || !bounded_text(controller_attribution, 1, 128) {
                return Err(NamespaceError::InvalidDocument);
            }
        }
        DocumentBody::CapabilityExercise { scope, .. } => validate_scope(scope)?,
        DocumentBody::ConstitutionAmend { .. } | DocumentBody::CapabilityRevoke { .. } => {}
    }
    if !matches!(draft.body, DocumentBody::Genesis { .. }) && draft.namespace_id.is_none() {
        return Err(NamespaceError::InvalidDocument);
    }
    if !matches!(draft.body, DocumentBody::Genesis { .. })
        && !matches!(
            (draft.signer_sequence, draft.signer_previous),
            (0, None) | (1.., Some(_))
        )
    {
        return Err(NamespaceError::InvalidDocument);
    }
    Ok(())
}

fn validate_actions(actions: &[CapabilityAction]) -> Result<(), NamespaceError> {
    if !(1..=4).contains(&actions.len()) || actions.windows(2).any(|pair| pair[0] >= pair[1]) {
        return Err(NamespaceError::InvalidDocument);
    }
    Ok(())
}

fn validate_scope(scope: &[String]) -> Result<(), NamespaceError> {
    if !(1..=8).contains(&scope.len()) || scope.iter().any(|segment| !bounded_text(segment, 1, 64))
    {
        return Err(NamespaceError::InvalidDocument);
    }
    Ok(())
}

fn bounded_text(value: &str, minimum: usize, maximum: usize) -> bool {
    (minimum..=maximum).contains(&value.len())
}

fn scope_within(parent: &[String], child: &[String]) -> bool {
    child.len() >= parent.len() && child.iter().zip(parent).all(|(left, right)| left == right)
}

fn encode_payload(draft: &DocumentDraft, signer_public_key: Id) -> Vec<u8> {
    let mut encoder = Encoder::new(Vec::new());
    encoder.map(7).expect("Vec writes are infallible");
    encoder.u8(0).expect("Vec writes are infallible");
    encoder.array(3).expect("Vec writes are infallible");
    encoder
        .str("ion.dev-namespace")
        .expect("Vec writes are infallible");
    encoder.u8(0).expect("Vec writes are infallible");
    encoder.u8(1).expect("Vec writes are infallible");
    encoder.u8(1).expect("Vec writes are infallible");
    encoder
        .u8(draft.body.kind())
        .expect("Vec writes are infallible");
    encoder.u8(2).expect("Vec writes are infallible");
    encode_optional_id(&mut encoder, draft.namespace_id);
    encoder.u8(3).expect("Vec writes are infallible");
    encoder
        .bytes(&signer_public_key)
        .expect("Vec writes are infallible");
    encoder.u8(4).expect("Vec writes are infallible");
    encoder
        .u64(draft.signer_sequence)
        .expect("Vec writes are infallible");
    encoder.u8(5).expect("Vec writes are infallible");
    encode_optional_id(&mut encoder, draft.signer_previous);
    encoder.u8(6).expect("Vec writes are infallible");
    encode_body(&mut encoder, &draft.body);
    encoder.into_writer()
}

fn encode_body(encoder: &mut Encoder<Vec<u8>>, body: &DocumentBody) {
    match body {
        DocumentBody::Genesis {
            nonce,
            constitution_digest,
        } => {
            encoder.map(3).expect("Vec writes are infallible");
            encoder.u8(0).expect("Vec writes are infallible");
            encoder.bytes(nonce).expect("Vec writes are infallible");
            encoder.u8(1).expect("Vec writes are infallible");
            encoder
                .bytes(constitution_digest)
                .expect("Vec writes are infallible");
            encoder.u8(2).expect("Vec writes are infallible");
            encoder
                .str(REQUIRED_LABEL)
                .expect("Vec writes are infallible");
        }
        DocumentBody::ConstitutionAmend {
            previous_constitution,
            constitution_digest,
        } => {
            encoder.map(2).expect("Vec writes are infallible");
            encoder.u8(0).expect("Vec writes are infallible");
            encoder
                .bytes(previous_constitution)
                .expect("Vec writes are infallible");
            encoder.u8(1).expect("Vec writes are infallible");
            encoder
                .bytes(constitution_digest)
                .expect("Vec writes are infallible");
        }
        DocumentBody::CapabilityGrant {
            parent_grant,
            grantee_public_key,
            actions,
            scope,
            remaining_depth,
            controller_attribution,
        } => {
            encoder.map(6).expect("Vec writes are infallible");
            encoder.u8(0).expect("Vec writes are infallible");
            encode_optional_id(encoder, *parent_grant);
            encoder.u8(1).expect("Vec writes are infallible");
            encoder
                .bytes(grantee_public_key)
                .expect("Vec writes are infallible");
            encoder.u8(2).expect("Vec writes are infallible");
            encoder
                .array(actions.len() as u64)
                .expect("Vec writes are infallible");
            for action in actions {
                encoder
                    .u8(*action as u8)
                    .expect("Vec writes are infallible");
            }
            encoder.u8(3).expect("Vec writes are infallible");
            encode_scope(encoder, scope);
            encoder.u8(4).expect("Vec writes are infallible");
            encoder
                .u8(*remaining_depth)
                .expect("Vec writes are infallible");
            encoder.u8(5).expect("Vec writes are infallible");
            encoder
                .str(controller_attribution)
                .expect("Vec writes are infallible");
        }
        DocumentBody::CapabilityRevoke { grant_event_id } => {
            encoder.map(1).expect("Vec writes are infallible");
            encoder.u8(0).expect("Vec writes are infallible");
            encoder
                .bytes(grant_event_id)
                .expect("Vec writes are infallible");
        }
        DocumentBody::CapabilityExercise {
            grant_event_id,
            action,
            scope,
            subject,
        } => {
            encoder.map(4).expect("Vec writes are infallible");
            encoder.u8(0).expect("Vec writes are infallible");
            encoder
                .bytes(grant_event_id)
                .expect("Vec writes are infallible");
            encoder.u8(1).expect("Vec writes are infallible");
            encoder
                .u8(*action as u8)
                .expect("Vec writes are infallible");
            encoder.u8(2).expect("Vec writes are infallible");
            encode_scope(encoder, scope);
            encoder.u8(3).expect("Vec writes are infallible");
            encoder.bytes(subject).expect("Vec writes are infallible");
        }
    }
}

fn encode_optional_id(encoder: &mut Encoder<Vec<u8>>, value: Option<Id>) {
    if let Some(value) = value {
        encoder.bytes(&value).expect("Vec writes are infallible");
    } else {
        encoder.null().expect("Vec writes are infallible");
    }
}

fn encode_scope(encoder: &mut Encoder<Vec<u8>>, scope: &[String]) {
    encoder
        .array(scope.len() as u64)
        .expect("Vec writes are infallible");
    for segment in scope {
        encoder.str(segment).expect("Vec writes are infallible");
    }
}

fn encode_envelope(payload: &[u8], signature: &[u8; 64]) -> Vec<u8> {
    let mut encoder = Encoder::new(Vec::new());
    encoder.array(2).expect("Vec writes are infallible");
    encoder.bytes(payload).expect("Vec writes are infallible");
    encoder.bytes(signature).expect("Vec writes are infallible");
    encoder.into_writer()
}

fn parse_document(bytes: &[u8]) -> Result<ParsedDocument, NamespaceError> {
    if bytes.is_empty() || bytes.len() > MAX_DOCUMENT_BYTES {
        return Err(NamespaceError::InvalidDocument);
    }
    let mut envelope = Decoder::new(bytes);
    if envelope
        .array()
        .map_err(|_| NamespaceError::InvalidDocument)?
        != Some(2)
    {
        return Err(NamespaceError::InvalidDocument);
    }
    let payload = envelope
        .bytes()
        .map_err(|_| NamespaceError::InvalidDocument)?
        .to_vec();
    let signature: [u8; 64] = fixed(
        envelope
            .bytes()
            .map_err(|_| NamespaceError::InvalidDocument)?,
    )?;
    if envelope.position() != bytes.len() || encode_envelope(&payload, &signature) != bytes {
        return Err(NamespaceError::InvalidDocument);
    }
    let mut decoder = Decoder::new(&payload);
    if decoder.map().map_err(|_| NamespaceError::InvalidDocument)? != Some(7)
        || decoder.u8().map_err(|_| NamespaceError::InvalidDocument)? != 0
        || decoder
            .array()
            .map_err(|_| NamespaceError::InvalidDocument)?
            != Some(3)
        || decoder.str().map_err(|_| NamespaceError::InvalidDocument)? != "ion.dev-namespace"
        || decoder.u8().map_err(|_| NamespaceError::InvalidDocument)? != 0
        || decoder.u8().map_err(|_| NamespaceError::InvalidDocument)? != 1
        || decoder.u8().map_err(|_| NamespaceError::InvalidDocument)? != 1
    {
        return Err(NamespaceError::InvalidDocument);
    }
    let kind = decoder.u8().map_err(|_| NamespaceError::InvalidDocument)?;
    if decoder.u8().map_err(|_| NamespaceError::InvalidDocument)? != 2 {
        return Err(NamespaceError::InvalidDocument);
    }
    let namespace_id = decode_optional_id(&mut decoder)?;
    if decoder.u8().map_err(|_| NamespaceError::InvalidDocument)? != 3 {
        return Err(NamespaceError::InvalidDocument);
    }
    let signer_public_key = fixed(
        decoder
            .bytes()
            .map_err(|_| NamespaceError::InvalidDocument)?,
    )?;
    if decoder.u8().map_err(|_| NamespaceError::InvalidDocument)? != 4 {
        return Err(NamespaceError::InvalidDocument);
    }
    let signer_sequence = decoder.u64().map_err(|_| NamespaceError::InvalidDocument)?;
    if signer_sequence > MAX_SAFE_UINT
        || decoder.u8().map_err(|_| NamespaceError::InvalidDocument)? != 5
    {
        return Err(NamespaceError::InvalidDocument);
    }
    let signer_previous = decode_optional_id(&mut decoder)?;
    if decoder.u8().map_err(|_| NamespaceError::InvalidDocument)? != 6 {
        return Err(NamespaceError::InvalidDocument);
    }
    let body = decode_body(&mut decoder, kind)?;
    if decoder.position() != payload.len() {
        return Err(NamespaceError::InvalidDocument);
    }
    let draft = DocumentDraft {
        namespace_id,
        signer_sequence,
        signer_previous,
        body: body.clone(),
    };
    validate_draft(&draft)?;
    if encode_payload(&draft, signer_public_key) != payload {
        return Err(NamespaceError::InvalidDocument);
    }
    let verifying_key = VerifyingKey::from_bytes(&signer_public_key)
        .map_err(|_| NamespaceError::InvalidSignature)?;
    let signature = ed25519_dalek::Signature::from_bytes(&signature);
    verifying_key
        .verify_strict(&signature_input(&payload), &signature)
        .map_err(|_| NamespaceError::InvalidSignature)?;
    Ok(ParsedDocument {
        event_id: event_id(bytes),
        namespace_id,
        signer_public_key,
        signer_sequence,
        signer_previous,
        body,
    })
}

fn decode_body(decoder: &mut Decoder<'_>, kind: u8) -> Result<DocumentBody, NamespaceError> {
    match kind {
        0 => {
            exact_map(decoder, 3, 0)?;
            let nonce = fixed(
                decoder
                    .bytes()
                    .map_err(|_| NamespaceError::InvalidDocument)?,
            )?;
            exact_key(decoder, 1)?;
            let constitution_digest = fixed(
                decoder
                    .bytes()
                    .map_err(|_| NamespaceError::InvalidDocument)?,
            )?;
            exact_key(decoder, 2)?;
            if decoder.str().map_err(|_| NamespaceError::InvalidDocument)? != REQUIRED_LABEL {
                return Err(NamespaceError::InvalidDocument);
            }
            Ok(DocumentBody::Genesis {
                nonce,
                constitution_digest,
            })
        }
        1 => {
            exact_map(decoder, 2, 0)?;
            let previous_constitution = fixed(
                decoder
                    .bytes()
                    .map_err(|_| NamespaceError::InvalidDocument)?,
            )?;
            exact_key(decoder, 1)?;
            let constitution_digest = fixed(
                decoder
                    .bytes()
                    .map_err(|_| NamespaceError::InvalidDocument)?,
            )?;
            Ok(DocumentBody::ConstitutionAmend {
                previous_constitution,
                constitution_digest,
            })
        }
        2 => {
            exact_map(decoder, 6, 0)?;
            let parent_grant = decode_optional_id(decoder)?;
            exact_key(decoder, 1)?;
            let grantee_public_key = fixed(
                decoder
                    .bytes()
                    .map_err(|_| NamespaceError::InvalidDocument)?,
            )?;
            exact_key(decoder, 2)?;
            let actions = decode_actions(decoder)?;
            exact_key(decoder, 3)?;
            let scope = decode_scope(decoder)?;
            exact_key(decoder, 4)?;
            let remaining_depth = decoder.u8().map_err(|_| NamespaceError::InvalidDocument)?;
            exact_key(decoder, 5)?;
            let controller_attribution = decoder
                .str()
                .map_err(|_| NamespaceError::InvalidDocument)?
                .to_owned();
            Ok(DocumentBody::CapabilityGrant {
                parent_grant,
                grantee_public_key,
                actions,
                scope,
                remaining_depth,
                controller_attribution,
            })
        }
        3 => {
            exact_map(decoder, 1, 0)?;
            Ok(DocumentBody::CapabilityRevoke {
                grant_event_id: fixed(
                    decoder
                        .bytes()
                        .map_err(|_| NamespaceError::InvalidDocument)?,
                )?,
            })
        }
        4 => {
            exact_map(decoder, 4, 0)?;
            let grant_event_id = fixed(
                decoder
                    .bytes()
                    .map_err(|_| NamespaceError::InvalidDocument)?,
            )?;
            exact_key(decoder, 1)?;
            let action = CapabilityAction::try_from(
                decoder.u8().map_err(|_| NamespaceError::InvalidDocument)?,
            )?;
            exact_key(decoder, 2)?;
            let scope = decode_scope(decoder)?;
            exact_key(decoder, 3)?;
            let subject = fixed(
                decoder
                    .bytes()
                    .map_err(|_| NamespaceError::InvalidDocument)?,
            )?;
            Ok(DocumentBody::CapabilityExercise {
                grant_event_id,
                action,
                scope,
                subject,
            })
        }
        _ => Err(NamespaceError::InvalidDocument),
    }
}

fn exact_map(decoder: &mut Decoder<'_>, length: u64, first_key: u8) -> Result<(), NamespaceError> {
    if decoder.map().map_err(|_| NamespaceError::InvalidDocument)? != Some(length)
        || decoder.u8().map_err(|_| NamespaceError::InvalidDocument)? != first_key
    {
        return Err(NamespaceError::InvalidDocument);
    }
    Ok(())
}

fn exact_key(decoder: &mut Decoder<'_>, key: u8) -> Result<(), NamespaceError> {
    if decoder.u8().map_err(|_| NamespaceError::InvalidDocument)? != key {
        return Err(NamespaceError::InvalidDocument);
    }
    Ok(())
}

fn decode_optional_id(decoder: &mut Decoder<'_>) -> Result<Option<Id>, NamespaceError> {
    if decoder
        .datatype()
        .map_err(|_| NamespaceError::InvalidDocument)?
        == Type::Null
    {
        decoder
            .null()
            .map_err(|_| NamespaceError::InvalidDocument)?;
        Ok(None)
    } else {
        Ok(Some(fixed(
            decoder
                .bytes()
                .map_err(|_| NamespaceError::InvalidDocument)?,
        )?))
    }
}

fn decode_actions(decoder: &mut Decoder<'_>) -> Result<Vec<CapabilityAction>, NamespaceError> {
    let length = decoder
        .array()
        .map_err(|_| NamespaceError::InvalidDocument)?
        .ok_or(NamespaceError::InvalidDocument)?;
    if !(1..=4).contains(&length) {
        return Err(NamespaceError::InvalidDocument);
    }
    let actions = (0..length)
        .map(|_| {
            CapabilityAction::try_from(decoder.u8().map_err(|_| NamespaceError::InvalidDocument)?)
        })
        .collect::<Result<Vec<_>, _>>()?;
    validate_actions(&actions)?;
    Ok(actions)
}

fn decode_scope(decoder: &mut Decoder<'_>) -> Result<Vec<String>, NamespaceError> {
    let length = decoder
        .array()
        .map_err(|_| NamespaceError::InvalidDocument)?
        .ok_or(NamespaceError::InvalidDocument)?;
    if !(1..=8).contains(&length) {
        return Err(NamespaceError::InvalidDocument);
    }
    let scope = (0..length)
        .map(|_| {
            decoder
                .str()
                .map(str::to_owned)
                .map_err(|_| NamespaceError::InvalidDocument)
        })
        .collect::<Result<Vec<_>, _>>()?;
    validate_scope(&scope)?;
    Ok(scope)
}

fn fixed<const N: usize>(bytes: &[u8]) -> Result<[u8; N], NamespaceError> {
    bytes
        .try_into()
        .map_err(|_| NamespaceError::InvalidDocument)
}

fn signature_input(payload: &[u8]) -> Vec<u8> {
    [SIGNATURE_DOMAIN, payload].concat()
}

fn event_id(bytes: &[u8]) -> Id {
    domain_digest(EVENT_ID_DOMAIN, bytes)
}

fn domain_digest(domain: &[u8], bytes: &[u8]) -> Id {
    let mut hasher = Sha256::new();
    hasher.update(domain);
    hasher.update(bytes);
    hasher.finalize().into()
}

fn hex_id(id: Id) -> String {
    hex::encode(id)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn signed(
        namespace_id: Id,
        seed: &[u8; 32],
        sequence: u64,
        previous: Option<Id>,
        body: DocumentBody,
    ) -> SignedDocument {
        sign_document(
            &DocumentDraft {
                namespace_id: Some(namespace_id),
                signer_sequence: sequence,
                signer_previous: previous,
                body,
            },
            seed,
        )
        .expect("signed document")
    }

    #[test]
    fn founder_namespace_attenuates_revokes_and_never_claims_democracy() {
        let controller = [1_u8; 32];
        let delegate = [2_u8; 32];
        let publisher = [3_u8; 32];
        let genesis = create_namespace(&controller, [4; 32], [5; 32]).expect("genesis");
        let namespace_id = namespace_id_from_genesis(genesis.event_id);
        let amendment = signed(
            namespace_id,
            &controller,
            1,
            Some(genesis.event_id),
            DocumentBody::ConstitutionAmend {
                previous_constitution: genesis.event_id,
                constitution_digest: [6; 32],
            },
        );
        let root_grant = signed(
            namespace_id,
            &controller,
            2,
            Some(amendment.event_id),
            DocumentBody::CapabilityGrant {
                parent_grant: None,
                grantee_public_key: SigningKey::from_bytes(&delegate).verifying_key().to_bytes(),
                actions: vec![
                    CapabilityAction::Participate,
                    CapabilityAction::Publish,
                    CapabilityAction::Moderate,
                    CapabilityAction::Sponsor,
                ],
                scope: vec!["development".to_owned()],
                remaining_depth: 2,
                controller_attribution: "Founder-appointed development controller".to_owned(),
            },
        );
        let leaf_grant = signed(
            namespace_id,
            &delegate,
            0,
            None,
            DocumentBody::CapabilityGrant {
                parent_grant: Some(root_grant.event_id),
                grantee_public_key: SigningKey::from_bytes(&publisher)
                    .verifying_key()
                    .to_bytes(),
                actions: vec![CapabilityAction::Publish],
                scope: vec!["development".to_owned(), "articles".to_owned()],
                remaining_depth: 1,
                controller_attribution: "Founder-appointed publishing delegate".to_owned(),
            },
        );
        let allowed = signed(
            namespace_id,
            &publisher,
            0,
            None,
            DocumentBody::CapabilityExercise {
                grant_event_id: leaf_grant.event_id,
                action: CapabilityAction::Publish,
                scope: vec![
                    "development".to_owned(),
                    "articles".to_owned(),
                    "hello".to_owned(),
                ],
                subject: [7; 32],
            },
        );
        let wrong_action = signed(
            namespace_id,
            &publisher,
            1,
            Some(allowed.event_id),
            DocumentBody::CapabilityExercise {
                grant_event_id: leaf_grant.event_id,
                action: CapabilityAction::Moderate,
                scope: vec!["development".to_owned(), "articles".to_owned()],
                subject: [8; 32],
            },
        );
        let wrong_scope = signed(
            namespace_id,
            &publisher,
            2,
            Some(wrong_action.event_id),
            DocumentBody::CapabilityExercise {
                grant_event_id: leaf_grant.event_id,
                action: CapabilityAction::Publish,
                scope: vec!["development".to_owned(), "moderation".to_owned()],
                subject: [9; 32],
            },
        );
        let before = reconstruct(&[
            &genesis.bytes,
            &amendment.bytes,
            &root_grant.bytes,
            &leaf_grant.bytes,
            &allowed.bytes,
            &wrong_action.bytes,
            &wrong_scope.bytes,
        ])
        .expect("before revocation");
        assert_eq!(before.mandatory_label, REQUIRED_LABEL);
        assert_eq!(before.grants.len(), 2);
        assert_eq!(
            before
                .exercises
                .iter()
                .filter(|item| item.status == ProjectionStatus::Settled)
                .count(),
            1
        );
        assert_eq!(
            before
                .exercises
                .iter()
                .filter(|item| item.status == ProjectionStatus::Rejected)
                .count(),
            2
        );
        assert_eq!(
            before
                .exercises
                .iter()
                .find(|item| item.event_id == hex_id(allowed.event_id))
                .expect("allowed")
                .authority_lineage,
            vec![hex_id(root_grant.event_id), hex_id(leaf_grant.event_id)]
        );

        let revoke = signed(
            namespace_id,
            &controller,
            3,
            Some(root_grant.event_id),
            DocumentBody::CapabilityRevoke {
                grant_event_id: root_grant.event_id,
            },
        );
        let after = reconstruct(&[
            &wrong_scope.bytes,
            &revoke.bytes,
            &genesis.bytes,
            &leaf_grant.bytes,
            &allowed.bytes,
            &root_grant.bytes,
            &amendment.bytes,
            &wrong_action.bytes,
        ])
        .expect("after revocation");
        assert!(
            after
                .grants
                .iter()
                .all(|grant| grant.status == ProjectionStatus::Revoked)
        );
        assert!(
            after
                .exercises
                .iter()
                .all(|exercise| exercise.status == ProjectionStatus::Rejected)
        );
        assert!(
            after
                .limitations
                .iter()
                .any(|item| item == "founder_control_is_not_democratic_governance")
        );
    }
}
