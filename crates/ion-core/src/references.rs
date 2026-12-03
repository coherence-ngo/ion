use std::fmt;

use serde::Serialize;

use crate::{Digest32, InputLabel};

pub const PROFILE_REFERENCE_INSPECTION_SCHEMA: &str = "profile.inspect-references@1";

#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum ProfileObjectReferenceKind {
    Event,
    Blob,
    DependencyTyped,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct ProfileSemanticEventReference {
    pub relation: String,
    pub event_id: Digest32,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct ProfileObjectReference {
    pub relation: String,
    pub object_kind: ProfileObjectReferenceKind,
    pub object_id: Digest32,
    pub byte_length: Option<u64>,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct ProfileProviderReference {
    pub relation: String,
    pub provider_id: Digest32,
    pub manifest_id: Option<Digest32>,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct ProfileOpaqueDigestReference {
    pub relation: String,
    pub digest: Digest32,
}

/// A context-free index derived only from one exact canonical event.
///
/// This record makes no signature, authority, provider, availability, or
/// semantic-truth claim. It only exposes the closed typed references that were
/// signed into a supported profile event.
#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct ProfileReferenceInspection {
    pub schema: &'static str,
    pub input_label: String,
    pub event_id: Digest32,
    pub wire_version: &'static str,
    pub profile: &'static str,
    pub kind: String,
    pub issuer_identity_id: Option<Digest32>,
    pub signing_key_id: Option<Digest32>,
    pub signer_sequence: u64,
    pub signer_predecessor_event_id: Option<Digest32>,
    pub capability_proof_event_ids: Vec<Digest32>,
    pub semantic_event_refs: Vec<ProfileSemanticEventReference>,
    pub object_refs: Vec<ProfileObjectReference>,
    pub provider_refs: Vec<ProfileProviderReference>,
    pub opaque_digest_refs: Vec<ProfileOpaqueDigestReference>,
    pub authority: &'static str,
}

impl ProfileReferenceInspection {
    pub(crate) fn normalize(&mut self) {
        self.capability_proof_event_ids.sort();
        self.capability_proof_event_ids.dedup();
        self.semantic_event_refs.sort_by(|left, right| {
            (left.relation.as_bytes(), left.event_id)
                .cmp(&(right.relation.as_bytes(), right.event_id))
        });
        self.semantic_event_refs.dedup_by(|left, right| {
            left.relation == right.relation && left.event_id == right.event_id
        });
        self.object_refs.sort_by(|left, right| {
            (
                left.relation.as_bytes(),
                left.object_id,
                left.object_kind,
                left.byte_length,
            )
                .cmp(&(
                    right.relation.as_bytes(),
                    right.object_id,
                    right.object_kind,
                    right.byte_length,
                ))
        });
        self.object_refs.dedup_by(|left, right| left == right);
        self.provider_refs.sort_by(|left, right| {
            (left.relation.as_bytes(), left.provider_id, left.manifest_id).cmp(&(
                right.relation.as_bytes(),
                right.provider_id,
                right.manifest_id,
            ))
        });
        self.provider_refs.dedup_by(|left, right| left == right);
        self.opaque_digest_refs.sort_by(|left, right| {
            (left.relation.as_bytes(), left.digest).cmp(&(right.relation.as_bytes(), right.digest))
        });
        self.opaque_digest_refs
            .dedup_by(|left, right| left == right);
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ProfileReferenceInspectionError {
    InvalidInputLabel,
    UnsupportedOrMalformedEvent,
}

impl fmt::Display for ProfileReferenceInspectionError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(match self {
            Self::InvalidInputLabel => "reference-inspection input label is invalid",
            Self::UnsupportedOrMalformedEvent => {
                "event is malformed, noncanonical, or outside the supported inspector registry"
            }
        })
    }
}

impl std::error::Error for ProfileReferenceInspectionError {}

/// Inspects one exact complete event through the closed ADR 0018 registry.
pub fn inspect_profile_references(
    input_label: &str,
    event_bytes: &[u8],
) -> Result<ProfileReferenceInspection, ProfileReferenceInspectionError> {
    InputLabel::new(input_label).map_err(|_| ProfileReferenceInspectionError::InvalidInputLabel)?;
    if event_bytes.is_empty() || event_bytes.len() > 65_536 {
        return Err(ProfileReferenceInspectionError::UnsupportedOrMalformedEvent);
    }

    let mut inspection = crate::gate2::inspect_core_profile_references(input_label, event_bytes)
        .or_else(|| crate::gate7::inspect_moderation_profile_references(input_label, event_bytes))
        .or_else(|| crate::gate8::inspect_custody_profile_references(input_label, event_bytes))
        .ok_or(ProfileReferenceInspectionError::UnsupportedOrMalformedEvent)?;
    inspection.normalize();
    Ok(inspection)
}

pub(crate) struct InspectionBase<'a> {
    pub input_label: &'a str,
    pub event_id: Digest32,
    pub profile: &'static str,
    pub kind: String,
    pub issuer_identity_id: Option<Digest32>,
    pub signing_key_id: Option<Digest32>,
    pub signer_sequence: u64,
    pub signer_predecessor_event_id: Option<Digest32>,
    pub capability_proof_event_ids: Vec<Digest32>,
}

pub(crate) fn inspection_base(base: InspectionBase<'_>) -> ProfileReferenceInspection {
    ProfileReferenceInspection {
        schema: PROFILE_REFERENCE_INSPECTION_SCHEMA,
        input_label: base.input_label.to_owned(),
        event_id: base.event_id,
        wire_version: "0.0",
        profile: base.profile,
        kind: base.kind,
        issuer_identity_id: base.issuer_identity_id,
        signing_key_id: base.signing_key_id,
        signer_sequence: base.signer_sequence,
        signer_predecessor_event_id: base.signer_predecessor_event_id,
        capability_proof_event_ids: base.capability_proof_event_ids,
        semantic_event_refs: Vec::new(),
        object_refs: Vec::new(),
        provider_refs: Vec::new(),
        opaque_digest_refs: Vec::new(),
        authority: "not_evaluated",
    }
}
