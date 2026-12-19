#![forbid(unsafe_code)]
//! Experimental `0.0.0-dev` implementation targeting the unratified
//! `0.0.1-dev` Ion Core Preview 0 conformance contract.
//!
//! This crate is intentionally service-free. It parses caller-supplied bytes,
//! derives deterministic identifiers, verifies signatures, and projects the
//! two Gate 1 event kinds. It is evidence for proposed specifications, not a
//! ratification or production conformance claim.

mod cbor;
mod gate2;
mod gate6;
mod gate6_v03;
mod gate7;
mod gate8;
mod model;
mod participation;
mod references;
mod verify;

pub use gate2::*;
pub use gate6::*;
pub use gate6_v03::*;
pub use gate7::*;
pub use gate8::*;
pub use model::*;
pub use participation::*;
pub use references::*;
pub use verify::{
    EVENT_ID_DOMAIN, EVIDENCE_VIEW_ID_DOMAIN, GATE1_MAX_INPUT_BYTES, GATE1_MAX_INPUT_OBJECTS,
    IDENTITY_ID_DOMAIN, KEY_FINGERPRINT_DOMAIN, KEY_ID_DOMAIN, SIGNATURE_DOMAIN,
    event_id_from_complete_bytes, evidence_view_id_from_inputs, identity_id_from_genesis,
    key_fingerprint, key_id, signature_structure, verify_event, verify_event_in_view,
};
