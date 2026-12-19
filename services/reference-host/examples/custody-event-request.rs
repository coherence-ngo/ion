#![forbid(unsafe_code)]

use std::{env, fs::File, io::Read, path::Path};

use ed25519_dalek::SigningKey;
use ion_core::{
    Core00DelegationDraft, Custody02Body, Custody02DeliveryClass, Custody02Draft,
    Custody02FundingKind, Custody02ObjectKind, create_core_0_0_delegation,
    create_core_0_0_identity, event_id_from_complete_bytes, identity_id_from_genesis, key_id,
    sign_custody_0_2_event,
};
use serde::Serialize;

const MAX_EVENT_BYTES: usize = 65_536;

#[derive(Serialize)]
struct Fixture {
    schema: &'static str,
    identity_id: String,
    event_hex: String,
    event_id: String,
    byte_length: usize,
    request_event_cbor_hex: String,
    core_evidence_cbor_hex: Vec<String>,
}

fn read_bounded_event(path: &Path) -> Vec<u8> {
    let mut file = File::open(path).expect("open custody event object");
    let metadata = file.metadata().expect("inspect custody event object");
    assert!(metadata.is_file(), "event object must be a regular file");
    assert!(
        (1..=MAX_EVENT_BYTES as u64).contains(&metadata.len()),
        "event object violates the profile byte bound"
    );
    let mut bytes = Vec::with_capacity(metadata.len() as usize);
    file.by_ref()
        .take(MAX_EVENT_BYTES as u64 + 1)
        .read_to_end(&mut bytes)
        .expect("read bounded custody event object");
    assert!(
        bytes.len() == metadata.len() as usize && bytes.len() <= MAX_EVENT_BYTES,
        "event object changed during its bounded read"
    );
    bytes
}

fn main() {
    let event_path = env::args_os()
        .nth(1)
        .expect("usage: custody-event-request EVENT_FILE");
    let event_bytes = read_bounded_event(Path::new(&event_path));
    let event_id = event_id_from_complete_bytes(&event_bytes)
        .expect("event object must have a complete canonical EventId");

    let root_seed = [71_u8; 32];
    let device_seed = [72_u8; 32];
    let genesis = create_core_0_0_identity(&root_seed, &[73_u8; 32]).expect("identity genesis");
    let identity_id = identity_id_from_genesis(genesis.event_id);
    let root_key_ref = key_id(
        identity_id,
        &SigningKey::from_bytes(&root_seed)
            .verifying_key()
            .to_bytes(),
    );
    let device_key_ref = key_id(
        identity_id,
        &SigningKey::from_bytes(&device_seed)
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
            permitted_event_kinds: vec!["availability.request".to_owned()],
            scope: None,
            expires_at_ms: None,
        },
        &root_seed,
    )
    .expect("availability delegation");
    let request = sign_custody_0_2_event(
        &Custody02Draft {
            issuer_identity: identity_id,
            signing_key_ref: device_key_ref,
            signer_sequence: 0,
            signer_previous: None,
            authored_at_ms: 2,
            capability_proofs: vec![delegation.event_id],
            body: Custody02Body::AvailabilityRequest {
                request_nonce: [75_u8; 32],
                object_kind: Custody02ObjectKind::Event,
                object_id: event_id,
                byte_length: event_bytes.len() as u64,
                retention_duration_ms: 86_400_000,
                replica_target: 2,
                operator_diversity_target: 2,
                delivery_class: Custody02DeliveryClass::DirectReference,
                maximum_resource_units: 100,
                funding_kind: Custody02FundingKind::Quota,
                sponsor_or_contract: None,
            },
        },
        &device_seed,
    )
    .expect("availability request");
    let mut core = [
        (genesis.event_id, genesis.bytes),
        (delegation.event_id, delegation.bytes),
    ];
    core.sort_by_key(|(event_id, _)| *event_id);
    println!(
        "{}",
        serde_json::to_string(&Fixture {
            schema: "ion.custody-event-preview-fixture@0.2",
            identity_id: identity_id.to_string(),
            event_hex: hex::encode(&event_bytes),
            event_id: event_id.to_string(),
            byte_length: event_bytes.len(),
            request_event_cbor_hex: hex::encode(request.bytes),
            core_evidence_cbor_hex: core
                .into_iter()
                .map(|(_, bytes)| hex::encode(bytes))
                .collect(),
        })
        .expect("fixture serialization")
    );
}
