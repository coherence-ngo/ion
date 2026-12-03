#![forbid(unsafe_code)]

use ed25519_dalek::SigningKey;
use ion_core::{
    Core00DelegationDraft, Custody02Body, Custody02DeliveryClass, Custody02Draft,
    Custody02FundingKind, Custody02ObjectKind, create_core_0_0_delegation,
    create_core_0_0_identity, identity_id_from_genesis, key_id, sign_custody_0_2_event,
};
use serde::Serialize;
use sha2::{Digest, Sha256};

const BLOB: &[u8] = b"ion-custody-preview-object";

#[derive(Serialize)]
struct Fixture {
    schema: &'static str,
    identity_id: String,
    blob_hex: String,
    blob_digest: String,
    byte_length: usize,
    request_event_cbor_hex: String,
    core_evidence_cbor_hex: Vec<String>,
}

fn main() {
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
    let blob_digest: [u8; 32] = Sha256::digest(BLOB).into();
    let request = sign_custody_0_2_event(
        &Custody02Draft {
            issuer_identity: identity_id,
            signing_key_ref: device_key_ref,
            signer_sequence: 0,
            signer_previous: None,
            authored_at_ms: 2,
            capability_proofs: vec![delegation.event_id],
            body: Custody02Body::AvailabilityRequest {
                request_nonce: [74_u8; 32],
                object_kind: Custody02ObjectKind::Blob,
                object_id: blob_digest.into(),
                byte_length: BLOB.len() as u64,
                retention_duration_ms: 86_400_000,
                replica_target: 3,
                operator_diversity_target: 3,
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
            schema: "ion.custody-preview-fixture@0.2",
            identity_id: identity_id.to_string(),
            blob_hex: hex::encode(BLOB),
            blob_digest: hex::encode(blob_digest),
            byte_length: BLOB.len(),
            request_event_cbor_hex: hex::encode(request.bytes),
            core_evidence_cbor_hex: core
                .into_iter()
                .map(|(_, bytes)| hex::encode(bytes))
                .collect(),
        })
        .expect("fixture serialization")
    );
}
