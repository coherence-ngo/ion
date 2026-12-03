use std::{fs, path::PathBuf};

use ed25519_dalek::SigningKey;
use ion_core::{
    Core00DelegationDraft, DEV_NAMESPACE_0_2_REQUIRED_LABEL, Digest32, EventInViewRequest,
    EvidenceViewId, InputLabel, RawEventInput, RequestLabel, VerificationResult,
    create_core_0_0_delegation, create_core_0_0_identity, evidence_view_id_from_inputs,
    identity_id_from_genesis, key_id,
};
use ion_wasm::{
    AdapterError, reconstruct_core_0_1_json, reconstruct_profile_json, sign_profile_json,
    verify_event_in_view_json,
};
use serde_json::{Value, json};

const REQUEST_LABEL: &str = "wasm-request";
const INPUT_LABEL: &str = "host-input";

const CASES: [&str; 6] = [
    "ION-G1-FX-ALGORITHM-FORBIDDEN-INTEGER-001",
    "ION-G1-FX-CRYPTO-SIGNATURE-MUTATION-001",
    "ION-G1-FX-MALFORMED-TRUNCATED-001",
    "ION-G1-FX-NONCANONICAL-NONSHORTEST-001",
    "ION-G1-FX-UNSUPPORTED-WIRE-001",
    "ION-G1-FX-VALID-GENESIS-001",
];

fn repository_root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../..")
}

fn materialization_bytes(case: &str) -> Vec<u8> {
    let path = repository_root()
        .join("tests/fixtures/gate-1/materialization")
        .join(case)
        .join("v2/event.cbor");
    fs::read(path).expect("public v2 materialization must be readable")
}

fn active_base_single_input_cases() -> Vec<(String, Vec<u8>, EvidenceViewId)> {
    let root = repository_root();
    let corpus: Value = serde_json::from_slice(
        &fs::read(root.join("tests/fixtures/gate-1/corpus-manifest.json"))
            .expect("active corpus manifest is readable"),
    )
    .expect("active corpus manifest is JSON");
    let mut cases = Vec::new();
    for reference in corpus["entries"].as_array().expect("corpus entries") {
        let fixture: Value = serde_json::from_slice(
            &fs::read(
                root.join(
                    reference["fixture_entry_path"]
                        .as_str()
                        .expect("fixture entry path"),
                ),
            )
            .expect("fixture entry is readable"),
        )
        .expect("fixture entry is JSON");
        let request = &fixture["verification_request"];
        let selected = fixture["input_files"]
            .as_array()
            .is_some_and(|inputs| inputs.len() == 1)
            && request["claimed_subject"].is_null()
            && request["claimed_action_and_scope"].is_null()
            && request["evaluation_point_ms"].is_null()
            && request["observation_requirement"]["required"] == false
            && request["supplied_reference_ids"]
                .as_array()
                .is_some_and(Vec::is_empty)
            && request["resource_limits"]["maximum_reference_count"] == 0
            && request["resource_limits"]["maximum_evidence_events"] == 0;
        if !selected {
            continue;
        }
        let input = &fixture["input_files"][0];
        let bytes = fs::read(root.join(input["path"].as_str().expect("input path")))
            .expect("public input bytes are readable");
        let evidence: [u8; 32] = hex::decode(
            request["evidence_view_id"]["hex"]
                .as_str()
                .expect("EvidenceViewId hex"),
        )
        .expect("EvidenceViewId is hex")
        .try_into()
        .expect("EvidenceViewId is 32 bytes");
        cases.push((
            fixture["fixture_id"]
                .as_str()
                .expect("fixture ID")
                .to_owned(),
            bytes,
            EvidenceViewId::new(Digest32::new(evidence)),
        ));
    }
    assert_eq!(
        cases.len(),
        54,
        "the active base single-input slice changed"
    );
    cases
}

fn labels<'a>() -> (RequestLabel<'a>, InputLabel<'a>) {
    (
        RequestLabel::new(REQUEST_LABEL).expect("test request label is valid"),
        InputLabel::new(INPUT_LABEL).expect("test input label is valid"),
    )
}

fn view_for(bytes: &[u8]) -> EvidenceViewId {
    let (_, input_label) = labels();
    let inputs = [RawEventInput::new(input_label, bytes)];
    evidence_view_id_from_inputs(&inputs).expect("one small test input is admitted")
}

fn direct_result(bytes: &[u8], view: EvidenceViewId) -> VerificationResult {
    let (request_label, input_label) = labels();
    let inputs = [RawEventInput::new(input_label, bytes)];
    ion_core::verify_event_in_view(EventInViewRequest::new(request_label, &inputs, 0, view))
}

fn through_binding(bytes: &[u8], view: EvidenceViewId) -> Value {
    let json = verify_event_in_view_json(
        REQUEST_LABEL,
        INPUT_LABEL,
        bytes,
        &view.digest().to_string(),
    )
    .expect("well-formed host arguments must produce a core result");
    serde_json::from_str(&json).expect("binding result must be JSON")
}

#[test]
fn all_54_base_single_input_cases_match_direct_ion_core_results() {
    for (case, bytes, view) in active_base_single_input_cases() {
        let expected = serde_json::to_value(direct_result(&bytes, view))
            .expect("direct core result must serialize");
        assert_eq!(through_binding(&bytes, view), expected, "case {case}");
    }
}

#[test]
fn rejects_malformed_labels_without_a_verification_result() {
    let bytes = materialization_bytes(CASES[5]);
    let view_hex = view_for(&bytes).digest().to_string();

    assert_eq!(
        verify_event_in_view_json("bad label", INPUT_LABEL, &bytes, &view_hex),
        Err(AdapterError::InvalidRequestLabel)
    );
    assert_eq!(
        verify_event_in_view_json(REQUEST_LABEL, "../bad label", &bytes, &view_hex),
        Err(AdapterError::InvalidInputLabel)
    );
}

#[test]
fn rejects_noncanonical_or_malformed_evidence_view_hex() {
    let bytes = materialization_bytes(CASES[5]);
    for malformed in [
        "00",
        "gggggggggggggggggggggggggggggggggggggggggggggggggggggggggggggggg",
        "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
        "00000000000000000000000000000000000000000000000000000000000000000",
    ] {
        assert_eq!(
            verify_event_in_view_json(REQUEST_LABEL, INPUT_LABEL, &bytes, malformed),
            Err(AdapterError::InvalidEvidenceViewId),
            "malformed value {malformed}"
        );
    }
}

#[test]
fn binds_exact_input_bytes_to_the_declared_view() {
    let original = materialization_bytes(CASES[5]);
    let original_view = view_for(&original);
    let mut changed = original.clone();
    changed.push(0);

    let actual = through_binding(&changed, original_view);
    let expected = serde_json::to_value(direct_result(&changed, original_view))
        .expect("direct core result must serialize");
    assert_eq!(actual, expected);
    assert_eq!(
        actual["primary_reason_code"],
        "ION.VERIFY.SYNTAX.FIELD_TYPE_INVALID"
    );
    assert_eq!(actual["reasons"][0]["path"], "/request/evidence_view_id");
    assert_eq!(
        actual["subject"]["verification_request_label"],
        REQUEST_LABEL
    );
}

#[test]
fn preserves_generic_input_and_request_label_boundaries() {
    let malformed = materialization_bytes(CASES[2]);
    let event_level = through_binding(&malformed, view_for(&malformed));
    assert_eq!(event_level["subject"]["fixture_input_label"], INPUT_LABEL);

    let wrong_view = EvidenceViewId::new(Digest32::new([0_u8; 32]));
    let request_level = through_binding(&malformed, wrong_view);
    assert_eq!(
        request_level["subject"]["verification_request_label"],
        REQUEST_LABEL
    );
}

#[test]
fn empty_event_bytes_remain_a_core_diagnostic_not_an_adapter_error() {
    let view = view_for(&[]);
    let actual = through_binding(&[], view);
    assert_eq!(actual["primary_verdict"], "malformed");
    assert_eq!(actual["subject"]["fixture_input_label"], INPUT_LABEL);
}

#[test]
fn gate2_reconstruction_binding_frames_exact_bytes() {
    let bytes = materialization_bytes(CASES[5]);
    let json = reconstruct_core_0_1_json(r#"["genesis"]"#, &format!("[{}]", bytes.len()), &bytes)
        .expect("bounded reconstruction");
    let value: Value = serde_json::from_str(&json).expect("JSON");
    assert_eq!(value["profile"], "ion.core@0.1");
    assert_eq!(value["status"], "settled");
    assert_eq!(value["identities"].as_array().map(Vec::len), Some(1));
    assert_eq!(value["event_results"][0]["authoritative"], true);
    assert_eq!(
        value["event_results"][0]["disposition"],
        "accept_authority_within_scope"
    );

    assert_eq!(
        reconstruct_core_0_1_json(r#"["genesis"]"#, "[1]", &bytes),
        Err(AdapterError::InvalidReconstructionRequest)
    );
}

#[test]
fn profile_dispatch_signs_reviews_and_reconstructs_raw_core_authority() {
    let root_seed = [11_u8; 32];
    let device_seed = [31_u8; 32];
    let genesis = create_core_0_0_identity(&root_seed, &[21_u8; 32]).expect("identity genesis");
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
            permitted_event_kinds: vec!["namespace.genesis".to_owned()],
            scope: None,
            expires_at_ms: None,
        },
        &root_seed,
    )
    .expect("namespace bootstrap delegation");
    let draft = json!({
        "issuer_identity": identity_id.to_string(),
        "signing_key_ref": device_key_ref.to_string(),
        "signer_sequence": 0,
        "signer_previous": null,
        "namespace_id": null,
        "authored_at_ms": 2,
        "capability_proofs": [delegation.event_id.to_string()],
        "body": {
            "kind": "namespace.genesis",
            "nonce": hex::encode([41_u8; 32]),
            "constitution_digest": hex::encode([42_u8; 32]),
            "controller_key_ref": device_key_ref.to_string(),
            "controller_attribution": "Founder controller",
            "mandatory_label": DEV_NAMESPACE_0_2_REQUIRED_LABEL,
        },
    });
    let mut signing_input = device_seed;
    let signed_json = sign_profile_json(
        "ion.dev-namespace@0.2",
        &draft.to_string(),
        &mut signing_input,
    )
    .expect("closed profile signing");
    assert_eq!(signing_input, [0_u8; 32], "success clears the seed copy");

    let mut rejected_seed = device_seed;
    assert_eq!(
        sign_profile_json("ion.dev-namespace@0.2", "{", &mut rejected_seed),
        Err(AdapterError::InvalidSigningRequest)
    );
    assert_eq!(
        rejected_seed, [0_u8; 32],
        "invalid drafts also clear the seed copy"
    );
    let signed: Value = serde_json::from_str(&signed_json).expect("signed JSON");
    assert_eq!(signed["profile"], "ion.dev-namespace@0.2");
    assert_eq!(signed["review"]["impact"], 1);
    assert_eq!(signed["review"]["kind"], "namespace.genesis");
    assert_eq!(signed["review"]["issuer_identity"], identity_id.to_string());
    assert_eq!(
        signed["review"]["capability_proofs"][0],
        delegation.event_id.to_string()
    );
    let namespace_bytes = hex::decode(
        signed["bytes_hex"]
            .as_str()
            .expect("signed bytes are hexadecimal"),
    )
    .expect("signed bytes decode");

    let mut core_bytes = genesis.bytes.clone();
    core_bytes.extend_from_slice(&delegation.bytes);
    let reconstruction_json = reconstruct_profile_json(
        "ion.dev-namespace@0.2",
        r#"["identity-genesis","namespace-bootstrap"]"#,
        &format!("[{},{}]", genesis.bytes.len(), delegation.bytes.len()),
        &core_bytes,
        r#"["namespace-genesis"]"#,
        &format!("[{}]", namespace_bytes.len()),
        &namespace_bytes,
        "[]",
        "[]",
        &[],
        &[],
        &[],
        "[]",
        &[],
    )
    .expect("raw authority and namespace reconstruction");
    let reconstruction: Value =
        serde_json::from_str(&reconstruction_json).expect("reconstruction JSON");
    assert_eq!(reconstruction["profile"], "ion.dev-namespace@0.2");
    assert_eq!(reconstruction["status"], "settled");
    assert_eq!(reconstruction["founder_identity"], identity_id.to_string());
    assert_eq!(reconstruction["event_results"][0]["authoritative"], true);
    assert_eq!(
        reconstruction["event_results"][0]["disposition"],
        "accept_authority_within_scope"
    );

    assert_eq!(
        reconstruct_profile_json(
            "unknown@9",
            "[]",
            "[]",
            &[],
            "[]",
            "[]",
            &[],
            "[]",
            "[]",
            &[],
            &[],
            &[],
            "[]",
            &[],
        ),
        Err(AdapterError::UnsupportedProfile)
    );
}
