use std::{fs, path::PathBuf};

use ion_core::{
    Digest32, EventInViewRequest, EvidenceViewId, InputLabel, RawEventInput, RequestLabel,
};
use serde_json::Value;

const PUBLIC_DRAFT_DISAGREEMENTS: [&str; 4] = [
    "ION-G1-FX-EXTENSIONS-CROSS-ARRAY-DUPLICATE-001",
    "ION-G1-FX-EXTENSIONS-DUPLICATE-CRITICAL-001",
    "ION-G1-FX-EXTENSIONS-DUPLICATE-OPTIONAL-001",
    "ION-G1-FX-EXTENSIONS-MISORDERED-001",
];

fn repository_root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../..")
}

fn read_json(path: impl Into<PathBuf>) -> Value {
    let path = path.into();
    serde_json::from_slice(
        &fs::read(&path)
            .unwrap_or_else(|error| panic!("failed to read {}: {error}", path.display())),
    )
    .unwrap_or_else(|error| panic!("failed to parse {}: {error}", path.display()))
}

fn is_base_single_input_request(fixture: &Value) -> bool {
    let request = &fixture["verification_request"];
    fixture["input_files"]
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
        && request["resource_limits"]["maximum_evidence_events"] == 0
}

#[test]
fn active_base_single_input_differential_is_50_exact_with_four_spec_disagreements() {
    let root = repository_root();
    let corpus = read_json(root.join("tests/fixtures/gate-1/corpus-manifest.json"));
    let entries = corpus["entries"]
        .as_array()
        .expect("corpus entries are an array");
    let mut compared = 0_usize;
    let mut exact = 0_usize;
    let mut disagreements = Vec::new();

    for reference in entries {
        let fixture_path = reference["fixture_entry_path"]
            .as_str()
            .expect("fixture entry path is a string");
        let fixture = read_json(root.join(fixture_path));
        if !is_base_single_input_request(&fixture) {
            continue;
        }
        compared += 1;

        let descriptor = &fixture["input_files"][0];
        let bytes = fs::read(
            root.join(
                descriptor["path"]
                    .as_str()
                    .expect("fixture input path is a string"),
            ),
        )
        .expect("fixture input bytes are readable");
        let input_label = InputLabel::new(
            descriptor["fixture_input_label"]
                .as_str()
                .expect("fixture input label is a string"),
        )
        .expect("fixture input label satisfies the public contract");
        let inputs = [RawEventInput::new(input_label, &bytes)];
        let evidence_hex = fixture["verification_request"]["evidence_view_id"]["hex"]
            .as_str()
            .expect("EvidenceViewId is lowercase hex");
        let evidence_bytes: [u8; 32] = hex::decode(evidence_hex)
            .expect("EvidenceViewId decodes")
            .try_into()
            .expect("EvidenceViewId is 32 bytes");
        let request_label = RequestLabel::new("request").expect("generic request label is valid");
        let actual = ion_core::verify_event_in_view(EventInViewRequest::new(
            request_label,
            &inputs,
            0,
            EvidenceViewId::new(Digest32::new(evidence_bytes)),
        ));
        let actual = serde_json::to_value(actual).expect("Core result serializes");
        let fixture_id = fixture["fixture_id"].as_str().expect("fixture ID");
        if actual == fixture["expected"] {
            exact += 1;
            continue;
        }

        assert!(
            PUBLIC_DRAFT_DISAGREEMENTS.contains(&fixture_id),
            "unexpected public-boundary mismatch for {fixture_id}:\nactual={actual:#}\nexpected={:#}",
            fixture["expected"]
        );
        // `spec/events.md` stages 5, 8, and 9 retain protocol-set findings,
        // verify the signature, and only then evaluate set semantics. The
        // reviewed candidate expectations instead leave cryptography
        // unevaluated. Preserve that disagreement as review input; neither
        // side is rewritten or silently skipped here.
        assert_eq!(
            actual["primary_verdict"], "semantic_invalid",
            "{fixture_id}"
        );
        assert_eq!(actual["cryptography"]["state"], "valid", "{fixture_id}");
        assert_eq!(
            actual["cryptography"]["signature"]["state"], "valid",
            "{fixture_id}"
        );
        assert_eq!(actual["semantics"]["state"], "invalid", "{fixture_id}");
        assert_eq!(
            fixture["expected"]["cryptography"]["state"], "not_evaluated",
            "{fixture_id}"
        );
        assert_eq!(
            fixture["expected"]["cryptography"]["signature"]["state"], "not_evaluated",
            "{fixture_id}"
        );
        disagreements.push(fixture_id.to_owned());
    }

    assert_eq!(compared, 54, "the active base single-input slice changed");
    assert_eq!(exact, 50, "the reviewed exact-match count changed");
    disagreements.sort();
    assert_eq!(
        disagreements,
        PUBLIC_DRAFT_DISAGREEMENTS.map(str::to_owned),
        "the explicit public-draft disagreement set changed"
    );
}
