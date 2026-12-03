use std::{
    collections::BTreeMap,
    fs,
    path::{Path, PathBuf},
    process::Command,
    sync::atomic::{AtomicU64, Ordering},
    time::{SystemTime, UNIX_EPOCH},
};

use ion_role_rust_core::{canonical_json_bytes, execute_role};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};

static TEMP_COUNTER: AtomicU64 = AtomicU64::new(0);

const PUBLIC_DRAFT_DISAGREEMENTS: [&str; 4] = [
    "ION-G1-FX-EXTENSIONS-CROSS-ARRAY-DUPLICATE-001",
    "ION-G1-FX-EXTENSIONS-DUPLICATE-CRITICAL-001",
    "ION-G1-FX-EXTENSIONS-DUPLICATE-OPTIONAL-001",
    "ION-G1-FX-EXTENSIONS-MISORDERED-001",
];

struct CorpusExpectation {
    fixture_id: String,
    run_case_key: String,
    expected: Value,
    executable: bool,
}

struct TestDirectory(PathBuf);

impl TestDirectory {
    fn new() -> Self {
        let nonce = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .expect("system clock is after the epoch")
            .as_nanos();
        let counter = TEMP_COUNTER.fetch_add(1, Ordering::Relaxed);
        let path = std::env::temp_dir().join(format!(
            "ion-role-rust-core-{}-{nonce}-{counter}",
            std::process::id()
        ));
        fs::create_dir(&path).expect("temporary test directory is created");
        Self(fs::canonicalize(path).expect("temporary path has a canonical spelling"))
    }

    fn path(&self) -> &Path {
        &self.0
    }
}

impl Drop for TestDirectory {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

struct Harness {
    directory: TestDirectory,
    request_path: PathBuf,
    run_root: PathBuf,
    request: Value,
}

impl Harness {
    fn new(case_inputs: Vec<Vec<Vec<u8>>>) -> Self {
        let directory = TestDirectory::new();
        let request_path = directory.path().join("sealed-request.json");
        let run_root = directory.path().join("opaque-run");
        let objects = run_root.join("objects");
        fs::create_dir_all(&objects).expect("opaque objects directory is created");

        let mut cases = Vec::new();
        for (case_index, inputs) in case_inputs.into_iter().enumerate() {
            let mut input_objects = Vec::new();
            for (input_index, bytes) in inputs.iter().enumerate() {
                let transport_key = opaque(10_000 + case_index * 2_000 + input_index);
                let transport_path = format!("objects/{transport_key}.bin");
                fs::write(objects.join(format!("{transport_key}.bin")), bytes)
                    .expect("opaque input is written");
                input_objects.push(json!({
                    "byte_length": bytes.len(),
                    "fixture_input_label": format!("input-{:04}.bin", input_index + 1),
                    "media_type": "application/octet-stream",
                    "transport_object_key": transport_key,
                    "transport_path": transport_path,
                }));
            }
            let evidence_view_id = evidence_view_id(&inputs);
            cases.push(json!({
                "input_objects": input_objects,
                "run_case_key": opaque(9_000 - case_index),
                "verification_request": verification_request(evidence_view_id, inputs.len() - 1),
                "verification_request_label": "request",
            }));
        }

        let request = json!({
            "boundary_declaration": {
                "case_order_randomly_permuted": true,
                "collector_mapping_available_to_semantic_path": false,
                "collector_mapping_release_condition": "after_response_digest_captured",
                "expected_results_available_to_semantic_path": false,
                "fixture_metadata_available_to_semantic_path": false,
                "opaque_keys_derived_from_fixture_ids_or_digests": false,
                "opaque_keys_generated_by_csprng": true,
            },
            "cases": cases,
            "role_id": "rust-core",
            "run_id": opaque(1),
            "schema_version": "0.0.1-dev",
        });
        let harness = Self {
            directory,
            request_path,
            run_root,
            request,
        };
        harness.write_request();
        harness
    }

    fn write_request(&self) {
        fs::write(
            &self.request_path,
            canonical_json_bytes(&self.request).expect("request canonicalizes"),
        )
        .expect("sealed request is written");
    }

    fn input_path(&self, case_index: usize, input_index: usize) -> PathBuf {
        let key =
            self.request["cases"][case_index]["input_objects"][input_index]["transport_object_key"]
                .as_str()
                .expect("transport key is a string");
        self.run_root.join("objects").join(format!("{key}.bin"))
    }

    fn execute(&self) -> Result<Vec<u8>, ion_role_rust_core::AdapterError> {
        execute_role(&self.request_path, &self.run_root)
    }
}

fn replace_fixture_labels(value: &mut Value, labels: &BTreeMap<String, String>) {
    match value {
        Value::Array(values) => {
            for value in values {
                replace_fixture_labels(value, labels);
            }
        }
        Value::Object(fields) => {
            for (key, value) in fields {
                if key == "verification_request_label" && value.is_string() {
                    *value = Value::String("request".to_owned());
                } else if matches!(key.as_str(), "fixture_input_label" | "subject_input_label") {
                    if let Some(replacement) =
                        value.as_str().and_then(|label| labels.get(label)).cloned()
                    {
                        *value = Value::String(replacement);
                    }
                } else {
                    replace_fixture_labels(value, labels);
                }
            }
        }
        _ => {}
    }
}

fn is_base_single_input_fixture(fixture: &Value) -> bool {
    let request = &fixture["verification_request"];
    fixture["input_files"]
        .as_array()
        .is_some_and(|inputs| inputs.len() == 1)
        && request["schema_version"] == "0.0.1-dev"
        && request["claimed_authority_dependency"].is_null()
        && request["required_references"].is_null()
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

fn active_corpus_harness() -> (Harness, Vec<CorpusExpectation>) {
    let repository = Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
    let corpus: Value = serde_json::from_slice(
        &fs::read(repository.join("tests/fixtures/gate-1/corpus-manifest.json"))
            .expect("active corpus manifest is readable"),
    )
    .expect("active corpus manifest is JSON");
    let mut fixtures = Vec::new();
    let mut case_inputs = Vec::new();
    for reference in corpus["entries"].as_array().expect("corpus entries") {
        let fixture: Value = serde_json::from_slice(
            &fs::read(
                repository.join(
                    reference["fixture_entry_path"]
                        .as_str()
                        .expect("fixture entry path"),
                ),
            )
            .expect("fixture entry is readable"),
        )
        .expect("fixture entry is JSON");
        let inputs = fixture["input_files"]
            .as_array()
            .expect("fixture inputs")
            .iter()
            .map(|input| {
                fs::read(repository.join(input["path"].as_str().expect("input path")))
                    .expect("public input bytes are readable")
            })
            .collect();
        case_inputs.push(inputs);
        fixtures.push(fixture);
    }
    let entry_count = corpus["entries"].as_array().expect("corpus entries").len();
    assert_eq!(
        fixtures.len(),
        entry_count,
        "every active corpus manifest entry must load and parse"
    );

    let mut harness = Harness::new(case_inputs);
    let mut expectations = Vec::new();
    for (index, fixture) in fixtures.into_iter().enumerate() {
        let mut labels = BTreeMap::new();
        for (input_index, input) in fixture["input_files"]
            .as_array()
            .expect("fixture inputs")
            .iter()
            .enumerate()
        {
            labels.insert(
                input["fixture_input_label"]
                    .as_str()
                    .expect("fixture input label")
                    .to_owned(),
                format!("input-{:04}.bin", input_index + 1),
            );
        }
        let mut request = fixture["verification_request"].clone();
        replace_fixture_labels(&mut request, &labels);
        harness.request["cases"][index]["verification_request"] = request;

        let mut expected = fixture["expected"].clone();
        replace_fixture_labels(&mut expected, &labels);
        expectations.push(CorpusExpectation {
            fixture_id: fixture["fixture_id"]
                .as_str()
                .expect("fixture ID")
                .to_owned(),
            run_case_key: harness.request["cases"][index]["run_case_key"]
                .as_str()
                .expect("run-case key")
                .to_owned(),
            expected,
            executable: is_base_single_input_fixture(&fixture),
        });
    }
    harness.write_request();
    (harness, expectations)
}

fn opaque(number: usize) -> String {
    format!("{number:064x}")
}

fn verification_request(evidence_view_hex: String, evidence_events: usize) -> Value {
    json!({
        "claimed_action_and_scope": null,
        "claimed_subject": null,
        "evaluation_point_ms": null,
        "evidence_view_id": {
            "hex": evidence_view_hex,
            "type": "evidence_view_id",
        },
        "observation_requirement": {
            "accepted_receipt_kinds": [],
            "eligible_observer_ids": [],
            "maximum_clock_uncertainty_ms": null,
            "minimum_distinct_observers": 0,
            "policy_reference": null,
            "required": false,
        },
        "operation": "event.verify",
        "operation_limitations": [
            "completeness_not_globally_provable",
            "device_event_authority_outside_gate1_minimum",
        ],
        "profiles": [{"id": "ion.core", "major": 0, "minor": 0}],
        "protocol_version": {"major": 0, "minor": 0},
        "resource_limits": {
            "maximum_aggregate_input_bytes": 16_777_216,
            "maximum_decoded_items": 2_048,
            "maximum_evidence_events": evidence_events,
            "maximum_input_objects": 1_024,
            "maximum_nesting_depth": 16,
            "maximum_reference_count": 0,
        },
        "schema_version": "0.0.1-dev",
        "state_requirement": "gate1_normalized",
        "subject_input_label": "input-0001.bin",
        "supplied_reference_ids": [],
    })
}

fn evidence_view_id(inputs: &[Vec<u8>]) -> String {
    let mut records: Vec<_> = inputs
        .iter()
        .map(|bytes| (Sha256::digest(bytes).to_vec(), bytes.len() as u64))
        .collect();
    records.sort();
    let mut hash = Sha256::new();
    hash.update(b"ion:conformance:evidence-view:v0\0");
    hash.update((inputs.len() as u32).to_be_bytes());
    for (digest, length) in records {
        hash.update(length.to_be_bytes());
        hash.update(digest);
    }
    hex::encode(hash.finalize())
}

fn materialized_six() -> Vec<Vec<Vec<u8>>> {
    let repository = Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
    [
        "ION-G1-FX-VALID-GENESIS-001",
        "ION-G1-FX-MALFORMED-TRUNCATED-001",
        "ION-G1-FX-NONCANONICAL-NONSHORTEST-001",
        "ION-G1-FX-UNSUPPORTED-WIRE-001",
        "ION-G1-FX-ALGORITHM-FORBIDDEN-INTEGER-001",
        "ION-G1-FX-CRYPTO-SIGNATURE-MUTATION-001",
    ]
    .into_iter()
    .map(|fixture_id| {
        vec![
            fs::read(
                repository
                    .join("tests/fixtures/gate-1/materialization")
                    .join(fixture_id)
                    .join("v1/event.cbor"),
            )
            .expect("materialized public bytes exist"),
        ]
    })
    .collect()
}

fn parsed_response(bytes: &[u8]) -> Value {
    serde_json::from_slice(bytes).expect("role response is JSON")
}

#[test]
fn six_opaque_cases_emit_one_deterministic_canonical_result_each() {
    let harness = Harness::new(materialized_six());
    let first = harness.execute().expect("six-case role execution succeeds");
    let second = harness.execute().expect("identical execution succeeds");
    assert_eq!(
        first, second,
        "identical sealed input must be byte-deterministic"
    );

    let response = parsed_response(&first);
    assert_eq!(
        first,
        canonical_json_bytes(&response).expect("response canonicalizes")
    );
    assert_eq!(response["schema_version"], "0.0.1-dev");
    assert_eq!(response["role_id"], "rust-core");
    assert_eq!(response["run_id"], harness.request["run_id"]);
    let request_bytes = fs::read(&harness.request_path).expect("request remains readable");
    assert_eq!(
        response["sealed_request_sha256"],
        hex::encode(Sha256::digest(request_bytes))
    );
    let results = response["results"]
        .as_array()
        .expect("results are an array");
    assert_eq!(results.len(), 6);
    assert!(
        results.windows(2).all(|window| {
            window[0]["run_case_key"].as_str() < window[1]["run_case_key"].as_str()
        })
    );
    for field in [
        "skipped_run_case_keys",
        "crashed_run_case_keys",
        "timed_out_run_case_keys",
        "nondeterministic_run_case_keys",
    ] {
        assert_eq!(response[field], json!([]));
    }
    let output = std::str::from_utf8(&first).expect("response is UTF-8");
    assert!(!output.contains("ION-G1-FX"));
    assert!(!output.contains("subject-event"));
    assert!(output.contains("input-0001.bin"));

    let binary = Command::new(env!("CARGO_BIN_EXE_ion-role-rust-core"))
        .arg(&harness.request_path)
        .arg(&harness.run_root)
        .env_clear()
        .current_dir(harness.directory.path())
        .output()
        .expect("adapter binary executes");
    assert!(binary.status.success());
    assert!(binary.stderr.is_empty());
    assert_eq!(binary.stdout, first);
}

#[test]
fn active_corpus_emits_exact_results_except_recorded_public_draft_disagreements() {
    let (harness, expectations) = active_corpus_harness();
    let response = parsed_response(
        &harness
            .execute()
            .expect("the bounded active-corpus role request executes"),
    );
    let results: BTreeMap<_, _> = response["results"]
        .as_array()
        .expect("results are an array")
        .iter()
        .map(|result| {
            (
                result["run_case_key"]
                    .as_str()
                    .expect("run-case key")
                    .to_owned(),
                result["actual"].clone(),
            )
        })
        .collect();
    let skipped: Vec<_> = response["skipped_run_case_keys"]
        .as_array()
        .expect("skipped keys are an array")
        .iter()
        .map(|key| key.as_str().expect("skipped key").to_owned())
        .collect();
    let executable_count = expectations
        .iter()
        .filter(|expectation| expectation.executable)
        .count();
    assert_eq!(
        results.len(),
        executable_count,
        "every executable case must emit exactly one result"
    );
    assert_eq!(
        skipped.len(),
        expectations.len() - executable_count,
        "every non-executable case must be explicitly skipped"
    );

    let mut exact = 0_usize;
    let mut disagreements = Vec::new();
    for expectation in expectations {
        if !expectation.executable {
            assert!(
                skipped.contains(&expectation.run_case_key),
                "{} was not explicitly skipped",
                expectation.fixture_id
            );
            continue;
        }
        let actual = results
            .get(&expectation.run_case_key)
            .unwrap_or_else(|| panic!("{} did not emit a result", expectation.fixture_id));
        if actual == &expectation.expected {
            exact += 1;
            continue;
        }
        assert!(
            PUBLIC_DRAFT_DISAGREEMENTS.contains(&expectation.fixture_id.as_str()),
            "unexpected public-boundary mismatch for {}:\nactual={actual:#}\nexpected={:#}",
            expectation.fixture_id,
            expectation.expected
        );
        assert_eq!(actual["primary_verdict"], "semantic_invalid");
        assert_eq!(actual["cryptography"]["state"], "valid");
        assert_eq!(actual["cryptography"]["signature"]["state"], "valid");
        assert_eq!(actual["semantics"]["state"], "invalid");
        assert_eq!(
            expectation.expected["cryptography"]["state"],
            "not_evaluated"
        );
        assert_eq!(
            expectation.expected["cryptography"]["signature"]["state"],
            "not_evaluated"
        );
        disagreements.push(expectation.fixture_id);
    }
    assert_eq!(
        exact,
        executable_count - PUBLIC_DRAFT_DISAGREEMENTS.len(),
        "every executable case outside the recorded public-draft disagreements must match exactly"
    );
    disagreements.sort();
    assert_eq!(disagreements, PUBLIC_DRAFT_DISAGREEMENTS.map(str::to_owned));
}

#[test]
fn wrong_evidence_view_is_an_eligible_request_result_not_a_skip() {
    let mut harness = Harness::new(vec![vec![vec![0xf6]]]);
    harness.request["cases"][0]["verification_request"]["evidence_view_id"]["hex"] =
        Value::String("00".repeat(32));
    harness.write_request();

    let response = parsed_response(&harness.execute().expect("mismatch is a semantic result"));
    assert_eq!(response["results"].as_array().unwrap().len(), 1);
    assert_eq!(response["skipped_run_case_keys"], json!([]));
    let actual = &response["results"][0]["actual"];
    assert_eq!(actual["primary_verdict"], "malformed");
    assert_eq!(
        actual["primary_reason_code"],
        "ION.VERIFY.SYNTAX.FIELD_TYPE_INVALID"
    );
    assert_eq!(actual["subject"]["verification_request_label"], "request");
    assert_eq!(
        actual["evidence"]["evidence_view_id"]["hex"],
        "00".repeat(32)
    );
}

#[test]
fn valid_requests_outside_the_base_single_input_predicate_are_honestly_skipped() {
    type CapabilityMutation = Box<dyn Fn(&mut Harness)>;
    let mutations: Vec<CapabilityMutation> = vec![
        Box::new(|harness| {
            harness.request["cases"][0]["verification_request"]["claimed_subject"] = json!({
                "hex": "11".repeat(32),
                "type": "event_id",
            });
        }),
        Box::new(|harness| {
            harness.request["cases"][0]["verification_request"]["evaluation_point_ms"] = json!(0);
        }),
        Box::new(|harness| {
            harness.request["cases"][0]["verification_request"]["claimed_action_and_scope"] = json!({
                "action": "identity.read",
                "constraints": [],
                "effective_time_basis": null,
                "expires_at_ms": null,
                "profile": null,
                "resource": null,
            });
        }),
        Box::new(|harness| {
            let request = &mut harness.request["cases"][0]["verification_request"];
            request["observation_requirement"] = json!({
                "accepted_receipt_kinds": ["ion.receipt"],
                "eligible_observer_ids": [{"hex": "22".repeat(32), "type": "key_id"}],
                "maximum_clock_uncertainty_ms": 0,
                "minimum_distinct_observers": 1,
                "policy_reference": {"hex": "33".repeat(32), "type": "event_id"},
                "required": true,
            });
        }),
        Box::new(|harness| {
            let request = &mut harness.request["cases"][0]["verification_request"];
            request["supplied_reference_ids"] =
                json!([{"hex": "44".repeat(32), "type": "event_id"}]);
            request["resource_limits"]["maximum_reference_count"] = json!(1);
        }),
    ];

    for mutate in mutations {
        let mut harness = Harness::new(vec![vec![vec![0xf6]]]);
        mutate(&mut harness);
        harness.write_request();
        let response = parsed_response(&harness.execute().expect("valid unsupported case skips"));
        assert_eq!(response["results"], json!([]));
        assert_eq!(
            response["skipped_run_case_keys"],
            json!([harness.request["cases"][0]["run_case_key"]])
        );
    }

    let harness = Harness::new(vec![vec![vec![0xf6], vec![0xf5]]]);
    let response = parsed_response(&harness.execute().expect("multi-input case skips"));
    assert_eq!(response["results"], json!([]));
    assert_eq!(
        response["skipped_run_case_keys"].as_array().unwrap().len(),
        1
    );
}

#[test]
fn request_only_skip_is_decided_before_transport_bytes_are_read() {
    let mut harness = Harness::new(vec![vec![vec![0xf6]]]);
    harness.request["cases"][0]["verification_request"]["claimed_subject"] = json!({
        "hex": "11".repeat(32),
        "type": "event_id",
    });
    harness.write_request();

    // Keep exact regular-file membership but make the bytes disagree with the
    // descriptor. A request-only capability skip must not pay for or inspect
    // transport content it cannot semantically execute.
    fs::write(harness.input_path(0, 0), [0xf6, 0xf5]).expect("opaque skipped input is changed");
    let response = parsed_response(&harness.execute().expect("unsupported case skips"));
    assert_eq!(response["results"], json!([]));
    assert_eq!(
        response["skipped_run_case_keys"],
        json!([harness.request["cases"][0]["run_case_key"]])
    );
}

#[test]
fn sealed_request_rejects_ambiguous_and_noncanonical_json() {
    let harness = Harness::new(vec![vec![vec![0xf6]]]);
    let relative_request_error = execute_role(Path::new("sealed-request.json"), &harness.run_root)
        .expect_err("relative request path is rejected");
    assert!(relative_request_error.to_string().contains("absolute"));
    let relative_root_error = execute_role(&harness.request_path, Path::new("opaque-run"))
        .expect_err("relative run-root path is rejected");
    assert!(relative_root_error.to_string().contains("absolute"));

    let valid = fs::read(&harness.request_path).expect("request is readable");
    let mut cases = vec![
        [b"\xef\xbb\xbf".as_slice(), valid.as_slice()].concat(),
        [b" ".as_slice(), valid.as_slice()].concat(),
        [valid.as_slice(), b"\n".as_slice()].concat(),
        vec![0xff],
        br#"{"schema_version":"0.0.1-dev","schema_version":"0.0.1-dev"}"#.to_vec(),
    ];
    let mut unknown = harness.request.clone();
    unknown["unknown"] = json!(true);
    cases.push(canonical_json_bytes(&unknown).expect("unknown request canonicalizes"));

    for bytes in cases {
        fs::write(&harness.request_path, bytes).expect("invalid request is written");
        assert!(harness.execute().is_err());
    }
}

#[test]
fn transport_paths_lengths_and_file_types_fail_closed() {
    let extra_root_artifact = Harness::new(vec![vec![vec![0xf6]]]);
    fs::write(extra_root_artifact.run_root.join("mapping.json"), b"{}")
        .expect("extra root artifact is written");
    assert!(extra_root_artifact.execute().is_err());

    let extra_object = Harness::new(vec![vec![vec![0xf6]]]);
    fs::write(extra_object.run_root.join("objects/extra.bin"), [0xf6])
        .expect("extra opaque object is written");
    assert!(extra_object.execute().is_err());

    let mut traversal = Harness::new(vec![vec![vec![0xf6]]]);
    traversal.request["cases"][0]["input_objects"][0]["transport_path"] = json!("../escaped.bin");
    traversal.write_request();
    assert!(traversal.execute().is_err());

    let mut wrong_length = Harness::new(vec![vec![vec![0xf6]]]);
    wrong_length.request["cases"][0]["input_objects"][0]["byte_length"] = json!(2);
    wrong_length.write_request();
    assert!(wrong_length.execute().is_err());

    #[cfg(unix)]
    {
        use std::os::unix::fs::symlink;

        let symlinked = Harness::new(vec![vec![vec![0xf6]]]);
        let input = symlinked.input_path(0, 0);
        let outside = symlinked.directory.path().join("outside.bin");
        fs::write(&outside, [0xf6]).expect("outside target is written");
        fs::remove_file(&input).expect("opaque input is removed");
        symlink(&outside, &input).expect("input symlink is created");
        assert!(symlinked.execute().is_err());

        let directory = Harness::new(vec![vec![vec![0xf6]]]);
        let input = directory.input_path(0, 0);
        fs::remove_file(&input).expect("opaque input is removed");
        fs::create_dir(&input).expect("directory masquerading as input is created");
        assert!(directory.execute().is_err());

        let fifo = Harness::new(vec![vec![vec![0xf6]]]);
        let input = fifo.input_path(0, 0);
        fs::remove_file(&input).expect("opaque input is removed");
        let status = Command::new("mkfifo")
            .arg(&input)
            .status()
            .expect("mkfifo is available");
        assert!(status.success());
        assert!(fifo.execute().is_err());

        let root_target = Harness::new(vec![vec![vec![0xf6]]]);
        let linked_root = root_target.directory.path().join("linked-run-root");
        symlink(&root_target.run_root, &linked_root).expect("run-root symlink is created");
        assert!(execute_role(&root_target.request_path, &linked_root).is_err());

        let request_ancestor = Harness::new(vec![vec![vec![0xf6]]]);
        let real_request_parent = request_ancestor
            .directory
            .path()
            .join("real-request-parent");
        fs::create_dir(&real_request_parent).expect("real request parent is created");
        let nested_request = real_request_parent.join("sealed.json");
        fs::copy(&request_ancestor.request_path, &nested_request)
            .expect("sealed request is copied below the real parent");
        let linked_request_parent = request_ancestor
            .directory
            .path()
            .join("linked-request-parent");
        symlink(&real_request_parent, &linked_request_parent)
            .expect("request ancestor symlink is created");
        assert!(
            execute_role(
                &linked_request_parent.join("sealed.json"),
                &request_ancestor.run_root
            )
            .is_err()
        );

        let root_ancestor = Harness::new(vec![vec![vec![0xf6]]]);
        let real_root_parent = root_ancestor.directory.path().join("real-root-parent");
        fs::create_dir(&real_root_parent).expect("real root parent is created");
        let moved_root = real_root_parent.join("opaque-run");
        fs::rename(&root_ancestor.run_root, &moved_root)
            .expect("opaque root is moved below the real parent");
        let linked_root_parent = root_ancestor.directory.path().join("linked-root-parent");
        symlink(&real_root_parent, &linked_root_parent)
            .expect("run-root ancestor symlink is created");
        assert!(
            execute_role(
                &root_ancestor.request_path,
                &linked_root_parent.join("opaque-run")
            )
            .is_err()
        );
    }
}
