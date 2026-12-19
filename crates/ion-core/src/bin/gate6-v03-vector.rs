#![forbid(unsafe_code)]

use std::collections::BTreeSet;
use std::error::Error;
use std::fs::File;
use std::io::{self, Read, Write};

use ed25519_dalek::{Signer, SigningKey};
use ion_core::{
    Core00DelegationDraft, Core00SignedEvent, Core01Evidence, DEV_NAMESPACE_0_2_REQUIRED_LABEL,
    DEV_NAMESPACE_0_3_REQUIRED_LABEL, DevNamespace02Body, DevNamespace02Draft,
    DevNamespace03Action, DevNamespace03Body, DevNamespace03Draft, DevNamespace03Evidence,
    DevNamespace03Reconstruction, DevNamespace03SignedEvent, Digest32, create_core_0_0_delegation,
    create_core_0_0_identity, dev_namespace_0_3_controller_acceptance_message,
    dev_namespace_0_3_namespace_id, identity_id_from_genesis, key_id,
    reconstruct_dev_namespace_0_3, sign_dev_namespace_0_2_event, sign_dev_namespace_0_3_event,
    signature_structure,
};
use minicbor::Encoder;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

const CORPUS_SCHEMA: &str = "ion.gate6.dev-namespace-v0.3.authority-algebra-corpus/1";
const VECTOR_SCHEMA: &str = "ion.gate6.dev-namespace-v0.3.authority-algebra-vector/1";
const PROFILE: &str = "ion.dev-namespace@0.3";
const MAX_CORPUS_BYTES: u64 = 262_144;
const MAX_SAFE_UINT: u64 = 9_007_199_254_740_991;
const CONTROLLER_KINDS: &[&str] = &[
    "capability.grant",
    "capability.revoke",
    "namespace.amend",
    "namespace.controller-succeed",
];
const REQUIRED_ALGEBRA_CLASSES: &[&str] = &[
    "ancestor_revocation",
    "attenuation_action_expansion",
    "attenuation_depth_expansion",
    "attenuation_equal",
    "attenuation_narrowed",
    "attenuation_scope_expansion",
    "controller_cas_fork",
    "controller_cas_stale",
    "controller_cas_success",
    "dedicated_key_reuse",
    "exact_parent_substitution",
    "expiry_finite_extended",
    "expiry_finite_finite",
    "expiry_finite_null",
    "expiry_null_finite",
    "expiry_null_null",
    "forged_successor_acceptance",
    "late_offline_descendant",
    "unknown_semantics_refusal",
    "version_downgrade_refusal",
];
const REQUIRED_LIMITATIONS: &[&str] = &[
    "generated_wasm_and_sdk_share_rust_core",
    "no_formal_review_or_gate_pass",
    "oracle_checks_selected_event_result_authority_tuples_not_full_projection_equivalence",
    "oracle_consumes_declared_semantic_facts_not_raw_core_authority",
    "proposed_unratified_profile",
    "same_project_source_isolated_semantic_oracle_not_independent_reconstruction",
    "synthetic_keys_only",
    "three_paired_input_orders_are_sampling_not_exhaustive_order_proof",
];

type AnyResult<T> = Result<T, Box<dyn Error>>;

#[derive(Clone, Copy, Debug, Deserialize, Eq, Ord, PartialEq, PartialOrd)]
#[serde(rename_all = "snake_case")]
enum ActionName {
    Participate,
    Publish,
    Moderate,
    Sponsor,
}

impl From<ActionName> for DevNamespace03Action {
    fn from(value: ActionName) -> Self {
        match value {
            ActionName::Participate => Self::Participate,
            ActionName::Publish => Self::Publish,
            ActionName::Moderate => Self::Moderate,
            ActionName::Sponsor => Self::Sponsor,
        }
    }
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct GrantSpec {
    actions: Vec<ActionName>,
    scope_path: Vec<String>,
    remaining_depth: u8,
    expires_at_ms: Option<u64>,
}

#[derive(Clone, Copy, Debug, Deserialize)]
#[serde(rename_all = "snake_case")]
enum ControllerMode {
    Fork,
    Stale,
    Success,
    ForgedAcceptance,
}

#[derive(Clone, Copy, Debug, Deserialize)]
#[serde(rename_all = "snake_case")]
enum KeyReuseMode {
    BootstrapController,
}

#[derive(Clone, Copy, Debug, Deserialize)]
#[serde(rename_all = "snake_case")]
enum ParentSubstitutionMode {
    WrongValidParent,
}

#[derive(Clone, Copy, Debug, Deserialize)]
#[serde(rename_all = "snake_case")]
enum RevocationMode {
    AncestorPresentAfterDescendant,
    AncestorPresentBeforeDescendant,
}

#[derive(Clone, Copy, Debug, Deserialize)]
#[serde(rename_all = "snake_case")]
enum UnknownProfileMode {
    UnknownProfileVersion,
}

#[derive(Clone, Copy, Debug, Deserialize)]
#[serde(rename_all = "snake_case")]
enum ProfileSubstitutionMode {
    V02BytesAsV03,
}

#[derive(Debug, Deserialize)]
#[serde(tag = "family", rename_all = "snake_case", deny_unknown_fields)]
enum CorpusCase {
    Attenuation {
        id: String,
        covers: Vec<String>,
        parent: GrantSpec,
        child: GrantSpec,
    },
    Controller {
        id: String,
        covers: Vec<String>,
        mode: ControllerMode,
    },
    KeyReuse {
        id: String,
        covers: Vec<String>,
        mode: KeyReuseMode,
    },
    ParentSubstitution {
        id: String,
        covers: Vec<String>,
        mode: ParentSubstitutionMode,
    },
    Revocation {
        id: String,
        covers: Vec<String>,
        mode: RevocationMode,
    },
    UnknownProfile {
        id: String,
        covers: Vec<String>,
        mode: UnknownProfileMode,
    },
    ProfileSubstitution {
        id: String,
        covers: Vec<String>,
        mode: ProfileSubstitutionMode,
    },
}

impl CorpusCase {
    fn id(&self) -> &str {
        match self {
            Self::Attenuation { id, .. }
            | Self::Controller { id, .. }
            | Self::KeyReuse { id, .. }
            | Self::ParentSubstitution { id, .. }
            | Self::Revocation { id, .. }
            | Self::UnknownProfile { id, .. }
            | Self::ProfileSubstitution { id, .. } => id,
        }
    }

    fn covers(&self) -> &[String] {
        match self {
            Self::Attenuation { covers, .. }
            | Self::Controller { covers, .. }
            | Self::KeyReuse { covers, .. }
            | Self::ParentSubstitution { covers, .. }
            | Self::Revocation { covers, .. }
            | Self::UnknownProfile { covers, .. }
            | Self::ProfileSubstitution { covers, .. } => covers,
        }
    }
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct Corpus {
    schema_version: String,
    profile: String,
    required_algebra_classes: Vec<String>,
    limitations: Vec<String>,
    cases: Vec<CorpusCase>,
}

#[derive(Clone)]
struct MaterializedInput {
    label: String,
    bytes: Vec<u8>,
}

impl MaterializedInput {
    fn core(label: impl Into<String>, event: &Core00SignedEvent) -> Self {
        Self {
            label: label.into(),
            bytes: event.bytes.clone(),
        }
    }

    fn profile(label: impl Into<String>, event: &DevNamespace03SignedEvent) -> Self {
        Self {
            label: label.into(),
            bytes: event.bytes.clone(),
        }
    }
}

#[derive(Serialize)]
struct OutputInput {
    label: String,
    bytes_hex: String,
    byte_length: usize,
    sha256: String,
}

impl From<&MaterializedInput> for OutputInput {
    fn from(value: &MaterializedInput) -> Self {
        Self {
            label: value.label.clone(),
            bytes_hex: hex::encode(&value.bytes),
            byte_length: value.bytes.len(),
            sha256: hex::encode(Sha256::digest(&value.bytes)),
        }
    }
}

#[derive(Serialize)]
struct OrderOutput {
    name: String,
    core_labels: Vec<String>,
    profile_labels: Vec<String>,
    result: DevNamespace03Reconstruction,
}

#[derive(Serialize)]
struct CaseOutput {
    id: String,
    core_inputs: Vec<OutputInput>,
    profile_inputs: Vec<OutputInput>,
    orders: Vec<OrderOutput>,
    additional_views: Vec<OrderOutput>,
}

#[derive(Serialize)]
struct VectorOutput {
    schema_version: &'static str,
    profile: &'static str,
    case_count: usize,
    cases: Vec<CaseOutput>,
    limitations: Vec<String>,
}

struct MaterializedCase {
    id: String,
    core_inputs: Vec<MaterializedInput>,
    profile_inputs: Vec<MaterializedInput>,
}

struct SyntheticIdentity {
    identity_id: Digest32,
    root_seed: [u8; 32],
    root_key_ref: Digest32,
    root_head: Digest32,
    root_sequence: u64,
    genesis: Core00SignedEvent,
}

impl SyntheticIdentity {
    fn new(case_id: &str, role: &str) -> AnyResult<Self> {
        let root_seed = synthetic_seed(case_id, &format!("{role}:root"));
        let nonce = synthetic_seed(case_id, &format!("{role}:genesis-nonce"));
        let genesis = create_core_0_0_identity(&root_seed, &nonce)?;
        let identity_id = identity_id_from_genesis(genesis.event_id);
        let root_key_ref = device_key(identity_id, &root_seed);
        Ok(Self {
            identity_id,
            root_seed,
            root_key_ref,
            root_head: genesis.event_id,
            root_sequence: 0,
            genesis,
        })
    }

    fn delegate(
        &mut self,
        device_seed: &[u8; 32],
        scope: Option<Digest32>,
        kinds: &[&str],
    ) -> AnyResult<Core00SignedEvent> {
        self.root_sequence += 1;
        let event = create_core_0_0_delegation(
            &Core00DelegationDraft {
                issuer_identity: self.identity_id,
                root_key_ref: self.root_key_ref,
                signer_sequence: self.root_sequence,
                signer_previous: self.root_head,
                authored_at_ms: self.root_sequence,
                device_public_key: SigningKey::from_bytes(device_seed)
                    .verifying_key()
                    .to_bytes(),
                permitted_event_kinds: kinds.iter().map(|kind| (*kind).to_owned()).collect(),
                scope,
                expires_at_ms: None,
            },
            &self.root_seed,
        )?;
        self.root_head = event.event_id;
        Ok(event)
    }
}

struct Holder {
    identity_id: Digest32,
    delegation_seed: [u8; 32],
    exercise_seed: [u8; 32],
    delegation_key: Digest32,
    exercise_key: Digest32,
    delegation_core_id: Digest32,
    exercise_core_id: Digest32,
}

struct ControllerRole {
    identity_id: Digest32,
    seed: [u8; 32],
    key_ref: Digest32,
    core_event_id: Digest32,
}

struct NamespaceBuilder {
    case_id: String,
    founder_identity: Digest32,
    bootstrap_seed: [u8; 32],
    bootstrap_key: Digest32,
    bootstrap_core_id: Digest32,
    controller_seed: [u8; 32],
    controller_key: Digest32,
    controller_core_id: Digest32,
    namespace_genesis: DevNamespace03SignedEvent,
    namespace_id: Digest32,
    core_inputs: Vec<MaterializedInput>,
}

impl NamespaceBuilder {
    fn new(case_id: &str) -> AnyResult<Self> {
        let mut founder = SyntheticIdentity::new(case_id, "founder")?;
        let bootstrap_seed = synthetic_seed(case_id, "founder:bootstrap");
        let bootstrap_key = device_key(founder.identity_id, &bootstrap_seed);
        let controller_seed = synthetic_seed(case_id, "founder:controller");
        let controller_key = device_key(founder.identity_id, &controller_seed);
        let bootstrap_core = founder.delegate(&bootstrap_seed, None, &["namespace.genesis"])?;
        let namespace_genesis = sign_dev_namespace_0_3_event(
            &DevNamespace03Draft {
                issuer_identity: founder.identity_id,
                signing_key_ref: bootstrap_key,
                signer_sequence: 0,
                signer_previous: None,
                namespace_id: None,
                authored_at_ms: 1,
                capability_proofs: vec![bootstrap_core.event_id],
                body: DevNamespace03Body::Genesis {
                    nonce: synthetic_seed(case_id, "namespace:genesis-nonce"),
                    constitution_digest: digest32(case_id, "namespace:constitution"),
                    initial_controller_identity: founder.identity_id,
                    initial_controller_key_ref: controller_key,
                    controller_attribution: "Synthetic founding controller".to_owned(),
                    mandatory_label: DEV_NAMESPACE_0_3_REQUIRED_LABEL.to_owned(),
                },
            },
            &bootstrap_seed,
        )?;
        let namespace_id = dev_namespace_0_3_namespace_id(namespace_genesis.event_id);
        let controller_core =
            founder.delegate(&controller_seed, Some(namespace_id), CONTROLLER_KINDS)?;
        let core_inputs = vec![
            MaterializedInput::core("founder-genesis", &founder.genesis),
            MaterializedInput::core("bootstrap-core", &bootstrap_core),
            MaterializedInput::core("controller-core", &controller_core),
        ];
        Ok(Self {
            case_id: case_id.to_owned(),
            founder_identity: founder.identity_id,
            bootstrap_seed,
            bootstrap_key,
            bootstrap_core_id: bootstrap_core.event_id,
            controller_seed,
            controller_key,
            controller_core_id: controller_core.event_id,
            namespace_genesis,
            namespace_id,
            core_inputs,
        })
    }

    fn add_holder(&mut self, role: &str) -> AnyResult<Holder> {
        let mut identity = SyntheticIdentity::new(&self.case_id, role)?;
        let delegation_seed = synthetic_seed(&self.case_id, &format!("{role}:delegation"));
        let exercise_seed = synthetic_seed(&self.case_id, &format!("{role}:exercise"));
        let delegation_key = device_key(identity.identity_id, &delegation_seed);
        let exercise_key = device_key(identity.identity_id, &exercise_seed);
        let delegation = identity.delegate(
            &delegation_seed,
            Some(self.namespace_id),
            &["capability.grant"],
        )?;
        let exercise = identity.delegate(
            &exercise_seed,
            Some(self.namespace_id),
            &["capability.exercise"],
        )?;
        self.core_inputs.push(MaterializedInput::core(
            format!("{role}-genesis"),
            &identity.genesis,
        ));
        self.core_inputs.push(MaterializedInput::core(
            format!("{role}-delegation-core"),
            &delegation,
        ));
        self.core_inputs.push(MaterializedInput::core(
            format!("{role}-exercise-core"),
            &exercise,
        ));
        Ok(Holder {
            identity_id: identity.identity_id,
            delegation_seed,
            exercise_seed,
            delegation_key,
            exercise_key,
            delegation_core_id: delegation.event_id,
            exercise_core_id: exercise.event_id,
        })
    }

    fn add_controller(&mut self, role: &str) -> AnyResult<ControllerRole> {
        let mut identity = SyntheticIdentity::new(&self.case_id, role)?;
        let seed = synthetic_seed(&self.case_id, &format!("{role}:controller"));
        let key_ref = device_key(identity.identity_id, &seed);
        let delegation = identity.delegate(&seed, Some(self.namespace_id), CONTROLLER_KINDS)?;
        self.core_inputs.push(MaterializedInput::core(
            format!("{role}-genesis"),
            &identity.genesis,
        ));
        self.core_inputs.push(MaterializedInput::core(
            format!("{role}-controller-core"),
            &delegation,
        ));
        Ok(ControllerRole {
            identity_id: identity.identity_id,
            seed,
            key_ref,
            core_event_id: delegation.event_id,
        })
    }

    fn root_grant(
        &self,
        label: &str,
        holder: &Holder,
        spec: &GrantSpec,
        signer_sequence: u64,
        signer_previous: Option<Digest32>,
    ) -> AnyResult<DevNamespace03SignedEvent> {
        sign_dev_namespace_0_3_event(
            &DevNamespace03Draft {
                issuer_identity: self.founder_identity,
                signing_key_ref: self.controller_key,
                signer_sequence,
                signer_previous,
                namespace_id: Some(self.namespace_id),
                authored_at_ms: 10 + signer_sequence,
                capability_proofs: proofs(vec![
                    self.controller_core_id,
                    holder.delegation_core_id,
                    holder.exercise_core_id,
                    self.namespace_genesis.event_id,
                ]),
                body: DevNamespace03Body::RootGrant {
                    grant_nonce: synthetic_seed(&self.case_id, &format!("{label}:nonce")),
                    grantee_identity: holder.identity_id,
                    grantee_delegation_key_ref: holder.delegation_key,
                    grantee_exercise_key_ref: holder.exercise_key,
                    actions: actions(&spec.actions),
                    scope_path: spec.scope_path.clone(),
                    remaining_depth: spec.remaining_depth,
                    expires_at_ms: spec.expires_at_ms,
                    constitution_event_id: self.namespace_genesis.event_id,
                    controller_state_event_id: self.namespace_genesis.event_id,
                    controller_attribution: "Synthetic founding controller".to_owned(),
                },
            },
            &self.controller_seed,
        )
        .map_err(Into::into)
    }

    #[allow(clippy::too_many_arguments)]
    fn child_grant(
        &self,
        label: &str,
        parent_holder: &Holder,
        child_holder: &Holder,
        parent_grant_event_id: Digest32,
        spec: &GrantSpec,
        signer_sequence: u64,
        signer_previous: Option<Digest32>,
    ) -> AnyResult<DevNamespace03SignedEvent> {
        sign_dev_namespace_0_3_event(
            &DevNamespace03Draft {
                issuer_identity: parent_holder.identity_id,
                signing_key_ref: parent_holder.delegation_key,
                signer_sequence,
                signer_previous,
                namespace_id: Some(self.namespace_id),
                authored_at_ms: 20 + signer_sequence,
                capability_proofs: proofs(vec![
                    parent_holder.delegation_core_id,
                    child_holder.delegation_core_id,
                    child_holder.exercise_core_id,
                    parent_grant_event_id,
                ]),
                body: DevNamespace03Body::ChildGrant {
                    grant_nonce: synthetic_seed(&self.case_id, &format!("{label}:nonce")),
                    parent_grant_event_id,
                    grantee_identity: child_holder.identity_id,
                    grantee_delegation_key_ref: child_holder.delegation_key,
                    grantee_exercise_key_ref: child_holder.exercise_key,
                    actions: actions(&spec.actions),
                    scope_path: spec.scope_path.clone(),
                    remaining_depth: spec.remaining_depth,
                    expires_at_ms: spec.expires_at_ms,
                },
            },
            &parent_holder.delegation_seed,
        )
        .map_err(Into::into)
    }

    fn exercise(
        &self,
        holder: &Holder,
        grant_event_id: Digest32,
        action: DevNamespace03Action,
        scope_path: Vec<String>,
    ) -> AnyResult<DevNamespace03SignedEvent> {
        sign_dev_namespace_0_3_event(
            &DevNamespace03Draft {
                issuer_identity: holder.identity_id,
                signing_key_ref: holder.exercise_key,
                signer_sequence: 0,
                signer_previous: None,
                namespace_id: Some(self.namespace_id),
                authored_at_ms: 30,
                capability_proofs: proofs(vec![holder.exercise_core_id, grant_event_id]),
                body: DevNamespace03Body::CapabilityExercise {
                    grant_event_id,
                    action,
                    scope_path,
                    subject: digest32(&self.case_id, "exercise:subject"),
                },
            },
            &holder.exercise_seed,
        )
        .map_err(Into::into)
    }

    fn revoke(
        &self,
        grant_event_id: Digest32,
        signer_previous: Digest32,
    ) -> AnyResult<DevNamespace03SignedEvent> {
        sign_dev_namespace_0_3_event(
            &DevNamespace03Draft {
                issuer_identity: self.founder_identity,
                signing_key_ref: self.controller_key,
                signer_sequence: 1,
                signer_previous: Some(signer_previous),
                namespace_id: Some(self.namespace_id),
                authored_at_ms: 40,
                capability_proofs: proofs(vec![
                    self.controller_core_id,
                    grant_event_id,
                    self.namespace_genesis.event_id,
                ]),
                body: DevNamespace03Body::CapabilityRevoke {
                    grant_event_id,
                    controller_state_event_id: self.namespace_genesis.event_id,
                },
            },
            &self.controller_seed,
        )
        .map_err(Into::into)
    }

    fn succession(
        &self,
        label: &str,
        successor: &ControllerRole,
        signer_sequence: u64,
        signer_previous: Option<Digest32>,
        valid_acceptance: bool,
    ) -> AnyResult<DevNamespace03SignedEvent> {
        let attribution = format!("Synthetic {label}");
        let nonce = synthetic_seed(&self.case_id, &format!("{label}:nonce"));
        let message = dev_namespace_0_3_controller_acceptance_message(
            self.namespace_id,
            self.namespace_genesis.event_id,
            self.namespace_genesis.event_id,
            self.founder_identity,
            self.controller_key,
            successor.identity_id,
            successor.key_ref,
            nonce,
            &attribution,
        );
        let acceptance_seed = if valid_acceptance {
            successor.seed
        } else {
            synthetic_seed(&self.case_id, &format!("{label}:forged-acceptance"))
        };
        let acceptance = SigningKey::from_bytes(&acceptance_seed)
            .sign(&message)
            .to_bytes();
        sign_dev_namespace_0_3_event(
            &DevNamespace03Draft {
                issuer_identity: self.founder_identity,
                signing_key_ref: self.controller_key,
                signer_sequence,
                signer_previous,
                namespace_id: Some(self.namespace_id),
                authored_at_ms: 50 + signer_sequence,
                capability_proofs: proofs(vec![
                    self.controller_core_id,
                    successor.core_event_id,
                    self.namespace_genesis.event_id,
                ]),
                body: DevNamespace03Body::ControllerSucceed {
                    expected_controller_state_event_id: self.namespace_genesis.event_id,
                    constitution_event_id: self.namespace_genesis.event_id,
                    successor_controller_identity: successor.identity_id,
                    successor_controller_key_ref: successor.key_ref,
                    succession_nonce: nonce,
                    successor_attribution: attribution,
                    successor_acceptance: acceptance,
                },
            },
            &self.controller_seed,
        )
        .map_err(Into::into)
    }
}

fn synthetic_seed(case_id: &str, role: &str) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(b"ion:gate6:v03:synthetic-vector\0");
    hasher.update(case_id.as_bytes());
    hasher.update([0]);
    hasher.update(role.as_bytes());
    hasher.finalize().into()
}

fn digest32(case_id: &str, role: &str) -> Digest32 {
    Digest32::new(synthetic_seed(case_id, role))
}

fn device_key(identity_id: Digest32, seed: &[u8; 32]) -> Digest32 {
    key_id(
        identity_id,
        &SigningKey::from_bytes(seed).verifying_key().to_bytes(),
    )
}

fn proofs(mut values: Vec<Digest32>) -> Vec<Digest32> {
    values.sort();
    values.dedup();
    values
}

fn actions(values: &[ActionName]) -> Vec<DevNamespace03Action> {
    values.iter().copied().map(Into::into).collect()
}

fn default_grant() -> GrantSpec {
    GrantSpec {
        actions: vec![ActionName::Publish],
        scope_path: vec!["public".to_owned()],
        remaining_depth: 2,
        expires_at_ms: None,
    }
}

fn child_grant_spec() -> GrantSpec {
    GrantSpec {
        actions: vec![ActionName::Publish],
        scope_path: vec!["public".to_owned(), "updates".to_owned()],
        remaining_depth: 1,
        expires_at_ms: None,
    }
}

fn build_attenuation(
    id: &str,
    parent_spec: &GrantSpec,
    child_spec: &GrantSpec,
) -> AnyResult<MaterializedCase> {
    let mut builder = NamespaceBuilder::new(id)?;
    let parent = builder.add_holder("parent")?;
    let child = builder.add_holder("child")?;
    let root = builder.root_grant("root-grant", &parent, parent_spec, 0, None)?;
    let child_event = builder.child_grant(
        "child-grant",
        &parent,
        &child,
        root.event_id,
        child_spec,
        0,
        None,
    )?;
    Ok(MaterializedCase {
        id: id.to_owned(),
        core_inputs: builder.core_inputs,
        profile_inputs: vec![
            MaterializedInput::profile("namespace-genesis", &builder.namespace_genesis),
            MaterializedInput::profile("root-grant", &root),
            MaterializedInput::profile("child-grant", &child_event),
        ],
    })
}

fn build_key_reuse(id: &str) -> AnyResult<MaterializedCase> {
    let mut founder = SyntheticIdentity::new(id, "founder")?;
    let shared_seed = synthetic_seed(id, "founder:bootstrap-controller");
    let shared_key = device_key(founder.identity_id, &shared_seed);
    let bootstrap_core = founder.delegate(&shared_seed, None, &["namespace.genesis"])?;
    let namespace_genesis = sign_dev_namespace_0_3_event(
        &DevNamespace03Draft {
            issuer_identity: founder.identity_id,
            signing_key_ref: shared_key,
            signer_sequence: 0,
            signer_previous: None,
            namespace_id: None,
            authored_at_ms: 1,
            capability_proofs: vec![bootstrap_core.event_id],
            body: DevNamespace03Body::Genesis {
                nonce: synthetic_seed(id, "namespace:genesis-nonce"),
                constitution_digest: digest32(id, "namespace:constitution"),
                initial_controller_identity: founder.identity_id,
                initial_controller_key_ref: shared_key,
                controller_attribution: "Synthetic reused bootstrap/controller key".to_owned(),
                mandatory_label: DEV_NAMESPACE_0_3_REQUIRED_LABEL.to_owned(),
            },
        },
        &shared_seed,
    )?;
    Ok(MaterializedCase {
        id: id.to_owned(),
        core_inputs: vec![
            MaterializedInput::core("founder-genesis", &founder.genesis),
            MaterializedInput::core("bootstrap-core", &bootstrap_core),
        ],
        profile_inputs: vec![MaterializedInput::profile(
            "namespace-genesis",
            &namespace_genesis,
        )],
    })
}

fn build_parent_substitution(id: &str) -> AnyResult<MaterializedCase> {
    let mut builder = NamespaceBuilder::new(id)?;
    let holder_a = builder.add_holder("holder-a")?;
    let holder_b = builder.add_holder("holder-b")?;
    let child = builder.add_holder("child")?;
    let root_spec = default_grant();
    let child_spec = child_grant_spec();
    let grant_a = builder.root_grant("root-grant-a", &holder_a, &root_spec, 0, None)?;
    let grant_b = builder.root_grant(
        "root-grant-b",
        &holder_b,
        &root_spec,
        1,
        Some(grant_a.event_id),
    )?;
    let child_event = builder.child_grant(
        "child-grant",
        &holder_a,
        &child,
        grant_b.event_id,
        &child_spec,
        0,
        None,
    )?;
    Ok(MaterializedCase {
        id: id.to_owned(),
        core_inputs: builder.core_inputs,
        profile_inputs: vec![
            MaterializedInput::profile("namespace-genesis", &builder.namespace_genesis),
            MaterializedInput::profile("root-grant-a", &grant_a),
            MaterializedInput::profile("root-grant-b", &grant_b),
            MaterializedInput::profile("child-grant", &child_event),
        ],
    })
}

fn build_controller(id: &str, mode: ControllerMode) -> AnyResult<MaterializedCase> {
    let mut builder = NamespaceBuilder::new(id)?;
    let successor_a = builder.add_controller("successor-a")?;
    let succession_a = builder.succession(
        if matches!(mode, ControllerMode::Fork) {
            "succession-a"
        } else {
            "succession"
        },
        &successor_a,
        0,
        None,
        !matches!(mode, ControllerMode::ForgedAcceptance),
    )?;
    let mut profile_inputs = vec![MaterializedInput::profile(
        "namespace-genesis",
        &builder.namespace_genesis,
    )];
    match mode {
        ControllerMode::Success | ControllerMode::ForgedAcceptance => {
            profile_inputs.push(MaterializedInput::profile("succession", &succession_a));
        }
        ControllerMode::Fork => {
            let successor_b = builder.add_controller("successor-b")?;
            let succession_b = builder.succession(
                "succession-b",
                &successor_b,
                1,
                Some(succession_a.event_id),
                true,
            )?;
            profile_inputs.push(MaterializedInput::profile("succession-a", &succession_a));
            profile_inputs.push(MaterializedInput::profile("succession-b", &succession_b));
        }
        ControllerMode::Stale => {
            let holder = builder.add_holder("stale-holder")?;
            let stale = builder.root_grant(
                "stale-grant",
                &holder,
                &default_grant(),
                1,
                Some(succession_a.event_id),
            )?;
            profile_inputs.push(MaterializedInput::profile("succession", &succession_a));
            profile_inputs.push(MaterializedInput::profile("stale-grant", &stale));
        }
    }
    Ok(MaterializedCase {
        id: id.to_owned(),
        core_inputs: builder.core_inputs,
        profile_inputs,
    })
}

fn build_revocation(id: &str, mode: RevocationMode) -> AnyResult<MaterializedCase> {
    let mut builder = NamespaceBuilder::new(id)?;
    let parent = builder.add_holder("parent")?;
    let child = builder.add_holder("child")?;
    let root = builder.root_grant("root-grant", &parent, &default_grant(), 0, None)?;
    let child_event = builder.child_grant(
        "child-grant",
        &parent,
        &child,
        root.event_id,
        &child_grant_spec(),
        0,
        None,
    )?;
    let exercise = builder.exercise(
        &child,
        child_event.event_id,
        DevNamespace03Action::Publish,
        vec!["public".to_owned(), "updates".to_owned()],
    )?;
    let revoke = builder.revoke(root.event_id, root.event_id)?;
    let mut profile_inputs = vec![
        MaterializedInput::profile("namespace-genesis", &builder.namespace_genesis),
        MaterializedInput::profile("root-grant", &root),
    ];
    match mode {
        RevocationMode::AncestorPresentAfterDescendant => {
            profile_inputs.extend([
                MaterializedInput::profile("child-grant", &child_event),
                MaterializedInput::profile("exercise", &exercise),
                MaterializedInput::profile("revoke", &revoke),
            ]);
        }
        RevocationMode::AncestorPresentBeforeDescendant => {
            profile_inputs.extend([
                MaterializedInput::profile("revoke", &revoke),
                MaterializedInput::profile("child-grant", &child_event),
                MaterializedInput::profile("exercise", &exercise),
            ]);
        }
    }
    Ok(MaterializedCase {
        id: id.to_owned(),
        core_inputs: builder.core_inputs,
        profile_inputs,
    })
}

fn build_unknown_profile(id: &str) -> AnyResult<MaterializedCase> {
    let builder = NamespaceBuilder::new(id)?;
    let unknown = unknown_profile_genesis(&builder)?;
    Ok(MaterializedCase {
        id: id.to_owned(),
        core_inputs: builder.core_inputs,
        profile_inputs: vec![
            MaterializedInput::profile("namespace-genesis", &builder.namespace_genesis),
            MaterializedInput {
                label: "unknown-profile-event".to_owned(),
                bytes: unknown,
            },
        ],
    })
}

fn build_profile_substitution(id: &str) -> AnyResult<MaterializedCase> {
    let builder = NamespaceBuilder::new(id)?;
    let v02 = sign_dev_namespace_0_2_event(
        &DevNamespace02Draft {
            issuer_identity: builder.founder_identity,
            signing_key_ref: builder.bootstrap_key,
            signer_sequence: 0,
            signer_previous: None,
            namespace_id: None,
            authored_at_ms: 1,
            capability_proofs: vec![builder.bootstrap_core_id],
            body: DevNamespace02Body::Genesis {
                nonce: synthetic_seed(id, "v02:namespace-nonce"),
                constitution_digest: digest32(id, "v02:constitution"),
                controller_key_ref: builder.controller_key,
                controller_attribution: "Synthetic founding controller".to_owned(),
                mandatory_label: DEV_NAMESPACE_0_2_REQUIRED_LABEL.to_owned(),
            },
        },
        &builder.bootstrap_seed,
    )?;
    Ok(MaterializedCase {
        id: id.to_owned(),
        core_inputs: builder.core_inputs,
        profile_inputs: vec![
            MaterializedInput::profile("namespace-genesis", &builder.namespace_genesis),
            MaterializedInput {
                label: "v02-genesis".to_owned(),
                bytes: v02.bytes,
            },
        ],
    })
}

fn unknown_profile_genesis(builder: &NamespaceBuilder) -> AnyResult<Vec<u8>> {
    let body = hex::decode(&builder.namespace_genesis.review.body_hex)?;
    let mut payload = Encoder::new(Vec::new());
    payload.map(14)?;
    payload.u8(0)?.array(2)?.u8(0)?.u8(0)?;
    payload
        .u8(1)?
        .array(3)?
        .str("ion.dev-namespace")?
        .u8(0)?
        .u8(4)?;
    payload.u8(2)?.str("namespace.genesis")?;
    payload.u8(3)?.bytes(builder.founder_identity.as_bytes())?;
    payload.u8(4)?.bytes(builder.bootstrap_key.as_bytes())?;
    payload.u8(5)?.u8(0)?;
    payload.u8(6)?.null()?;
    payload.u8(7)?.null()?;
    payload.u8(8)?.u8(1)?;
    payload.u8(9)?.bytes(&body)?;
    payload.u8(10)?.array(0)?;
    payload
        .u8(11)?
        .array(1)?
        .bytes(builder.bootstrap_core_id.as_bytes())?;
    payload.u8(12)?.array(0)?;
    payload.u8(13)?.array(0)?;
    let payload = payload.into_writer();
    let signature = SigningKey::from_bytes(&builder.bootstrap_seed)
        .sign(&signature_structure(&payload))
        .to_bytes();
    let mut event = Encoder::new(Vec::new());
    event.tag(minicbor::data::Tag::new(18))?;
    event.array(4)?;
    event.bytes(&[0xa1, 0x01, 0x27])?;
    event.map(0)?;
    event.bytes(&payload)?;
    event.bytes(&signature)?;
    Ok(event.into_writer())
}

fn build_case(value: &CorpusCase) -> AnyResult<MaterializedCase> {
    match value {
        CorpusCase::Attenuation {
            id, parent, child, ..
        } => build_attenuation(id, parent, child),
        CorpusCase::Controller { id, mode, .. } => build_controller(id, *mode),
        CorpusCase::KeyReuse { id, mode, .. } => {
            let KeyReuseMode::BootstrapController = mode;
            build_key_reuse(id)
        }
        CorpusCase::ParentSubstitution { id, mode, .. } => {
            let ParentSubstitutionMode::WrongValidParent = mode;
            build_parent_substitution(id)
        }
        CorpusCase::Revocation { id, mode, .. } => build_revocation(id, *mode),
        CorpusCase::UnknownProfile { id, mode, .. } => {
            let UnknownProfileMode::UnknownProfileVersion = mode;
            build_unknown_profile(id)
        }
        CorpusCase::ProfileSubstitution { id, mode, .. } => {
            let ProfileSubstitutionMode::V02BytesAsV03 = mode;
            build_profile_substitution(id)
        }
    }
}

fn reconstruct_order(
    name: &str,
    core_inputs: &[MaterializedInput],
    profile_inputs: &[MaterializedInput],
    core_order: &[usize],
    profile_order: &[usize],
) -> AnyResult<OrderOutput> {
    let core: Vec<_> = core_order
        .iter()
        .map(|index| {
            let input = &core_inputs[*index];
            Core01Evidence {
                label: &input.label,
                bytes: &input.bytes,
            }
        })
        .collect();
    let profile: Vec<_> = profile_order
        .iter()
        .map(|index| {
            let input = &profile_inputs[*index];
            DevNamespace03Evidence {
                label: &input.label,
                bytes: &input.bytes,
            }
        })
        .collect();
    Ok(OrderOutput {
        name: name.to_owned(),
        core_labels: core_order
            .iter()
            .map(|index| core_inputs[*index].label.clone())
            .collect(),
        profile_labels: profile_order
            .iter()
            .map(|index| profile_inputs[*index].label.clone())
            .collect(),
        result: reconstruct_dev_namespace_0_3(&profile, &core)?,
    })
}

fn case_output(value: MaterializedCase) -> AnyResult<CaseOutput> {
    let original_core: Vec<_> = (0..value.core_inputs.len()).collect();
    let original_profile: Vec<_> = (0..value.profile_inputs.len()).collect();
    let mut reversed_core = original_core.clone();
    reversed_core.reverse();
    let mut reversed_profile = original_profile.clone();
    reversed_profile.reverse();
    let mut rotated_core = original_core.clone();
    if rotated_core.len() > 1 {
        rotated_core.rotate_left(1);
    }
    let mut rotated_profile = original_profile.clone();
    if rotated_profile.len() > 1 {
        rotated_profile.rotate_left(1);
    }
    let orders = vec![
        reconstruct_order(
            "original",
            &value.core_inputs,
            &value.profile_inputs,
            &original_core,
            &original_profile,
        )?,
        reconstruct_order(
            "reversed",
            &value.core_inputs,
            &value.profile_inputs,
            &reversed_core,
            &reversed_profile,
        )?,
        reconstruct_order(
            "rotated",
            &value.core_inputs,
            &value.profile_inputs,
            &rotated_core,
            &rotated_profile,
        )?,
    ];
    let additional_views = if value.id == "ION-G6-V03-REVOCATION-LATE-OFFLINE-001" {
        let labels = ["namespace-genesis", "root-grant", "revoke"];
        let profile_order = labels
            .iter()
            .map(|label| {
                value
                    .profile_inputs
                    .iter()
                    .position(|input| input.label == *label)
                    .ok_or_else(|| invalid("late_descendant_view_invalid"))
            })
            .collect::<AnyResult<Vec<_>>>()?;
        vec![reconstruct_order(
            "revocation-observed-before-late-descendant",
            &value.core_inputs,
            &value.profile_inputs,
            &original_core,
            &profile_order,
        )?]
    } else {
        Vec::new()
    };
    Ok(CaseOutput {
        id: value.id,
        core_inputs: value.core_inputs.iter().map(Into::into).collect(),
        profile_inputs: value.profile_inputs.iter().map(Into::into).collect(),
        orders,
        additional_views,
    })
}

fn validate_sorted_unique(values: &[String], code: &str) -> AnyResult<()> {
    if values.is_empty()
        || values.iter().any(String::is_empty)
        || values.windows(2).any(|pair| pair[0] >= pair[1])
    {
        return Err(invalid(code));
    }
    Ok(())
}

fn validate_grant(value: &GrantSpec) -> AnyResult<()> {
    if value.actions.is_empty()
        || value.actions.len() > 4
        || value.actions.windows(2).any(|pair| pair[0] >= pair[1])
        || value.scope_path.is_empty()
        || value.scope_path.len() > 8
        || value.remaining_depth > 4
        || value
            .expires_at_ms
            .is_some_and(|expiry| expiry > MAX_SAFE_UINT)
    {
        return Err(invalid("grant_spec_invalid"));
    }
    for segment in &value.scope_path {
        if segment.is_empty()
            || segment.len() > 64
            || !segment.bytes().all(|byte| {
                byte.is_ascii_lowercase()
                    || byte.is_ascii_digit()
                    || matches!(byte, b'.' | b'_' | b'-')
            })
        {
            return Err(invalid("grant_scope_invalid"));
        }
    }
    Ok(())
}

fn validate_corpus(corpus: &Corpus) -> AnyResult<()> {
    if corpus.schema_version != CORPUS_SCHEMA || corpus.profile != PROFILE {
        return Err(invalid("corpus_identity_invalid"));
    }
    let required: Vec<_> = REQUIRED_ALGEBRA_CLASSES
        .iter()
        .map(|value| (*value).to_owned())
        .collect();
    let limitations: Vec<_> = REQUIRED_LIMITATIONS
        .iter()
        .map(|value| (*value).to_owned())
        .collect();
    if corpus.required_algebra_classes != required || corpus.limitations != limitations {
        return Err(invalid("corpus_claim_boundary_invalid"));
    }
    if corpus.cases.is_empty() || corpus.cases.len() > 64 {
        return Err(invalid("case_count_invalid"));
    }
    let mut previous_id: Option<&str> = None;
    let mut coverage = BTreeSet::new();
    for value in &corpus.cases {
        let id = value.id();
        if !id.starts_with("ION-G6-V03-")
            || !id.ends_with("-001")
            || !id
                .bytes()
                .all(|byte| byte.is_ascii_uppercase() || byte.is_ascii_digit() || byte == b'-')
            || previous_id.is_some_and(|previous| previous >= id)
        {
            return Err(invalid("case_id_invalid"));
        }
        previous_id = Some(id);
        validate_sorted_unique(value.covers(), "case_coverage_invalid")?;
        coverage.extend(value.covers().iter().cloned());
        if let CorpusCase::Attenuation { parent, child, .. } = value {
            validate_grant(parent)?;
            validate_grant(child)?;
        }
    }
    let expected_coverage: BTreeSet<_> = required.into_iter().collect();
    if coverage != expected_coverage {
        return Err(invalid("corpus_coverage_incomplete"));
    }
    Ok(())
}

fn invalid(message: &str) -> Box<dyn Error> {
    io::Error::new(io::ErrorKind::InvalidData, message).into()
}

fn main() -> AnyResult<()> {
    let mut args = std::env::args().skip(1);
    let path = args
        .next()
        .ok_or_else(|| invalid("usage: gate6-v03-vector CORPUS.json"))?;
    if args.next().is_some() {
        return Err(invalid("usage: gate6-v03-vector CORPUS.json"));
    }
    let file = File::open(&path)?;
    if !file.metadata()?.is_file() {
        return Err(invalid("corpus_size_invalid"));
    }
    let mut bytes = Vec::new();
    file.take(MAX_CORPUS_BYTES + 1).read_to_end(&mut bytes)?;
    if bytes.len() as u64 > MAX_CORPUS_BYTES {
        return Err(invalid("corpus_size_invalid"));
    }
    let corpus: Corpus = serde_json::from_slice(&bytes)?;
    validate_corpus(&corpus)?;
    let cases = corpus
        .cases
        .iter()
        .map(build_case)
        .map(|result| result.and_then(case_output))
        .collect::<AnyResult<Vec<_>>>()?;
    let output = VectorOutput {
        schema_version: VECTOR_SCHEMA,
        profile: PROFILE,
        case_count: cases.len(),
        cases,
        limitations: corpus.limitations,
    };
    let stdout = io::stdout();
    let mut lock = stdout.lock();
    serde_json::to_writer(&mut lock, &output)?;
    lock.write_all(b"\n")?;
    Ok(())
}
