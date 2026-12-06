use super::{NativeOperationFailure, same_file};
use ion_client_engine::{
    MAX_PROVIDER_DOCUMENT_BYTES, ProviderManifestSnapshot, verify_provider_manifest,
    verify_remote_provider_manifest_selection,
};
use serde::{Deserialize, Serialize};
use sha2::{Digest as _, Sha256};
use std::fs::{self, Metadata, OpenOptions};
use std::io::Read;
use std::path::Path;
use zeroize::Zeroizing;

const DISCLOSURE_SCHEMA: &str = "ion.community-client-disclosure@0.1-dev";
const DISCLOSURE_STATUS: &str = "synthetic_pre_enrolment_disclosure_only";
const DISCLOSURE_DIGEST_DOMAIN: &[u8] = b"ion:community-client-disclosure:v0\0";
const PROVIDER_COMPARISON_SCHEMA: &str = "ion.provider-comparison@0.1-dev";
const PROVIDER_COMPARISON_STATUS: &str = "local_signed_claim_comparison_only";
const PROVIDER_COMPARISON_DIGEST_DOMAIN: &[u8] = b"ion:provider-comparison:v0\0";
const PROVIDER_COMPARISON_AUTHORITY: &str = "none";
const PROVIDER_COMPARISON_RECOMMENDATION: &str = "none";
const MAX_COMMUNITY_RULE_BYTES: usize = 64 * 1024;
const PILOT_PROFILE_BYTES: &[u8] =
    include_bytes!("../../../../docs/community-pilot/PILOT_PROFILE_0.1.md");
const PILOT_PROFILE_SHA256: &str =
    "5f257fc863b29929cbe3c2c61161ade9af0bd682347e6a9cbfe96101d99a203c";
const PILOT_PROFILE_BYTE_LENGTH: usize = 11_616;
const MANDATORY_DEVELOPMENT_WARNING: &str =
    "Development or founder-controlled namespace. Not Ion Democratic Community Profile conformant.";
const PROFILE_RELEASE: &str = "Ion Community Pilot Release 0.1";
const PROFILE_STATUS: &str = "construction_profile_synthetic_data_only";
const PROFILE_GATES: &str = "0/10";
const PROFILE_INSTRUMENT: &str = "missing";
const RULES_ADOPTION_STATUS: &str = "not_assessed_selected_draft_bytes_only";
const PARTICIPATION_ROLE: &str = "none_not_enrolled";
const PARTICIPATION_STATE: &str = "invitation_and_enrolment_held_unratified";
const PARTICIPATION_AUTHORITY: &str = "none";
const PROVIDER_EVIDENCE_STATUS: &str = "signed_provider_claim_not_truth_or_current_service";
const FUNDING_STATE: &str = "unassigned_blocks_enrolment";
const FUNDING_EVIDENCE_STATUS: &str = "signed_provider_disclosures_not_funding_truth";
const RETENTION_STATE: &str = "not_implemented_blocks_enrolment";
const RETENTION_EVIDENCE_STATUS: &str =
    "signed_provider_disclosures_not_elapsed_retention_or_deletion_proof";
const APPEAL_STATE: &str = "unassigned_blocks_enrolment";
const APPEAL_EVIDENCE_STATUS: &str =
    "provider_routes_are_claims_not_an_operated_human_appeal_process";
const FUNDING_PROVIDER_FIELDS: [&str; 4] = [
    "quota_or_pricing",
    "sponsorship_terms",
    "billing_principal",
    "intermediary_fees",
];
const RETENTION_PROVIDER_FIELDS: [&str; 2] = ["retention", "retention_limits"];

const LIMITATIONS: [&str; 8] = [
    "selected_rule_bytes_are_not_adopted_rules_or_proof_of_community_association",
    "signed_provider_manifests_attribute_claims_but_do_not_prove_truth_or_current_service",
    "two_distinct_provider_keys_do_not_prove_distinct_operators_accounts_or_failure_domains",
    "funding_retention_and_provider_appeal_fields_are_disclosures_not_operated_evidence",
    "human_appeal_reviewer_and_pilot_responsibilities_remain_unassigned",
    "invitation_bootstrap_and_participant_enrolment_remain_held_and_unauthorised",
    "selection_checksum_is_not_a_signature_bootstrap_identifier_or_authority",
    "local_multi_file_observation_is_not_an_atomic_or_authentic_community_package",
];

const PROVIDER_COMPARISON_FIELDS: [&str; 35] = [
    "manifestVersion",
    "previousManifestId",
    "protocol",
    "transportStatus",
    "providerId",
    "manifestId",
    "operatorLabel",
    "operatorIdentity",
    "endpoint",
    "endpoints",
    "providerPublicKeyHex",
    "jurisdictions",
    "contentPolicies",
    "storageImplementation",
    "retention",
    "retentionLimits",
    "quotaOrPricing",
    "sponsorshipTerms",
    "billingPrincipal",
    "intermediaryFees",
    "moderationPolicyReferences",
    "classifierReferences",
    "appealRoutes",
    "custodyGuarantees",
    "availabilityAuditReferences",
    "operatorDisclosures",
    "capabilities",
    "supportedProtocolVersions",
    "supportedProfiles",
    "dependencies",
    "upstreamDependencies",
    "exitExportRoute",
    "exitAndMigrationProcess",
    "quotas",
    "authoredEventBoundary",
];

const PROVIDER_COMPARISON_LIMITATIONS: [&str; 8] = [
    "signed_provider_claims_are_not_truth_or_current_service",
    "same_and_different_are_descriptive_not_quality_scores",
    "no_provider_is_selected_ranked_recommended_or_endorsed",
    "distinct_keys_do_not_prove_organisational_independence",
    "local_file_comparison_made_no_network_request",
    "availability_references_are_claims_not_measured_history",
    "exit_and_migration_fields_are_claims_not_a_tested_exit",
    "unsigned_comparison_digest_is_not_authority_or_a_bootstrap_identifier",
];

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct CommunityDisclosureSnapshot {
    schema: &'static str,
    status: &'static str,
    selection_sha256: String,
    pilot_profile: PilotProfileDisclosure,
    community_rules: CommunityRulesDisclosure,
    participation: ParticipationDisclosure,
    providers: Vec<CommunityProviderDisclosure>,
    provider_relationship: &'static str,
    funding: FundingDisclosure,
    retention: RetentionDisclosure,
    appeal: AppealDisclosure,
    limitations: Vec<&'static str>,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct ProviderComparisonSnapshot {
    schema: &'static str,
    status: &'static str,
    authority: &'static str,
    recommendation: &'static str,
    comparison_sha256: String,
    provider_relationship: &'static str,
    network_checked: bool,
    providers: Vec<ComparedProvider>,
    comparison: Vec<ProviderComparisonField>,
    limitations: Vec<&'static str>,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
struct ComparedProvider {
    side: &'static str,
    manifest_sha256: String,
    manifest_byte_length: usize,
    signed_claim: ProviderManifestSnapshot,
    evidence_status: &'static str,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
struct ProviderComparisonField {
    field: &'static str,
    result: &'static str,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
struct PilotProfileDisclosure {
    release: &'static str,
    sha256: String,
    byte_length: usize,
    status: &'static str,
    participant_enrolment_authorised: bool,
    formal_core_gates_passed: &'static str,
    pilot_instrument: &'static str,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
struct CommunityRulesDisclosure {
    sha256: String,
    byte_length: usize,
    text: String,
    adoption_status: &'static str,
    mandatory_development_warning_present: bool,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
struct ParticipationDisclosure {
    role: &'static str,
    state: &'static str,
    authority: &'static str,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
struct CommunityProviderDisclosure {
    draft_role: &'static str,
    manifest_sha256: String,
    manifest_byte_length: usize,
    signed_claim: ProviderManifestSnapshot,
    evidence_status: &'static str,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
struct FundingDisclosure {
    pilot_state: &'static str,
    provider_fields: [&'static str; 4],
    evidence_status: &'static str,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
struct RetentionDisclosure {
    pilot_state: &'static str,
    provider_fields: [&'static str; 2],
    evidence_status: &'static str,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
struct AppealDisclosure {
    human_route_state: &'static str,
    provider_field: &'static str,
    evidence_status: &'static str,
}

#[derive(Deserialize)]
struct ManifestEndpointEnvelope {
    body: ManifestEndpointBody,
}

#[derive(Deserialize)]
struct ManifestEndpointBody {
    endpoint: String,
}

struct VerifiedManifestInput {
    bytes: Zeroizing<Vec<u8>>,
    metadata: Metadata,
    sha256: String,
    snapshot: ProviderManifestSnapshot,
}

fn fail(code: &'static str) -> NativeOperationFailure {
    NativeOperationFailure::new(code)
}

fn lower_hex(bytes: &[u8]) -> String {
    let mut output = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        use std::fmt::Write as _;
        let _ = write!(output, "{byte:02x}");
    }
    output
}

fn sha256(bytes: &[u8]) -> String {
    lower_hex(&Sha256::digest(bytes))
}

#[cfg(unix)]
fn single_link(metadata: &Metadata) -> bool {
    use std::os::unix::fs::MetadataExt;
    metadata.nlink() == 1
}

#[cfg(not(unix))]
fn single_link(_: &Metadata) -> bool {
    false
}

#[cfg(unix)]
fn stable_metadata(left: &Metadata, right: &Metadata) -> bool {
    use std::os::unix::fs::MetadataExt;
    left.is_file()
        && right.is_file()
        && left.dev() == right.dev()
        && left.ino() == right.ino()
        && left.nlink() == 1
        && right.nlink() == 1
        && left.len() == right.len()
        && left.mtime() == right.mtime()
        && left.mtime_nsec() == right.mtime_nsec()
        && left.ctime() == right.ctime()
        && left.ctime_nsec() == right.ctime_nsec()
}

#[cfg(not(unix))]
fn stable_metadata(left: &Metadata, right: &Metadata) -> bool {
    left.is_file()
        && right.is_file()
        && same_file(left, right)
        && left.len() == right.len()
        && left.modified().ok().is_some()
        && left.modified().ok() == right.modified().ok()
}

fn checked_public_metadata(
    path: &Path,
    maximum: usize,
) -> Result<Metadata, NativeOperationFailure> {
    if !path.is_absolute() {
        return Err(fail("community_disclosure_input_rejected"));
    }
    let metadata =
        fs::symlink_metadata(path).map_err(|_| fail("community_disclosure_input_rejected"))?;
    if metadata.file_type().is_symlink()
        || !metadata.is_file()
        || !single_link(&metadata)
        || metadata.len() == 0
        || metadata.len() > maximum as u64
    {
        return Err(fail("community_disclosure_input_rejected"));
    }
    Ok(metadata)
}

fn read_public_input_once(
    path: &Path,
    maximum: usize,
) -> Result<(Zeroizing<Vec<u8>>, Metadata), NativeOperationFailure> {
    let before = checked_public_metadata(path, maximum)?;
    let mut options = OpenOptions::new();
    options.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.custom_flags(libc::O_NOFOLLOW);
    }
    let mut file = options
        .open(path)
        .map_err(|_| fail("community_disclosure_input_rejected"))?;
    let opened = file
        .metadata()
        .map_err(|_| fail("community_disclosure_input_rejected"))?;
    if !stable_metadata(&before, &opened) {
        return Err(fail("community_disclosure_input_rejected"));
    }

    let capacity = usize::try_from(opened.len())
        .ok()
        .filter(|value| *value <= maximum)
        .ok_or_else(|| fail("community_disclosure_input_rejected"))?;
    let mut bytes = Zeroizing::new(Vec::with_capacity(capacity));
    (&mut file)
        .take((maximum as u64).saturating_add(1))
        .read_to_end(&mut bytes)
        .map_err(|_| fail("community_disclosure_input_rejected"))?;
    let opened_after = file
        .metadata()
        .map_err(|_| fail("community_disclosure_input_rejected"))?;
    let after = checked_public_metadata(path, maximum)?;
    if bytes.len() != capacity
        || !stable_metadata(&opened, &opened_after)
        || !stable_metadata(&opened_after, &after)
    {
        return Err(fail("community_disclosure_input_rejected"));
    }
    Ok((bytes, after))
}

fn read_public_input(
    path: &Path,
    maximum: usize,
) -> Result<(Zeroizing<Vec<u8>>, Metadata), NativeOperationFailure> {
    let (bytes, metadata) = read_public_input_once(path, maximum)?;
    let first_sha256 = sha256(&bytes);
    let (second_bytes, second_metadata) = read_public_input_once(path, maximum)?;
    if !stable_metadata(&metadata, &second_metadata)
        || first_sha256 != sha256(&second_bytes)
        || bytes.as_slice() != second_bytes.as_slice()
    {
        return Err(fail("community_disclosure_input_rejected"));
    }
    Ok((bytes, metadata))
}

fn canonical_loopback_endpoint(value: &str) -> Option<String> {
    let (prefix, port_text) = value
        .strip_prefix("http://127.0.0.1:")
        .map(|port| ("http://127.0.0.1:", port))
        .or_else(|| {
            value
                .strip_prefix("http://[::1]:")
                .map(|port| ("http://[::1]:", port))
        })?;
    let port = port_text.parse::<u16>().ok().filter(|port| *port != 0)?;
    if port.to_string() != port_text {
        return None;
    }
    Some(format!("{prefix}{port}"))
}

fn unsafe_display_character(value: char, allow_layout: bool) -> bool {
    (value.is_control() && !(allow_layout && matches!(value, '\n' | '\r' | '\t')))
        || matches!(
            value,
            '\u{061c}'
                | '\u{200e}'
                | '\u{200f}'
                | '\u{202a}'..='\u{202e}'
                | '\u{2066}'..='\u{2069}'
        )
}

fn safe_display_text(value: &str, allow_layout: bool) -> bool {
    !value
        .chars()
        .any(|character| unsafe_display_character(character, allow_layout))
}

fn safe_provider_value(value: &serde_json::Value) -> bool {
    match value {
        serde_json::Value::String(value) => safe_display_text(value, false),
        serde_json::Value::Array(values) => values.iter().all(safe_provider_value),
        serde_json::Value::Object(values) => values.values().all(safe_provider_value),
        _ => true,
    }
}

fn verify_manifest_input(path: &Path) -> Result<VerifiedManifestInput, NativeOperationFailure> {
    let (bytes, metadata) = read_public_input(path, MAX_PROVIDER_DOCUMENT_BYTES)?;
    let endpoint = serde_json::from_slice::<ManifestEndpointEnvelope>(&bytes)
        .map_err(|_| fail("community_disclosure_provider_rejected"))?
        .body
        .endpoint;
    let canonical_endpoint = canonical_loopback_endpoint(&endpoint)
        .filter(|canonical| canonical == &endpoint)
        .ok_or_else(|| fail("community_disclosure_provider_rejected"))?;
    let verified = verify_provider_manifest(&bytes, &canonical_endpoint)
        .map_err(|_| fail("community_disclosure_provider_rejected"))?;
    let display_value = serde_json::to_value(verified.snapshot())
        .map_err(|_| fail("community_disclosure_provider_rejected"))?;
    if !verified.supports_capabilities(&["relay", "serving"])
        || !safe_provider_value(&display_value)
    {
        return Err(fail("community_disclosure_provider_rejected"));
    }
    Ok(VerifiedManifestInput {
        sha256: sha256(&bytes),
        snapshot: verified.snapshot().clone(),
        bytes,
        metadata,
    })
}

fn verify_comparison_manifest_input(
    path: &Path,
) -> Result<VerifiedManifestInput, NativeOperationFailure> {
    let (bytes, metadata) = read_public_input(path, MAX_PROVIDER_DOCUMENT_BYTES)
        .map_err(|_| fail("provider_comparison_input_rejected"))?;
    let endpoint = serde_json::from_slice::<ManifestEndpointEnvelope>(&bytes)
        .map_err(|_| fail("provider_comparison_manifest_rejected"))?
        .body
        .endpoint;
    let verified =
        if canonical_loopback_endpoint(&endpoint).as_deref() == Some(endpoint.as_str()) {
            verify_provider_manifest(&bytes, &endpoint)
        } else {
            verify_remote_provider_manifest_selection(&bytes)
        }
        .map_err(|_| fail("provider_comparison_manifest_rejected"))?;
    let display_value = serde_json::to_value(verified.snapshot())
        .map_err(|_| fail("provider_comparison_manifest_rejected"))?;
    if !safe_provider_value(&display_value) {
        return Err(fail("provider_comparison_manifest_rejected"));
    }
    Ok(VerifiedManifestInput {
        sha256: sha256(&bytes),
        snapshot: verified.snapshot().clone(),
        bytes,
        metadata,
    })
}

fn bind_material(hasher: &mut Sha256, label: &[u8], bytes: &[u8]) {
    hasher.update((label.len() as u64).to_be_bytes());
    hasher.update(label);
    hasher.update((bytes.len() as u64).to_be_bytes());
    hasher.update(bytes);
}

fn selection_sha256(
    rules: &[u8],
    primary_manifest: &[u8],
    secondary_manifest: &[u8],
    provider_relationship: &str,
) -> String {
    let mut hasher = Sha256::new();
    hasher.update(DISCLOSURE_DIGEST_DOMAIN);
    for (label, value) in [
        (b"schema".as_slice(), DISCLOSURE_SCHEMA.as_bytes()),
        (b"status".as_slice(), DISCLOSURE_STATUS.as_bytes()),
        (b"profile-release".as_slice(), PROFILE_RELEASE.as_bytes()),
        (b"profile-status".as_slice(), PROFILE_STATUS.as_bytes()),
        (
            b"profile-enrolment-authorised".as_slice(),
            b"false".as_slice(),
        ),
        (b"profile-gates".as_slice(), PROFILE_GATES.as_bytes()),
        (
            b"profile-instrument".as_slice(),
            PROFILE_INSTRUMENT.as_bytes(),
        ),
        (
            b"rules-adoption-status".as_slice(),
            RULES_ADOPTION_STATUS.as_bytes(),
        ),
        (
            b"rules-warning".as_slice(),
            MANDATORY_DEVELOPMENT_WARNING.as_bytes(),
        ),
        (b"rules-warning-present".as_slice(), b"true".as_slice()),
        (
            b"participation-role".as_slice(),
            PARTICIPATION_ROLE.as_bytes(),
        ),
        (
            b"participation-state".as_slice(),
            PARTICIPATION_STATE.as_bytes(),
        ),
        (
            b"participation-authority".as_slice(),
            PARTICIPATION_AUTHORITY.as_bytes(),
        ),
        (
            b"provider-order".as_slice(),
            b"primary,secondary".as_slice(),
        ),
        (b"provider-count".as_slice(), b"2".as_slice()),
        (b"primary-provider-role".as_slice(), b"primary".as_slice()),
        (
            b"secondary-provider-role".as_slice(),
            b"secondary".as_slice(),
        ),
        (
            b"provider-evidence-status".as_slice(),
            PROVIDER_EVIDENCE_STATUS.as_bytes(),
        ),
        (
            b"provider-relationship".as_slice(),
            provider_relationship.as_bytes(),
        ),
        (b"funding-state".as_slice(), FUNDING_STATE.as_bytes()),
        (
            b"funding-evidence-status".as_slice(),
            FUNDING_EVIDENCE_STATUS.as_bytes(),
        ),
        (b"retention-state".as_slice(), RETENTION_STATE.as_bytes()),
        (
            b"retention-evidence-status".as_slice(),
            RETENTION_EVIDENCE_STATUS.as_bytes(),
        ),
        (b"appeal-state".as_slice(), APPEAL_STATE.as_bytes()),
        (
            b"appeal-provider-field".as_slice(),
            b"appeal_routes".as_slice(),
        ),
        (
            b"appeal-evidence-status".as_slice(),
            APPEAL_EVIDENCE_STATUS.as_bytes(),
        ),
    ] {
        bind_material(&mut hasher, label, value);
    }
    for field in FUNDING_PROVIDER_FIELDS {
        bind_material(&mut hasher, b"funding-provider-field", field.as_bytes());
    }
    for field in RETENTION_PROVIDER_FIELDS {
        bind_material(&mut hasher, b"retention-provider-field", field.as_bytes());
    }
    for limitation in LIMITATIONS {
        bind_material(&mut hasher, b"limitation", limitation.as_bytes());
    }
    bind_material(&mut hasher, b"pilot-profile", PILOT_PROFILE_BYTES);
    bind_material(&mut hasher, b"community-rules", rules);
    bind_material(&mut hasher, b"primary-provider-manifest", primary_manifest);
    bind_material(
        &mut hasher,
        b"secondary-provider-manifest",
        secondary_manifest,
    );
    lower_hex(&hasher.finalize())
}

fn provider_comparison_sha256(
    left_manifest: &[u8],
    right_manifest: &[u8],
    provider_relationship: &str,
) -> String {
    let mut hasher = Sha256::new();
    hasher.update(PROVIDER_COMPARISON_DIGEST_DOMAIN);
    for (label, value) in [
        (b"schema".as_slice(), PROVIDER_COMPARISON_SCHEMA.as_bytes()),
        (b"status".as_slice(), PROVIDER_COMPARISON_STATUS.as_bytes()),
        (
            b"authority".as_slice(),
            PROVIDER_COMPARISON_AUTHORITY.as_bytes(),
        ),
        (
            b"recommendation".as_slice(),
            PROVIDER_COMPARISON_RECOMMENDATION.as_bytes(),
        ),
        (
            b"provider-relationship".as_slice(),
            provider_relationship.as_bytes(),
        ),
        (b"network-checked".as_slice(), b"false".as_slice()),
    ] {
        bind_material(&mut hasher, label, value);
    }
    for field in PROVIDER_COMPARISON_FIELDS {
        bind_material(&mut hasher, b"comparison-field", field.as_bytes());
    }
    for limitation in PROVIDER_COMPARISON_LIMITATIONS {
        bind_material(&mut hasher, b"limitation", limitation.as_bytes());
    }
    bind_material(&mut hasher, b"left-provider-manifest", left_manifest);
    bind_material(&mut hasher, b"right-provider-manifest", right_manifest);
    lower_hex(&hasher.finalize())
}

pub(crate) fn inspect_provider_comparison_inner(
    left_manifest_path: &Path,
    right_manifest_path: &Path,
) -> Result<ProviderComparisonSnapshot, NativeOperationFailure> {
    let left = verify_comparison_manifest_input(left_manifest_path)?;
    let right = verify_comparison_manifest_input(right_manifest_path)?;
    if same_file(&left.metadata, &right.metadata)
        || left.snapshot.provider_id == right.snapshot.provider_id
        || left.snapshot.manifest_id == right.snapshot.manifest_id
        || left.snapshot.provider_public_key_hex == right.snapshot.provider_public_key_hex
        || left.snapshot.endpoint == right.snapshot.endpoint
    {
        return Err(fail("provider_comparison_collision"));
    }

    let provider_relationship =
        if left.snapshot.operator_identity == right.snapshot.operator_identity {
            "same_operator_declared"
        } else {
            "independence_unverified"
        };
    let comparison_sha256 =
        provider_comparison_sha256(&left.bytes, &right.bytes, provider_relationship);
    let left_value = serde_json::to_value(&left.snapshot)
        .map_err(|_| fail("provider_comparison_manifest_rejected"))?;
    let right_value = serde_json::to_value(&right.snapshot)
        .map_err(|_| fail("provider_comparison_manifest_rejected"))?;
    let comparison = PROVIDER_COMPARISON_FIELDS
        .iter()
        .map(|field| {
            let left_field = left_value
                .get(field)
                .ok_or_else(|| fail("provider_comparison_manifest_rejected"))?;
            let right_field = right_value
                .get(field)
                .ok_or_else(|| fail("provider_comparison_manifest_rejected"))?;
            Ok(ProviderComparisonField {
                field,
                result: if left_field == right_field {
                    "same"
                } else {
                    "different"
                },
            })
        })
        .collect::<Result<Vec<_>, NativeOperationFailure>>()?;

    Ok(ProviderComparisonSnapshot {
        schema: PROVIDER_COMPARISON_SCHEMA,
        status: PROVIDER_COMPARISON_STATUS,
        authority: PROVIDER_COMPARISON_AUTHORITY,
        recommendation: PROVIDER_COMPARISON_RECOMMENDATION,
        comparison_sha256,
        provider_relationship,
        network_checked: false,
        providers: vec![
            ComparedProvider {
                side: "left",
                manifest_sha256: left.sha256,
                manifest_byte_length: left.bytes.len(),
                signed_claim: left.snapshot,
                evidence_status: PROVIDER_EVIDENCE_STATUS,
            },
            ComparedProvider {
                side: "right",
                manifest_sha256: right.sha256,
                manifest_byte_length: right.bytes.len(),
                signed_claim: right.snapshot,
                evidence_status: PROVIDER_EVIDENCE_STATUS,
            },
        ],
        comparison,
        limitations: PROVIDER_COMPARISON_LIMITATIONS.to_vec(),
    })
}

pub(crate) fn inspect_community_disclosure_inner(
    rules_path: &Path,
    primary_manifest_path: &Path,
    secondary_manifest_path: &Path,
) -> Result<CommunityDisclosureSnapshot, NativeOperationFailure> {
    let profile_sha256 = sha256(PILOT_PROFILE_BYTES);
    let profile_text = std::str::from_utf8(PILOT_PROFILE_BYTES)
        .map_err(|_| fail("community_disclosure_profile_rejected"))?;
    if PILOT_PROFILE_BYTES.len() != PILOT_PROFILE_BYTE_LENGTH
        || profile_sha256 != PILOT_PROFILE_SHA256
        || [
            "- **Status:** Construction profile; synthetic data only",
            "- **Participant enrolment authorised:** **No**",
            "- **Formal Core Gates passed:** `0/10`",
            "- **Pilot instrument:** None; the venue-specific instrument remains unexecuted",
            "Current reference hosts report retention enforcement as `not_implemented`;",
            "following funders are **unassigned and block enrolment**:",
            "distinct appeal reviewer.",
        ]
        .iter()
        .any(|expected| !profile_text.contains(expected))
    {
        return Err(fail("community_disclosure_profile_rejected"));
    }

    let (rules_bytes, rules_metadata) = read_public_input(rules_path, MAX_COMMUNITY_RULE_BYTES)?;
    let rules_text = std::str::from_utf8(&rules_bytes)
        .map_err(|_| fail("community_disclosure_rules_rejected"))?;
    if !safe_display_text(rules_text, true) || !rules_text.contains(MANDATORY_DEVELOPMENT_WARNING) {
        return Err(fail("community_disclosure_rules_rejected"));
    }

    let primary = verify_manifest_input(primary_manifest_path)?;
    let secondary = verify_manifest_input(secondary_manifest_path)?;
    if same_file(&rules_metadata, &primary.metadata)
        || same_file(&rules_metadata, &secondary.metadata)
        || same_file(&primary.metadata, &secondary.metadata)
        || primary.snapshot.provider_id == secondary.snapshot.provider_id
        || primary.snapshot.manifest_id == secondary.snapshot.manifest_id
        || primary.snapshot.provider_public_key_hex == secondary.snapshot.provider_public_key_hex
        || primary.snapshot.endpoint == secondary.snapshot.endpoint
    {
        return Err(fail("community_disclosure_provider_collision"));
    }

    let provider_relationship = if primary.snapshot.operator_identity
        == secondary.snapshot.operator_identity
        || primary.snapshot.billing_principal == secondary.snapshot.billing_principal
    {
        "same_operator_declared"
    } else {
        "independence_unverified"
    };
    let selection_sha256 = selection_sha256(
        &rules_bytes,
        &primary.bytes,
        &secondary.bytes,
        provider_relationship,
    );

    Ok(CommunityDisclosureSnapshot {
        schema: DISCLOSURE_SCHEMA,
        status: DISCLOSURE_STATUS,
        selection_sha256,
        pilot_profile: PilotProfileDisclosure {
            release: PROFILE_RELEASE,
            sha256: profile_sha256,
            byte_length: PILOT_PROFILE_BYTE_LENGTH,
            status: PROFILE_STATUS,
            participant_enrolment_authorised: false,
            formal_core_gates_passed: PROFILE_GATES,
            pilot_instrument: PROFILE_INSTRUMENT,
        },
        community_rules: CommunityRulesDisclosure {
            sha256: sha256(&rules_bytes),
            byte_length: rules_bytes.len(),
            text: rules_text.to_owned(),
            adoption_status: RULES_ADOPTION_STATUS,
            mandatory_development_warning_present: true,
        },
        participation: ParticipationDisclosure {
            role: PARTICIPATION_ROLE,
            state: PARTICIPATION_STATE,
            authority: PARTICIPATION_AUTHORITY,
        },
        providers: vec![
            CommunityProviderDisclosure {
                draft_role: "primary",
                manifest_sha256: primary.sha256,
                manifest_byte_length: primary.bytes.len(),
                signed_claim: primary.snapshot,
                evidence_status: PROVIDER_EVIDENCE_STATUS,
            },
            CommunityProviderDisclosure {
                draft_role: "secondary",
                manifest_sha256: secondary.sha256,
                manifest_byte_length: secondary.bytes.len(),
                signed_claim: secondary.snapshot,
                evidence_status: PROVIDER_EVIDENCE_STATUS,
            },
        ],
        provider_relationship,
        funding: FundingDisclosure {
            pilot_state: FUNDING_STATE,
            provider_fields: FUNDING_PROVIDER_FIELDS,
            evidence_status: FUNDING_EVIDENCE_STATUS,
        },
        retention: RetentionDisclosure {
            pilot_state: RETENTION_STATE,
            provider_fields: RETENTION_PROVIDER_FIELDS,
            evidence_status: RETENTION_EVIDENCE_STATUS,
        },
        appeal: AppealDisclosure {
            human_route_state: APPEAL_STATE,
            provider_field: "appeal_routes",
            evidence_status: APPEAL_EVIDENCE_STATUS,
        },
        limitations: LIMITATIONS.to_vec(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn community_disclosure_endpoint_and_display_text_checks_fail_closed() {
        assert_eq!(
            canonical_loopback_endpoint("http://127.0.0.1:8787").as_deref(),
            Some("http://127.0.0.1:8787")
        );
        assert_eq!(
            canonical_loopback_endpoint("http://[::1]:8787").as_deref(),
            Some("http://[::1]:8787")
        );
        for rejected in [
            "http://127.0.0.1:08787",
            "http://127.0.0.1:0",
            "http://127.0.0.1:8787/",
            "http://localhost:8787",
            "https://127.0.0.1:8787",
        ] {
            assert!(
                canonical_loopback_endpoint(rejected).is_none(),
                "{rejected}"
            );
        }
        assert!(safe_display_text("plain\npublic rules", true));
        assert!(!safe_display_text("hidden\u{202e}direction", true));
        assert!(!safe_display_text("hidden\u{0007}control", true));
        assert!(!safe_display_text("provider\nclaim", false));
    }
}
