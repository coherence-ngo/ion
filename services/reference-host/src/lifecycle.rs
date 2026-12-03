//! Provider-local custody lifecycle for explicit and recurring host passes.
//!
//! The caller must hold `App::write_lock` for the complete pass. This module
//! derives policy only from exact signed Core/custody/provider evidence. It
//! does not grant protocol authority, define Core time, or claim deletion
//! beyond this host's primary local blob and attribution.

use std::{
    collections::{BTreeMap, BTreeSet},
    env,
    fs::{self, File, OpenOptions},
    io::{self, Read, Write},
    os::unix::{
        ffi::OsStrExt,
        fs::{OpenOptionsExt, PermissionsExt},
    },
    path::{Path, PathBuf},
    process::Command,
    sync::{
        Arc, Condvar, Mutex,
        atomic::{AtomicU64, Ordering},
    },
    thread::{self, JoinHandle},
    time::{Duration, SystemTime, UNIX_EPOCH},
};

use ion_core::{
    Custody02ObjectKind, Custody02Reconstruction, DevNamespace02Evidence, DevNamespace03Evidence,
    Digest32, ProfileObjectReferenceKind, ProfileReferenceInspection, event_id_from_complete_bytes,
    inspect_profile_references, reconstruct_dev_namespace_0_2, reconstruct_dev_namespace_0_3,
};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use super::{
    App, BlobAttribution, CustodyServiceEvidence, MAX_BLOB_BYTES, MAX_BLOBS, MAX_EVENT_BYTES,
    MAX_EVENTS, MAX_SAFE_JSON_INTEGER, OwnedCustodyProviderEvidence, custody_reconstruction,
    merge_custody_provider_evidence, owned_custody_provider_evidence,
};

const CONTROL_SCHEMA: &str = "ion.provider-lifecycle-control@0.1";
const REPORT_SCHEMA: &str = "ion.provider-lifecycle-report@0.1";
const STATE_SCHEMA: &str = "ion.provider-lifecycle-state@0.1";
const JOURNAL_SCHEMA: &str = "ion.provider-lifecycle-journal@0.1";
const JOURNAL_ID_DOMAIN: &[u8] = b"ion:provider-lifecycle-journal:id:v0\0";
const CONTROL_PATH: &str = "ops/lifecycle.json";
const STATE_PATH: &str = "ops/lifecycle-state.json";
const REPORT_PATH: &str = "ops/lifecycle-report.json";
const JOURNAL_PATH: &str = "ops/lifecycle-journal.json";
const MINIMUM_INTERVAL_MS: u64 = 60_000;
const MAXIMUM_INTERVAL_MS: u64 = 30 * 24 * 60 * 60 * 1_000;
const MAXIMUM_CORE_EVENTS: usize = 1_024;
const MAXIMUM_CORE_BYTES: usize = 16 * 1024 * 1024;
const MAXIMUM_CUSTODY_EVENTS: usize = 256;
const MAXIMUM_CUSTODY_BYTES: usize = 2 * 1024 * 1024;
const MAXIMUM_PROVIDER_BINDINGS: usize = 32;
const MAXIMUM_EVENT_SCAN_ENTRIES: usize = MAX_EVENTS * (MAXIMUM_PROVIDER_BINDINGS + 4);
const MAXIMUM_CONTROL_BYTES: usize = 65_536;
const MAXIMUM_STATE_BYTES: usize = 4 * 1024 * 1024;
// Exact maximal canonical state: 58-byte empty envelope, 260 bytes per
// closed object at the safe-integer/digest maxima, and one comma per gap.
const _: () = assert!(MAXIMUM_STATE_BYTES >= 58 + MAX_BLOBS * 260 + (MAX_BLOBS - 1));
const MAXIMUM_ATTRIBUTION_BYTES: usize = 65_536;
const MAXIMUM_JOURNAL_BYTES: usize = (MAX_BLOB_BYTES + MAXIMUM_ATTRIBUTION_BYTES) * 2 + 65_536;
const MAXIMUM_TEMP_SCAN_ENTRIES: usize = 25_000;
const LIMITATIONS: [&str; 4] = [
    "local_primary_copy_only",
    "provider_clock_not_core_time",
    "self_check_not_custody_audit",
    "no_backup_or_universal_deletion_proof",
];
static TEMP_COUNTER: AtomicU64 = AtomicU64::new(0);

#[derive(Clone, Copy, Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
enum LifecycleMode {
    Disabled,
    DryRun,
    Enforced,
}

impl LifecycleMode {
    fn as_str(self) -> &'static str {
        match self {
            Self::Disabled => "disabled",
            Self::DryRun => "dry_run",
            Self::Enforced => "enforced",
        }
    }
}

#[derive(Clone, Copy, Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
enum CheckResult {
    Passed,
    Failed,
    Purged,
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct LifecycleControl {
    schema: String,
    mode: LifecycleMode,
    check_interval_ms: u64,
    purge_grace_ms: u64,
}

#[derive(Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct LifecycleStateObject {
    blob_digest: String,
    last_complete_check_ms: u64,
    last_complete_check_result: CheckResult,
    controlling_receipt_event_id: String,
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct LifecycleState {
    schema: String,
    objects: Vec<LifecycleStateObject>,
}

#[derive(Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct LifecycleJournalFile {
    relative_path: String,
    bytes_hex: String,
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct LifecycleJournal {
    schema: String,
    transaction_id: String,
    provider_id: String,
    manifest_id: String,
    blob_digest: String,
    controlling_receipt_event_id: String,
    files: Vec<LifecycleJournalFile>,
}

#[derive(Serialize)]
struct LifecycleReport<'a> {
    schema: &'static str,
    provider_id: &'a str,
    manifest_id: &'a str,
    mode: LifecycleMode,
    observed_at_ms: u64,
    managed: usize,
    checked: usize,
    integrity_failed: usize,
    purge_eligible: usize,
    purged: usize,
    control_status: &'static str,
    recovery_status: &'static str,
    limitations: [&'static str; 4],
}

#[derive(Clone, Copy)]
pub(super) struct LifecyclePassEvidence {
    pub(super) mode: &'static str,
    pub(super) managed: usize,
    pub(super) checked: usize,
    pub(super) integrity_failed: usize,
    pub(super) purge_eligible: usize,
    pub(super) purged: usize,
    pub(super) control_status: &'static str,
    pub(super) recovery_status: &'static str,
}

pub(super) struct LifecycleScheduler {
    stop: Arc<(Mutex<bool>, Condvar)>,
    thread: Option<JoinHandle<()>>,
}

struct ManagedObject {
    blob_id: String,
    byte_length: u64,
    retention_end_ms: u64,
    controlling_receipt_event_id: String,
}

struct ExactManagedBytes {
    blob_bytes: Vec<u8>,
    attribution_bytes: Option<Vec<u8>>,
    blob_path: PathBuf,
    attribution_path: PathBuf,
}

struct ExactEvents {
    core: BTreeMap<Digest32, Vec<u8>>,
    custody: BTreeMap<Digest32, Vec<u8>>,
    custody_inspections: BTreeMap<Digest32, ProfileReferenceInspection>,
}

fn invalid_data(message: impl Into<String>) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, message.into())
}

fn safe_digest(value: &str) -> bool {
    value.len() == 64
        && value
            .bytes()
            .all(|byte| byte.is_ascii_hexdigit() && !byte.is_ascii_uppercase())
}

fn deterministic_json<T>(value: &T) -> Result<Vec<u8>, String>
where
    T: Serialize,
{
    serde_json::to_vec(value)
        .map_err(|_| "lifecycle deterministic JSON serialization failed".into())
}

fn read_regular_file(path: &Path, maximum: usize, label: &str) -> io::Result<Vec<u8>> {
    let metadata = fs::symlink_metadata(path)?;
    if !metadata.file_type().is_file() || metadata.len() == 0 || metadata.len() > maximum as u64 {
        return Err(invalid_data(format!(
            "{label}: bounded regular file required"
        )));
    }
    let file = File::open(path)?;
    let mut bytes = Vec::with_capacity(metadata.len() as usize);
    file.take(maximum as u64 + 1).read_to_end(&mut bytes)?;
    if bytes.len() != metadata.len() as usize || bytes.len() > maximum {
        return Err(invalid_data(format!(
            "{label}: file changed during its complete read"
        )));
    }
    Ok(bytes)
}

fn parse_deterministic<T>(bytes: &[u8], label: &str) -> Result<T, String>
where
    T: for<'de> Deserialize<'de> + Serialize,
{
    let value: T = serde_json::from_slice(bytes).map_err(|_| format!("{label}: invalid JSON"))?;
    if deterministic_json(&value)? != bytes {
        return Err(format!(
            "{label}: duplicate members, whitespace, or non-deterministic encoding"
        ));
    }
    Ok(value)
}

pub(super) fn journal_present(root: &Path) -> io::Result<bool> {
    match fs::symlink_metadata(root.join(JOURNAL_PATH)) {
        Ok(_) => Ok(true),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(false),
        Err(error) => Err(error),
    }
}

fn path_present(path: &Path) -> Result<bool, String> {
    match fs::symlink_metadata(path) {
        Ok(_) => Ok(true),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(false),
        Err(_) => Err("lifecycle target metadata is unavailable".into()),
    }
}

fn sync_directory(path: &Path) -> io::Result<()> {
    File::open(path)?.sync_all()
}

fn temporary_nonce() -> String {
    let counter = TEMP_COUNTER.fetch_add(1, Ordering::SeqCst);
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_nanos();
    let mut hasher = Sha256::new();
    hasher.update(std::process::id().to_be_bytes());
    hasher.update(counter.to_be_bytes());
    hasher.update(nanos.to_be_bytes());
    hex::encode(&hasher.finalize()[..8])
}

fn atomic_private_write(path: &Path, bytes: &[u8]) -> io::Result<()> {
    let directory = path.parent().ok_or_else(|| {
        io::Error::new(io::ErrorKind::InvalidInput, "lifecycle path has no parent")
    })?;
    fs::create_dir_all(directory)?;
    let mut last_collision = None;
    for _ in 0..32 {
        let temporary = directory.join(format!(
            ".lifecycle.{}.{}.tmp",
            std::process::id(),
            temporary_nonce()
        ));
        let opened = OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&temporary);
        let mut file = match opened {
            Ok(file) => file,
            Err(error) if error.kind() == io::ErrorKind::AlreadyExists => {
                last_collision = Some(error);
                continue;
            }
            Err(error) => return Err(error),
        };
        let result = (|| -> io::Result<()> {
            file.write_all(bytes)?;
            file.sync_all()?;
            drop(file);
            fs::rename(&temporary, path)?;
            let mut permissions = fs::metadata(path)?.permissions();
            permissions.set_mode(0o600);
            fs::set_permissions(path, permissions)?;
            sync_directory(directory)
        })();
        if result.is_err() {
            let _ = fs::remove_file(&temporary);
        }
        return result;
    }
    Err(last_collision.unwrap_or_else(|| io::Error::other("lifecycle temporary allocation failed")))
}

pub(super) fn observed_at_from_env() -> io::Result<Option<u64>> {
    let value = match env::var("ION_REFERENCE_LIFECYCLE_OBSERVED_AT_MS") {
        Ok(value) => value,
        Err(env::VarError::NotPresent) => return Ok(None),
        Err(env::VarError::NotUnicode(_)) => {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "ION_REFERENCE_LIFECYCLE_OBSERVED_AT_MS must be canonical unsigned decimal text",
            ));
        }
    };
    let canonical = value == "0"
        || (!value.starts_with('0')
            && !value.is_empty()
            && value.bytes().all(|byte| byte.is_ascii_digit()));
    let parsed = value.parse::<u64>().ok();
    if !canonical || parsed.is_none_or(|value| value as u128 > MAX_SAFE_JSON_INTEGER) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "ION_REFERENCE_LIFECYCLE_OBSERVED_AT_MS must be canonical bounded unsigned decimal text",
        ));
    }
    Ok(parsed)
}

pub(super) fn scheduler_enabled_from_env() -> io::Result<bool> {
    match env::var("ION_REFERENCE_LIFECYCLE_SCHEDULER") {
        Err(env::VarError::NotPresent) => Ok(false),
        Ok(value) if value == "disabled" => Ok(false),
        Ok(value) if value == "enabled" => Ok(true),
        Ok(_) | Err(env::VarError::NotUnicode(_)) => Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "ION_REFERENCE_LIFECYCLE_SCHEDULER must be enabled or disabled",
        )),
    }
}

pub(super) fn provider_observed_now_ms() -> Result<u64, String> {
    let observed = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(|_| "provider lifecycle clock is before the Unix epoch".to_owned())?
        .as_millis();
    if observed > MAX_SAFE_JSON_INTEGER {
        return Err("provider lifecycle clock exceeds the safe integer bound".into());
    }
    u64::try_from(observed).map_err(|_| "provider lifecycle clock conversion failed".into())
}

fn process_is_alive(pid: u32) -> bool {
    let pid_text = pid.to_string();
    match Command::new("/bin/kill").args(["-0", &pid_text]).status() {
        Ok(status) if status.success() => return true,
        Err(_) => return true,
        Ok(_) => {}
    }
    match Command::new("/bin/ps")
        .args(["-p", &pid_text, "-o", "pid="])
        .output()
    {
        Ok(output) => String::from_utf8(output.stdout)
            .ok()
            .is_none_or(|stdout| stdout.trim() == pid_text),
        Err(_) => true,
    }
}

fn lifecycle_temp_owner(name: &[u8]) -> Option<u32> {
    let text = std::str::from_utf8(name).ok()?;
    let body = text.strip_prefix(".lifecycle.")?.strip_suffix(".tmp")?;
    let mut fields = body.split('.');
    let pid = fields.next()?;
    let nonce = fields.next()?;
    if fields.next().is_some()
        || pid.is_empty()
        || pid.len() > 10
        || pid.starts_with('0')
        || !pid.bytes().all(|byte| byte.is_ascii_digit())
        || nonce.len() != 16
        || !nonce
            .bytes()
            .all(|byte| byte.is_ascii_hexdigit() && !byte.is_ascii_uppercase())
    {
        return None;
    }
    pid.parse::<u32>().ok().filter(|value| *value > 0)
}

fn collect_inactive_lifecycle_temps(directory: &Path, label: &str) -> Result<Vec<PathBuf>, String> {
    let mut removals = Vec::new();
    let mut entry_count = 0usize;
    for entry in
        fs::read_dir(directory).map_err(|_| format!("{label}: directory is unavailable"))?
    {
        entry_count += 1;
        if entry_count > MAXIMUM_TEMP_SCAN_ENTRIES {
            return Err(format!(
                "{label}: directory exceeds the lifecycle temporary-file scan bound"
            ));
        }
        let entry = entry.map_err(|_| format!("{label}: directory enumeration failed"))?;
        let name = entry.file_name();
        let bytes = name.as_os_str().as_bytes();
        if !bytes.starts_with(b".lifecycle.") {
            continue;
        }
        let owner_pid = lifecycle_temp_owner(bytes)
            .ok_or_else(|| format!("{label}: malformed lifecycle temporary file"))?;
        let metadata = fs::symlink_metadata(entry.path())
            .map_err(|_| format!("{label}: lifecycle temporary metadata failed"))?;
        if !metadata.file_type().is_file() || metadata.len() > MAXIMUM_JOURNAL_BYTES as u64 {
            return Err(format!(
                "{label}: lifecycle temporary entry is not a bounded regular file"
            ));
        }
        if process_is_alive(owner_pid) {
            return Err(format!(
                "{label}: lifecycle temporary file has an active owner"
            ));
        }
        removals.push(entry.path());
    }
    Ok(removals)
}

fn cleanup_inactive_lifecycle_temps(root: &Path) -> Result<(), String> {
    let ops = root.join("ops");
    let blobs = root.join("blobs");
    let ops_temps = collect_inactive_lifecycle_temps(&ops, "provider operations directory")?;
    let blob_temps = collect_inactive_lifecycle_temps(&blobs, "provider blob directory")?;
    // Both directories are completely checked before the first unlink.
    for path in ops_temps.into_iter().chain(blob_temps) {
        fs::remove_file(path)
            .map_err(|_| "inactive lifecycle temporary removal failed".to_owned())?;
    }
    sync_directory(&ops).map_err(|_| "provider operations directory sync failed".to_owned())?;
    sync_directory(&blobs).map_err(|_| "provider blob directory sync failed".to_owned())?;
    Ok(())
}

fn fallback_control() -> LifecycleControl {
    LifecycleControl {
        schema: CONTROL_SCHEMA.into(),
        mode: LifecycleMode::Disabled,
        check_interval_ms: MINIMUM_INTERVAL_MS,
        purge_grace_ms: MINIMUM_INTERVAL_MS,
    }
}

fn validate_control(control: LifecycleControl) -> Result<LifecycleControl, String> {
    if control.schema != CONTROL_SCHEMA
        || !(MINIMUM_INTERVAL_MS..=MAXIMUM_INTERVAL_MS).contains(&control.check_interval_ms)
        || !(MINIMUM_INTERVAL_MS..=MAXIMUM_INTERVAL_MS).contains(&control.purge_grace_ms)
    {
        return Err("lifecycle control violates its closed schema".into());
    }
    Ok(control)
}

fn read_control(root: &Path) -> (LifecycleControl, &'static str) {
    match read_regular_file(
        &root.join(CONTROL_PATH),
        MAXIMUM_CONTROL_BYTES,
        "lifecycle control",
    ) {
        Ok(bytes) => match parse_deterministic::<LifecycleControl>(&bytes, "lifecycle control")
            .and_then(validate_control)
        {
            Ok(control) => (control, "valid"),
            Err(_) => (fallback_control(), "control_invalid"),
        },
        Err(error) if error.kind() == io::ErrorKind::NotFound => {
            (fallback_control(), "missing_disabled")
        }
        Err(_) => (fallback_control(), "control_invalid"),
    }
}

fn empty_state() -> LifecycleState {
    LifecycleState {
        schema: STATE_SCHEMA.into(),
        objects: Vec::new(),
    }
}

fn validate_state(state: LifecycleState) -> Result<LifecycleState, String> {
    if state.schema != STATE_SCHEMA || state.objects.len() > MAX_BLOBS {
        return Err("lifecycle state violates its closed schema".into());
    }
    let mut previous: Option<&str> = None;
    for object in &state.objects {
        if !safe_digest(&object.blob_digest)
            || !safe_digest(&object.controlling_receipt_event_id)
            || object.last_complete_check_ms as u128 > MAX_SAFE_JSON_INTEGER
            || previous.is_some_and(|prior| prior >= object.blob_digest.as_str())
        {
            return Err("lifecycle state object violates its closed schema".into());
        }
        previous = Some(&object.blob_digest);
    }
    Ok(state)
}

fn read_state(root: &Path) -> Result<LifecycleState, String> {
    match read_regular_file(
        &root.join(STATE_PATH),
        MAXIMUM_STATE_BYTES,
        "lifecycle state",
    ) {
        Ok(bytes) => validate_state(parse_deterministic(&bytes, "lifecycle state")?),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(empty_state()),
        Err(_) => Err("lifecycle state read failed".into()),
    }
}

fn state_from_map(
    objects: &BTreeMap<String, LifecycleStateObject>,
) -> Result<LifecycleState, String> {
    validate_state(LifecycleState {
        schema: STATE_SCHEMA.into(),
        objects: objects.values().cloned().collect(),
    })
}

fn write_state(
    root: &Path,
    objects: &BTreeMap<String, LifecycleStateObject>,
) -> Result<(), String> {
    let state = state_from_map(objects)?;
    let bytes = deterministic_json(&state)?;
    if bytes.len() > MAXIMUM_STATE_BYTES {
        return Err("lifecycle state exceeds its byte bound".into());
    }
    atomic_private_write(&root.join(STATE_PATH), &bytes)
        .map_err(|_| "lifecycle state write failed".to_owned())
}

fn validate_attribution_bytes(bytes: &[u8], blob_id: &str) -> Result<(), String> {
    let attribution: BlobAttribution = parse_deterministic(bytes, "managed blob attribution")?;
    if attribution.schema != "ion.provider-blob-attribution/0.1"
        || attribution.blob_digest != blob_id
        || (attribution.provider_admission_id != "open"
            && !safe_digest(&attribution.provider_admission_id))
    {
        return Err("managed blob attribution violates its closed schema".into());
    }
    Ok(())
}

fn exact_managed_bytes(
    root: &Path,
    blob_id: &str,
    expected_length: u64,
) -> Result<ExactManagedBytes, String> {
    let blob_path = root.join("blobs").join(blob_id);
    let attribution_path = root.join("blobs").join(format!("{blob_id}.meta.json"));
    let blob_bytes = read_regular_file(&blob_path, MAX_BLOB_BYTES, "managed blob")
        .map_err(|_| "managed blob read failed".to_owned())?;
    if blob_bytes.len() as u64 != expected_length
        || hex::encode(Sha256::digest(&blob_bytes)) != blob_id
    {
        return Err("managed blob bytes differ from signed custody evidence".into());
    }
    let attribution_bytes = match read_regular_file(
        &attribution_path,
        MAXIMUM_ATTRIBUTION_BYTES,
        "managed blob attribution",
    ) {
        Ok(bytes) => {
            validate_attribution_bytes(&bytes, blob_id)?;
            Some(bytes)
        }
        Err(error) if error.kind() == io::ErrorKind::NotFound => None,
        Err(_) => return Err("managed blob attribution read failed".into()),
    };
    Ok(ExactManagedBytes {
        blob_bytes,
        attribution_bytes,
        blob_path,
        attribution_path,
    })
}

fn journal_transaction_id(journal: &LifecycleJournal) -> String {
    let mut hasher = Sha256::new();
    hasher.update(JOURNAL_ID_DOMAIN);
    for value in [
        &journal.provider_id,
        &journal.manifest_id,
        &journal.blob_digest,
        &journal.controlling_receipt_event_id,
    ] {
        // Validation guarantees these decodes; an invalid value deliberately
        // produces an impossible transaction id that validation rejects.
        match hex::decode(value) {
            Ok(bytes) => hasher.update(bytes),
            Err(_) => hasher.update([]),
        }
    }
    for file in &journal.files {
        match hex::decode(&file.bytes_hex) {
            Ok(bytes) => hasher.update(bytes),
            Err(_) => hasher.update([]),
        }
    }
    hex::encode(hasher.finalize())
}

fn validate_journal(journal: LifecycleJournal) -> Result<LifecycleJournal, String> {
    if journal.schema != JOURNAL_SCHEMA
        || !safe_digest(&journal.transaction_id)
        || !safe_digest(&journal.provider_id)
        || !safe_digest(&journal.manifest_id)
        || !safe_digest(&journal.blob_digest)
        || !safe_digest(&journal.controlling_receipt_event_id)
        || !(1..=2).contains(&journal.files.len())
    {
        return Err("lifecycle journal violates its closed schema".into());
    }
    let expected_paths = [
        format!("blobs/{}", journal.blob_digest),
        format!("blobs/{}.meta.json", journal.blob_digest),
    ];
    for (index, file) in journal.files.iter().enumerate() {
        let maximum = if index == 0 {
            MAX_BLOB_BYTES
        } else {
            MAXIMUM_ATTRIBUTION_BYTES
        };
        if file.relative_path != expected_paths[index]
            || file.bytes_hex.is_empty()
            || file.bytes_hex.len() % 2 != 0
            || file.bytes_hex.len() > maximum * 2
            || !file
                .bytes_hex
                .bytes()
                .all(|byte| byte.is_ascii_hexdigit() && !byte.is_ascii_uppercase())
        {
            return Err("lifecycle journal path or preimage is outside the closed set".into());
        }
    }
    let blob_preimage = hex::decode(&journal.files[0].bytes_hex)
        .map_err(|_| "lifecycle journal blob preimage is invalid".to_owned())?;
    if hex::encode(Sha256::digest(&blob_preimage)) != journal.blob_digest {
        return Err("lifecycle journal blob preimage differs from its identifier".into());
    }
    if let Some(attribution) = journal.files.get(1) {
        let bytes = hex::decode(&attribution.bytes_hex)
            .map_err(|_| "lifecycle journal attribution preimage is invalid".to_owned())?;
        validate_attribution_bytes(&bytes, &journal.blob_digest)?;
    }
    if journal_transaction_id(&journal) != journal.transaction_id {
        return Err("lifecycle journal transaction identifier mismatch".into());
    }
    Ok(journal)
}

fn read_journal(root: &Path) -> Result<Option<LifecycleJournal>, String> {
    match read_regular_file(
        &root.join(JOURNAL_PATH),
        MAXIMUM_JOURNAL_BYTES,
        "lifecycle journal",
    ) {
        Ok(bytes) => Ok(Some(validate_journal(parse_deterministic(
            &bytes,
            "lifecycle journal",
        )?)?)),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(None),
        Err(_) => Err("lifecycle journal read failed".into()),
    }
}

fn recover_journal(
    root: &Path,
    provider_id: &str,
    manifest_id: &str,
    objects: &BTreeMap<String, LifecycleStateObject>,
) -> Result<&'static str, String> {
    let Some(journal) = read_journal(root)? else {
        return Ok("none");
    };
    if journal.provider_id != provider_id || journal.manifest_id != manifest_id {
        return Err("lifecycle journal selector differs from this pass".into());
    }
    let committed = objects.get(&journal.blob_digest).is_some_and(|cached| {
        cached.last_complete_check_result == CheckResult::Purged
            && cached.controlling_receipt_event_id == journal.controlling_receipt_event_id
    });
    let mut targets = Vec::with_capacity(journal.files.len());
    for item in &journal.files {
        let destination = root.join(&item.relative_path);
        let preimage = hex::decode(&item.bytes_hex)
            .map_err(|_| "lifecycle journal preimage decode failed".to_owned())?;
        let maximum = if item.relative_path.ends_with(".meta.json") {
            MAXIMUM_ATTRIBUTION_BYTES
        } else {
            MAX_BLOB_BYTES
        };
        let current = match read_regular_file(&destination, maximum, "lifecycle recovery target") {
            Ok(bytes) => Some(bytes),
            Err(error) if error.kind() == io::ErrorKind::NotFound => None,
            Err(_) => return Err("lifecycle recovery target read failed".into()),
        };
        if current.as_deref().is_some_and(|bytes| bytes != preimage) {
            return Err("lifecycle recovery target changed after journal preparation".into());
        }
        targets.push((destination, preimage, current));
    }
    // Every target is checked before the first restore or unlink.
    for (destination, preimage, current) in targets {
        if committed {
            if current.is_some() {
                fs::remove_file(destination)
                    .map_err(|_| "lifecycle committed recovery removal failed".to_owned())?;
            }
        } else if current.is_none() {
            atomic_private_write(&destination, &preimage)
                .map_err(|_| "lifecycle preimage recovery write failed".to_owned())?;
        }
    }
    sync_directory(&root.join("blobs"))
        .map_err(|_| "provider blob directory sync failed".to_owned())?;
    fs::remove_file(root.join(JOURNAL_PATH))
        .map_err(|_| "lifecycle recovered journal removal failed".to_owned())?;
    sync_directory(&root.join("ops"))
        .map_err(|_| "provider operations directory sync failed".to_owned())?;
    Ok(if committed {
        "completed_commit"
    } else {
        "restored_preimage"
    })
}

fn write_journal(
    root: &Path,
    provider_id: &str,
    manifest_id: &str,
    managed: &ManagedObject,
    exact: &ExactManagedBytes,
) -> Result<(), String> {
    let mut files = vec![LifecycleJournalFile {
        relative_path: format!("blobs/{}", managed.blob_id),
        bytes_hex: hex::encode(&exact.blob_bytes),
    }];
    if let Some(attribution) = &exact.attribution_bytes {
        files.push(LifecycleJournalFile {
            relative_path: format!("blobs/{}.meta.json", managed.blob_id),
            bytes_hex: hex::encode(attribution),
        });
    }
    let mut journal = LifecycleJournal {
        schema: JOURNAL_SCHEMA.into(),
        transaction_id: String::new(),
        provider_id: provider_id.into(),
        manifest_id: manifest_id.into(),
        blob_digest: managed.blob_id.clone(),
        controlling_receipt_event_id: managed.controlling_receipt_event_id.clone(),
        files,
    };
    journal.transaction_id = journal_transaction_id(&journal);
    let journal = validate_journal(journal)?;
    let bytes = deterministic_json(&journal)?;
    if bytes.len() > MAXIMUM_JOURNAL_BYTES {
        return Err("lifecycle journal exceeds its byte bound".into());
    }
    atomic_private_write(&root.join(JOURNAL_PATH), &bytes)
        .map_err(|_| "lifecycle journal write failed".to_owned())
}

fn is_supported_development_event(event_id: Digest32, bytes: &[u8]) -> bool {
    let label = format!("lifecycle-non-custody-{event_id}");
    let evidence_02 = [DevNamespace02Evidence {
        label: &label,
        bytes,
    }];
    if reconstruct_dev_namespace_0_2(&evidence_02, &[]).is_ok_and(|result| {
        result.event_results.iter().any(|candidate| {
            candidate.event_id == Some(event_id)
                && candidate.identity_id.is_some()
                && candidate.kind.is_some()
        })
    }) {
        return true;
    }
    let evidence_03 = [DevNamespace03Evidence {
        label: &label,
        bytes,
    }];
    reconstruct_dev_namespace_0_3(&evidence_03, &[]).is_ok_and(|result| {
        result.event_results.iter().any(|candidate| {
            candidate.event_id == Some(event_id)
                && candidate.identity_id.is_some()
                && candidate.kind.is_some()
        })
    })
}

fn add_core_event(
    core: &mut BTreeMap<Digest32, Vec<u8>>,
    core_bytes: &mut usize,
    event_id: Digest32,
    bytes: Vec<u8>,
) -> Result<(), String> {
    if let Some(existing) = core.get(&event_id) {
        if existing != &bytes {
            return Err("Core evidence has conflicting EventId bytes".into());
        }
        return Ok(());
    }
    if core.len() >= MAXIMUM_CORE_EVENTS
        || core_bytes
            .checked_add(bytes.len())
            .is_none_or(|total| total > MAXIMUM_CORE_BYTES)
    {
        return Err("Core evidence exceeds the lifecycle reconstruction bound".into());
    }
    *core_bytes += bytes.len();
    core.insert(event_id, bytes);
    Ok(())
}

fn load_exact_events(
    app: &App,
    providers: &[OwnedCustodyProviderEvidence],
) -> Result<ExactEvents, String> {
    let directory = app.root.join("events");
    let mut entries = Vec::new();
    let mut total_entries = 0usize;
    for entry in
        fs::read_dir(&directory).map_err(|_| "provider event store is unavailable".to_owned())?
    {
        total_entries += 1;
        if total_entries > MAXIMUM_EVENT_SCAN_ENTRIES {
            return Err("provider event directory exceeds the lifecycle total-entry bound".into());
        }
        let entry = entry.map_err(|_| "provider event store enumeration failed".to_owned())?;
        if !entry.file_name().as_os_str().as_bytes().ends_with(b".cbor") {
            continue;
        }
        if entries.len() >= MAX_EVENTS {
            return Err("provider event store exceeds the lifecycle scan bound".into());
        }
        entries.push(entry);
    }
    entries.sort_by_key(|entry| entry.file_name());
    let mut core = BTreeMap::new();
    let mut custody = BTreeMap::new();
    let mut custody_inspections = BTreeMap::new();
    let mut core_bytes = 0usize;
    let mut custody_bytes = 0usize;
    for entry in entries {
        let name = entry.file_name();
        let name_bytes = name.as_os_str().as_bytes();
        let name = std::str::from_utf8(name_bytes)
            .map_err(|_| "provider event store contains an invalid event file".to_owned())?;
        let event_id_text = name
            .strip_suffix(".cbor")
            .filter(|value| safe_digest(value))
            .ok_or_else(|| "provider event store contains an invalid event file".to_owned())?;
        let metadata = fs::symlink_metadata(entry.path())
            .map_err(|_| "provider event metadata failed".to_owned())?;
        if !metadata.file_type().is_file() {
            return Err("provider event store contains an invalid event file".into());
        }
        let bytes = read_regular_file(&entry.path(), MAX_EVENT_BYTES, "provider event")
            .map_err(|_| "provider event read failed".to_owned())?;
        let event_id = event_id_from_complete_bytes(&bytes)
            .ok_or_else(|| "provider event is not one complete canonical Ion event".to_owned())?;
        if event_id.to_string() != event_id_text {
            return Err("provider event filename differs from its exact EventId bytes".into());
        }
        let label = format!("lifecycle-inspect-{event_id}");
        let inspection = match inspect_profile_references(&label, &bytes) {
            Ok(inspection) => inspection,
            Err(error) => {
                if is_supported_development_event(event_id, &bytes) {
                    continue;
                }
                return Err(format!("profile reference inspection failed: {error}"));
            }
        };
        match inspection.profile {
            "ion.core@0.0" | "ion.core@0.1" => {
                add_core_event(&mut core, &mut core_bytes, event_id, bytes)?;
            }
            "ion.custody@0.2" => {
                if custody.len() >= MAXIMUM_CUSTODY_EVENTS
                    || custody_bytes
                        .checked_add(bytes.len())
                        .is_none_or(|total| total > MAXIMUM_CUSTODY_BYTES)
                {
                    return Err(
                        "custody evidence exceeds the lifecycle reconstruction bound".into(),
                    );
                }
                custody_bytes += bytes.len();
                custody.insert(event_id, bytes);
                custody_inspections.insert(event_id, inspection);
            }
            _ => {}
        }
    }
    for provider in providers {
        let bytes = provider.genesis_bytes.clone();
        if bytes.is_empty() || bytes.len() > MAX_EVENT_BYTES {
            return Err("provider service genesis violates the event bound".into());
        }
        let event_id = event_id_from_complete_bytes(&bytes)
            .ok_or_else(|| "provider service genesis is invalid".to_owned())?;
        add_core_event(&mut core, &mut core_bytes, event_id, bytes)?;
    }
    Ok(ExactEvents {
        core,
        custody,
        custody_inspections,
    })
}

fn load_local_provider_evidence(app: &App) -> Result<Vec<OwnedCustodyProviderEvidence>, String> {
    let directory = app.root.join("custody/providers");
    let mut entries = Vec::new();
    for entry in fs::read_dir(directory)
        .map_err(|_| "stored custody provider evidence is unavailable".to_owned())?
    {
        if entries.len() >= MAXIMUM_PROVIDER_BINDINGS {
            return Err("stored custody provider evidence exceeds the profile bound".into());
        }
        let entry =
            entry.map_err(|_| "stored custody provider evidence enumeration failed".to_owned())?;
        entries.push(entry);
    }
    entries.sort_by_key(|entry| entry.file_name());
    let mut providers = Vec::with_capacity(entries.len());
    for entry in entries {
        let name = entry.file_name();
        let name = name
            .to_str()
            .ok_or_else(|| "stored custody provider evidence has an invalid file".to_owned())?;
        let manifest_id = name
            .strip_suffix(".json")
            .filter(|value| safe_digest(value))
            .ok_or_else(|| "stored custody provider evidence has an invalid file".to_owned())?;
        let bytes = read_regular_file(&entry.path(), 196_608, "stored custody provider evidence")
            .map_err(|_| "stored custody provider evidence read failed".to_owned())?;
        let evidence: CustodyServiceEvidence = serde_json::from_slice(&bytes)
            .map_err(|_| "stored custody provider evidence is malformed".to_owned())?;
        let provider = owned_custody_provider_evidence(&evidence)?;
        if provider.manifest_id.to_string() != manifest_id {
            return Err("stored custody provider evidence filename differs".into());
        }
        providers.push(provider);
    }
    merge_custody_provider_evidence(Vec::new(), providers)
}

fn reconstruct_managed(
    reconstruction: &Custody02Reconstruction,
    inspections: &BTreeMap<Digest32, ProfileReferenceInspection>,
    provider_id: Digest32,
    manifest_id: Digest32,
) -> Vec<ManagedObject> {
    let authoritative: BTreeMap<_, _> = reconstruction
        .event_results
        .iter()
        .filter_map(|result| {
            (result.authoritative && result.event_id.is_some())
                .then_some((result.event_id.expect("checked"), result))
        })
        .collect();
    let mut unsafe_own_blobs = BTreeSet::new();
    for result in &reconstruction.event_results {
        if result.authoritative {
            continue;
        }
        let Some(event_id) = result.event_id else {
            continue;
        };
        let Some(inspection) = inspections.get(&event_id) else {
            continue;
        };
        if !inspection.provider_refs.iter().any(|reference| {
            reference.relation == "receipt_provider" && reference.provider_id == provider_id
        }) {
            continue;
        }
        for reference in &inspection.object_refs {
            if reference.relation == "custodied_object"
                && reference.object_kind == ProfileObjectReferenceKind::Blob
            {
                unsafe_own_blobs.insert(reference.object_id);
            }
        }
    }
    let requests: BTreeMap<_, _> = reconstruction
        .requests
        .iter()
        .filter(|request| {
            authoritative
                .get(&request.event_id)
                .and_then(|result| result.kind.as_deref())
                == Some("availability.request")
        })
        .map(|request| (request.event_id, request))
        .collect();
    let mut own_by_blob: BTreeMap<Digest32, Vec<_>> = BTreeMap::new();
    for receipt in &reconstruction.receipts {
        if receipt.provider_id != provider_id
            || authoritative
                .get(&receipt.event_id)
                .and_then(|result| result.kind.as_deref())
                != Some("custody.receipt")
        {
            continue;
        }
        let Some(request) = requests.get(&receipt.request_event_id) else {
            continue;
        };
        if request.object_kind != Custody02ObjectKind::Blob
            || request.object_id != receipt.object_id
            || request.byte_length != receipt.byte_length
        {
            continue;
        }
        own_by_blob
            .entry(receipt.object_id)
            .or_default()
            .push(receipt);
    }
    let mut managed = Vec::new();
    for (blob_id, receipts) in own_by_blob {
        if unsafe_own_blobs.contains(&blob_id)
            || !receipts
                .iter()
                .any(|receipt| receipt.manifest_id == manifest_id)
            || receipts
                .iter()
                .map(|receipt| receipt.byte_length)
                .collect::<BTreeSet<_>>()
                .len()
                != 1
        {
            continue;
        }
        let controlling = receipts
            .into_iter()
            .max_by_key(|receipt| (receipt.retention_end_ms, receipt.event_id))
            .expect("non-empty receipt group");
        managed.push(ManagedObject {
            blob_id: blob_id.to_string(),
            byte_length: controlling.byte_length,
            retention_end_ms: controlling.retention_end_ms,
            controlling_receipt_event_id: controlling.event_id.to_string(),
        });
    }
    managed
}

fn reconstruct_lifecycle_view(
    app: &App,
    current: &OwnedCustodyProviderEvidence,
) -> Result<Vec<ManagedObject>, String> {
    let providers =
        merge_custody_provider_evidence(load_local_provider_evidence(app)?, vec![current.clone()])?;
    let events = load_exact_events(app, &providers)?;
    let reconstruction = custody_reconstruction(
        events.custody.into_values().collect(),
        events.core.into_values().collect(),
        &providers,
    )?;
    if reconstruction.profile != "ion.custody@0.2" {
        return Err("Core returned an unexpected lifecycle reconstruction profile".into());
    }
    Ok(reconstruct_managed(
        &reconstruction,
        &events.custody_inspections,
        current.provider_id,
        current.manifest_id,
    ))
}

fn purge_managed_blob(
    root: &Path,
    provider_id: &str,
    manifest_id: &str,
    managed: &ManagedObject,
    exact: &ExactManagedBytes,
    observed_at_ms: u64,
    objects: &mut BTreeMap<String, LifecycleStateObject>,
) -> Result<(), String> {
    write_journal(root, provider_id, manifest_id, managed, exact)?;
    if exact.attribution_bytes.is_some() {
        fs::remove_file(&exact.attribution_path)
            .map_err(|_| "managed blob attribution removal failed".to_owned())?;
    }
    fs::remove_file(&exact.blob_path).map_err(|_| "managed blob removal failed".to_owned())?;
    sync_directory(&root.join("blobs"))
        .map_err(|_| "provider blob directory sync failed".to_owned())?;
    objects.insert(
        managed.blob_id.clone(),
        LifecycleStateObject {
            blob_digest: managed.blob_id.clone(),
            last_complete_check_ms: observed_at_ms,
            last_complete_check_result: CheckResult::Purged,
            controlling_receipt_event_id: managed.controlling_receipt_event_id.clone(),
        },
    );
    write_state(root, objects)?;
    fs::remove_file(root.join(JOURNAL_PATH))
        .map_err(|_| "lifecycle committed journal removal failed".to_owned())?;
    sync_directory(&root.join("ops"))
        .map_err(|_| "provider operations directory sync failed".to_owned())?;
    Ok(())
}

#[allow(clippy::too_many_arguments)]
fn write_report(
    root: &Path,
    provider_id: &str,
    manifest_id: &str,
    mode: LifecycleMode,
    observed_at_ms: u64,
    managed: usize,
    checked: usize,
    integrity_failed: usize,
    purge_eligible: usize,
    purged: usize,
    control_status: &'static str,
    recovery_status: &'static str,
) -> Result<LifecyclePassEvidence, String> {
    let report = LifecycleReport {
        schema: REPORT_SCHEMA,
        provider_id,
        manifest_id,
        mode,
        observed_at_ms,
        managed,
        checked,
        integrity_failed,
        purge_eligible,
        purged,
        control_status,
        recovery_status,
        limitations: LIMITATIONS,
    };
    let bytes = deterministic_json(&report)?;
    atomic_private_write(&root.join(REPORT_PATH), &bytes)
        .map_err(|_| "lifecycle report write failed".to_owned())?;
    Ok(LifecyclePassEvidence {
        mode: mode.as_str(),
        managed,
        checked,
        integrity_failed,
        purge_eligible,
        purged,
        control_status,
        recovery_status,
    })
}

pub(super) fn run_pass(app: &App, observed_at_ms: u64) -> Result<LifecyclePassEvidence, String> {
    if observed_at_ms as u128 > MAX_SAFE_JSON_INTEGER {
        return Err("lifecycle observed time exceeds the safe integer bound".into());
    }
    let current = owned_custody_provider_evidence(&app.custody_service_evidence()?)?;
    let provider_id = current.provider_id.to_string();
    let manifest_id = current.manifest_id.to_string();
    cleanup_inactive_lifecycle_temps(&app.root)?;
    let (control, control_status) = read_control(&app.root);
    if control_status == "control_invalid" {
        let recovery_status = if journal_present(&app.root)
            .map_err(|_| "lifecycle journal metadata failed".to_owned())?
        {
            "required"
        } else {
            "none"
        };
        return write_report(
            &app.root,
            &provider_id,
            &manifest_id,
            LifecycleMode::Disabled,
            observed_at_ms,
            0,
            0,
            0,
            0,
            0,
            control_status,
            recovery_status,
        );
    }
    let state = read_state(&app.root)?;
    let mut objects: BTreeMap<_, _> = state
        .objects
        .into_iter()
        .map(|object| (object.blob_digest.clone(), object))
        .collect();
    let recovery_status = recover_journal(&app.root, &provider_id, &manifest_id, &objects)?;
    if control.mode == LifecycleMode::Disabled {
        return write_report(
            &app.root,
            &provider_id,
            &manifest_id,
            LifecycleMode::Disabled,
            observed_at_ms,
            0,
            0,
            0,
            0,
            0,
            control_status,
            recovery_status,
        );
    }
    let managed_objects = reconstruct_lifecycle_view(app, &current)?;
    let mut checked = 0usize;
    let mut integrity_failed = 0usize;
    let mut purge_eligible = 0usize;
    let mut purged = 0usize;
    for managed in &managed_objects {
        let previous = objects.get(&managed.blob_id).cloned();
        if previous.as_ref().is_some_and(|previous| {
            previous.last_complete_check_result == CheckResult::Purged
                && previous.controlling_receipt_event_id == managed.controlling_receipt_event_id
        }) {
            let blob_present = path_present(&app.root.join("blobs").join(&managed.blob_id))?;
            let attribution_present = path_present(
                &app.root
                    .join("blobs")
                    .join(format!("{}.meta.json", managed.blob_id)),
            )?;
            if !blob_present && !attribution_present {
                continue;
            }
            if !blob_present {
                checked += 1;
                integrity_failed += 1;
                objects.insert(
                    managed.blob_id.clone(),
                    LifecycleStateObject {
                        blob_digest: managed.blob_id.clone(),
                        last_complete_check_ms: observed_at_ms,
                        last_complete_check_result: CheckResult::Failed,
                        controlling_receipt_event_id: managed.controlling_receipt_event_id.clone(),
                    },
                );
                continue;
            }
        }
        let grace_end = managed
            .retention_end_ms
            .checked_add(control.purge_grace_ms)
            .filter(|value| *value as u128 <= MAX_SAFE_JSON_INTEGER)
            .ok_or_else(|| "custody term plus lifecycle grace overflows".to_owned())?;
        let eligible = observed_at_ms >= grace_end;
        let due = previous.as_ref().is_none_or(|previous| {
            previous.last_complete_check_result != CheckResult::Passed
                || observed_at_ms < previous.last_complete_check_ms
                || observed_at_ms - previous.last_complete_check_ms >= control.check_interval_ms
        });
        let mut exact = None;
        if due || eligible {
            checked += 1;
            match exact_managed_bytes(&app.root, &managed.blob_id, managed.byte_length) {
                Ok(bytes) => {
                    objects.insert(
                        managed.blob_id.clone(),
                        LifecycleStateObject {
                            blob_digest: managed.blob_id.clone(),
                            last_complete_check_ms: observed_at_ms,
                            last_complete_check_result: CheckResult::Passed,
                            controlling_receipt_event_id: managed
                                .controlling_receipt_event_id
                                .clone(),
                        },
                    );
                    exact = Some(bytes);
                }
                Err(_) => {
                    integrity_failed += 1;
                    objects.insert(
                        managed.blob_id.clone(),
                        LifecycleStateObject {
                            blob_digest: managed.blob_id.clone(),
                            last_complete_check_ms: observed_at_ms,
                            last_complete_check_result: CheckResult::Failed,
                            controlling_receipt_event_id: managed
                                .controlling_receipt_event_id
                                .clone(),
                        },
                    );
                    continue;
                }
            }
        }
        if !eligible {
            continue;
        }
        purge_eligible += 1;
        if control.mode != LifecycleMode::Enforced {
            continue;
        }
        if exact.is_none() {
            checked += 1;
            match exact_managed_bytes(&app.root, &managed.blob_id, managed.byte_length) {
                Ok(bytes) => exact = Some(bytes),
                Err(_) => {
                    integrity_failed += 1;
                    continue;
                }
            }
        }
        purge_managed_blob(
            &app.root,
            &provider_id,
            &manifest_id,
            managed,
            exact.as_ref().expect("eligible exact bytes checked"),
            observed_at_ms,
            &mut objects,
        )?;
        purged += 1;
    }
    write_state(&app.root, &objects)?;
    write_report(
        &app.root,
        &provider_id,
        &manifest_id,
        control.mode,
        observed_at_ms,
        managed_objects.len(),
        checked,
        integrity_failed,
        purge_eligible,
        purged,
        control_status,
        recovery_status,
    )
}

fn schedule_delay_ms(root: &Path) -> Result<u64, String> {
    let (control, status) = read_control(root);
    let delay = if status == "valid" && control.mode != LifecycleMode::Disabled {
        control.check_interval_ms
    } else {
        MINIMUM_INTERVAL_MS
    };
    if !(MINIMUM_INTERVAL_MS..=MAXIMUM_INTERVAL_MS).contains(&delay) {
        return Err("lifecycle scheduler delay violates its bound".into());
    }
    Ok(delay)
}

fn run_serial_scheduler<NextDelay, Wait, Pass, Success, Failure>(
    mut next_delay: NextDelay,
    mut wait: Wait,
    mut pass: Pass,
    mut success: Success,
    mut failure: Failure,
) where
    NextDelay: FnMut() -> Result<u64, String>,
    Wait: FnMut(u64) -> bool,
    Pass: FnMut() -> Result<LifecyclePassEvidence, String>,
    Success: FnMut(LifecyclePassEvidence, u64),
    Failure: FnMut(),
{
    loop {
        let delay = match next_delay() {
            Ok(delay) if (MINIMUM_INTERVAL_MS..=MAXIMUM_INTERVAL_MS).contains(&delay) => delay,
            _ => {
                failure();
                return;
            }
        };
        if !wait(delay) {
            return;
        }
        match pass() {
            Ok(evidence) => success(evidence, delay),
            Err(_) => {
                failure();
                return;
            }
        }
    }
}

fn wait_for_schedule(stop: &Arc<(Mutex<bool>, Condvar)>, delay_ms: u64) -> bool {
    let (lock, changed) = &**stop;
    let stopped = match lock.lock() {
        Ok(stopped) => stopped,
        Err(_) => return false,
    };
    if *stopped {
        return false;
    }
    match changed.wait_timeout_while(stopped, Duration::from_millis(delay_ms), |value| !*value) {
        Ok((stopped, result)) => !*stopped && result.timed_out(),
        Err(_) => false,
    }
}

pub(super) fn start_scheduler(app: App) -> LifecycleScheduler {
    let stop = Arc::new((Mutex::new(false), Condvar::new()));
    let thread_stop = Arc::clone(&stop);
    let thread_app = app.clone();
    let thread = thread::spawn(move || {
        let delay_root = thread_app.root.clone();
        let pass_app = thread_app.clone();
        let failure_app = thread_app.clone();
        run_serial_scheduler(
            || schedule_delay_ms(&delay_root),
            |delay| wait_for_schedule(&thread_stop, delay),
            || {
                let observed_at_ms = provider_observed_now_ms()?;
                let _writer = pass_app.lock_provider_state().map_err(str::to_owned)?;
                let result = run_pass(&pass_app, observed_at_ms);
                if result.is_err() {
                    pass_app
                        .lifecycle_write_blocked
                        .store(true, Ordering::SeqCst);
                }
                result
            },
            |evidence, delay| {
                eprintln!(
                    "provider lifecycle recurring pass complete mode={} control_status={} recovery_status={} managed={} checked={} integrity_failed={} purge_eligible={} purged={} scheduled_after_ms={}",
                    evidence.mode,
                    evidence.control_status,
                    evidence.recovery_status,
                    evidence.managed,
                    evidence.checked,
                    evidence.integrity_failed,
                    evidence.purge_eligible,
                    evidence.purged,
                    delay,
                );
            },
            || {
                failure_app
                    .lifecycle_write_blocked
                    .store(true, Ordering::SeqCst);
                eprintln!(
                    "provider lifecycle scheduler failed closed; writes disabled and exact reads remain available"
                );
            },
        );
    });
    eprintln!("provider lifecycle scheduler enabled (provider-local; no elapsed-retention proof)");
    LifecycleScheduler {
        stop,
        thread: Some(thread),
    }
}

impl LifecycleScheduler {
    pub(super) fn shutdown(&mut self) {
        let (lock, changed) = &*self.stop;
        let mut stopped = lock
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        *stopped = true;
        changed.notify_all();
        drop(stopped);
        if let Some(thread) = self.thread.take() {
            if thread.join().is_ok() {
                eprintln!("provider lifecycle scheduler stopped cleanly");
            } else {
                eprintln!("provider lifecycle scheduler thread terminated unexpectedly");
            }
        }
    }
}

impl Drop for LifecycleScheduler {
    fn drop(&mut self) {
        self.shutdown();
    }
}

#[cfg(test)]
mod scheduler_tests {
    use std::cell::{Cell, RefCell};

    use super::*;

    fn evidence() -> LifecyclePassEvidence {
        LifecyclePassEvidence {
            mode: "dry_run",
            managed: 1,
            checked: 1,
            integrity_failed: 0,
            purge_eligible: 0,
            purged: 0,
            control_status: "valid",
            recovery_status: "none",
        }
    }

    #[test]
    fn recurring_scheduler_serializes_stops_and_fails_closed() {
        let delay_index = Cell::new(0usize);
        let waits = Cell::new(0usize);
        let active = Cell::new(false);
        let passes = Cell::new(0usize);
        let successes = RefCell::new(Vec::new());
        let failures = Cell::new(0usize);
        let delays = [60_000, 120_000, 180_000];
        run_serial_scheduler(
            || {
                let index = delay_index.get();
                delay_index.set(index + 1);
                Ok(delays[index])
            },
            |_| {
                let next = waits.get() + 1;
                waits.set(next);
                next < 3
            },
            || {
                assert!(!active.replace(true));
                passes.set(passes.get() + 1);
                active.set(false);
                Ok(evidence())
            },
            |_, delay| successes.borrow_mut().push(delay),
            || failures.set(failures.get() + 1),
        );
        assert_eq!(passes.get(), 2);
        assert_eq!(*successes.borrow(), vec![60_000, 120_000]);
        assert_eq!(failures.get(), 0);

        run_serial_scheduler(
            || Ok(60_000),
            |_| true,
            || Err("private hostile evidence detail".into()),
            |_, _| panic!("failed pass emitted success evidence"),
            || failures.set(failures.get() + 1),
        );
        assert_eq!(failures.get(), 1);
    }
}
