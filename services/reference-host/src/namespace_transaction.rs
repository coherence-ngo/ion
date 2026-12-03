//! Implementation-local crash journal for provider namespace-accounted writes.
//!
//! This is deliberately not an Ion event, profile object, or provider wire
//! format. It coordinates only this reference host's local usage counter and
//! the exact event files whose retention that counter measures.

use std::{
    collections::{BTreeMap, BTreeSet},
    fs::{self, File, OpenOptions},
    io::{self, Read, Write},
    path::{Path, PathBuf},
};

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

#[cfg(unix)]
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};

use super::safe_digest;

const JOURNAL_SCHEMA: &str = "ion.reference-host.rust-namespace-transaction@0.1";
const JOURNAL_ID_DOMAIN: &[u8] = b"ion:reference-host:namespace-transaction:id:v0\0";
const MAX_FILES: usize = 4_608;
const MAX_TARGET_TOTAL_BYTES: usize = 64 * 1024 * 1024;
const MAX_JOURNAL_BYTES: usize = 64 * 1024 * 1024;
const MAX_EVENT_BYTES: usize = 65_536;
const MAX_METADATA_BYTES: usize = 1024 * 1024;
const MAX_RECEIPT_BYTES: usize = 65_536;
const MAX_USAGE_BYTES: usize = 16 * 1024;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Failure {
    Invalid,
    Persistence,
    RecoveryRequired,
}

impl Failure {
    pub const fn message(self) -> &'static str {
        match self {
            Self::Invalid => "provider namespace transaction is invalid",
            Self::Persistence => "provider namespace transaction persistence failed",
            Self::RecoveryRequired => "provider namespace transaction recovery is required",
        }
    }

    pub const fn safe_to_release_external_reservations(self) -> bool {
        !matches!(self, Self::RecoveryRequired)
    }
}

#[derive(Debug)]
pub struct Update {
    path: PathBuf,
    intended: Vec<u8>,
}

impl Update {
    pub fn new(path: PathBuf, intended: Vec<u8>) -> Self {
        Self { path, intended }
    }
}

#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct JournalFile {
    relative_path: String,
    previous_bytes_hex: Option<String>,
    intended_byte_length: u64,
    intended_sha256: String,
    commit_rank: u8,
}

#[derive(Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Journal {
    schema: String,
    transaction_id: String,
    files: Vec<JournalFile>,
}

#[derive(Debug, Clone)]
struct ValidatedFile {
    path: PathBuf,
    previous: Option<Vec<u8>>,
    intended_byte_length: usize,
    intended_sha256: String,
    commit_rank: u8,
}

#[derive(Debug)]
struct CommitFile {
    validated: ValidatedFile,
    intended: Vec<u8>,
}

#[derive(Debug)]
struct PreparedTransaction {
    journal: Journal,
    files: Vec<CommitFile>,
}

fn transaction_root(root: &Path) -> PathBuf {
    root.join("ops/rust-namespace-transactions")
}

fn journal_path(root: &Path) -> PathBuf {
    transaction_root(root).join("pending.json")
}

fn journal_temporary_path(root: &Path) -> PathBuf {
    transaction_root(root).join("pending.tmp")
}

fn digest_path(value: &str, prefix: &str, suffix: &str) -> bool {
    value
        .strip_prefix(prefix)
        .and_then(|rest| rest.strip_suffix(suffix))
        .is_some_and(safe_digest)
}

fn source_receipt_path(value: &str) -> bool {
    let Some(rest) = value.strip_prefix("events/") else {
        return false;
    };
    let Some((event_id, provider_and_suffix)) = rest.split_once(".source-receipt.") else {
        return false;
    };
    let Some(provider_id) = provider_and_suffix.strip_suffix(".json") else {
        return false;
    };
    safe_digest(event_id) && safe_digest(provider_id)
}

fn target_rank(relative: &str) -> Option<u8> {
    if digest_path(relative, "ops/namespace-usage/", ".json") {
        Some(0)
    } else if digest_path(relative, "events/", ".meta.json")
        || digest_path(relative, "events/", ".receipt.json")
        || source_receipt_path(relative)
    {
        Some(1)
    } else if digest_path(relative, "events/", ".cbor") {
        Some(2)
    } else {
        None
    }
}

fn target_byte_bound(relative: &str) -> Option<usize> {
    if digest_path(relative, "ops/namespace-usage/", ".json") {
        Some(MAX_USAGE_BYTES)
    } else if digest_path(relative, "events/", ".meta.json") {
        Some(MAX_METADATA_BYTES)
    } else if digest_path(relative, "events/", ".receipt.json") || source_receipt_path(relative) {
        Some(MAX_RECEIPT_BYTES)
    } else if digest_path(relative, "events/", ".cbor") {
        Some(MAX_EVENT_BYTES)
    } else {
        None
    }
}

fn relative_target(root: &Path, path: &Path) -> Result<String, Failure> {
    let relative = path
        .strip_prefix(root)
        .ok()
        .and_then(Path::to_str)
        .ok_or(Failure::Invalid)?;
    target_rank(relative).ok_or(Failure::Invalid)?;
    ensure_target_parent(root, relative)?;
    Ok(relative.to_owned())
}

fn ensure_target_parent(root: &Path, relative: &str) -> Result<(), Failure> {
    ensure_real_directory(root).map_err(|_| Failure::Invalid)?;
    if relative.starts_with("events/") {
        ensure_real_directory(&root.join("events")).map_err(|_| Failure::Invalid)
    } else if relative.starts_with("ops/namespace-usage/") {
        ensure_real_directory(&root.join("ops")).map_err(|_| Failure::Invalid)?;
        ensure_real_directory(&root.join("ops/namespace-usage")).map_err(|_| Failure::Invalid)
    } else {
        Err(Failure::Invalid)
    }
}

fn read_current(path: &Path) -> Result<Option<Vec<u8>>, Failure> {
    let mut options = OpenOptions::new();
    options.read(true);
    #[cfg(unix)]
    options.custom_flags(libc::O_NOFOLLOW);
    let file = match options.open(path) {
        Ok(file) => file,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(error) if error.raw_os_error() == Some(libc::ELOOP) => return Err(Failure::Invalid),
        Err(_) => return Err(Failure::Persistence),
    };
    let metadata = file.metadata().map_err(|_| Failure::Persistence)?;
    if !metadata.file_type().is_file() {
        return Err(Failure::Invalid);
    }
    let length = usize::try_from(metadata.len()).map_err(|_| Failure::Invalid)?;
    if length > MAX_TARGET_TOTAL_BYTES {
        return Err(Failure::Invalid);
    }
    let mut bytes = Vec::with_capacity(length);
    file.take((MAX_TARGET_TOTAL_BYTES + 1) as u64)
        .read_to_end(&mut bytes)
        .map_err(|_| Failure::Persistence)?;
    if bytes.len() != length {
        return Err(Failure::Persistence);
    }
    Ok(Some(bytes))
}

fn ensure_real_directory(path: &Path) -> io::Result<()> {
    let metadata = fs::symlink_metadata(path)?;
    if !metadata.file_type().is_dir() || metadata.file_type().is_symlink() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "namespace transaction path is not a real directory",
        ));
    }
    Ok(())
}

fn sync_parent(path: &Path) -> io::Result<()> {
    let parent = path
        .parent()
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "target has no parent"))?;
    ensure_real_directory(parent)?;
    File::open(parent)?.sync_all()
}

fn durable_write(path: &Path, bytes: &[u8]) -> io::Result<()> {
    let parent = path
        .parent()
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "target has no parent"))?;
    ensure_real_directory(parent)?;
    let temporary = path.with_extension("tmp");
    let mut options = OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    options.mode(0o600).custom_flags(libc::O_NOFOLLOW);
    let mut file = options.open(&temporary)?;
    if let Err(error) = file.write_all(bytes).and_then(|_| file.sync_all()) {
        let _ = fs::remove_file(&temporary);
        return Err(error);
    }
    drop(file);
    fs::rename(&temporary, path)?;
    sync_parent(path)
}

fn durable_remove(path: &Path) -> io::Result<()> {
    fs::remove_file(path)?;
    sync_parent(path)
}

fn sync_target_directories(files: &[ValidatedFile]) -> io::Result<()> {
    let directories: BTreeSet<_> = files
        .iter()
        .filter_map(|file| file.path.parent().map(Path::to_path_buf))
        .collect();
    for directory in directories {
        File::open(directory)?.sync_all()?;
    }
    Ok(())
}

fn transaction_id(files: &[JournalFile]) -> Result<String, Failure> {
    let bytes = serde_json::to_vec(files).map_err(|_| Failure::Invalid)?;
    Ok(hex::encode(Sha256::digest(
        [JOURNAL_ID_DOMAIN, bytes.as_slice()].concat(),
    )))
}

fn validate_journal(root: &Path, journal: &Journal) -> Result<Vec<ValidatedFile>, Failure> {
    if journal.schema != JOURNAL_SCHEMA
        || !safe_digest(&journal.transaction_id)
        || journal.files.is_empty()
        || journal.files.len() > MAX_FILES
        || transaction_id(&journal.files)? != journal.transaction_id
    {
        return Err(Failure::Invalid);
    }
    let mut files = Vec::with_capacity(journal.files.len());
    let mut previous_key: Option<(u8, &str)> = None;
    let mut total_bytes = 0_usize;
    let mut namespace_usage_seen = false;
    for file in &journal.files {
        let rank = target_rank(&file.relative_path).ok_or(Failure::Invalid)?;
        ensure_target_parent(root, &file.relative_path)?;
        let key = (rank, file.relative_path.as_str());
        if file.commit_rank != rank || previous_key.is_some_and(|previous| previous >= key) {
            return Err(Failure::Invalid);
        }
        previous_key = Some(key);
        namespace_usage_seen |= rank == 0;
        let previous = file
            .previous_bytes_hex
            .as_deref()
            .map(hex::decode)
            .transpose()
            .map_err(|_| Failure::Invalid)?;
        let intended_byte_length =
            usize::try_from(file.intended_byte_length).map_err(|_| Failure::Invalid)?;
        if intended_byte_length == 0
            || intended_byte_length
                > target_byte_bound(&file.relative_path).ok_or(Failure::Invalid)?
            || !safe_digest(&file.intended_sha256)
            || previous.as_ref().is_some_and(|bytes| {
                bytes.len() == intended_byte_length
                    && hex::encode(Sha256::digest(bytes)) == file.intended_sha256
            })
            || (previous.is_some()
                && rank != 0
                && !digest_path(&file.relative_path, "events/", ".meta.json"))
        {
            return Err(Failure::Invalid);
        }
        total_bytes = total_bytes
            .checked_add(intended_byte_length)
            .and_then(|total| total.checked_add(previous.as_ref().map_or(0, Vec::len)))
            .ok_or(Failure::Invalid)?;
        if previous
            .as_ref()
            .is_some_and(|bytes| bytes.len() > target_byte_bound(&file.relative_path).unwrap_or(0))
            || total_bytes > MAX_TARGET_TOTAL_BYTES
        {
            return Err(Failure::Invalid);
        }
        files.push(ValidatedFile {
            path: root.join(&file.relative_path),
            previous,
            intended_byte_length,
            intended_sha256: file.intended_sha256.clone(),
            commit_rank: rank,
        });
    }
    if !namespace_usage_seen {
        return Err(Failure::Invalid);
    }
    Ok(files)
}

fn prepare_transaction(root: &Path, updates: Vec<Update>) -> Result<PreparedTransaction, Failure> {
    if updates.is_empty() || updates.len() > MAX_FILES {
        return Err(Failure::Invalid);
    }
    let mut files = BTreeMap::<(u8, String), (JournalFile, Vec<u8>)>::new();
    let mut total_bytes = 0_usize;
    for update in updates {
        if update.intended.is_empty() {
            return Err(Failure::Invalid);
        }
        let relative_path = relative_target(root, &update.path)?;
        let commit_rank = target_rank(&relative_path).expect("validated target rank");
        let previous = read_current(&update.path)?;
        if previous.as_deref() == Some(update.intended.as_slice()) {
            return Err(Failure::Invalid);
        }
        total_bytes = total_bytes
            .checked_add(update.intended.len())
            .and_then(|total| total.checked_add(previous.as_ref().map_or(0, Vec::len)))
            .ok_or(Failure::Invalid)?;
        let byte_bound = target_byte_bound(&relative_path).ok_or(Failure::Invalid)?;
        if update.intended.len() > byte_bound
            || previous
                .as_ref()
                .is_some_and(|bytes| bytes.len() > byte_bound)
            || total_bytes > MAX_TARGET_TOTAL_BYTES
        {
            return Err(Failure::Invalid);
        }
        let key = (commit_rank, relative_path.clone());
        if files.contains_key(&key) {
            return Err(Failure::Invalid);
        }
        let intended_byte_length =
            u64::try_from(update.intended.len()).map_err(|_| Failure::Invalid)?;
        let intended_sha256 = hex::encode(Sha256::digest(&update.intended));
        files.insert(
            key,
            (
                JournalFile {
                    relative_path,
                    previous_bytes_hex: previous.as_ref().map(hex::encode),
                    intended_byte_length,
                    intended_sha256,
                    commit_rank,
                },
                update.intended,
            ),
        );
    }
    let (journal_files, intended): (Vec<_>, Vec<_>) = files.into_values().unzip();
    if !journal_files.iter().any(|file| file.commit_rank == 0) {
        return Err(Failure::Invalid);
    }
    let journal = Journal {
        schema: JOURNAL_SCHEMA.to_owned(),
        transaction_id: transaction_id(&journal_files)?,
        files: journal_files,
    };
    let files = validate_journal(root, &journal)?
        .into_iter()
        .zip(intended)
        .map(|(validated, intended)| {
            if validated.intended_byte_length != intended.len()
                || validated.intended_sha256 != hex::encode(Sha256::digest(&intended))
            {
                return Err(Failure::Invalid);
            }
            Ok(CommitFile {
                validated,
                intended,
            })
        })
        .collect::<Result<Vec<_>, _>>()?;
    Ok(PreparedTransaction { journal, files })
}

fn inspect_transaction_directory(root: &Path) -> Result<(bool, bool), Failure> {
    let directory = transaction_root(root);
    ensure_real_directory(root).map_err(|_| Failure::Invalid)?;
    ensure_real_directory(&root.join("ops")).map_err(|_| Failure::Invalid)?;
    match fs::create_dir(&directory) {
        Ok(()) => {}
        Err(error) if error.kind() == io::ErrorKind::AlreadyExists => {}
        Err(_) => return Err(Failure::Persistence),
    }
    ensure_real_directory(&directory).map_err(|_| Failure::Invalid)?;
    #[cfg(unix)]
    fs::set_permissions(&directory, fs::Permissions::from_mode(0o700))
        .map_err(|_| Failure::Persistence)?;
    let mut journal = false;
    let mut temporary = false;
    for entry in fs::read_dir(&directory).map_err(|_| Failure::Persistence)? {
        let entry = entry.map_err(|_| Failure::Persistence)?;
        let file_type = entry.file_type().map_err(|_| Failure::Persistence)?;
        if !file_type.is_file() || file_type.is_symlink() {
            return Err(Failure::Invalid);
        }
        match entry.file_name().to_str() {
            Some("pending.json") if !journal => journal = true,
            Some("pending.tmp") if !temporary => temporary = true,
            _ => return Err(Failure::Invalid),
        }
    }
    Ok((journal, temporary))
}

fn refuse_foreign_transaction(root: &Path) -> Result<(), Failure> {
    let directory = root.join("ops/namespace-transactions");
    let metadata = match fs::symlink_metadata(&directory) {
        Ok(metadata) => metadata,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(()),
        Err(_) => return Err(Failure::Persistence),
    };
    if !metadata.file_type().is_dir() || metadata.file_type().is_symlink() {
        return Err(Failure::Invalid);
    }
    if fs::read_dir(directory)
        .map_err(|_| Failure::Persistence)?
        .next()
        .is_some()
    {
        return Err(Failure::RecoveryRequired);
    }
    Ok(())
}

fn write_journal(root: &Path, journal: &Journal) -> Result<(), Failure> {
    let (present, temporary) = inspect_transaction_directory(root)?;
    if present || temporary {
        return Err(Failure::RecoveryRequired);
    }
    let bytes = serde_json::to_vec(journal).map_err(|_| Failure::Invalid)?;
    if bytes.is_empty() || bytes.len() > MAX_JOURNAL_BYTES {
        return Err(Failure::Invalid);
    }
    durable_write(&journal_path(root), &bytes).map_err(|_| Failure::RecoveryRequired)
}

fn remove_target_temporary_files(files: &[ValidatedFile]) -> io::Result<()> {
    for file in files {
        let temporary = file.path.with_extension("tmp");
        match fs::remove_file(&temporary) {
            Ok(()) => sync_parent(&temporary)?,
            Err(error) if error.kind() == io::ErrorKind::NotFound => {}
            Err(error) => return Err(error),
        }
    }
    Ok(())
}

fn current_states(files: &[ValidatedFile]) -> Result<(bool, bool), Failure> {
    let mut all_intended = true;
    let mut only_prior_or_intended = true;
    for file in files {
        let current = read_current(&file.path)?;
        let intended = current.as_ref().is_some_and(|bytes| {
            bytes.len() == file.intended_byte_length
                && hex::encode(Sha256::digest(bytes)) == file.intended_sha256
        });
        all_intended &= intended;
        only_prior_or_intended &= intended || current == file.previous;
    }
    Ok((all_intended, only_prior_or_intended))
}

fn rollback_files(files: &[ValidatedFile]) -> Result<(), Failure> {
    let (_, only_prior_or_intended) = current_states(files)?;
    if !only_prior_or_intended {
        return Err(Failure::RecoveryRequired);
    }
    remove_target_temporary_files(files).map_err(|_| Failure::RecoveryRequired)?;
    for file in files.iter().rev() {
        let current = read_current(&file.path)?;
        if current == file.previous {
            continue;
        }
        match &file.previous {
            Some(previous) => durable_write(&file.path, previous),
            None => durable_remove(&file.path),
        }
        .map_err(|_| Failure::RecoveryRequired)?;
    }
    sync_target_directories(files).map_err(|_| Failure::RecoveryRequired)
}

fn finish_journal(root: &Path) -> Result<(), Failure> {
    durable_remove(&journal_path(root)).map_err(|_| Failure::RecoveryRequired)
}

pub fn commit(root: &Path, updates: Vec<Update>) -> Result<(), Failure> {
    let prepared = prepare_transaction(root, updates)?;
    write_journal(root, &prepared.journal)?;

    let mut persistence_failed = false;
    'write: for rank in [0, 1, 2] {
        for file in &prepared.files {
            if file.validated.commit_rank != rank {
                continue;
            }
            match read_current(&file.validated.path) {
                Ok(current) if current == file.validated.previous => {}
                _ => {
                    persistence_failed = true;
                    break 'write;
                }
            }
            if durable_write(&file.validated.path, &file.intended).is_err() {
                persistence_failed = true;
                break 'write;
            }
        }
    }
    let files: Vec<_> = prepared
        .files
        .iter()
        .map(|file| file.validated.clone())
        .collect();
    if persistence_failed {
        if rollback_files(&files).is_ok() && finish_journal(root).is_ok() {
            return Err(Failure::Persistence);
        }
        return Err(Failure::RecoveryRequired);
    }
    sync_target_directories(&files).map_err(|_| Failure::RecoveryRequired)?;
    remove_target_temporary_files(&files).map_err(|_| Failure::RecoveryRequired)?;
    finish_journal(root)
}

pub fn recover(root: &Path) -> io::Result<()> {
    refuse_foreign_transaction(root)
        .map_err(|failure| io::Error::new(io::ErrorKind::InvalidData, failure.message()))?;
    let (present, temporary) = inspect_transaction_directory(root)
        .map_err(|failure| io::Error::new(io::ErrorKind::InvalidData, failure.message()))?;
    if !present {
        if temporary {
            durable_remove(&journal_temporary_path(root))?;
        }
        return Ok(());
    }
    if temporary {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "provider namespace transaction journal has an ambiguous temporary",
        ));
    }
    let path = journal_path(root);
    let raw = read_current(&path)
        .map_err(|failure| io::Error::new(io::ErrorKind::InvalidData, failure.message()))?
        .ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::InvalidData,
                "provider namespace transaction journal disappeared during recovery",
            )
        })?;
    if raw.is_empty() || raw.len() > MAX_JOURNAL_BYTES {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "provider namespace transaction journal violates its byte bound",
        ));
    }
    let journal: Journal = serde_json::from_slice(&raw).map_err(|_| {
        io::Error::new(
            io::ErrorKind::InvalidData,
            "provider namespace transaction journal is malformed",
        )
    })?;
    if serde_json::to_vec(&journal).ok().as_deref() != Some(raw.as_slice()) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "provider namespace transaction journal is noncanonical",
        ));
    }
    let files = validate_journal(root, &journal)
        .map_err(|failure| io::Error::new(io::ErrorKind::InvalidData, failure.message()))?;
    let (all_intended, only_prior_or_intended) = current_states(&files)
        .map_err(|failure| io::Error::new(io::ErrorKind::InvalidData, failure.message()))?;
    if !all_intended && !only_prior_or_intended {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "provider namespace transaction target diverged during recovery",
        ));
    }
    if !all_intended {
        rollback_files(&files).map_err(|failure| io::Error::other(failure.message()))?;
    } else {
        remove_target_temporary_files(&files)?;
        sync_target_directories(&files)?;
    }
    finish_journal(root).map_err(|failure| io::Error::other(failure.message()))
}

#[cfg(test)]
mod tests {
    use std::time::{SystemTime, UNIX_EPOCH};

    use super::*;

    fn temporary_root(label: &str) -> PathBuf {
        let nonce = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .expect("test clock after epoch")
            .as_nanos();
        std::env::temp_dir().join(format!(
            "ion-reference-host-namespace-transaction-{label}-{}-{nonce}",
            std::process::id()
        ))
    }

    fn test_updates(root: &Path) -> Vec<Update> {
        fs::create_dir_all(root.join("events")).expect("event directory");
        fs::create_dir_all(root.join("ops/namespace-usage")).expect("usage directory");
        let id = "11".repeat(32);
        vec![
            Update::new(
                root.join(format!("ops/namespace-usage/{id}.json")),
                b"usage-intended".to_vec(),
            ),
            Update::new(
                root.join(format!("events/{id}.meta.json")),
                b"metadata-intended".to_vec(),
            ),
            Update::new(
                root.join(format!("events/{id}.cbor")),
                b"event-intended".to_vec(),
            ),
        ]
    }

    fn install_journal(root: &Path, updates: Vec<Update>) -> (Journal, Vec<ValidatedFile>) {
        let prepared = prepare_transaction(root, updates).expect("prepared journal");
        let files = validate_journal(root, &prepared.journal).expect("validated journal");
        write_journal(root, &prepared.journal).expect("persisted journal");
        (prepared.journal, files)
    }

    #[test]
    fn normal_commit_is_usage_first_and_removes_journal() {
        let root = temporary_root("commit");
        let updates = test_updates(&root);
        commit(&root, updates).expect("transaction commit");
        assert_eq!(
            fs::read(root.join(format!("ops/namespace-usage/{}.json", "11".repeat(32)))).unwrap(),
            b"usage-intended"
        );
        assert_eq!(
            fs::read(root.join(format!("events/{}.cbor", "11".repeat(32)))).unwrap(),
            b"event-intended"
        );
        assert!(!journal_path(&root).exists());
        fs::remove_dir_all(root).expect("remove test root");
    }

    #[test]
    fn recovery_rolls_back_a_prior_or_intended_mixture() {
        let root = temporary_root("rollback");
        let (_journal, files) = install_journal(&root, test_updates(&root));
        for file in files.iter().filter(|file| file.commit_rank < 2) {
            let intended = if file.commit_rank == 0 {
                b"usage-intended".as_slice()
            } else {
                b"metadata-intended".as_slice()
            };
            durable_write(&file.path, intended).expect("partial intended write");
        }
        recover(&root).expect("recover partial transaction");
        for file in files {
            assert!(!file.path.exists());
        }
        assert!(!journal_path(&root).exists());
        fs::remove_dir_all(root).expect("remove test root");
    }

    #[test]
    fn journal_records_intent_digests_without_target_payload_bytes() {
        let root = temporary_root("digest-only-journal");
        let (_journal, _files) = install_journal(&root, test_updates(&root));
        let raw = fs::read(journal_path(&root)).expect("journal bytes");
        let text = std::str::from_utf8(&raw).expect("journal JSON");
        assert!(!text.contains("event-intended"));
        assert!(!text.contains("intended_bytes_hex"));
        assert!(text.contains("intended_sha256"));
        fs::remove_dir_all(root).expect("remove test root");
    }

    #[test]
    fn recovery_commits_only_when_every_target_is_intended() {
        let root = temporary_root("commit-recovery");
        let updates = test_updates(&root);
        let intended: BTreeMap<_, _> = updates
            .iter()
            .map(|update| (update.path.clone(), update.intended.clone()))
            .collect();
        let (_journal, files) = install_journal(&root, updates);
        for file in &files {
            durable_write(&file.path, &intended[&file.path]).expect("intended write");
        }
        recover(&root).expect("recover complete transaction");
        for file in files {
            assert_eq!(fs::read(&file.path).unwrap(), intended[&file.path]);
        }
        assert!(!journal_path(&root).exists());
        fs::remove_dir_all(root).expect("remove test root");
    }

    #[test]
    fn recovery_fails_closed_without_touching_a_third_state() {
        let root = temporary_root("diverged");
        let (_journal, files) = install_journal(&root, test_updates(&root));
        durable_write(&files[0].path, b"third-state").expect("diverged target");
        let error = recover(&root).expect_err("divergence must fail closed");
        assert_eq!(error.kind(), io::ErrorKind::InvalidData);
        assert_eq!(fs::read(&files[0].path).unwrap(), b"third-state");
        assert!(journal_path(&root).exists());
        fs::remove_dir_all(root).expect("remove test root");
    }

    #[test]
    fn transaction_refuses_targets_outside_the_closed_path_set() {
        let root = temporary_root("closed-targets");
        let id = "11".repeat(32);
        let result = commit(
            &root,
            vec![
                Update::new(
                    root.join(format!("ops/namespace-usage/{id}.json")),
                    b"usage".to_vec(),
                ),
                Update::new(root.join("blobs/not-allowed"), b"blob".to_vec()),
            ],
        );
        assert_eq!(result.unwrap_err(), Failure::Invalid);
        assert!(!journal_path(&root).exists());
    }

    #[test]
    fn startup_refuses_a_nonempty_foreign_node_transaction_store() {
        let root = temporary_root("foreign-node-journal");
        fs::create_dir_all(root.join("ops/namespace-transactions"))
            .expect("foreign transaction directory");
        fs::write(
            root.join("ops/namespace-transactions/current.json"),
            b"unresolved-node-transaction",
        )
        .expect("foreign transaction marker");
        let error = recover(&root).expect_err("foreign transaction must fail closed");
        assert_eq!(error.kind(), io::ErrorKind::InvalidData);
        assert!(
            root.join("ops/namespace-transactions/current.json")
                .exists()
        );
        fs::remove_dir_all(root).expect("remove test root");
    }

    #[cfg(unix)]
    #[test]
    fn transaction_refuses_a_symlinked_event_directory() {
        use std::os::unix::fs::symlink;

        let root = temporary_root("symlinked-events");
        let external = temporary_root("symlinked-events-external");
        fs::create_dir_all(&root).expect("test root");
        fs::create_dir_all(&external).expect("external event directory");
        fs::create_dir_all(root.join("ops/namespace-usage")).expect("usage directory");
        symlink(&external, root.join("events")).expect("event directory symlink");
        let id = "11".repeat(32);
        let result = commit(
            &root,
            vec![
                Update::new(
                    root.join(format!("ops/namespace-usage/{id}.json")),
                    b"usage".to_vec(),
                ),
                Update::new(root.join(format!("events/{id}.cbor")), b"event".to_vec()),
            ],
        );
        assert_eq!(result.unwrap_err(), Failure::Invalid);
        assert!(
            fs::read_dir(&external)
                .expect("external directory")
                .next()
                .is_none()
        );
        fs::remove_file(root.join("events")).expect("remove symlink");
        fs::remove_dir_all(root).expect("remove test root");
        fs::remove_dir_all(external).expect("remove external directory");
    }

    #[cfg(unix)]
    #[test]
    fn recovery_refuses_a_symlinked_ops_ancestor_before_creating_outside_state() {
        use std::os::unix::fs::symlink;

        let root = temporary_root("symlinked-ops");
        let external = temporary_root("symlinked-ops-external");
        fs::create_dir_all(root.join("events")).expect("test root");
        fs::create_dir_all(&external).expect("external operations directory");
        symlink(&external, root.join("ops")).expect("operations directory symlink");

        let error = recover(&root).expect_err("symlinked operations directory must fail closed");
        assert_eq!(error.kind(), io::ErrorKind::InvalidData);
        assert!(!external.join("rust-namespace-transactions").exists());

        fs::remove_file(root.join("ops")).expect("remove operations symlink");
        fs::remove_dir_all(root).expect("remove test root");
        fs::remove_dir_all(external).expect("remove external directory");
    }
}
