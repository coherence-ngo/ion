#![cfg_attr(not(target_os = "android"), allow(dead_code))]

//! Crash-conservative app-private storage for Android root-free pairing.
//!
//! This module owns only the fixed `ion-pairing-v1` directory transaction. It
//! does not prompt, inspect Keystore itself, unwrap credentials, or authenticate
//! the sealed inner vault. Persisted capsule meaning remains owned by
//! `android_pairing_custody`.

use crate::android_pairing_custody::{
    AndroidCustodyPhase, AndroidPairingCustodyEnvelope, KEY_SLOT_ID_BYTES,
    MAX_ANDROID_CUSTODY_BYTES,
};
use std::{
    ffi::OsStr,
    fmt,
    fs::{self, File, OpenOptions},
    io::{self, Read, Write},
    path::{Path, PathBuf},
};

pub(crate) const ANDROID_PAIRING_DIRECTORY: &str = "ion-pairing-v1";
pub(crate) const ANDROID_CUSTODY_FILE: &str = "custody.bin";
pub(crate) const ANDROID_CUSTODY_STAGE_FILE: &str = "custody.stage";

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum AndroidPairingStorageError {
    Unavailable,
    RecoveryRequired,
    OperationRejected,
}

impl AndroidPairingStorageError {
    pub(crate) const fn code(self) -> &'static str {
        match self {
            Self::Unavailable => "mobile_custody_unavailable",
            Self::RecoveryRequired => "mobile_custody_recovery_required",
            Self::OperationRejected => "mobile_custody_operation_rejected",
        }
    }

    fn after_durable_stage(self) -> Self {
        match self {
            Self::OperationRejected => Self::OperationRejected,
            Self::Unavailable | Self::RecoveryRequired => Self::RecoveryRequired,
        }
    }
}

impl fmt::Display for AndroidPairingStorageError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(self.code())
    }
}

impl std::error::Error for AndroidPairingStorageError {}

pub(crate) type AndroidPairingStorageResult<T> = Result<T, AndroidPairingStorageError>;

/// Secret-free result of enumerating the complete reserved Keystore prefix.
///
/// `ExactKeySlot` means the platform proved that the inventory contains exactly
/// one policy-valid alias derived from these bytes. It does not mean the key has
/// been used successfully or that Ion authority was checked.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum PlatformAliasVerdict {
    Empty,
    ExactKeySlot([u8; KEY_SLOT_ID_BYTES]),
    Conflict,
    Unavailable,
}

pub(crate) struct StoredAndroidPairingCustody {
    exact_bytes: Vec<u8>,
    envelope: AndroidPairingCustodyEnvelope,
}

impl StoredAndroidPairingCustody {
    pub(crate) fn exact_bytes(&self) -> &[u8] {
        &self.exact_bytes
    }

    pub(crate) const fn envelope(&self) -> &AndroidPairingCustodyEnvelope {
        &self.envelope
    }

    /// Moves the exact reconciled bytes and decoded envelope together so a
    /// lifecycle command cannot accidentally promote a reconstructed or
    /// substituted pending capsule.
    pub(crate) fn into_parts(self) -> (Vec<u8>, AndroidPairingCustodyEnvelope) {
        (self.exact_bytes, self.envelope)
    }
}

pub(crate) enum AndroidPairingStorageState {
    Absent,
    ReadyLocked(Box<StoredAndroidPairingCustody>),
    RecoveryRequired,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum AndroidPairingStorageProbeState {
    Empty,
    DecodedCommitted,
    RecoveryRequired,
}

/// First half of startup reconciliation. A decoded probe exposes the public
/// KeySlotId needed to ask Kotlin for a complete-prefix alias verdict, while
/// retaining the exact bytes for a final anti-staleness check.
pub(crate) struct AndroidPairingStorageProbe {
    no_backup_files_dir: PathBuf,
    state: AndroidPairingStorageProbeState,
    committed: Option<StoredAndroidPairingCustody>,
}

impl AndroidPairingStorageProbe {
    pub(crate) const fn state(&self) -> AndroidPairingStorageProbeState {
        self.state
    }

    pub(crate) const fn committed(&self) -> Option<&StoredAndroidPairingCustody> {
        self.committed.as_ref()
    }
}

/// Unforgeable outside this module: retaining this value is the Rust proof that
/// rollback or commit refers to the exact stage created by this operation.
pub(crate) struct AndroidPairingStage {
    no_backup_files_dir: PathBuf,
    exact_bytes: Vec<u8>,
    phase: AndroidCustodyPhase,
}

impl AndroidPairingStage {
    /// Exact bytes written, synced, reread and decoded by
    /// `create_android_pairing_stage`. Callers may use this only for a second
    /// authenticated semantic reopen before the guarded commit.
    pub(crate) fn exact_bytes(&self) -> &[u8] {
        &self.exact_bytes
    }
}

struct FixedInventory {
    custody_bin: bool,
    custody_stage: bool,
}

struct DecodedFile {
    exact_bytes: Vec<u8>,
    envelope: AndroidPairingCustodyEnvelope,
}

pub(crate) fn probe_android_pairing_storage(
    no_backup_files_dir: &Path,
) -> AndroidPairingStorageResult<AndroidPairingStorageProbe> {
    validate_no_backup_root(no_backup_files_dir)?;
    let inventory = match inspect_fixed_inventory(no_backup_files_dir) {
        Ok(inventory) => inventory,
        Err(AndroidPairingStorageError::RecoveryRequired) => {
            return Ok(AndroidPairingStorageProbe {
                no_backup_files_dir: no_backup_files_dir.to_path_buf(),
                state: AndroidPairingStorageProbeState::RecoveryRequired,
                committed: None,
            });
        }
        Err(error) => return Err(error),
    };

    if inventory.custody_stage {
        return Ok(AndroidPairingStorageProbe {
            no_backup_files_dir: no_backup_files_dir.to_path_buf(),
            state: AndroidPairingStorageProbeState::RecoveryRequired,
            committed: None,
        });
    }
    if !inventory.custody_bin {
        return Ok(AndroidPairingStorageProbe {
            no_backup_files_dir: no_backup_files_dir.to_path_buf(),
            state: AndroidPairingStorageProbeState::Empty,
            committed: None,
        });
    }

    let directory = pairing_directory(no_backup_files_dir);
    let decoded = match read_exact_capsule(&directory.join(ANDROID_CUSTODY_FILE)) {
        Ok(decoded) => decoded,
        Err(AndroidPairingStorageError::RecoveryRequired) => {
            return Ok(AndroidPairingStorageProbe {
                no_backup_files_dir: no_backup_files_dir.to_path_buf(),
                state: AndroidPairingStorageProbeState::RecoveryRequired,
                committed: None,
            });
        }
        Err(error) => return Err(error),
    };
    Ok(AndroidPairingStorageProbe {
        no_backup_files_dir: no_backup_files_dir.to_path_buf(),
        state: AndroidPairingStorageProbeState::DecodedCommitted,
        committed: Some(StoredAndroidPairingCustody {
            exact_bytes: decoded.exact_bytes,
            envelope: decoded.envelope,
        }),
    })
}

/// Completes startup reconciliation after Kotlin reports the complete reserved
/// alias-prefix inventory. Storage is exact-reread before `ready_locked` or
/// `absent` is returned, so a stale probe fails closed.
pub(crate) fn reconcile_android_pairing_storage(
    probe: AndroidPairingStorageProbe,
    alias_verdict: PlatformAliasVerdict,
) -> AndroidPairingStorageResult<AndroidPairingStorageState> {
    if probe.state == AndroidPairingStorageProbeState::RecoveryRequired {
        return Ok(AndroidPairingStorageState::RecoveryRequired);
    }
    if alias_verdict == PlatformAliasVerdict::Unavailable {
        return Err(AndroidPairingStorageError::Unavailable);
    }
    if alias_verdict == PlatformAliasVerdict::Conflict {
        return Ok(AndroidPairingStorageState::RecoveryRequired);
    }

    let inventory = match inspect_fixed_inventory(&probe.no_backup_files_dir) {
        Ok(inventory) => inventory,
        Err(AndroidPairingStorageError::RecoveryRequired) => {
            return Ok(AndroidPairingStorageState::RecoveryRequired);
        }
        Err(error) => return Err(error),
    };

    if inventory.custody_stage {
        return Ok(AndroidPairingStorageState::RecoveryRequired);
    }
    match probe.state {
        AndroidPairingStorageProbeState::Empty => {
            if inventory.custody_bin || probe.committed.is_some() {
                return Ok(AndroidPairingStorageState::RecoveryRequired);
            }
            return Ok(match alias_verdict {
                PlatformAliasVerdict::Empty => AndroidPairingStorageState::Absent,
                PlatformAliasVerdict::ExactKeySlot(_)
                | PlatformAliasVerdict::Conflict
                | PlatformAliasVerdict::Unavailable => AndroidPairingStorageState::RecoveryRequired,
            });
        }
        AndroidPairingStorageProbeState::DecodedCommitted => {
            if !inventory.custody_bin {
                return Ok(AndroidPairingStorageState::RecoveryRequired);
            }
        }
        AndroidPairingStorageProbeState::RecoveryRequired => {
            return Ok(AndroidPairingStorageState::RecoveryRequired);
        }
    }

    let Some(probed) = probe.committed else {
        return Ok(AndroidPairingStorageState::RecoveryRequired);
    };
    let directory = pairing_directory(&probe.no_backup_files_dir);
    let decoded = match read_exact_capsule(&directory.join(ANDROID_CUSTODY_FILE)) {
        Ok(decoded) => decoded,
        Err(AndroidPairingStorageError::RecoveryRequired) => {
            return Ok(AndroidPairingStorageState::RecoveryRequired);
        }
        Err(error) => return Err(error),
    };
    let PlatformAliasVerdict::ExactKeySlot(alias_slot) = alias_verdict else {
        return Ok(AndroidPairingStorageState::RecoveryRequired);
    };
    if decoded.exact_bytes != probed.exact_bytes
        || decoded.envelope.key_slot_id() != &alias_slot
        || probed.envelope.key_slot_id() != &alias_slot
    {
        return Ok(AndroidPairingStorageState::RecoveryRequired);
    }

    Ok(AndroidPairingStorageState::ReadyLocked(Box::new(
        StoredAndroidPairingCustody {
            exact_bytes: probed.exact_bytes,
            envelope: probed.envelope,
        },
    )))
}

/// Encodes through the custody codec, creates `custody.stage` without
/// replacement, syncs it, then exact-rereads and decodes it before returning
/// the same-operation handle.
pub(crate) fn create_android_pairing_stage(
    no_backup_files_dir: &Path,
    envelope: &AndroidPairingCustodyEnvelope,
) -> AndroidPairingStorageResult<AndroidPairingStage> {
    validate_no_backup_root(no_backup_files_dir)?;
    let exact_bytes = envelope
        .encode()
        .map_err(|_| AndroidPairingStorageError::OperationRejected)?;
    if exact_bytes.is_empty() || exact_bytes.len() > MAX_ANDROID_CUSTODY_BYTES {
        return Err(AndroidPairingStorageError::OperationRejected);
    }

    let directory = ensure_pairing_directory(no_backup_files_dir)?;
    let inventory = inspect_fixed_inventory(no_backup_files_dir)?;
    if inventory.custody_stage {
        return Err(AndroidPairingStorageError::RecoveryRequired);
    }

    match envelope.phase() {
        AndroidCustodyPhase::Pending => {
            if inventory.custody_bin {
                // Distinguish a valid repeated begin from malformed residue.
                read_exact_capsule(&directory.join(ANDROID_CUSTODY_FILE))?;
                return Err(AndroidPairingStorageError::OperationRejected);
            }
        }
        AndroidCustodyPhase::Active => {
            if !inventory.custody_bin {
                return Err(AndroidPairingStorageError::OperationRejected);
            }
            let committed = read_exact_capsule(&directory.join(ANDROID_CUSTODY_FILE))?;
            if !active_preserves_pending(&committed.envelope, envelope) {
                return Err(AndroidPairingStorageError::OperationRejected);
            }
        }
    }

    let stage_path = directory.join(ANDROID_CUSTODY_STAGE_FILE);
    let mut options = OpenOptions::new();
    options.write(true).create_new(true);
    let mut stage = match options.open(&stage_path) {
        Ok(file) => file,
        Err(error) if error.kind() == io::ErrorKind::AlreadyExists => {
            return Err(AndroidPairingStorageError::RecoveryRequired);
        }
        Err(_) => return Err(AndroidPairingStorageError::Unavailable),
    };
    if stage.write_all(&exact_bytes).is_err() || stage.sync_all().is_err() {
        return Err(AndroidPairingStorageError::RecoveryRequired);
    }
    drop(stage);

    let reread =
        read_exact_capsule(&stage_path).map_err(AndroidPairingStorageError::after_durable_stage)?;
    if reread.exact_bytes != exact_bytes || reread.envelope.phase() != envelope.phase() {
        return Err(AndroidPairingStorageError::RecoveryRequired);
    }

    Ok(AndroidPairingStage {
        no_backup_files_dir: no_backup_files_dir.to_path_buf(),
        exact_bytes,
        phase: envelope.phase(),
    })
}

/// Installs a pending capsule without ever replacing an existing committed
/// capsule. A platform no-replace move is the commit point where available;
/// the fallback's hard-link create retains the same collision guarantee. Any
/// non-atomic cleanup residue remains fail-closed.
pub(crate) fn install_pending_android_pairing(
    stage: &AndroidPairingStage,
) -> AndroidPairingStorageResult<()> {
    validate_no_backup_root(&stage.no_backup_files_dir)
        .map_err(AndroidPairingStorageError::after_durable_stage)?;
    if stage.phase != AndroidCustodyPhase::Pending {
        return Err(AndroidPairingStorageError::OperationRejected);
    }
    let directory = pairing_directory(&stage.no_backup_files_dir);
    let inventory = inspect_fixed_inventory(&stage.no_backup_files_dir)
        .map_err(AndroidPairingStorageError::after_durable_stage)?;
    if inventory.custody_bin || !inventory.custody_stage {
        return Err(AndroidPairingStorageError::RecoveryRequired);
    }
    verify_exact_stage(stage)?;

    let stage_path = directory.join(ANDROID_CUSTODY_STAGE_FILE);
    let custody_path = directory.join(ANDROID_CUSTODY_FILE);
    if install_stage_without_replace(&directory, &stage_path, &custody_path).is_err() {
        return Err(AndroidPairingStorageError::RecoveryRequired);
    }

    let final_inventory = inspect_fixed_inventory(&stage.no_backup_files_dir)
        .map_err(AndroidPairingStorageError::after_durable_stage)?;
    if !final_inventory.custody_bin || final_inventory.custody_stage {
        return Err(AndroidPairingStorageError::RecoveryRequired);
    }
    let committed = read_exact_capsule(&custody_path)
        .map_err(AndroidPairingStorageError::after_durable_stage)?;
    if committed.exact_bytes != stage.exact_bytes
        || committed.envelope.phase() != AndroidCustodyPhase::Pending
    {
        return Err(AndroidPairingStorageError::RecoveryRequired);
    }
    Ok(())
}

/// Atomically replaces an exact pending `custody.bin` with the already-synced
/// active stage. `expected_old_bytes` must be the exact bytes previously
/// reconciled by this process; a stale guard leaves the stage fail-closed.
pub(crate) fn replace_pending_android_pairing(
    stage: &AndroidPairingStage,
    expected_old_bytes: &[u8],
) -> AndroidPairingStorageResult<()> {
    validate_no_backup_root(&stage.no_backup_files_dir)
        .map_err(AndroidPairingStorageError::after_durable_stage)?;
    if stage.phase != AndroidCustodyPhase::Active {
        return Err(AndroidPairingStorageError::OperationRejected);
    }
    let directory = pairing_directory(&stage.no_backup_files_dir);
    let inventory = inspect_fixed_inventory(&stage.no_backup_files_dir)
        .map_err(AndroidPairingStorageError::after_durable_stage)?;
    if !inventory.custody_bin || !inventory.custody_stage {
        return Err(AndroidPairingStorageError::RecoveryRequired);
    }
    let staged = verify_exact_stage(stage)?;
    let custody_path = directory.join(ANDROID_CUSTODY_FILE);
    let committed = read_exact_capsule(&custody_path)
        .map_err(AndroidPairingStorageError::after_durable_stage)?;
    if committed.exact_bytes != expected_old_bytes
        || committed.envelope.phase() != AndroidCustodyPhase::Pending
        || !active_preserves_pending(&committed.envelope, &staged.envelope)
    {
        return Err(AndroidPairingStorageError::RecoveryRequired);
    }

    // Re-read immediately before the single-filesystem rename. The app-level
    // operation permit excludes a second writer; this guard detects stale Rust
    // state or out-of-band mutation without inventing a newest-file rule.
    let guarded = read_exact_capsule(&custody_path)
        .map_err(AndroidPairingStorageError::after_durable_stage)?;
    if guarded.exact_bytes != expected_old_bytes {
        return Err(AndroidPairingStorageError::RecoveryRequired);
    }

    let stage_path = directory.join(ANDROID_CUSTODY_STAGE_FILE);
    if fs::rename(&stage_path, &custody_path).is_err() {
        return Err(AndroidPairingStorageError::RecoveryRequired);
    }
    sync_directory(&directory).map_err(|_| AndroidPairingStorageError::RecoveryRequired)?;

    let final_inventory = inspect_fixed_inventory(&stage.no_backup_files_dir)
        .map_err(AndroidPairingStorageError::after_durable_stage)?;
    if !final_inventory.custody_bin || final_inventory.custody_stage {
        return Err(AndroidPairingStorageError::RecoveryRequired);
    }
    let committed = read_exact_capsule(&custody_path)
        .map_err(AndroidPairingStorageError::after_durable_stage)?;
    if committed.exact_bytes != stage.exact_bytes
        || committed.envelope.phase() != AndroidCustodyPhase::Active
    {
        return Err(AndroidPairingStorageError::RecoveryRequired);
    }
    Ok(())
}

/// Removes only the exact pending stage represented by this live handle, only
/// while no committed capsule exists, syncs the directory, and proves that both
/// fixed custody names are absent. Alias rollback remains a separate Kotlin
/// operation after this proof.
pub(crate) fn rollback_android_pairing_stage(
    stage: &AndroidPairingStage,
) -> AndroidPairingStorageResult<()> {
    validate_no_backup_root(&stage.no_backup_files_dir)
        .map_err(AndroidPairingStorageError::after_durable_stage)?;
    if stage.phase != AndroidCustodyPhase::Pending {
        return Err(AndroidPairingStorageError::OperationRejected);
    }
    let directory = pairing_directory(&stage.no_backup_files_dir);
    let inventory = inspect_fixed_inventory(&stage.no_backup_files_dir)
        .map_err(AndroidPairingStorageError::after_durable_stage)?;
    if inventory.custody_bin || !inventory.custody_stage {
        return Err(AndroidPairingStorageError::RecoveryRequired);
    }
    verify_exact_stage(stage)?;

    if fs::remove_file(directory.join(ANDROID_CUSTODY_STAGE_FILE)).is_err() {
        return Err(AndroidPairingStorageError::RecoveryRequired);
    }
    sync_directory(&directory).map_err(|_| AndroidPairingStorageError::RecoveryRequired)?;
    let final_inventory = inspect_fixed_inventory(&stage.no_backup_files_dir)
        .map_err(AndroidPairingStorageError::after_durable_stage)?;
    if final_inventory.custody_bin || final_inventory.custody_stage {
        return Err(AndroidPairingStorageError::RecoveryRequired);
    }
    Ok(())
}

fn verify_exact_stage(stage: &AndroidPairingStage) -> AndroidPairingStorageResult<DecodedFile> {
    let path = pairing_directory(&stage.no_backup_files_dir).join(ANDROID_CUSTODY_STAGE_FILE);
    let decoded =
        read_exact_capsule(&path).map_err(AndroidPairingStorageError::after_durable_stage)?;
    if decoded.exact_bytes != stage.exact_bytes || decoded.envelope.phase() != stage.phase {
        return Err(AndroidPairingStorageError::RecoveryRequired);
    }
    Ok(decoded)
}

fn active_preserves_pending(
    pending: &AndroidPairingCustodyEnvelope,
    active: &AndroidPairingCustodyEnvelope,
) -> bool {
    pending.phase() == AndroidCustodyPhase::Pending
        && active.phase() == AndroidCustodyPhase::Active
        && pending.key_slot_id() == active.key_slot_id()
        && pending.vault_binding_id() == active.vault_binding_id()
        && pending.identity_id() == active.identity_id()
        && pending.request_id() == active.request_id()
        && pending.device_key_id() == active.device_key_id()
        && pending.exact_request_json() == active.exact_request_json()
        && pending.wrapper() == active.wrapper()
}

fn pairing_directory(no_backup_files_dir: &Path) -> PathBuf {
    no_backup_files_dir.join(ANDROID_PAIRING_DIRECTORY)
}

fn validate_no_backup_root(no_backup_files_dir: &Path) -> AndroidPairingStorageResult<()> {
    if !no_backup_files_dir.is_absolute() {
        return Err(AndroidPairingStorageError::OperationRejected);
    }
    let metadata = match fs::symlink_metadata(no_backup_files_dir) {
        Ok(metadata) => metadata,
        Err(error) if error.kind() == io::ErrorKind::NotFound => {
            return Err(AndroidPairingStorageError::Unavailable);
        }
        Err(_) => return Err(AndroidPairingStorageError::Unavailable),
    };
    if metadata.file_type().is_symlink() || !metadata.is_dir() {
        return Err(AndroidPairingStorageError::RecoveryRequired);
    }
    Ok(())
}

fn ensure_pairing_directory(no_backup_files_dir: &Path) -> AndroidPairingStorageResult<PathBuf> {
    validate_no_backup_root(no_backup_files_dir)?;

    let directory = pairing_directory(no_backup_files_dir);
    match fs::create_dir(&directory) {
        Ok(()) => {
            sync_directory(no_backup_files_dir)
                .map_err(|_| AndroidPairingStorageError::RecoveryRequired)?;
        }
        Err(error) if error.kind() == io::ErrorKind::AlreadyExists => {}
        Err(_) => return Err(AndroidPairingStorageError::Unavailable),
    }
    let metadata = fs::symlink_metadata(&directory)
        .map_err(|_| AndroidPairingStorageError::RecoveryRequired)?;
    if metadata.file_type().is_symlink() || !metadata.is_dir() {
        return Err(AndroidPairingStorageError::RecoveryRequired);
    }
    Ok(directory)
}

fn inspect_fixed_inventory(
    no_backup_files_dir: &Path,
) -> AndroidPairingStorageResult<FixedInventory> {
    validate_no_backup_root(no_backup_files_dir)?;
    let directory = pairing_directory(no_backup_files_dir);
    let directory_metadata = match fs::symlink_metadata(&directory) {
        Ok(metadata) => metadata,
        Err(error) if error.kind() == io::ErrorKind::NotFound => {
            return Ok(FixedInventory {
                custody_bin: false,
                custody_stage: false,
            });
        }
        Err(_) => return Err(AndroidPairingStorageError::Unavailable),
    };
    if directory_metadata.file_type().is_symlink() || !directory_metadata.is_dir() {
        return Err(AndroidPairingStorageError::RecoveryRequired);
    }

    let mut inventory = FixedInventory {
        custody_bin: false,
        custody_stage: false,
    };
    let entries = fs::read_dir(&directory).map_err(|_| AndroidPairingStorageError::Unavailable)?;
    for entry in entries {
        let entry = entry.map_err(|_| AndroidPairingStorageError::Unavailable)?;
        let name = entry.file_name();
        let known = if name == OsStr::new(ANDROID_CUSTODY_FILE) {
            &mut inventory.custody_bin
        } else if name == OsStr::new(ANDROID_CUSTODY_STAGE_FILE) {
            &mut inventory.custody_stage
        } else {
            return Err(AndroidPairingStorageError::RecoveryRequired);
        };
        if *known {
            return Err(AndroidPairingStorageError::RecoveryRequired);
        }
        let metadata = fs::symlink_metadata(entry.path())
            .map_err(|_| AndroidPairingStorageError::RecoveryRequired)?;
        if metadata.file_type().is_symlink() || !metadata.is_file() {
            return Err(AndroidPairingStorageError::RecoveryRequired);
        }
        *known = true;
    }
    Ok(inventory)
}

fn read_exact_capsule(path: &Path) -> AndroidPairingStorageResult<DecodedFile> {
    let before =
        fs::symlink_metadata(path).map_err(|_| AndroidPairingStorageError::RecoveryRequired)?;
    if before.file_type().is_symlink() || !before.is_file() {
        return Err(AndroidPairingStorageError::RecoveryRequired);
    }
    let expected_length =
        usize::try_from(before.len()).map_err(|_| AndroidPairingStorageError::RecoveryRequired)?;
    if expected_length == 0 || expected_length > MAX_ANDROID_CUSTODY_BYTES {
        return Err(AndroidPairingStorageError::RecoveryRequired);
    }

    let file = File::open(path).map_err(|_| AndroidPairingStorageError::RecoveryRequired)?;
    let opened = file
        .metadata()
        .map_err(|_| AndroidPairingStorageError::RecoveryRequired)?;
    if !opened.is_file() || opened.len() != before.len() {
        return Err(AndroidPairingStorageError::RecoveryRequired);
    }
    let mut exact_bytes = Vec::with_capacity(expected_length);
    file.take((MAX_ANDROID_CUSTODY_BYTES as u64).saturating_add(1))
        .read_to_end(&mut exact_bytes)
        .map_err(|_| AndroidPairingStorageError::RecoveryRequired)?;
    if exact_bytes.len() != expected_length || exact_bytes.len() > MAX_ANDROID_CUSTODY_BYTES {
        return Err(AndroidPairingStorageError::RecoveryRequired);
    }

    let after =
        fs::symlink_metadata(path).map_err(|_| AndroidPairingStorageError::RecoveryRequired)?;
    if after.file_type().is_symlink() || !after.is_file() || after.len() != before.len() {
        return Err(AndroidPairingStorageError::RecoveryRequired);
    }
    let envelope = AndroidPairingCustodyEnvelope::decode(&exact_bytes)
        .map_err(|_| AndroidPairingStorageError::RecoveryRequired)?;
    if envelope
        .encode()
        .map_err(|_| AndroidPairingStorageError::RecoveryRequired)?
        != exact_bytes
    {
        return Err(AndroidPairingStorageError::RecoveryRequired);
    }
    Ok(DecodedFile {
        exact_bytes,
        envelope,
    })
}

fn sync_directory(path: &Path) -> io::Result<()> {
    File::open(path)?.sync_all()
}

#[cfg(any(target_os = "android", target_os = "linux", target_vendor = "apple"))]
fn install_stage_without_replace(
    directory: &Path,
    stage_path: &Path,
    custody_path: &Path,
) -> io::Result<()> {
    rustix::fs::renameat_with(
        rustix::fs::CWD,
        stage_path,
        rustix::fs::CWD,
        custody_path,
        rustix::fs::RenameFlags::NOREPLACE,
    )
    .map_err(io::Error::from)?;
    sync_directory(directory)
}

#[cfg(not(any(target_os = "android", target_os = "linux", target_vendor = "apple")))]
fn install_stage_without_replace(
    directory: &Path,
    stage_path: &Path,
    custody_path: &Path,
) -> io::Result<()> {
    fs::hard_link(stage_path, custody_path)?;
    sync_directory(directory)?;
    fs::remove_file(stage_path)?;
    sync_directory(directory)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::android_pairing_custody::{
        ANDROID_WRAPPED_CREDENTIAL_BYTES, ANDROID_WRAPPER_IV_BYTES, AndroidCredentialWrapper,
    };
    use ed25519_dalek::{Signer as _, SigningKey};
    use ion_client_engine::{
        DEVICE_PERMITTED_KINDS, DevicePairingRequest, DevicePairingRequestBody,
        PAIRING_REQUEST_ID_DOMAIN, PAIRING_REQUEST_SCHEMA, PAIRING_REQUEST_SIGNATURE_DOMAIN,
        PAIRING_REQUEST_WARNING, PAIRING_STATUS,
    };
    use ion_core::{Digest32, event_id_from_complete_bytes, identity_id_from_genesis, key_id};
    use ion_vault::{
        Credential, KdfParams, KeyRole, KeySecret, PendingDeviceSecret, Plaintext, seal,
        seal_pending_device,
    };
    use sha2::{Digest as _, Sha256};
    use std::sync::{OnceLock, atomic::AtomicU64, atomic::Ordering};

    const REVIEWED_GENESIS: &[u8] = include_bytes!(
        "../../../../tests/fixtures/gate-1/materialization/ION-G1-FX-VALID-GENESIS-001/v2/event.cbor"
    );
    const REVIEWED_DELEGATION: &[u8] = include_bytes!(
        "../../../../tests/fixtures/gate-1/candidate-vectors/ION-G1-FX-VALID-DELEGATION-001.cbor"
    );
    const REVIEWED_DEVICE_SEED: [u8; 32] = [
        0x4c, 0xcd, 0x08, 0x9b, 0x28, 0xff, 0x96, 0xda, 0x9d, 0xb6, 0xc3, 0x46, 0xec, 0x11, 0x4e,
        0x0f, 0x5b, 0x8a, 0x31, 0x9f, 0x35, 0xab, 0xa6, 0x24, 0xda, 0x8c, 0xf6, 0xed, 0x4f, 0xb8,
        0xa6, 0xfb,
    ];

    struct CapsuleFixtures {
        pending: Vec<u8>,
        active: Vec<u8>,
        key_slot_id: [u8; KEY_SLOT_ID_BYTES],
    }

    static CAPSULE_FIXTURES: OnceLock<CapsuleFixtures> = OnceLock::new();
    static NEXT_TEMP_DIRECTORY: AtomicU64 = AtomicU64::new(1);

    struct TempRoot(PathBuf);

    impl TempRoot {
        fn new() -> Self {
            let sequence = NEXT_TEMP_DIRECTORY.fetch_add(1, Ordering::Relaxed);
            let path = std::env::temp_dir().join(format!(
                "ion-android-pairing-storage-{}-{sequence}",
                std::process::id()
            ));
            fs::create_dir(&path).expect("create isolated storage root");
            Self(path)
        }

        fn path(&self) -> &Path {
            &self.0
        }

        fn pairing_directory(&self) -> PathBuf {
            self.0.join(ANDROID_PAIRING_DIRECTORY)
        }

        fn create_pairing_directory(&self) -> PathBuf {
            let directory = self.pairing_directory();
            fs::create_dir(&directory).expect("create pairing directory");
            directory
        }
    }

    impl Drop for TempRoot {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    fn fixtures() -> &'static CapsuleFixtures {
        CAPSULE_FIXTURES.get_or_init(|| {
            let genesis_event_id =
                event_id_from_complete_bytes(REVIEWED_GENESIS).expect("reviewed genesis EventId");
            let identity_id = identity_id_from_genesis(genesis_event_id);
            let device_signing_key = SigningKey::from_bytes(&REVIEWED_DEVICE_SEED);
            let device_public_key = device_signing_key.verifying_key().to_bytes();
            let body = DevicePairingRequestBody {
                device_key_id: key_id(identity_id, &device_public_key).to_string(),
                device_public_key_hex: lower_hex(&device_public_key),
                expires_at_ms: None,
                identity_id: identity_id.to_string(),
                permitted_event_kinds: DEVICE_PERMITTED_KINDS
                    .iter()
                    .map(ToString::to_string)
                    .collect(),
                request_nonce_hex: lower_hex(&[0x24; 32]),
                scope: None,
            };
            let body_bytes = serde_json::to_vec(&body).expect("serialize pairing body");
            let mut signed_payload = PAIRING_REQUEST_SIGNATURE_DOMAIN.to_vec();
            signed_payload.extend_from_slice(&body_bytes);
            let signature = device_signing_key.sign(&signed_payload).to_bytes();
            let mut request_id_digest = Sha256::new();
            request_id_digest.update(PAIRING_REQUEST_ID_DOMAIN);
            request_id_digest.update(&signed_payload);
            request_id_digest.update(signature);
            let request_id: [u8; 32] = request_id_digest.finalize().into();
            let request = DevicePairingRequest {
                body,
                request_id: Digest32::new(request_id).to_string(),
                schema_version: PAIRING_REQUEST_SCHEMA.to_owned(),
                signature_hex: lower_hex(&signature),
                signed_payload_hex: lower_hex(&signed_payload),
                status: PAIRING_STATUS.to_owned(),
                warning: PAIRING_REQUEST_WARNING.to_owned(),
            };
            let exact_request_json =
                serde_json::to_vec_pretty(&request).expect("serialize pairing request");

            let credential = Credential::new(vec![0x31; 32]).expect("test credential");
            let continuity = vec![REVIEWED_GENESIS.to_vec(), REVIEWED_DELEGATION.to_vec()];
            let pending_secret = PendingDeviceSecret::new(
                identity_id.into_bytes(),
                REVIEWED_DEVICE_SEED,
                [0x24; 32],
                request_id,
                continuity.clone(),
            )
            .expect("valid pending secret");
            let sealed_pending =
                seal_pending_device(&pending_secret, &credential, KdfParams::PROFILE_FLOOR)
                    .expect("seal pending fixture");
            let wrapper = AndroidCredentialWrapper::new(
                [0x44; ANDROID_WRAPPER_IV_BYTES],
                [0x55; ANDROID_WRAPPED_CREDENTIAL_BYTES],
            );
            let key_slot_id = [0x66; KEY_SLOT_ID_BYTES];
            let pending_envelope = AndroidPairingCustodyEnvelope::new_pending(
                key_slot_id,
                exact_request_json,
                wrapper,
                sealed_pending,
            )
            .expect("valid pending envelope");
            let pending = pending_envelope.encode().expect("encode pending fixture");

            let delegation_event_id = event_id_from_complete_bytes(REVIEWED_DELEGATION)
                .expect("reviewed delegation EventId");
            let device_vault = Plaintext::new(
                identity_id.into_bytes(),
                vec![KeySecret::new(
                    key_id(identity_id, &device_public_key).into_bytes(),
                    KeyRole::Device,
                    REVIEWED_DEVICE_SEED,
                    Some(delegation_event_id.into_bytes()),
                )],
                continuity,
            )
            .expect("valid active device vault");
            let sealed_device = seal(&device_vault, &credential, KdfParams::PROFILE_FLOOR)
                .expect("seal active fixture");
            let active = pending_envelope
                .promote_to_active(sealed_device, delegation_event_id.into_bytes())
                .expect("promote active fixture")
                .encode()
                .expect("encode active fixture");

            CapsuleFixtures {
                pending,
                active,
                key_slot_id,
            }
        })
    }

    fn lower_hex(bytes: &[u8]) -> String {
        const HEX: &[u8; 16] = b"0123456789abcdef";
        let mut encoded = String::with_capacity(bytes.len() * 2);
        for byte in bytes {
            encoded.push(HEX[(byte >> 4) as usize] as char);
            encoded.push(HEX[(byte & 0x0f) as usize] as char);
        }
        encoded
    }

    fn pending_envelope() -> AndroidPairingCustodyEnvelope {
        AndroidPairingCustodyEnvelope::decode(&fixtures().pending).expect("decode pending fixture")
    }

    fn active_envelope() -> AndroidPairingCustodyEnvelope {
        AndroidPairingCustodyEnvelope::decode(&fixtures().active).expect("decode active fixture")
    }

    fn assert_recovery(result: AndroidPairingStorageResult<AndroidPairingStorageState>) {
        assert!(matches!(
            result,
            Ok(AndroidPairingStorageState::RecoveryRequired)
        ));
    }

    fn reconcile(
        root: &Path,
        alias_verdict: PlatformAliasVerdict,
    ) -> AndroidPairingStorageResult<AndroidPairingStorageState> {
        let probe = probe_android_pairing_storage(root)?;
        reconcile_android_pairing_storage(probe, alias_verdict)
    }

    fn install_pending(root: &TempRoot) {
        let stage = create_android_pairing_stage(root.path(), &pending_envelope())
            .expect("create pending stage");
        install_pending_android_pairing(&stage).expect("install pending capsule");
    }

    #[test]
    fn alias_only_and_crash_before_stage_require_recovery() {
        let root = TempRoot::new();
        assert_recovery(reconcile(
            root.path(),
            PlatformAliasVerdict::ExactKeySlot(fixtures().key_slot_id),
        ));
        assert!(matches!(
            reconcile(root.path(), PlatformAliasVerdict::Empty),
            Ok(AndroidPairingStorageState::Absent)
        ));
    }

    #[test]
    fn unavailable_or_relative_root_never_reports_absent() {
        assert_eq!(
            probe_android_pairing_storage(Path::new("relative-no-backup-root")).err(),
            Some(AndroidPairingStorageError::OperationRejected)
        );
        let root = TempRoot::new();
        assert_eq!(
            probe_android_pairing_storage(&root.path().join("missing")).err(),
            Some(AndroidPairingStorageError::Unavailable)
        );
    }

    #[test]
    fn bin_only_requires_recovery() {
        let root = TempRoot::new();
        install_pending(&root);
        assert_recovery(reconcile(root.path(), PlatformAliasVerdict::Empty));
    }

    #[test]
    fn stage_only_and_crash_after_stage_require_recovery() {
        let root = TempRoot::new();
        let stage = create_android_pairing_stage(root.path(), &pending_envelope())
            .expect("create pending stage");
        drop(stage);
        let probe = probe_android_pairing_storage(root.path()).expect("probe stage residue");
        assert_eq!(
            probe.state(),
            AndroidPairingStorageProbeState::RecoveryRequired
        );
        assert_recovery(reconcile_android_pairing_storage(
            probe,
            PlatformAliasVerdict::Unavailable,
        ));
        assert_recovery(reconcile(
            root.path(),
            PlatformAliasVerdict::ExactKeySlot(fixtures().key_slot_id),
        ));
    }

    #[test]
    fn extra_and_non_file_entries_are_refused() {
        let extra_root = TempRoot::new();
        let extra_directory = extra_root.create_pairing_directory();
        fs::write(extra_directory.join("unexpected"), b"residue").expect("write extra entry");
        assert_recovery(reconcile(extra_root.path(), PlatformAliasVerdict::Empty));

        let non_file_root = TempRoot::new();
        let non_file_directory = non_file_root.create_pairing_directory();
        fs::create_dir(non_file_directory.join(ANDROID_CUSTODY_STAGE_FILE))
            .expect("create non-file stage");
        assert_recovery(reconcile(non_file_root.path(), PlatformAliasVerdict::Empty));
    }

    #[cfg(unix)]
    #[test]
    fn symlinked_fixed_entry_is_refused() {
        use std::os::unix::fs::symlink;

        let root = TempRoot::new();
        let directory = root.create_pairing_directory();
        let target = root.path().join("target");
        fs::write(&target, &fixtures().pending).expect("write symlink target");
        symlink(&target, directory.join(ANDROID_CUSTODY_FILE)).expect("create custody symlink");
        assert_recovery(reconcile(
            root.path(),
            PlatformAliasVerdict::ExactKeySlot(fixtures().key_slot_id),
        ));
    }

    #[test]
    fn truncated_capsule_is_recovery_required_not_absent() {
        let root = TempRoot::new();
        let directory = root.create_pairing_directory();
        let mut truncated = fixtures().pending.clone();
        truncated.pop();
        fs::write(directory.join(ANDROID_CUSTODY_FILE), truncated)
            .expect("write truncated capsule");
        assert_recovery(reconcile(
            root.path(),
            PlatformAliasVerdict::ExactKeySlot(fixtures().key_slot_id),
        ));
    }

    #[test]
    fn create_collision_preserves_existing_stage_and_requires_recovery() {
        let root = TempRoot::new();
        let directory = root.create_pairing_directory();
        fs::write(
            directory.join(ANDROID_CUSTODY_STAGE_FILE),
            &fixtures().pending,
        )
        .expect("write colliding stage");
        let before =
            fs::read(directory.join(ANDROID_CUSTODY_STAGE_FILE)).expect("read colliding stage");
        assert_eq!(
            create_android_pairing_stage(root.path(), &pending_envelope()).err(),
            Some(AndroidPairingStorageError::RecoveryRequired)
        );
        assert_eq!(
            fs::read(directory.join(ANDROID_CUSTODY_STAGE_FILE)).expect("reread colliding stage"),
            before
        );
    }

    #[test]
    fn pending_install_is_create_only_synced_and_reconciles_ready_locked() {
        let root = TempRoot::new();
        let stage = create_android_pairing_stage(root.path(), &pending_envelope())
            .expect("create pending stage");
        install_pending_android_pairing(&stage).expect("install pending capsule");
        let probe = probe_android_pairing_storage(root.path()).expect("probe committed capsule");
        assert_eq!(
            probe.state(),
            AndroidPairingStorageProbeState::DecodedCommitted
        );
        assert_eq!(
            probe
                .committed()
                .expect("decoded committed capsule")
                .envelope()
                .key_slot_id(),
            &fixtures().key_slot_id
        );
        match reconcile_android_pairing_storage(
            probe,
            PlatformAliasVerdict::ExactKeySlot(fixtures().key_slot_id),
        ) {
            Ok(AndroidPairingStorageState::ReadyLocked(stored)) => {
                assert_eq!(stored.exact_bytes(), fixtures().pending);
                assert_eq!(stored.envelope().phase(), AndroidCustodyPhase::Pending);
            }
            _ => panic!("pending installation did not reconcile ready-locked"),
        }
        assert!(
            !root
                .pairing_directory()
                .join(ANDROID_CUSTODY_STAGE_FILE)
                .exists()
        );
    }

    #[test]
    fn final_alias_reconciliation_rejects_a_stale_storage_probe() {
        let root = TempRoot::new();
        install_pending(&root);
        let probe = probe_android_pairing_storage(root.path()).expect("probe committed capsule");
        fs::write(
            root.pairing_directory().join(ANDROID_CUSTODY_FILE),
            b"changed-after-probe",
        )
        .expect("mutate committed capsule after probe");
        assert_recovery(reconcile_android_pairing_storage(
            probe,
            PlatformAliasVerdict::ExactKeySlot(fixtures().key_slot_id),
        ));
    }

    #[test]
    fn active_replacement_is_exact_atomic_and_reconciles_ready_locked() {
        let root = TempRoot::new();
        install_pending(&root);
        let expected_old = fixtures().pending.clone();
        let stage = create_android_pairing_stage(root.path(), &active_envelope())
            .expect("create active stage");
        replace_pending_android_pairing(&stage, &expected_old)
            .expect("replace pending with active");
        match reconcile(
            root.path(),
            PlatformAliasVerdict::ExactKeySlot(fixtures().key_slot_id),
        ) {
            Ok(AndroidPairingStorageState::ReadyLocked(stored)) => {
                assert_eq!(stored.exact_bytes(), fixtures().active);
                assert_eq!(stored.envelope().phase(), AndroidCustodyPhase::Active);
            }
            _ => panic!("active replacement did not reconcile ready-locked"),
        }
    }

    #[test]
    fn stale_old_bin_blocks_active_replace_and_leaves_recovery_residue() {
        let root = TempRoot::new();
        install_pending(&root);
        let expected_old = fixtures().pending.clone();
        let stage = create_android_pairing_stage(root.path(), &active_envelope())
            .expect("create active stage");

        let pending = pending_envelope();
        let stale = AndroidPairingCustodyEnvelope::new_pending(
            [0x67; KEY_SLOT_ID_BYTES],
            pending.exact_request_json().to_vec(),
            pending.wrapper().clone(),
            pending.sealed_container().to_vec(),
        )
        .expect("valid alternate pending capsule")
        .encode()
        .expect("encode alternate pending capsule");
        fs::write(root.pairing_directory().join(ANDROID_CUSTODY_FILE), &stale)
            .expect("replace committed bytes out of band");

        assert_eq!(
            replace_pending_android_pairing(&stage, &expected_old),
            Err(AndroidPairingStorageError::RecoveryRequired)
        );
        assert_eq!(
            fs::read(root.pairing_directory().join(ANDROID_CUSTODY_FILE))
                .expect("read stale committed capsule"),
            stale
        );
        assert!(
            root.pairing_directory()
                .join(ANDROID_CUSTODY_STAGE_FILE)
                .exists()
        );
    }

    #[test]
    fn exact_same_operation_rollback_ends_with_both_names_absent() {
        let root = TempRoot::new();
        let stage = create_android_pairing_stage(root.path(), &pending_envelope())
            .expect("create pending stage");
        rollback_android_pairing_stage(&stage).expect("rollback exact stage");
        let directory = root.pairing_directory();
        assert!(!directory.join(ANDROID_CUSTODY_FILE).exists());
        assert!(!directory.join(ANDROID_CUSTODY_STAGE_FILE).exists());
        assert!(matches!(
            reconcile(root.path(), PlatformAliasVerdict::Empty),
            Ok(AndroidPairingStorageState::Absent)
        ));
    }
}
