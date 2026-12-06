use ion_client_engine::{
    EvidenceInput, MAX_MODERATION_AGGREGATE_BYTES, MAX_MODERATION_EVENT_BYTES,
    MAX_MODERATION_EVENTS, ModerationInspectionError, ModerationInspectionSnapshot,
    inspect_moderation_case as inspect_moderation_case_engine,
};
use ion_core::{GATE1_MAX_INPUT_BYTES, GATE1_MAX_INPUT_OBJECTS, inspect_profile_references};
use std::ffi::OsStr;
use std::fs::{self, Metadata, OpenOptions};
use std::io::Read;
use std::path::{Path, PathBuf};
use zeroize::Zeroizing;

use crate::{NativeOperationFailure, same_file};

const MODERATION_PROFILE: &str = "ion.moderation@0.2";
const CORE_PROFILES: [&str; 2] = ["ion.core@0.0", "ion.core@0.1"];
const MAX_SELECTED_EVENTS: usize = GATE1_MAX_INPUT_OBJECTS + MAX_MODERATION_EVENTS;
const MAX_SELECTED_BYTES: u64 = GATE1_MAX_INPUT_BYTES + MAX_MODERATION_AGGREGATE_BYTES as u64;

enum SelectedProfile {
    Core,
    Moderation,
}

struct SelectedEvent {
    label: String,
    bytes: Zeroizing<Vec<u8>>,
    profile: SelectedProfile,
}

#[cfg(unix)]
fn is_single_link(metadata: &Metadata) -> bool {
    use std::os::unix::fs::MetadataExt;
    metadata.nlink() == 1
}

#[cfg(windows)]
fn is_single_link(metadata: &Metadata) -> bool {
    use std::os::windows::fs::MetadataExt;
    metadata.number_of_links() == Some(1)
}

#[cfg(not(any(unix, windows)))]
fn is_single_link(_metadata: &Metadata) -> bool {
    false
}

fn valid_event_filename(name: &str) -> bool {
    let Some(stem) = name.strip_suffix(".cbor") else {
        return false;
    };
    stem.len() == 64
        && stem
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
}

fn checked_file_metadata(path: &Path) -> Result<Metadata, &'static str> {
    let metadata = fs::symlink_metadata(path).map_err(|_| "moderation_input_rejected")?;
    if metadata.file_type().is_symlink() || !metadata.is_file() || !is_single_link(&metadata) {
        return Err("moderation_input_rejected");
    }
    if metadata.len() > MAX_MODERATION_EVENT_BYTES as u64 {
        return Err("moderation_bound_exceeded");
    }
    Ok(metadata)
}

fn read_stable_event(path: &Path) -> Result<Zeroizing<Vec<u8>>, &'static str> {
    let before = checked_file_metadata(path)?;
    let mut options = OpenOptions::new();
    options.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.custom_flags(libc::O_NOFOLLOW);
    }
    let mut file = options
        .open(path)
        .map_err(|_| "moderation_input_rejected")?;
    let opened = file.metadata().map_err(|_| "moderation_input_rejected")?;
    if !opened.is_file()
        || !is_single_link(&opened)
        || !same_file(&before, &opened)
        || before.len() != opened.len()
    {
        return Err("moderation_input_rejected");
    }

    let capacity = usize::try_from(opened.len())
        .ok()
        .filter(|length| *length <= MAX_MODERATION_EVENT_BYTES)
        .ok_or("moderation_bound_exceeded")?;
    let mut bytes = Zeroizing::new(Vec::with_capacity(capacity));
    (&mut file)
        .take((MAX_MODERATION_EVENT_BYTES as u64).saturating_add(1))
        .read_to_end(&mut bytes)
        .map_err(|_| "moderation_input_rejected")?;
    if bytes.is_empty() {
        return Err("moderation_input_rejected");
    }
    if bytes.len() > MAX_MODERATION_EVENT_BYTES {
        return Err("moderation_bound_exceeded");
    }

    let opened_after = file.metadata().map_err(|_| "moderation_input_rejected")?;
    let after = checked_file_metadata(path)?;
    if !same_file(&opened, &opened_after)
        || !same_file(&opened_after, &after)
        || opened_after.len() != bytes.len() as u64
        || after.len() != bytes.len() as u64
        || !is_single_link(&opened_after)
    {
        return Err("moderation_input_rejected");
    }
    Ok(bytes)
}

fn selected_paths(directory: &Path) -> Result<(Metadata, PathBuf, Vec<PathBuf>), &'static str> {
    if !directory.is_absolute() {
        return Err("moderation_selection_rejected");
    }
    let before = fs::symlink_metadata(directory).map_err(|_| "moderation_selection_rejected")?;
    if before.file_type().is_symlink() || !before.is_dir() {
        return Err("moderation_selection_rejected");
    }
    let canonical = fs::canonicalize(directory).map_err(|_| "moderation_selection_rejected")?;
    let opened = fs::symlink_metadata(&canonical).map_err(|_| "moderation_input_rejected")?;
    if opened.file_type().is_symlink() || !opened.is_dir() || !same_file(&before, &opened) {
        return Err("moderation_input_rejected");
    }

    let mut paths = Vec::new();
    let mut total_bytes = 0_u64;
    for entry in fs::read_dir(&canonical).map_err(|_| "moderation_input_rejected")? {
        let entry = entry.map_err(|_| "moderation_input_rejected")?;
        if paths.len() >= MAX_SELECTED_EVENTS {
            return Err("moderation_bound_exceeded");
        }
        let path = entry.path();
        let file_type = entry.file_type().map_err(|_| "moderation_input_rejected")?;
        let name = entry
            .file_name()
            .into_string()
            .map_err(|_| "moderation_input_rejected")?;
        if !file_type.is_file()
            || file_type.is_symlink()
            || path.extension() != Some(OsStr::new("cbor"))
            || !valid_event_filename(&name)
        {
            return Err("moderation_input_rejected");
        }
        let metadata = checked_file_metadata(&path)?;
        total_bytes = total_bytes
            .checked_add(metadata.len())
            .ok_or("moderation_bound_exceeded")?;
        if total_bytes > MAX_SELECTED_BYTES {
            return Err("moderation_bound_exceeded");
        }
        paths.push(path);
    }
    if paths.is_empty() {
        return Err("moderation_input_rejected");
    }
    paths.sort();
    Ok((opened, canonical, paths))
}

fn read_case_directory(directory: &Path) -> Result<Vec<SelectedEvent>, &'static str> {
    let (opened, canonical, paths) = selected_paths(directory)?;
    let initial_paths = paths.clone();
    let mut selected = Vec::with_capacity(paths.len());
    let mut core_count = 0_usize;
    let mut core_bytes = 0_u64;
    let mut moderation_count = 0_usize;
    let mut moderation_bytes = 0_usize;

    for path in paths {
        let label = path
            .file_name()
            .and_then(OsStr::to_str)
            .ok_or("moderation_input_rejected")?
            .to_owned();
        let bytes = read_stable_event(&path)?;
        let inspection =
            inspect_profile_references(&label, &bytes).map_err(|_| "moderation_input_rejected")?;
        if label != format!("{}.cbor", inspection.event_id) {
            return Err("moderation_input_rejected");
        }
        let profile = if CORE_PROFILES.contains(&inspection.profile) {
            core_count += 1;
            core_bytes = core_bytes
                .checked_add(bytes.len() as u64)
                .ok_or("moderation_bound_exceeded")?;
            SelectedProfile::Core
        } else if inspection.profile == MODERATION_PROFILE {
            moderation_count += 1;
            moderation_bytes = moderation_bytes
                .checked_add(bytes.len())
                .ok_or("moderation_bound_exceeded")?;
            SelectedProfile::Moderation
        } else {
            return Err("moderation_input_rejected");
        };
        if core_count > GATE1_MAX_INPUT_OBJECTS
            || core_bytes > GATE1_MAX_INPUT_BYTES
            || moderation_count > MAX_MODERATION_EVENTS
            || moderation_bytes > MAX_MODERATION_AGGREGATE_BYTES
        {
            return Err("moderation_bound_exceeded");
        }
        selected.push(SelectedEvent {
            label,
            bytes,
            profile,
        });
    }
    if moderation_count == 0 {
        return Err("moderation_input_rejected");
    }
    let (rescanned, rescanned_canonical, rescanned_paths) =
        selected_paths(&canonical).map_err(|code| {
            if code == "moderation_bound_exceeded" {
                code
            } else {
                "moderation_input_rejected"
            }
        })?;
    if !same_file(&opened, &rescanned)
        || rescanned_canonical != canonical
        || rescanned_paths != initial_paths
    {
        return Err("moderation_input_rejected");
    }
    Ok(selected)
}

fn map_engine_error(error: ModerationInspectionError) -> NativeOperationFailure {
    let code = match error {
        ModerationInspectionError::EventCountBoundExceeded
        | ModerationInspectionError::AggregateByteBoundExceeded => "moderation_bound_exceeded",
        ModerationInspectionError::EmptyModerationEvidence
        | ModerationInspectionError::EventInspectionFailed
        | ModerationInspectionError::EventProfileMismatch => "moderation_input_rejected",
        ModerationInspectionError::ReconstructionFailed => "moderation_reconstruction_failed",
    };
    NativeOperationFailure::new(code)
}

fn inspect_moderation_case_inner(
    directory_path: String,
) -> Result<ModerationInspectionSnapshot, NativeOperationFailure> {
    let selected =
        read_case_directory(Path::new(&directory_path)).map_err(NativeOperationFailure::new)?;
    let core_inputs: Vec<_> = selected
        .iter()
        .filter(|event| matches!(event.profile, SelectedProfile::Core))
        .map(|event| EvidenceInput {
            label: &event.label,
            bytes: &event.bytes,
        })
        .collect();
    let moderation_inputs: Vec<_> = selected
        .iter()
        .filter(|event| matches!(event.profile, SelectedProfile::Moderation))
        .map(|event| EvidenceInput {
            label: &event.label,
            bytes: &event.bytes,
        })
        .collect();
    inspect_moderation_case_engine(&core_inputs, &moderation_inputs).map_err(map_engine_error)
}

#[tauri::command]
pub(crate) fn inspect_moderation_case(
    directory_path: String,
) -> Result<ModerationInspectionSnapshot, NativeOperationFailure> {
    inspect_moderation_case_inner(directory_path)
}

#[cfg(test)]
mod tests {
    use super::*;
    use ed25519_dalek::SigningKey;
    use ion_core::{
        Digest32, Moderation02Body, Moderation02Category, Moderation02Draft, Moderation02Score,
        create_core_0_0_identity, identity_id_from_genesis, key_id, sign_moderation_0_2_event,
    };
    use std::fs::File;
    use std::io::Write;
    use std::time::{SystemTime, UNIX_EPOCH};

    fn temporary_directory(label: &str) -> PathBuf {
        let nonce = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .expect("clock")
            .as_nanos();
        let path = std::env::temp_dir().join(format!(
            "ion-moderation-inspection-{label}-{}-{nonce}",
            std::process::id()
        ));
        fs::create_dir(&path).expect("create fixture directory");
        path
    }

    fn write_event(directory: &Path, bytes: &[u8]) -> PathBuf {
        let event_id = ion_core::event_id_from_complete_bytes(bytes).expect("event id");
        let path = directory.join(format!("{event_id}.cbor"));
        let mut file = File::create_new(&path).expect("create event");
        file.write_all(bytes).expect("write event");
        file.sync_all().expect("sync event");
        path
    }

    fn selected_case(directory: &Path) {
        let root_seed = [71; 32];
        let genesis = create_core_0_0_identity(&root_seed, &[72; 32]).expect("genesis");
        let issuer_identity = identity_id_from_genesis(genesis.event_id);
        let signer_seed = [73; 32];
        let event = sign_moderation_0_2_event(
            &Moderation02Draft {
                issuer_identity,
                signing_key_ref: key_id(
                    issuer_identity,
                    &SigningKey::from_bytes(&signer_seed)
                        .verifying_key()
                        .to_bytes(),
                ),
                signer_sequence: 0,
                signer_previous: None,
                authored_at_ms: 1,
                core_delegation_proof: Digest32::new([74; 32]),
                body: Moderation02Body::ClassificationAttest {
                    target_event: Digest32::new([75; 32]),
                    classifier_identifier: "folder.test".to_owned(),
                    model_version: "test-1".to_owned(),
                    scores: vec![Moderation02Score {
                        category: Moderation02Category::PersonalAddress,
                        basis_points: 6_000,
                    }],
                    uncertainty_basis_points: 1_000,
                    evidence_references: Vec::new(),
                    inference_settings_digest: Digest32::new([76; 32]),
                    created_time: 1,
                },
            },
            &signer_seed,
        )
        .expect("moderation event");
        write_event(directory, &genesis.bytes);
        write_event(directory, &event.bytes);
    }

    #[test]
    fn exact_folder_projects_without_returning_its_path() {
        let directory = temporary_directory("valid");
        selected_case(&directory);

        let snapshot = inspect_moderation_case_inner(directory.to_string_lossy().into_owned())
            .expect("inspect selected folder");
        assert_eq!(snapshot.selected_event_count, 2);
        assert_eq!(snapshot.core_event_count, 1);
        assert_eq!(snapshot.moderation_event_count, 1);
        assert_eq!(
            snapshot.source_label,
            ion_client_engine::MODERATION_INSPECTION_SOURCE_LABEL
        );
        assert!(
            !snapshot
                .source_label
                .contains(&directory.to_string_lossy()[..])
        );
        assert_eq!(snapshot.event_results.len(), 1);
        assert!(snapshot.attestations.is_empty());

        fs::remove_dir_all(directory).expect("remove fixture directory");
    }

    #[test]
    fn wrong_filename_rejects_the_whole_folder() {
        let directory = temporary_directory("wrong-name");
        selected_case(&directory);
        let original = fs::read_dir(&directory)
            .expect("read fixture")
            .map(|entry| entry.expect("entry").path())
            .find(|path| {
                let bytes = fs::read(path).expect("read candidate");
                inspect_profile_references("candidate", &bytes)
                    .is_ok_and(|inspection| inspection.profile == MODERATION_PROFILE)
            })
            .expect("moderation file");
        fs::rename(
            &original,
            directory.join(format!("{}.cbor", "0".repeat(64))),
        )
        .expect("rename fixture");

        let error = inspect_moderation_case_inner(directory.to_string_lossy().into_owned())
            .expect_err("wrong filename must reject");
        assert_eq!(error.code, "moderation_input_rejected");

        fs::remove_dir_all(directory).expect("remove fixture directory");
    }

    #[cfg(unix)]
    #[test]
    fn hard_link_rejects_the_whole_folder() {
        let directory = temporary_directory("hard-link");
        selected_case(&directory);
        let source = fs::read_dir(&directory)
            .expect("read fixture")
            .next()
            .expect("one event")
            .expect("entry")
            .path();
        let outside = directory.with_extension("linked-source");
        fs::hard_link(&source, &outside).expect("create hard link");

        let error = inspect_moderation_case_inner(directory.to_string_lossy().into_owned())
            .expect_err("linked file must reject");
        assert_eq!(error.code, "moderation_input_rejected");

        fs::remove_file(outside).expect("remove external link");
        fs::remove_dir_all(directory).expect("remove fixture directory");
    }
}
